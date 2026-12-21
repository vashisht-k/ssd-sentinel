//! Headless drive health watcher (`--cli watch`) with per-drive alert deduplication,
//! cooldown suppression, and multi-target HTTP/HTTPS webhook notifications.

mod config;
mod tracker;
mod webhook;

pub use config::{parse_watch_config, WatchConfig};

use crate::cli::{self, CliCommon};
use serde_json::json;
#[cfg(test)]
use serde_json::Value;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};
pub use tracker::{AlertTracker, DriveAlertSummary, NotificationKind, Severity, WatchNotification};
pub use webhook::{
    build_webhook_payload, post_webhook_json, validate_webhook_url, ParsedWebhookUrl, WebhookFormat,
};

static SHUTDOWN_STOP: AtomicBool = AtomicBool::new(false);
static HANDLERS_INSTALLED: OnceLock<()> = OnceLock::new();

/// Installs OS interrupt/termination handlers once per process and resets the stop flag.
/// Safe to call from CLI entrypoints; returns the global shutdown atomic reference.
pub fn install_shutdown_handler() -> &'static AtomicBool {
    SHUTDOWN_STOP.store(false, Ordering::SeqCst);
    HANDLERS_INSTALLED.get_or_init(|| {
        #[cfg(target_os = "linux")]
        unsafe {
            extern "C" fn handle_sig(_sig: libc::c_int) {
                SHUTDOWN_STOP.store(true, Ordering::SeqCst);
            }
            let handler = handle_sig as *const () as libc::sighandler_t;
            libc::signal(libc::SIGINT, handler);
            libc::signal(libc::SIGTERM, handler);
        }
        #[cfg(windows)]
        unsafe {
            unsafe extern "system" fn console_ctrl_handler(
                ctrl_type: u32,
            ) -> windows_sys::core::BOOL {
                use windows_sys::Win32::System::Console::{
                    CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
                };
                if matches!(
                    ctrl_type,
                    CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT
                ) {
                    SHUTDOWN_STOP.store(true, Ordering::SeqCst);
                    return 1;
                }
                0
            }
            let _ = windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                Some(console_ctrl_handler),
                1,
            );
        }
    });
    &SHUTDOWN_STOP
}

/// Sleeps up to `total`, waking promptly when `stop` becomes `true`.
pub fn sleep_interruptible(total: Duration, stop: &AtomicBool) {
    let slice = Duration::from_millis(200);
    let start = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let elapsed = start.elapsed();
        if elapsed >= total {
            break;
        }
        std::thread::sleep((total - elapsed).min(slice));
    }
}

pub fn run_watch(common: &CliCommon, args: &[String]) -> i32 {
    let cfg = match parse_watch_config(args, common.json) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };

    let (core, cleanup) = match cli::build_core(
        common.snapshot_dir.clone(),
        common.data_dir.clone(),
        common.smartctl.clone(),
        common.portable,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("watch init failed: {e}");
            return 1;
        }
    };

    let stop = install_shutdown_handler();
    let mut tracker =
        AlertTracker::new(Duration::from_secs(cfg.cooldown_secs), cfg.notify_recovery);
    let mut exit_code = 0;

    loop {
        let state = core.state();
        let (check_code, report) =
            cli::evaluate_health_check(&state, cfg.warn_temp, cfg.crit_temp, cfg.min_health);
        let notifications = tracker.evaluate(&report, Instant::now());

        let mut deliveries = Vec::new();
        for note in &notifications {
            if let Some(url) = &cfg.webhook {
                let res = build_webhook_payload(
                    cfg.webhook_format,
                    note,
                    url,
                    cfg.telegram_chat_id.as_deref(),
                )
                .and_then(|payload| post_webhook_json(url, &payload));
                match res {
                    Ok(()) => {
                        deliveries.push(json!({
                            "event": note.kind.as_str(),
                            "severity": note.severity.as_str(),
                            "format": cfg.webhook_format.as_str(),
                            "delivered": true,
                        }));
                    }
                    Err(err) => {
                        eprintln!("Webhook delivery error: {err}");
                        if cfg.once {
                            exit_code = 1;
                        }
                        deliveries.push(json!({
                            "event": note.kind.as_str(),
                            "severity": note.severity.as_str(),
                            "format": cfg.webhook_format.as_str(),
                            "delivered": false,
                            "error": err,
                        }));
                    }
                }
            }
        }

        if cfg.json {
            let line = json!({
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "status": report["status"],
                "exit_code": check_code,
                "stale": report["stale"],
                "drives": report["drives"],
                "notifications": notifications.iter().map(|n| json!({
                    "event": n.kind.as_str(),
                    "severity": n.severity.as_str(),
                    "summary": n.summary,
                    "drives": n.drives.len(),
                })).collect::<Vec<_>>(),
                "webhook_deliveries": deliveries,
            });
            println!("{}", serde_json::to_string(&line).unwrap_or_default());
        } else {
            let status_label = match check_code {
                2 => "CRITICAL",
                1 => "WARNING",
                _ => "OK",
            };
            let drive_count = report["drives"].as_array().map_or(0, Vec::len);
            println!(
                "[{}] {} · {} drive(s) · {} notification(s)",
                chrono::Utc::now().to_rfc3339(),
                status_label,
                drive_count,
                notifications.len(),
            );
            for note in &notifications {
                println!("  -> {}", note.summary);
            }
        }

        if cfg.once || stop.load(Ordering::Relaxed) {
            break;
        }
        sleep_interruptible(Duration::from_secs(cfg.interval_secs), stop);
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let _ = core.refresh_now();
    }

    core.shutdown();
    drop(core);
    drop(cleanup);
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn webhook_url_validation_allows_http_https_and_rejects_unsafe_schemes() {
        let https = validate_webhook_url("HTTPS://discord.com/api/webhooks/123/abc").unwrap();
        assert!(https.is_https);
        assert_eq!(https.host, "discord.com");
        assert_eq!(https.port, 443);
        assert_eq!(https.path_and_query, "/api/webhooks/123/abc");
        assert_eq!(https.raw, "https://discord.com/api/webhooks/123/abc");

        let local = validate_webhook_url("http://127.0.0.1:8080/hook?token=xyz#frag").unwrap();
        assert!(!local.is_https);
        assert_eq!(local.host, "127.0.0.1");
        assert_eq!(local.port, 8080);
        assert_eq!(local.path_and_query, "/hook?token=xyz");
        assert!(local.is_loopback());

        let v6 = validate_webhook_url("http://[::1]:9090/ntfy-topic").unwrap();
        assert_eq!(v6.host, "[::1]");
        assert_eq!(v6.port, 9090);
        assert_eq!(v6.ntfy_topic(), "ntfy-topic");
        assert!(v6.is_loopback());

        for bad in [
            "",
            "   ",
            "ftp://example.com/hook",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "discord.com/api/webhooks/123",
            "https://",
            "http://user:pass@example.com/hook",
            "http://example.com:0/hook",
            "http://example.com:70000/hook",
            "https://example.com/hook\r\nX-Evil: 1",
        ] {
            assert!(
                validate_webhook_url(bad).is_err(),
                "expected invalid webhook URL to be rejected: {bad:?}"
            );
        }
    }

    fn drive_report(status: &str, reasons: &[&str]) -> Value {
        json!({
            "stale": false,
            "drives": [{
                "id": "disk-nvme0",
                "model": "NVMe Pro",
                "device": "/dev/nvme0n1",
                "type": "NVMe SSD",
                "status": status,
                "health_percent": 92.0,
                "temperature_c": 57.0,
                "reasons": reasons
            }]
        })
    }

    #[test]
    fn zero_cooldown_alerts_only_on_transitions() {
        let warn = drive_report("warning", &["temp 57C >= warn 55C"]);
        let crit = drive_report("critical", &["temp 68C >= crit 65C"]);
        let ok = drive_report("ok", &[]);

        for notify_recovery in [true, false] {
            let mut tracker = AlertTracker::new(Duration::ZERO, notify_recovery);
            let t0 = Instant::now();
            let at = |secs: u64| t0 + Duration::from_secs(secs);

            let first = tracker.evaluate(&warn, at(0));
            assert_eq!(first.len(), 1, "notify_recovery={notify_recovery}");
            assert_eq!(first[0].kind, NotificationKind::Alert);
            assert_eq!(first[0].severity, Severity::Warning);

            for secs in [1, 60, 3600, 7200] {
                assert!(
                    tracker.evaluate(&warn, at(secs)).is_empty(),
                    "steady warning at {secs}s, notify_recovery={notify_recovery}"
                );
            }

            let escalated = tracker.evaluate(&crit, at(7201));
            assert_eq!(escalated.len(), 1);
            assert_eq!(escalated[0].kind, NotificationKind::Alert);
            assert_eq!(escalated[0].severity, Severity::Critical);
            assert!(tracker.evaluate(&crit, at(10_800)).is_empty());

            let recovered = tracker.evaluate(&ok, at(10_801));
            if notify_recovery {
                assert_eq!(recovered.len(), 1);
                assert_eq!(recovered[0].kind, NotificationKind::Recovery);
                assert_eq!(recovered[0].severity, Severity::Ok);
            } else {
                assert!(recovered.is_empty());
            }
            assert!(tracker.evaluate(&ok, at(14_400)).is_empty());

            let again = tracker.evaluate(&warn, at(14_401));
            assert_eq!(again.len(), 1, "notify_recovery={notify_recovery}");
            assert_eq!(again[0].kind, NotificationKind::Alert);
            assert_eq!(again[0].severity, Severity::Warning);
            assert!(tracker.evaluate(&warn, at(18_000)).is_empty());
        }
    }

    #[test]
    fn simultaneous_recovery_and_escalation_stay_separate_within_cooldown() {
        let drive = |id: &str, status: &str| json!({"id": id, "model": id, "status": status});
        let warnings = json!({"drives": [drive("Alpha", "warning"), drive("Beta", "warning")]});
        let changed = json!({"drives": [drive("Beta", "critical"), drive("Alpha", "ok")]});
        let start = Instant::now();

        for notify_recovery in [true, false] {
            let mut tracker = AlertTracker::new(Duration::from_secs(300), notify_recovery);
            let initial = tracker.evaluate(&warnings, start);
            assert_eq!(initial.len(), 1);
            assert_eq!(initial[0].severity, Severity::Warning);
            assert_eq!(initial[0].drives.len(), 2);

            let events = tracker.evaluate(&changed, start + Duration::from_secs(60));
            assert_eq!(events.len(), if notify_recovery { 2 } else { 1 });
            let check = |kind, severity, expected: &str, other: &str| {
                let event = events.iter().find(|event| event.kind == kind).unwrap();
                assert_eq!(event.severity, severity);
                assert_eq!(event.drives.len(), 1);
                assert_eq!(event.drives[0].id, expected);
                assert!(event.summary.contains(expected));
                assert!(!event.summary.contains(other));
            };
            check(NotificationKind::Alert, Severity::Critical, "Beta", "Alpha");
            if notify_recovery {
                check(NotificationKind::Recovery, Severity::Ok, "Alpha", "Beta");
            }
        }
    }

    #[test]
    fn alert_tracker_deduplicates_within_cooldown_escalates_and_recovers() {
        let mut tracker = AlertTracker::new(Duration::from_secs(300), true);
        let t0 = Instant::now();

        let warn_report = json!({
            "stale": false,
            "drives": [{
                "id": "disk-nvme0",
                "model": "NVMe Pro",
                "device": "/dev/nvme0n1",
                "type": "NVMe SSD",
                "status": "warning",
                "health_percent": 92.0,
                "temperature_c": 57.0,
                "reasons": ["temp 57C >= warn 55C"]
            }]
        });
        let n1 = tracker.evaluate(&warn_report, t0);
        assert_eq!(n1.len(), 1);
        assert_eq!(n1[0].kind, NotificationKind::Alert);
        assert_eq!(n1[0].severity, Severity::Warning);

        // Repeated steady warning inside cooldown -> suppressed
        assert!(tracker
            .evaluate(&warn_report, t0 + Duration::from_secs(60))
            .is_empty());

        // Escalation to critical inside cooldown -> fires immediately
        let crit_report = json!({
            "stale": false,
            "drives": [{
                "id": "disk-nvme0",
                "model": "NVMe Pro",
                "device": "/dev/nvme0n1",
                "type": "NVMe SSD",
                "status": "critical",
                "health_percent": 92.0,
                "temperature_c": 68.0,
                "reasons": ["temp 68C >= crit 65C"]
            }]
        });
        let n2 = tracker.evaluate(&crit_report, t0 + Duration::from_secs(120));
        assert_eq!(n2.len(), 1);
        assert_eq!(n2[0].kind, NotificationKind::Alert);
        assert_eq!(n2[0].severity, Severity::Critical);

        // Steady critical inside cooldown -> suppressed
        assert!(tracker
            .evaluate(&crit_report, t0 + Duration::from_secs(200))
            .is_empty());

        // Steady critical after cooldown -> reminder fires
        let n3 = tracker.evaluate(&crit_report, t0 + Duration::from_secs(430));
        assert_eq!(n3.len(), 1);
        assert_eq!(n3[0].kind, NotificationKind::Alert);
        assert_eq!(n3[0].severity, Severity::Critical);

        // Recovery to OK -> emits recovery notification
        let ok_report = json!({
            "stale": false,
            "drives": [{
                "id": "disk-nvme0",
                "model": "NVMe Pro",
                "device": "/dev/nvme0n1",
                "type": "NVMe SSD",
                "status": "ok",
                "health_percent": 92.0,
                "temperature_c": 42.0,
                "reasons": []
            }]
        });
        let n4 = tracker.evaluate(&ok_report, t0 + Duration::from_secs(500));
        assert_eq!(n4.len(), 1);
        assert_eq!(n4[0].kind, NotificationKind::Recovery);
        assert_eq!(n4[0].severity, Severity::Ok);

        // Steady OK -> silent
        assert!(tracker
            .evaluate(&ok_report, t0 + Duration::from_secs(600))
            .is_empty());

        // Without --notify-recovery, recovery stays silent
        let mut quiet_tracker = AlertTracker::new(Duration::from_secs(300), false);
        assert_eq!(quiet_tracker.evaluate(&warn_report, t0).len(), 1);
        assert!(quiet_tracker
            .evaluate(&ok_report, t0 + Duration::from_secs(10))
            .is_empty());
    }

    #[test]
    fn webhook_payload_formats_and_loopback_delivery_work() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let server = std::thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                let mut content_len = 0usize;
                let mut header_end = None;
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&raw[..pos]);
                            for line in head.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if raw.len() >= end + content_len {
                            break;
                        }
                    }
                }
                let body = header_end
                    .map(|end| String::from_utf8_lossy(&raw[end..end + content_len]).into_owned())
                    .unwrap_or_default();
                tx.send(body).unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            }
        });

        let parsed_url = validate_webhook_url(&format!("http://{addr}/alerts/my-ssd")).unwrap();
        let note = WatchNotification {
            kind: NotificationKind::Alert,
            severity: Severity::Critical,
            summary: "SSD Sentinel [CRITICAL]: /dev/nvme0n1 hot".into(),
            drives: vec![DriveAlertSummary {
                key: "d1".into(),
                id: "d1".into(),
                model: "Test NVMe".into(),
                device: "/dev/nvme0n1".into(),
                kind: "NVMe SSD".into(),
                severity: Severity::Critical,
                health_percent: Some(88.0),
                temperature_c: Some(71.0),
                reasons: vec!["temp 71C >= crit 65C".into()],
            }],
        };

        for fmt in [
            WebhookFormat::Generic,
            WebhookFormat::Discord,
            WebhookFormat::Slack,
            WebhookFormat::Ntfy,
            WebhookFormat::Gotify,
            WebhookFormat::Telegram,
        ] {
            let payload =
                build_webhook_payload(fmt, &note, &parsed_url, Some("-100999888")).unwrap();
            post_webhook_json(&parsed_url, &payload).unwrap();
            let received: Value = serde_json::from_str(&rx.recv().unwrap()).unwrap();
            match fmt {
                WebhookFormat::Generic => {
                    assert_eq!(received["source"], "ssd-sentinel");
                    assert_eq!(received["event"], "alert");
                    assert_eq!(received["severity"], "critical");
                }
                WebhookFormat::Discord => {
                    assert!(received["embeds"].as_array().is_some_and(|a| !a.is_empty()));
                }
                WebhookFormat::Slack => {
                    assert!(received["attachments"]
                        .as_array()
                        .is_some_and(|a| !a.is_empty()));
                }
                WebhookFormat::Ntfy => {
                    assert_eq!(received["topic"], "my-ssd");
                    assert_eq!(received["priority"], 5);
                }
                WebhookFormat::Gotify => {
                    assert_eq!(received["priority"], 8);
                }
                WebhookFormat::Telegram => {
                    assert_eq!(received["chat_id"], "-100999888");
                    assert_eq!(received["disable_notification"], false);
                }
            }
        }
        server.join().unwrap();
    }

    #[test]
    fn run_watch_once_cli_dispatches_mock_webhook_and_rejects_bad_flags() {
        use std::path::PathBuf;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut content_len = 0usize;
            let mut header_end = None;
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if raw.len() >= end + content_len {
                        break;
                    }
                }
            }
            let body = header_end
                .map(|end| String::from_utf8_lossy(&raw[end..end + content_len]).into_owned())
                .unwrap_or_default();
            tx.send(body).unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });

        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let tmp_data = tempfile::tempdir().unwrap();
        let args: Vec<String> = [
            "watch",
            &format!("--snapshot-dir={}", fixtures.to_string_lossy()),
            &format!("--data-dir={}", tmp_data.path().to_string_lossy()),
            "--once",
            "--json",
            "--interval",
            "5",
            "--cooldown",
            "60",
            "--notify-recovery",
            "--webhook",
            &format!("http://{addr}/discord-hook"),
            "--webhook-format",
            "discord",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(cli::run(&args), 0);

        let received: Value = serde_json::from_str(&rx.recv().unwrap()).unwrap();
        assert!(received["embeds"].as_array().is_some_and(|a| !a.is_empty()));
        server.join().unwrap();

        for bad_args in [
            vec!["watch", "--webhook", "ftp://bad.example/hook"],
            vec!["watch", "--interval", "0"],
            vec!["watch", "--webhook-format", "telegram"],
            vec!["watch", "--webhook-format", "unknownfmt"],
            vec!["watch", "--warn-temp", "70", "--crit-temp", "60"],
        ] {
            let owned: Vec<String> = bad_args.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(cli::run(&owned), 2, "expected exit 2 for {bad_args:?}");
        }
    }
}
