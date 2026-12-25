use crate::model::Disk;
#[cfg(any(windows, target_os = "linux"))]
use crate::{
    core::Core,
    jobs::{cancelled, phase_bi},
    model::normalise,
};
use serde::{Deserialize, Serialize};
#[cfg(any(windows, target_os = "linux"))]
use std::time::Duration;

const THERMAL_THROTTLE_C: f64 = 53.0;
const CASCADE_REALLOCATED_DELTA: u64 = 8;
pub(super) const SLOW_LBA_MS: f64 = 80.0;

/// Human Turkish duration for live ETA / elapsed text ("~2 sa 05 dk", "~4 dk", "<1 dk").
pub fn fmt_eta(secs: f64) -> String {
    if !secs.is_finite() || secs < 60.0 {
        return "<1 dk".into();
    }
    let mins = (secs / 60.0).round() as u64;
    if mins < 60 {
        format!("~{mins} dk")
    } else {
        format!("~{} sa {:02} dk", mins / 60, mins % 60)
    }
}

/// English twin of [`fmt_eta`] ("<1 min", "~4 min", "~2 h 05 min").
pub fn fmt_eta_lang(secs: f64, en: bool) -> String {
    if !en {
        return fmt_eta(secs);
    }
    if !secs.is_finite() || secs < 60.0 {
        return "<1 min".into();
    }
    let mins = (secs / 60.0).round() as u64;
    if mins < 60 {
        format!("~{mins} min")
    } else {
        format!("~{} h {:02} min", mins / 60, mins % 60)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SmartSnapshot {
    pub health_percent: Option<u32>,
    pub temperature_c: Option<f64>,
    pub reallocated_5: u64,
    pub pending_197: u64,
    pub uncorrectable_198: u64,
    #[serde(default)]
    pub nvme_media_errors: u64,
    #[serde(default)]
    pub nvme_critical_warning: u64,
}

impl SmartSnapshot {
    pub fn from_disk(disk: &Disk) -> Self {
        let attr_u64 = |id: &str| -> u64 {
            disk.smart
                .iter()
                .find(|r| r.id == id)
                .and_then(|r| r.raw.parse::<u128>().ok())
                .map(|v| (v & 0xffff) as u64)
                .unwrap_or(0)
        };
        let nvme_u64 = |id: &str| -> u64 {
            disk.smart
                .iter()
                .find(|r| r.id == id)
                .and_then(|r| r.raw.parse::<u128>().ok())
                .map(|v| v.min(u128::from(u64::MAX)) as u64)
                .unwrap_or(0)
        };
        Self {
            health_percent: disk.health.percent,
            temperature_c: disk.metrics["temperature_c"].as_f64(),
            reallocated_5: attr_u64("5"),
            pending_197: attr_u64("197"),
            uncorrectable_198: attr_u64("198"),
            nvme_media_errors: nvme_u64("media_errors"),
            nvme_critical_warning: nvme_u64("critical_warning"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum WatchdogDecision {
    Continue,
    CoolDown { temp_c: f64 },
    AbortCascade { delta_reallocated: u64 },
}

pub fn evaluate_watchdog(baseline: &SmartSnapshot, current: &SmartSnapshot) -> WatchdogDecision {
    evaluate_watchdog_with_limit(baseline, current, THERMAL_THROTTLE_C)
}

pub fn evaluate_watchdog_with_limit(
    baseline: &SmartSnapshot,
    current: &SmartSnapshot,
    thermal_limit_c: f64,
) -> WatchdogDecision {
    let delta_reallocated = current.reallocated_5.saturating_sub(baseline.reallocated_5);
    if delta_reallocated >= CASCADE_REALLOCATED_DELTA {
        return WatchdogDecision::AbortCascade { delta_reallocated };
    }
    if current.nvme_critical_warning > baseline.nvme_critical_warning {
        return WatchdogDecision::AbortCascade {
            delta_reallocated: current
                .nvme_critical_warning
                .saturating_sub(baseline.nvme_critical_warning),
        };
    }
    let delta_nvme_media = current
        .nvme_media_errors
        .saturating_sub(baseline.nvme_media_errors);
    if delta_nvme_media >= CASCADE_REALLOCATED_DELTA {
        return WatchdogDecision::AbortCascade {
            delta_reallocated: delta_nvme_media,
        };
    }
    if let Some(temp_c) = current.temperature_c {
        if temp_c >= thermal_limit_c {
            return WatchdogDecision::CoolDown { temp_c };
        }
    }
    WatchdogDecision::Continue
}

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn poll_smart_snapshot(core: &Core, disk: &Disk) -> Result<SmartSnapshot, String> {
    let val = core.read_disk_smart(disk, &core.job_cancel, &["-i", "-H", "-A"])?;
    Ok(SmartSnapshot::from_disk(&normalise(&val)))
}

/// SMART + heat watchdog. `expected_remaps` is how many reallocations the current job is
/// *supposed* to cause (pinpoint repair deliberately remaps pending sectors), so only
/// growth beyond that counts as a cascading failure.
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn check_thermal_and_cascade(
    core: &Core,
    disk: &Disk,
    baseline: &SmartSnapshot,
    expected_remaps: u64,
    thermal_pauses: &mut u64,
) -> Result<(), String> {
    let Ok(current) = poll_smart_snapshot(core, disk) else {
        return Ok(());
    };
    let mut base = baseline.clone();
    base.reallocated_5 = base.reallocated_5.saturating_add(expected_remaps);
    let thermal_limit = core.thermal_thresholds().pause_c_for_type(&disk.kind);
    match evaluate_watchdog_with_limit(&base, &current, thermal_limit) {
        WatchdogDecision::Continue => Ok(()),
        WatchdogDecision::AbortCascade { delta_reallocated } => Err(if core.is_en() {
            format!(
                "Smart SMART protection triggered: the reallocated sector count grew (+{delta_reallocated}); the scan was stopped to keep your data safe."
            )
        } else {
            format!(
                "Akıllı SMART koruması tetiklendi: yeniden eşlenen sektör sayısı (+{delta_reallocated}) arttı; veri güvenliği için tarama durduruldu."
            )
        }),
        WatchdogDecision::CoolDown { temp_c } => {
            for cycle in 0..3u8 {
                *thermal_pauses += 1;
                let shown = if cycle == 0 {
                    temp_c
                } else {
                    poll_smart_snapshot(core, disk)
                        .ok()
                        .and_then(|s| s.temperature_c)
                        .unwrap_or(temp_c)
                };
                phase_bi(
                    core,
                    &format!("Termal koruma · disk sıcaklığı {shown:.0} °C · soğuma bekleniyor"),
                    &format!(
                        "Thermal protection · drive temperature {shown:.0} °C · waiting to cool down"
                    ),
                );
                for _ in 0..250 {
                    cancelled(core)?;
                    std::thread::sleep(Duration::from_millis(100));
                }
                let Ok(after) = poll_smart_snapshot(core, disk) else {
                    break;
                };
                match evaluate_watchdog_with_limit(&base, &after, thermal_limit) {
                    WatchdogDecision::Continue => return Ok(()),
                    WatchdogDecision::AbortCascade { delta_reallocated } => {
                        return Err(if core.is_en() {
                            format!(
                                "Smart SMART protection triggered: the reallocated sector count grew (+{delta_reallocated}); the scan was stopped to keep your data safe."
                            )
                        } else {
                            format!(
                                "Akıllı SMART koruması tetiklendi: yeniden eşlenen sektör sayısı (+{delta_reallocated}) arttı; veri güvenliği için tarama durduruldu."
                            )
                        });
                    }
                    WatchdogDecision::CoolDown { temp_c: next_temp } => {
                        if next_temp >= thermal_limit + 10.0 && cycle == 2 {
                            return Err(format!(
                                "Drive temperature remained critically high ({next_temp:.0} C) after cooldown; operation stopped for hardware safety."
                            ));
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_eta_and_lang_cover_subminute_minutes_and_hours() {
        assert_eq!(fmt_eta(f64::NAN), "<1 dk");
        assert_eq!(fmt_eta(42.0), "<1 dk");
        assert_eq!(fmt_eta(240.0), "~4 dk");
        assert_eq!(fmt_eta(7500.0), "~2 sa 05 dk");

        assert_eq!(fmt_eta_lang(f64::INFINITY, true), "<1 min");
        assert_eq!(fmt_eta_lang(240.0, true), "~4 min");
        assert_eq!(fmt_eta_lang(7500.0, true), "~2 h 05 min");
        assert_eq!(fmt_eta_lang(240.0, false), "~4 dk");
    }

    #[test]
    fn evaluate_watchdog_prioritizes_cascade_over_cooldown() {
        let base = SmartSnapshot {
            temperature_c: Some(40.0),
            reallocated_5: 10,
            ..Default::default()
        };
        let warm = SmartSnapshot {
            temperature_c: Some(THERMAL_THROTTLE_C),
            reallocated_5: 12,
            ..Default::default()
        };
        assert_eq!(
            evaluate_watchdog(&base, &warm),
            WatchdogDecision::CoolDown {
                temp_c: THERMAL_THROTTLE_C
            }
        );

        let cascade = SmartSnapshot {
            temperature_c: Some(THERMAL_THROTTLE_C),
            reallocated_5: 10 + CASCADE_REALLOCATED_DELTA,
            ..Default::default()
        };
        assert_eq!(
            evaluate_watchdog(&base, &cascade),
            WatchdogDecision::AbortCascade {
                delta_reallocated: CASCADE_REALLOCATED_DELTA
            }
        );

        let nvme_base = SmartSnapshot {
            nvme_media_errors: 0,
            nvme_critical_warning: 0,
            ..Default::default()
        };
        let nvme_warn = SmartSnapshot {
            nvme_critical_warning: 1,
            ..Default::default()
        };
        assert_eq!(
            evaluate_watchdog(&nvme_base, &nvme_warn),
            WatchdogDecision::AbortCascade {
                delta_reallocated: 1
            }
        );
    }
}
