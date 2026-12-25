//! Standalone zero-GUI rescue CLI (`ssd-sentinel-rescue`) for Live Linux USB & Windows Recovery.
//!
//! Commands:
//!   ssd-sentinel-rescue image <source> <dest.img> <mapfile> [options]
//!   ssd-sentinel-rescue partitions <source> [--deep] [--json]
//!   ssd-sentinel-rescue recover <source> [options]
//!   ssd-sentinel-rescue mapinfo <mapfile> [--json]

use serde_json::json;
use sha2::{Digest, Sha256};
use ssd_sentinel_core::{
    disk_imager::{run_imager, ImagerConfig, Mapfile},
    fs_recovery::{
        open_block_source, open_partition_source, restore_fs_locator_to_file, scan_filesystem,
        FsSourceMeta, SourceTarget,
    },
    partition_recovery::scan_partitions,
};
use std::{
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

fn print_usage() {
    eprintln!(
        "SSD Sentinel Rescue CLI v{}\n\
         \n\
         Usage:\n\
         \x20 ssd-sentinel-rescue image <source> <dest.img> <mapfile> [--cluster-kib N] [--slow-ms N] [--retries N] [--reverse] [--skip-trim] [--skip-scrape] [--direct]\n\
         \x20 ssd-sentinel-rescue partitions <source> [--deep] [--json]\n\
         \x20 ssd-sentinel-rescue recover <source> [--offset BYTES] [--length BYTES] [--fs auto|ntfs|fat32|exfat|ext4|btrfs|carve] [--deleted-only] [--active-only] [--filter SUBSTR] [--out DEST_DIR] [--json]\n\
         \x20 ssd-sentinel-rescue mapinfo <mapfile> [--json]\n\
         \x20 ssd-sentinel-rescue --version",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_source_target(arg: &str) -> SourceTarget {
    if let Some(rest) = arg.strip_prefix(r"\\.\PhysicalDrive") {
        if let Ok(num) = rest.parse::<u32>() {
            return SourceTarget::PhysicalDrive { disk_number: num };
        }
    }
    if arg.starts_with("/dev/") {
        return SourceTarget::DevicePath {
            path: PathBuf::from(arg),
        };
    }
    if arg.len() == 2 && arg.as_bytes()[0].is_ascii_alphabetic() && arg.as_bytes()[1] == b':' {
        return SourceTarget::VolumeLetter {
            letter: arg.chars().next().unwrap().to_ascii_uppercase(),
        };
    }
    SourceTarget::ImageFile {
        path: PathBuf::from(arg),
    }
}

fn cmd_mapinfo(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Missing <mapfile> argument.".into());
    }
    let path = Path::new(&args[0]);
    let as_json = args.iter().any(|a| a == "--json");
    let map = Mapfile::load(path)?;
    let s = map.summary();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "current_pos": map.current_pos,
                "current_status": map.current_status.as_str(),
                "current_pass": map.current_pass,
                "summary": s,
                "blocks_count": map.blocks.len(),
            }))
            .unwrap()
        );
    } else {
        println!(
            "Mapfile: {}\nTotal: {} B\nRescued: {} B ({:.2}%)\nNon-tried: {} B\nNon-trimmed: {} B\nNon-scraped: {} B\nBad: {} B ({} areas)\nPass: {} | Status: {}",
            path.display(),
            s.total_bytes,
            s.finished_bytes,
            s.rescued_percent,
            s.non_tried_bytes,
            s.non_trimmed_bytes,
            s.non_scraped_bytes,
            s.bad_bytes,
            s.bad_areas,
            map.current_pass,
            map.current_status.as_str(),
        );
    }
    Ok(())
}

fn cmd_image(args: &[String]) -> Result<(), String> {
    if args.len() < 3 {
        return Err("Usage: image <source> <dest.img> <mapfile> [options]".into());
    }
    let target = parse_source_target(&args[0]);
    let dest = PathBuf::from(&args[1]);
    let mapfile = PathBuf::from(&args[2]);
    let mut cfg = ImagerConfig::default();
    let mut direct_io = false;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--cluster-kib" => {
                i += 1;
                let v: u64 = args
                    .get(i)
                    .ok_or("Missing value for --cluster-kib")?
                    .parse()
                    .map_err(|_| "Invalid --cluster-kib value")?;
                cfg.cluster_size = v.clamp(4, 1024) * 1024;
                cfg.initial_skip_bytes = cfg.cluster_size;
            }
            "--slow-ms" => {
                i += 1;
                cfg.slow_read_ms = args
                    .get(i)
                    .ok_or("Missing value for --slow-ms")?
                    .parse()
                    .map_err(|_| "Invalid --slow-ms value")?;
            }
            "--retries" => {
                i += 1;
                cfg.max_retries = args
                    .get(i)
                    .ok_or("Missing value for --retries")?
                    .parse()
                    .map_err(|_| "Invalid --retries value")?;
            }
            "--reverse" => cfg.reverse = true,
            "--skip-trim" => cfg.skip_trim = true,
            "--skip-scrape" => cfg.skip_scrape = true,
            "--direct" => direct_io = true,
            other => return Err(format!("Unknown flag: {other}")),
        }
        i += 1;
    }
    let mut src = open_block_source(&target, direct_io)?;
    let cancel = AtomicBool::new(false);
    let res = run_imager(
        &mut *src,
        &dest,
        &mapfile,
        &cfg,
        &cancel,
        None,
        |_map, stats| {
            eprintln!(
                "[{} p{}] {:.2}% rescued ({} B) | bad: {} B ({} areas) | slow skips: {}",
                stats.phase,
                stats.pass,
                stats.rescued_percent,
                stats.rescued_bytes,
                stats.bad_bytes,
                stats.bad_areas,
                stats.slow_skips
            );
        },
    )?;
    println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    Ok(())
}

fn cmd_partitions(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Usage: partitions <source> [--deep] [--json]".into());
    }
    let target = parse_source_target(&args[0]);
    let deep = args.iter().any(|a| a == "--deep");
    let as_json = args.iter().any(|a| a == "--json");
    let mut src = open_block_source(&target, false)?;
    let cancel = AtomicBool::new(false);
    let mut on_progress = |_pct: u8, _tr: &str, _en: &str| {};
    let result = scan_partitions(
        &mut *src,
        &target.display_label(),
        "cli",
        deep,
        &cancel,
        &mut on_progress,
    )?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_default()
        );
    } else {
        println!(
            "Source: {} ({} B)\nScheme: {}\nGPT Primary Valid: {} | Backup Valid: {} | Can Repair: {}",
            result.source_label,
            result.disk_bytes,
            result.scheme,
            result.gpt_health.primary_valid,
            result.gpt_health.backup_valid,
            result.gpt_health.can_repair_from_backup
        );
        for p in result
            .existing_partitions
            .iter()
            .chain(result.recovered_candidates.iter())
        {
            println!(
                "  [{}] LBA {}..+{} ({} B) fs={} label={} conf={}%",
                p.source,
                p.start_lba,
                p.size_lbas,
                p.size_bytes,
                p.filesystem.as_deref().unwrap_or("unknown"),
                p.label.as_deref().unwrap_or("-"),
                p.confidence
            );
        }
    }
    Ok(())
}

fn cmd_recover(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Usage: recover <source> [options]".into());
    }
    let target = parse_source_target(&args[0]);
    let mut offset = 0u64;
    let mut length: Option<u64> = None;
    let mut fs = "auto".to_owned();
    let mut include_active = true;
    let mut include_deleted = true;
    let mut filter: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--offset" => {
                i += 1;
                offset = args
                    .get(i)
                    .ok_or("Missing value for --offset")?
                    .parse()
                    .map_err(|_| "Invalid --offset value")?;
            }
            "--length" => {
                i += 1;
                length = Some(
                    args.get(i)
                        .ok_or("Missing value for --length")?
                        .parse()
                        .map_err(|_| "Invalid --length value")?,
                );
            }
            "--fs" => {
                i += 1;
                fs = args
                    .get(i)
                    .ok_or("Missing value for --fs")?
                    .to_ascii_lowercase();
            }
            "--deleted-only" => {
                include_active = false;
                include_deleted = true;
            }
            "--active-only" => {
                include_active = true;
                include_deleted = false;
            }
            "--filter" => {
                i += 1;
                filter = Some(
                    args.get(i)
                        .ok_or("Missing value for --filter")?
                        .to_ascii_lowercase(),
                );
            }
            "--out" => {
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("Missing value for --out")?));
            }
            "--json" => as_json = true,
            other => return Err(format!("Unknown flag: {other}")),
        }
        i += 1;
    }

    let mut src = open_partition_source(&target, offset, length, false)?;
    let meta = FsSourceMeta {
        target,
        partition_offset: offset,
        partition_len: src.len(),
        source_letter: String::new(),
    };
    let cancel = AtomicBool::new(false);
    let output = scan_filesystem(
        &mut *src,
        &meta,
        &fs,
        include_active,
        include_deleted,
        2000,
        &cancel,
    )?;
    let matched: Vec<_> = output
        .items
        .into_iter()
        .filter(|item| match &filter {
            Some(q) => {
                item.name.to_ascii_lowercase().contains(q)
                    || item.original_path.to_ascii_lowercase().contains(q)
            }
            None => true,
        })
        .collect();

    if let Some(dest_dir) = out_dir {
        std::fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;
        let mut restored = 0usize;
        for item in &matched {
            if !item.openable {
                continue;
            }
            let safe_name: String = item
                .name
                .chars()
                .map(|c| {
                    if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                        '_'
                    } else {
                        c
                    }
                })
                .collect();
            let dest_path = dest_dir.join(safe_name);
            let mut hasher = Sha256::new();
            match restore_fs_locator_to_file(&item.locator, &dest_path, &mut hasher) {
                Ok(written) => {
                    restored += 1;
                    if !as_json {
                        println!(
                            "RESTORED {} -> {} ({} B, sha256={:x})",
                            item.original_path,
                            dest_path.display(),
                            written,
                            hasher.finalize()
                        );
                    }
                }
                Err(e) => eprintln!("FAILED {}: {e}", item.original_path),
            }
        }
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "filesystem": output.filesystem,
                    "label": output.label,
                    "matched": matched.len(),
                    "restored": restored,
                }))
                .unwrap()
            );
        }
        return Ok(());
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "filesystem": output.filesystem,
                "label": output.label,
                "active_count": output.active_count,
                "deleted_count": output.deleted_count,
                "notes": output.notes,
                "items": matched,
            }))
            .unwrap()
        );
    } else {
        println!(
            "Filesystem: {} | Active: {} | Deleted: {} | Matched: {}",
            output.filesystem,
            output.active_count,
            output.deleted_count,
            matched.len()
        );
        for item in &matched {
            println!(
                "  {} ({} B) [{}]",
                item.original_path, item.size_bytes, item.status_label
            );
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("ssd-sentinel-rescue {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let result = match args[0].as_str() {
        "image" => cmd_image(&args[1..]),
        "partitions" => cmd_partitions(&args[1..]),
        "recover" => cmd_recover(&args[1..]),
        "mapinfo" => cmd_mapinfo(&args[1..]),
        other => Err(format!("Unknown subcommand: {other}")),
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
