//! GNU `ddrescue` / `OpenSuperClone`-compatible multi-phase, sector-skipping forensic disk imager.
//!
//! Features:
//! - Interoperable GNU `ddrescue` mapfile syntax (`?` non-tried, `*` non-trimmed, `/` non-scraped,
//!   `-` bad-sector, `+` finished) saved atomically.
//! - 4-phase algorithm: Copying (with slow-read exponential skip backoff) → Trimming → Scraping →
//!   Retrying.
//! - Optional SMART thermal (53 °C) & cascade (+8 reallocated) watchdog hook.
//! - Live 200-cell `ddrescueview`-style domain grid.

use crate::{
    core::{lock, Core, JobRequest},
    fs_recovery::{open_block_source_with_options, BlockSource, RawReadOptions, SourceTarget},
    jobs::{cancelled, phase_bi},
    model::Disk,
    platform,
    surface_heal::{check_thermal_and_cascade, SmartSnapshot},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockStatus {
    NonTried,
    NonTrimmed,
    NonScraped,
    BadSector,
    Finished,
}

impl BlockStatus {
    pub fn as_char(self) -> char {
        match self {
            BlockStatus::NonTried => '?',
            BlockStatus::NonTrimmed => '*',
            BlockStatus::NonScraped => '/',
            BlockStatus::BadSector => '-',
            BlockStatus::Finished => '+',
        }
    }

    pub fn from_char(c: char) -> Option<Self> {
        match c {
            '?' => Some(BlockStatus::NonTried),
            '*' => Some(BlockStatus::NonTrimmed),
            '/' => Some(BlockStatus::NonScraped),
            '-' => Some(BlockStatus::BadSector),
            '+' => Some(BlockStatus::Finished),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            BlockStatus::NonTried => "non_tried",
            BlockStatus::NonTrimmed => "non_trimmed",
            BlockStatus::NonScraped => "non_scraped",
            BlockStatus::BadSector => "bad",
            BlockStatus::Finished => "finished",
        }
    }

    fn severity(self) -> u8 {
        // Precedence for domain-grid cell aggregation: bad > non_scraped > non_trimmed > non_tried > finished
        match self {
            BlockStatus::Finished => 0,
            BlockStatus::NonTried => 1,
            BlockStatus::NonTrimmed => 2,
            BlockStatus::NonScraped => 3,
            BlockStatus::BadSector => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapBlock {
    pub pos: u64,
    pub size: u64,
    pub status: BlockStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MapfileSummary {
    pub total_bytes: u64,
    pub finished_bytes: u64,
    pub non_tried_bytes: u64,
    pub non_trimmed_bytes: u64,
    pub non_scraped_bytes: u64,
    pub bad_bytes: u64,
    pub bad_areas: u64,
    pub rescued_percent: f64,
}

#[derive(Clone, Debug)]
pub struct Mapfile {
    pub current_pos: u64,
    pub current_status: BlockStatus,
    pub current_pass: u32,
    pub blocks: Vec<MapBlock>,
}

fn parse_u64_radix(tok: &str) -> Result<u64, String> {
    let t = tok.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| format!("Invalid hex value '{t}': {e}"))
    } else {
        t.parse::<u64>()
            .map_err(|e| format!("Invalid integer value '{t}': {e}"))
    }
}

impl Mapfile {
    pub fn new_empty(total_size: u64) -> Self {
        let blocks = if total_size > 0 {
            vec![MapBlock {
                pos: 0,
                size: total_size,
                status: BlockStatus::NonTried,
            }]
        } else {
            Vec::new()
        };
        Self {
            current_pos: 0,
            current_status: BlockStatus::NonTried,
            current_pass: 1,
            blocks,
        }
    }

    /// Parses standard GNU `ddrescue` mapfile text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut current_line: Option<(u64, BlockStatus, u32)> = None;
        let mut blocks: Vec<MapBlock> = Vec::new();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 3 {
                return Err(format!("Invalid mapfile line: '{line}'"));
            }
            if current_line.is_none() {
                let pos = parse_u64_radix(parts[0])?;
                let st = parts[1]
                    .chars()
                    .next()
                    .and_then(BlockStatus::from_char)
                    .ok_or_else(|| format!("Unknown mapfile status '{}'", parts[1]))?;
                let pass = parse_u64_radix(parts[2])?.max(1) as u32;
                current_line = Some((pos, st, pass));
            } else {
                let pos = parse_u64_radix(parts[0])?;
                let size = parse_u64_radix(parts[1])?;
                let st = parts[2]
                    .chars()
                    .next()
                    .and_then(BlockStatus::from_char)
                    .ok_or_else(|| format!("Unknown mapfile status '{}'", parts[2]))?;
                if size > 0 {
                    blocks.push(MapBlock {
                        pos,
                        size,
                        status: st,
                    });
                }
            }
        }
        let (current_pos, current_status, current_pass) =
            current_line.ok_or("Mapfile is missing header line.")?;
        if blocks.is_empty() {
            return Err("Mapfile contains no block ranges.".into());
        }
        blocks.sort_by_key(|b| b.pos);
        // Validate contiguity and coalesce adjacent identical blocks.
        let mut coalesced: Vec<MapBlock> = Vec::with_capacity(blocks.len());
        for b in blocks {
            if let Some(last) = coalesced.last_mut() {
                let expected = last.pos.saturating_add(last.size);
                if b.pos < expected {
                    return Err("Mapfile contains overlapping block ranges.".into());
                }
                if b.pos > expected {
                    coalesced.push(MapBlock {
                        pos: expected,
                        size: b.pos - expected,
                        status: BlockStatus::NonTried,
                    });
                }
                if let Some(prev) = coalesced.last_mut() {
                    if prev.status == b.status && prev.pos + prev.size == b.pos {
                        prev.size += b.size;
                        continue;
                    }
                }
            }
            coalesced.push(b);
        }
        Ok(Self {
            current_pos,
            current_status,
            current_pass,
            blocks: coalesced,
        })
    }

    /// Serializes to standard GNU `ddrescue` mapfile syntax.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str("# Mapfile. Created by SSD Sentinel (GNU ddrescue compatible)\n");
        out.push_str("# current_pos  current_status  current_pass\n");
        out.push_str(&format!(
            "0x{:08X}     {}  {}\n",
            self.current_pos,
            self.current_status.as_char(),
            self.current_pass
        ));
        out.push_str("#      pos        size  status\n");
        for b in &self.blocks {
            out.push_str(&format!(
                "0x{:08X}  0x{:08X}  {}\n",
                b.pos,
                b.size,
                b.status.as_char()
            ));
        }
        out
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read mapfile '{}': {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension(format!(
            "{}.tmp",
            path.extension()
                .and_then(|s| s.to_str())
                .unwrap_or("mapfile")
        ));
        let mut f = File::create(&tmp)
            .map_err(|e| format!("Failed to write temp mapfile '{}': {e}", tmp.display()))?;
        f.write_all(self.serialize().as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Failed to flush mapfile: {e}"))?;
        drop(f);
        std::fs::rename(&tmp, path)
            .map_err(|e| format!("Failed to commit mapfile '{}': {e}", path.display()))
    }

    pub fn total_size(&self) -> u64 {
        self.blocks
            .last()
            .map_or(0, |b| b.pos.saturating_add(b.size))
    }

    /// Updates `[pos, pos + size)` to `new_status`, splitting and coalescing adjacent blocks.
    pub fn update_range(&mut self, pos: u64, size: u64, new_status: BlockStatus) {
        if size == 0 {
            return;
        }
        let end = pos.saturating_add(size);
        let mut next: Vec<MapBlock> = Vec::with_capacity(self.blocks.len() + 2);
        let mut push_coalesced = |blk: MapBlock| {
            if blk.size == 0 {
                return;
            }
            if let Some(last) = next.last_mut() {
                if last.status == blk.status && last.pos.saturating_add(last.size) == blk.pos {
                    last.size = last.size.saturating_add(blk.size);
                    return;
                }
            }
            next.push(blk);
        };
        for b in self.blocks.drain(..) {
            let b_end = b.pos.saturating_add(b.size);
            if b_end <= pos || b.pos >= end {
                push_coalesced(b);
                continue;
            }
            if b.pos < pos {
                push_coalesced(MapBlock {
                    pos: b.pos,
                    size: pos - b.pos,
                    status: b.status,
                });
            }
            let ov_start = b.pos.max(pos);
            let ov_end = b_end.min(end);
            if ov_end > ov_start {
                push_coalesced(MapBlock {
                    pos: ov_start,
                    size: ov_end - ov_start,
                    status: new_status,
                });
            }
            if b_end > end {
                push_coalesced(MapBlock {
                    pos: end,
                    size: b_end - end,
                    status: b.status,
                });
            }
        }
        self.blocks = next;
    }

    pub fn ranges_with_status(&self, status: BlockStatus) -> Vec<(u64, u64)> {
        self.blocks
            .iter()
            .filter(|b| b.status == status)
            .map(|b| (b.pos, b.size))
            .collect()
    }

    pub fn summary(&self) -> MapfileSummary {
        let mut finished = 0u64;
        let mut non_tried = 0u64;
        let mut non_trimmed = 0u64;
        let mut non_scraped = 0u64;
        let mut bad = 0u64;
        let mut bad_areas = 0u64;
        for b in &self.blocks {
            match b.status {
                BlockStatus::Finished => finished += b.size,
                BlockStatus::NonTried => non_tried += b.size,
                BlockStatus::NonTrimmed => non_trimmed += b.size,
                BlockStatus::NonScraped => non_scraped += b.size,
                BlockStatus::BadSector => {
                    bad += b.size;
                    bad_areas += 1;
                }
            }
        }
        let total = finished + non_tried + non_trimmed + non_scraped + bad;
        let rescued_percent = if total == 0 {
            0.0
        } else {
            (finished as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
        };
        MapfileSummary {
            total_bytes: total,
            finished_bytes: finished,
            non_tried_bytes: non_tried,
            non_trimmed_bytes: non_trimmed,
            non_scraped_bytes: non_scraped,
            bad_bytes: bad,
            bad_areas,
            rescued_percent,
        }
    }

    /// Generates a `cells`-element `ddrescueview`-style heatmap using worst-status precedence.
    pub fn domain_grid(&self, cells: usize) -> Vec<Value> {
        let cells = cells.max(1);
        let total = self.total_size();
        if total == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(cells);
        for i in 0..cells {
            let start = total.saturating_mul(i as u64) / cells as u64;
            let end = if i + 1 == cells {
                total
            } else {
                total.saturating_mul((i + 1) as u64) / cells as u64
            };
            let mut worst = BlockStatus::Finished;
            let mut any = false;
            for b in &self.blocks {
                let b_end = b.pos.saturating_add(b.size);
                if b_end <= start {
                    continue;
                }
                if b.pos >= end {
                    break;
                }
                if !any || b.status.severity() > worst.severity() {
                    worst = b.status;
                    any = true;
                }
                if worst == BlockStatus::BadSector {
                    break;
                }
            }
            let st = if any { worst } else { BlockStatus::NonTried };
            out.push(json!({
                "index": i,
                "status": st.as_str(),
                "offset_bytes": start,
                "bytes": end.saturating_sub(start),
            }));
        }
        out
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImagerConfig {
    pub sector_size: u32,
    pub cluster_size: u64,
    pub initial_skip_bytes: u64,
    pub max_skip_bytes: u64,
    pub slow_read_ms: u64,
    pub max_retries: u32,
    pub reverse: bool,
    pub skip_trim: bool,
    pub skip_scrape: bool,
    pub mapfile_save_interval_secs: u64,
    pub scsi_passthrough: bool,
    pub io_timeout_secs: u32,
    pub enable_sct_erc: bool,
}

impl Default for ImagerConfig {
    fn default() -> Self {
        Self {
            sector_size: 512,
            cluster_size: 64 * 1024,
            initial_skip_bytes: 64 * 1024,
            max_skip_bytes: 64 * 1024 * 1024,
            slow_read_ms: 1500,
            max_retries: 1,
            reverse: false,
            skip_trim: false,
            skip_scrape: false,
            mapfile_save_interval_secs: 5,
            scsi_passthrough: false,
            io_timeout_secs: 5,
            enable_sct_erc: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImagerStats {
    pub phase: String,
    pub pass: u32,
    pub total_bytes: u64,
    pub rescued_bytes: u64,
    pub non_tried_bytes: u64,
    pub non_trimmed_bytes: u64,
    pub non_scraped_bytes: u64,
    pub bad_bytes: u64,
    pub bad_areas: u64,
    pub rescued_percent: f64,
    pub read_errors: u64,
    pub slow_skips: u64,
    pub current_rate_bps: f64,
    pub avg_rate_bps: f64,
    pub elapsed_seconds: f64,
    pub eta_seconds: Option<f64>,
    pub thermal_pauses: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImagerResult {
    pub stats: ImagerStats,
    pub mapfile_path: String,
    pub dest_image_path: String,
}

#[allow(clippy::too_many_arguments)]
fn build_stats(
    map: &Mapfile,
    phase: &str,
    pass: u32,
    read_errors: u64,
    slow_skips: u64,
    session_rescued: u64,
    started: Instant,
    thermal_pauses: u64,
) -> ImagerStats {
    let s = map.summary();
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let avg_rate = session_rescued as f64 / elapsed;
    let remaining = s.non_tried_bytes + s.non_trimmed_bytes + s.non_scraped_bytes;
    let eta = (avg_rate > 100.0 && remaining > 0).then_some(remaining as f64 / avg_rate);
    ImagerStats {
        phase: phase.to_owned(),
        pass,
        total_bytes: s.total_bytes,
        rescued_bytes: s.finished_bytes,
        non_tried_bytes: s.non_tried_bytes,
        non_trimmed_bytes: s.non_trimmed_bytes,
        non_scraped_bytes: s.non_scraped_bytes,
        bad_bytes: s.bad_bytes,
        bad_areas: s.bad_areas,
        rescued_percent: s.rescued_percent,
        read_errors,
        slow_skips,
        current_rate_bps: avg_rate,
        avg_rate_bps: avg_rate,
        elapsed_seconds: elapsed,
        eta_seconds: eta,
        thermal_pauses,
    }
}

fn write_at(file: &mut File, offset: u64, data: &[u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("Image seek failed at {offset}: {e}"))?;
    file.write_all(data)
        .map_err(|e| format!("Image write failed at {offset}: {e}"))
}

type SmartCheckCb<'a> = &'a mut dyn FnMut(&mut u64) -> Result<(), String>;

/// Runs the 4-phase GNU `ddrescue`-style imager from `src` into `dest_img_path` backed by `mapfile_path`.
pub fn run_imager(
    src: &mut dyn BlockSource,
    dest_img_path: &Path,
    mapfile_path: &Path,
    cfg: &ImagerConfig,
    cancel: &AtomicBool,
    mut smart_check: Option<SmartCheckCb<'_>>,
    mut on_progress: impl FnMut(&Mapfile, &ImagerStats),
) -> Result<ImagerResult, String> {
    let total = src.len();
    if total == 0 {
        return Err("Source device/image is empty (0 bytes).".into());
    }
    let sector = u64::from(cfg.sector_size.max(src.sector_size()).clamp(512, 4096));
    let cluster = cfg.cluster_size.max(sector);

    let mut map = if mapfile_path.exists() {
        let loaded = Mapfile::load(mapfile_path)?;
        if loaded.total_size() != total {
            return Err(format!(
                "Existing mapfile size ({}) does not match source size ({total}). Choose a new mapfile path.",
                loaded.total_size()
            ));
        }
        loaded
    } else {
        Mapfile::new_empty(total)
    };

    if let Some(parent) = dest_img_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut dest = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dest_img_path)
        .map_err(|e| {
            format!(
                "Failed to open destination image '{}': {e}",
                dest_img_path.display()
            )
        })?;

    let started = Instant::now();
    let mut last_save = Instant::now();
    let mut last_ui = Instant::now() - Duration::from_secs(1);
    let mut last_smart = Instant::now();
    let mut read_errors = 0u64;
    let mut slow_skips = 0u64;
    let mut session_rescued = 0u64;
    let mut thermal_pauses = 0u64;
    let mut cluster_buf = vec![0u8; cluster as usize];
    let mut sector_buf = vec![0u8; sector as usize];

    let checkpoint = |map: &Mapfile,
                      dest: &mut File,
                      phase: &str,
                      pass: u32,
                      read_errors: u64,
                      slow_skips: u64,
                      session_rescued: u64,
                      thermal_pauses: u64,
                      force_save: bool,
                      last_save: &mut Instant,
                      last_ui: &mut Instant,
                      on_progress: &mut dyn FnMut(&Mapfile, &ImagerStats)| {
        if force_save || last_save.elapsed().as_secs() >= cfg.mapfile_save_interval_secs.max(1) {
            let _ = dest.flush();
            let _ = map.save_atomic(mapfile_path);
            *last_save = Instant::now();
        }
        if force_save || last_ui.elapsed().as_millis() >= 250 {
            let stats = build_stats(
                map,
                phase,
                pass,
                read_errors,
                slow_skips,
                session_rescued,
                started,
                thermal_pauses,
            );
            on_progress(map, &stats);
            *last_ui = Instant::now();
        }
    };

    macro_rules! tick_guards {
        ($phase:expr, $pass:expr) => {
            if cancel.load(Ordering::SeqCst) {
                let _ = dest.flush();
                let _ = map.save_atomic(mapfile_path);
                return Err(crate::process::CANCELLED.into());
            }
            if last_smart.elapsed().as_secs() >= 60 {
                last_smart = Instant::now();
                if let Some(check) = smart_check.as_deref_mut() {
                    if let Err(err) = check(&mut thermal_pauses) {
                        let _ = dest.flush();
                        let _ = map.save_atomic(mapfile_path);
                        return Err(err);
                    }
                }
            }
            checkpoint(
                &map,
                &mut dest,
                $phase,
                $pass,
                read_errors,
                slow_skips,
                session_rescued,
                thermal_pauses,
                false,
                &mut last_save,
                &mut last_ui,
                &mut on_progress,
            );
        };
    }

    // ------------------------------------------------------------------
    // Phase 1: Copying (Pass 1 with slow-read / error skip backoff, Pass 2 sweep)
    // ------------------------------------------------------------------
    let mut current_skip = cfg.initial_skip_bytes.max(cluster);
    for copy_pass in 1..=2u32 {
        let forward = if copy_pass == 1 {
            !cfg.reverse
        } else {
            cfg.reverse
        };
        let mut ranges = map.ranges_with_status(BlockStatus::NonTried);
        if !forward {
            ranges.reverse();
        }
        map.current_pass = copy_pass;
        map.current_status = BlockStatus::NonTried;

        for (r_pos, r_size) in ranges {
            let r_end = r_pos.saturating_add(r_size);
            let mut cursor = if forward { r_pos } else { r_end };
            while (forward && cursor < r_end) || (!forward && cursor > r_pos) {
                tick_guards!("copying", copy_pass);
                let (pos, len) = if forward {
                    let l = (r_end - cursor).min(cluster);
                    (cursor, l)
                } else {
                    let l = (cursor - r_pos).min(cluster);
                    (cursor - l, l)
                };
                map.current_pos = pos;
                let t0 = Instant::now();
                let res = src.read_at(pos, &mut cluster_buf[..len as usize]);
                let elapsed_ms = t0.elapsed().as_millis() as u64;

                match res {
                    Ok(n) if n > 0 => {
                        write_at(&mut dest, pos, &cluster_buf[..n])?;
                        map.update_range(pos, n as u64, BlockStatus::Finished);
                        session_rescued = session_rescued.saturating_add(n as u64);
                        let is_slow = copy_pass == 1
                            && cfg.slow_read_ms > 0
                            && elapsed_ms >= cfg.slow_read_ms;
                        if is_slow {
                            slow_skips = slow_skips.saturating_add(1);
                            let jump = current_skip.max(n as u64);
                            current_skip = (current_skip.saturating_mul(2))
                                .min(cfg.max_skip_bytes.max(cluster));
                            cursor = if forward {
                                pos.saturating_add(jump).min(r_end)
                            } else {
                                (pos + len).saturating_sub(jump).max(r_pos)
                            };
                        } else {
                            current_skip = cfg.initial_skip_bytes.max(cluster);
                            cursor = if forward {
                                pos.saturating_add(n as u64)
                            } else {
                                pos
                            };
                        }
                    }
                    _ => {
                        read_errors = read_errors.saturating_add(1);
                        map.update_range(pos, len, BlockStatus::NonTrimmed);
                        if copy_pass == 1 {
                            let jump = current_skip.max(len);
                            current_skip = (current_skip.saturating_mul(2))
                                .min(cfg.max_skip_bytes.max(cluster));
                            cursor = if forward {
                                pos.saturating_add(jump).min(r_end)
                            } else {
                                (pos + len).saturating_sub(jump).max(r_pos)
                            };
                        } else {
                            cursor = if forward {
                                pos.saturating_add(len)
                            } else {
                                pos
                            };
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Phase 2: Trimming (`*` -> shrink edges sector-by-sector, interior becomes `/`)
    // ------------------------------------------------------------------
    if !cfg.skip_trim {
        map.current_status = BlockStatus::NonTrimmed;
        map.current_pass = 1;
        let trim_ranges = map.ranges_with_status(BlockStatus::NonTrimmed);
        for (r_pos, r_size) in trim_ranges {
            let mut left = r_pos;
            let mut right = r_pos.saturating_add(r_size);
            while left < right {
                tick_guards!("trimming", 1);
                let len = (right - left).min(sector);
                map.current_pos = left;
                match src.read_at(left, &mut sector_buf[..len as usize]) {
                    Ok(n) if n > 0 => {
                        write_at(&mut dest, left, &sector_buf[..n])?;
                        map.update_range(left, n as u64, BlockStatus::Finished);
                        session_rescued = session_rescued.saturating_add(n as u64);
                        left = left.saturating_add(n as u64);
                    }
                    _ => {
                        read_errors = read_errors.saturating_add(1);
                        map.update_range(left, len, BlockStatus::BadSector);
                        left = left.saturating_add(len);
                        break;
                    }
                }
            }
            while right > left {
                tick_guards!("trimming", 1);
                let len = (right - left).min(sector);
                let pos = right - len;
                map.current_pos = pos;
                match src.read_at(pos, &mut sector_buf[..len as usize]) {
                    Ok(n) if n > 0 => {
                        write_at(&mut dest, pos, &sector_buf[..n])?;
                        map.update_range(pos, n as u64, BlockStatus::Finished);
                        session_rescued = session_rescued.saturating_add(n as u64);
                        right = pos;
                    }
                    _ => {
                        read_errors = read_errors.saturating_add(1);
                        map.update_range(pos, len, BlockStatus::BadSector);
                        right = pos;
                        break;
                    }
                }
            }
            if right > left {
                map.update_range(left, right - left, BlockStatus::NonScraped);
            }
        }
    }

    // ------------------------------------------------------------------
    // Phase 3: Scraping (`/` -> read every remaining sector inside damaged areas)
    // ------------------------------------------------------------------
    if !cfg.skip_scrape {
        map.current_status = BlockStatus::NonScraped;
        map.current_pass = 1;
        let scrape_ranges = map.ranges_with_status(BlockStatus::NonScraped);
        for (r_pos, r_size) in scrape_ranges {
            let r_end = r_pos.saturating_add(r_size);
            let mut pos = r_pos;
            while pos < r_end {
                tick_guards!("scraping", 1);
                let len = (r_end - pos).min(sector);
                map.current_pos = pos;
                match src.read_at(pos, &mut sector_buf[..len as usize]) {
                    Ok(n) if n > 0 => {
                        write_at(&mut dest, pos, &sector_buf[..n])?;
                        map.update_range(pos, n as u64, BlockStatus::Finished);
                        session_rescued = session_rescued.saturating_add(n as u64);
                        pos = pos.saturating_add(n as u64);
                    }
                    _ => {
                        read_errors = read_errors.saturating_add(1);
                        map.update_range(pos, len, BlockStatus::BadSector);
                        pos = pos.saturating_add(len);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Phase 4: Retrying (`-` -> alternating forward/reverse retries)
    // ------------------------------------------------------------------
    for retry in 1..=cfg.max_retries {
        let forward = retry % 2 == 1;
        map.current_status = BlockStatus::BadSector;
        map.current_pass = retry;
        let mut bad_ranges = map.ranges_with_status(BlockStatus::BadSector);
        if bad_ranges.is_empty() {
            break;
        }
        if !forward {
            bad_ranges.reverse();
        }
        for (r_pos, r_size) in bad_ranges {
            let r_end = r_pos.saturating_add(r_size);
            let mut cursor = if forward { r_pos } else { r_end };
            while (forward && cursor < r_end) || (!forward && cursor > r_pos) {
                tick_guards!("retrying", retry);
                let (pos, len) = if forward {
                    (cursor, (r_end - cursor).min(sector))
                } else {
                    let l = (cursor - r_pos).min(sector);
                    (cursor - l, l)
                };
                map.current_pos = pos;
                match src.read_at(pos, &mut sector_buf[..len as usize]) {
                    Ok(n) if n > 0 => {
                        write_at(&mut dest, pos, &sector_buf[..n])?;
                        map.update_range(pos, n as u64, BlockStatus::Finished);
                        session_rescued = session_rescued.saturating_add(n as u64);
                        cursor = if forward { pos + n as u64 } else { pos };
                    }
                    _ => {
                        read_errors = read_errors.saturating_add(1);
                        cursor = if forward { pos + len } else { pos };
                    }
                }
            }
        }
    }

    dest.sync_all()
        .map_err(|e| format!("Failed to sync destination image: {e}"))?;
    map.current_status = BlockStatus::Finished;
    map.save_atomic(mapfile_path)?;

    let final_stats = build_stats(
        &map,
        "finished",
        cfg.max_retries.max(1),
        read_errors,
        slow_skips,
        session_rescued,
        started,
        thermal_pauses,
    );
    on_progress(&map, &final_stats);
    Ok(ImagerResult {
        stats: final_stats,
        mapfile_path: mapfile_path.to_string_lossy().into_owned(),
        dest_image_path: dest_img_path.to_string_lossy().into_owned(),
    })
}

fn path_drive_letter(p: &Path) -> Option<char> {
    let s = p.to_string_lossy();
    let t = s.strip_prefix("\\\\?\\").unwrap_or(&s);
    let mut chars = t.chars();
    let c0 = chars.next()?;
    let c1 = chars.next()?;
    (c0.is_ascii_alphabetic() && c1 == ':').then(|| c0.to_ascii_uppercase())
}

pub fn run_job(core: &Core, request: &JobRequest, disk: Option<&Disk>) -> Result<(), String> {
    let dest_str = request.options["dest_image"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Destination image file path is required.")?;
    let map_str = request.options["mapfile"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Mapfile path is required.")?;
    let dest_path = PathBuf::from(dest_str);
    let map_path = PathBuf::from(map_str);
    if dest_path == map_path {
        return Err("Destination image and mapfile paths must be different.".into());
    }

    let source_image = request.options["source_image"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let target = if let Some(img) = source_image {
        let img_path = PathBuf::from(img);
        if img_path.canonicalize().ok() == dest_path.canonicalize().ok() && img_path.exists() {
            return Err("Cannot image a file onto itself.".into());
        }
        SourceTarget::ImageFile { path: img_path }
    } else {
        let d = disk.ok_or("Select a live drive or source image file.")?;
        if !platform::is_admin() {
            return Err(core
                .t(
                    "Ham disk imajı almak için Yönetici (root) yetkisi gereklidir.",
                    "Administrator/root privileges are required to image a raw physical drive.",
                )
                .into());
        }
        // Anti-overwrite guard: refuse saving destination image onto any volume belonging to source disk.
        if let Some(dest_letter) = path_drive_letter(&dest_path) {
            if d.volumes.iter().any(|v| {
                v["letter"]
                    .as_str()
                    .is_some_and(|l| l.eq_ignore_ascii_case(&dest_letter.to_string()))
            }) {
                return Err(core
                    .t(
                        "İmaj hedefi kaynak disk üzerinde olamaz; farklı bir disk veya USB sürücü seçin.",
                        "Destination image cannot reside on the source drive; choose a different drive.",
                    )
                    .into());
            }
        }
        #[cfg(windows)]
        {
            let num = u32::try_from(
                d.os_disk_number
                    .ok_or("Physical drive number could not be verified.")?,
            )
            .map_err(|_| "Physical drive number out of range.")?;
            SourceTarget::PhysicalDrive { disk_number: num }
        }
        #[cfg(not(windows))]
        {
            if !d.device.starts_with("/dev/") {
                return Err("Unsupported block device path.".into());
            }
            SourceTarget::DevicePath {
                path: PathBuf::from(&d.device),
            }
        }
    };

    let cluster_kib = request.options["cluster_kib"].as_u64().unwrap_or(64);
    let cfg = ImagerConfig {
        sector_size: 512,
        cluster_size: cluster_kib.clamp(4, 1024) * 1024,
        initial_skip_bytes: cluster_kib.clamp(4, 1024) * 1024,
        max_skip_bytes: 64 * 1024 * 1024,
        slow_read_ms: request.options["slow_read_ms"].as_u64().unwrap_or(1500),
        max_retries: request.options["max_retries"].as_u64().unwrap_or(1) as u32,
        reverse: request.options["reverse"].as_bool().unwrap_or(false),
        skip_trim: request.options["skip_trim"].as_bool().unwrap_or(false),
        skip_scrape: request.options["skip_scrape"].as_bool().unwrap_or(false),
        mapfile_save_interval_secs: 5,
        scsi_passthrough: request.options["scsi_passthrough"]
            .as_bool()
            .unwrap_or(false),
        io_timeout_secs: request.options["io_timeout_secs"].as_u64().unwrap_or(5) as u32,
        enable_sct_erc: request.options["enable_sct_erc"].as_bool().unwrap_or(false),
    };

    struct SctErcGuard {
        smartctl: PathBuf,
        device: String,
        dev_type: Option<String>,
        prev_read: u32,
        prev_write: u32,
        active: bool,
    }
    impl Drop for SctErcGuard {
        fn drop(&mut self) {
            if self.active {
                let dummy = AtomicBool::new(false);
                let _ = platform::set_sct_erc(
                    &self.smartctl,
                    &self.device,
                    self.dev_type.as_deref(),
                    self.prev_read,
                    self.prev_write,
                    &dummy,
                );
            }
        }
    }

    let mut _erc_guard: Option<SctErcGuard> = None;
    let mut sct_erc_note: Option<String> = None;
    if cfg.enable_sct_erc && source_image.is_none() {
        if let Some(d) = disk {
            if !d.kind.to_ascii_uppercase().contains("NVME") {
                let dt = (!d.device_type.is_empty() && d.device_type != "auto")
                    .then_some(d.device_type.as_str());
                if let Ok(state) =
                    platform::query_sct_erc(&core.config.smartctl, &d.device, dt, &core.job_cancel)
                {
                    if state.supported {
                        let prev_r = state.read_tenths.unwrap_or(0);
                        let prev_w = state.write_tenths.unwrap_or(0);
                        if platform::set_sct_erc(
                            &core.config.smartctl,
                            &d.device,
                            dt,
                            70,
                            70,
                            &core.job_cancel,
                        )
                        .is_ok()
                        {
                            _erc_guard = Some(SctErcGuard {
                                smartctl: core.config.smartctl.clone(),
                                device: d.device.clone(),
                                dev_type: dt.map(str::to_owned),
                                prev_read: prev_r,
                                prev_write: prev_w,
                                active: true,
                            });
                            sct_erc_note = Some(format!(
                                "SCT ERC 7.0s active during imaging (will restore {prev_r}/{prev_w} deciseconds)."
                            ));
                        }
                    }
                }
            }
        }
    }

    let direct_io = request.options["direct_io"].as_bool().unwrap_or(true);
    let mut src = open_block_source_with_options(
        &target,
        RawReadOptions {
            direct_io,
            scsi_passthrough: cfg.scsi_passthrough,
            io_timeout_secs: cfg.io_timeout_secs,
        },
    )?;
    let baseline = disk.map(SmartSnapshot::from_disk);
    let mut smart_cb = |pauses: &mut u64| -> Result<(), String> {
        if let (Some(d), Some(base)) = (disk, baseline.as_ref()) {
            if source_image.is_none() {
                check_thermal_and_cascade(core, d, base, 0, pauses)?;
            }
        }
        Ok(())
    };

    let result = run_imager(
        &mut *src,
        &dest_path,
        &map_path,
        &cfg,
        &core.job_cancel,
        Some(&mut smart_cb),
        |map, stats| {
            let phase_tr = match stats.phase.as_str() {
                "copying" => format!(
                    "İmaj kopyalanıyor (tur {}) · %{:.1} kurtarıldı",
                    stats.pass, stats.rescued_percent
                ),
                "trimming" => format!(
                    "Hasarlı sınırlar daraltılıyor · %{:.1} kurtarıldı",
                    stats.rescued_percent
                ),
                "scraping" => format!(
                    "Bozuk bölgeler sektör sektör kazınıyor · %{:.1}",
                    stats.rescued_percent
                ),
                "retrying" => format!("Bozuk sektörler yeniden deneniyor (tur {})", stats.pass),
                _ => "İmaj tamamlandı".into(),
            };
            let phase_en = match stats.phase.as_str() {
                "copying" => format!(
                    "Copying image (pass {}) · {:.1}% rescued",
                    stats.pass, stats.rescued_percent
                ),
                "trimming" => format!("Trimming bad edges · {:.1}% rescued", stats.rescued_percent),
                "scraping" => format!(
                    "Scraping damaged areas sector-by-sector · {:.1}%",
                    stats.rescued_percent
                ),
                "retrying" => format!("Retrying bad sectors (pass {})", stats.pass),
                _ => "Image completed".into(),
            };
            phase_bi(core, &phase_tr, &phase_en);
            let grid = map.domain_grid(200);
            let mut job = lock(&core.job);
            job["progress"] = json!(stats.rescued_percent.round().clamp(0.0, 100.0) as u64);
            job["completed"] = json!(stats.rescued_bytes);
            job["total"] = json!(stats.total_bytes);
            job["read_bytes"] = json!(stats.rescued_bytes);
            job["write_bytes"] = json!(stats.rescued_bytes);
            job["blocks"] = json!(grid);
            job["imager_summary"] = json!({
                "stats": stats,
                "mapfile_path": map_path.to_string_lossy(),
                "dest_image_path": dest_path.to_string_lossy(),
                "domain_grid": grid,
            });
        },
    )?;
    cancelled(core)?;
    let mut job = lock(&core.job);
    job["summary"] = json!({
        "rescued_bytes": result.stats.rescued_bytes,
        "bad_bytes": result.stats.bad_bytes,
        "rescued_percent": result.stats.rescued_percent,
        "bad_areas": result.stats.bad_areas,
        "slow_skips": result.stats.slow_skips,
        "sct_erc_note": sct_erc_note,
    });
    job["progress"] = json!(100);
    Ok(())
}
