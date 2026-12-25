//! TestDisk-class MBR/GPT partition table validator, deep filesystem superblock scanner,
//! and guarded partition table restoration engine (always writes a binary backup first).

use crate::{
    core::{lock, Core, JobRequest},
    fs_recovery::{
        self, crc::crc32_ieee, open_block_source, write_raw_sectors_to_target, BlockSource,
        SliceBlockSource, SourceTarget,
    },
    jobs::{cancelled, phase_bi},
    model::Disk,
    platform,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const SECTOR: u64 = 512;
const GPT_SIG: &[u8; 8] = b"EFI PART";
const GPT_HEADER_SIZE: usize = 92;
const GPT_ENTRY_SIZE: usize = 128;
const GPT_DEFAULT_ENTRIES: usize = 128;
const GPT_ARRAY_BYTES: usize = GPT_DEFAULT_ENTRIES * GPT_ENTRY_SIZE; // 16384 = 32 sectors
const GPT_ARRAY_SECTORS: u64 = (GPT_ARRAY_BYTES as u64) / SECTOR;

// Microsoft Basic Data GUID (EBD0A0A2-B9E5-4433-87C0-68B6B72699C7) in mixed-endian GPT layout
const BASIC_DATA_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];
// Linux Filesystem Data GUID (0FC63DAF-8483-4772-8E79-3D69D8477DE4) in mixed-endian GPT layout
const LINUX_DATA_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GptHealth {
    pub present: bool,
    pub primary_valid: bool,
    pub backup_valid: bool,
    pub primary_header_crc_ok: bool,
    pub primary_array_crc_ok: bool,
    pub backup_header_crc_ok: bool,
    pub backup_array_crc_ok: bool,
    pub can_repair_from_backup: bool,
    pub usable_first_lba: u64,
    pub usable_last_lba: u64,
    pub disk_guid: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveredPartition {
    pub id: String,
    pub source: String, // "mbr", "gpt_primary", "gpt_backup", "superblock_scan"
    pub scheme: String, // "mbr" | "gpt" | "raw"
    pub start_lba: u64,
    pub size_lbas: u64,
    pub start_bytes: u64,
    pub size_bytes: u64,
    pub filesystem: Option<String>,
    pub label: Option<String>,
    pub type_code: Option<String>,
    pub confidence: u32,
    pub overlaps_with: Vec<String>,
    pub selectable_for_restore: bool,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub container: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartitionScanResult {
    pub source_label: String,
    pub source_kind: String,
    pub disk_bytes: u64,
    pub sector_size: u32,
    pub scheme: String, // "gpt" | "mbr" | "protective_mbr_corrupt_gpt" | "raw_or_unpartitioned"
    pub gpt_health: GptHealth,
    pub existing_partitions: Vec<DiscoveredPartition>,
    pub recovered_candidates: Vec<DiscoveredPartition>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartitionRestoreCandidate {
    pub start_lba: u64,
    pub size_lbas: u64,
    pub filesystem: Option<String>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartitionRestoreResult {
    pub mode: String,
    pub backup_path: String,
    pub written_partitions: usize,
    pub scheme: String,
    pub notes: Vec<String>,
}

fn format_guid(b: &[u8]) -> Option<String> {
    if b.len() < 16 {
        return None;
    }
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

#[allow(dead_code)]
#[derive(Clone)]
struct ParsedGptHeader {
    header_crc_ok: bool,
    array_crc_ok: bool,
    valid: bool,
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    entry_lba: u64,
    num_entries: u32,
    entry_size: u32,
    entries_raw: Vec<u8>,
}

fn parse_gpt_at(
    src: &mut dyn BlockSource,
    header_lba: u64,
    sector_size: u64,
) -> Option<ParsedGptHeader> {
    let hdr_off = header_lba.checked_mul(sector_size)?;
    if src.len() < hdr_off.saturating_add(sector_size) {
        return None;
    }
    let hdr = src.read_vec_at(hdr_off, sector_size as usize).ok()?;
    if hdr.len() < GPT_HEADER_SIZE || &hdr[0..8] != GPT_SIG {
        return None;
    }
    let header_size = le_u32(&hdr, 12) as usize;
    if !(GPT_HEADER_SIZE..=hdr.len()).contains(&header_size) {
        return None;
    }
    let stored_hdr_crc = le_u32(&hdr, 16);
    let mut hdr_for_crc = hdr[..header_size].to_vec();
    hdr_for_crc[16..20].fill(0);
    let header_crc_ok = crc32_ieee(&hdr_for_crc) == stored_hdr_crc;

    let my_lba = le_u64(&hdr, 24);
    let alternate_lba = le_u64(&hdr, 32);
    let first_usable_lba = le_u64(&hdr, 40);
    let last_usable_lba = le_u64(&hdr, 48);
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&hdr[56..72]);
    let entry_lba = le_u64(&hdr, 72);
    let num_entries = le_u32(&hdr, 80);
    let entry_size = le_u32(&hdr, 84);
    let stored_arr_crc = le_u32(&hdr, 88);

    if num_entries == 0 || num_entries > 1024 || !(128..=1024).contains(&entry_size) {
        return Some(ParsedGptHeader {
            header_crc_ok,
            array_crc_ok: false,
            valid: false,
            my_lba,
            alternate_lba,
            first_usable_lba,
            last_usable_lba,
            disk_guid,
            entry_lba,
            num_entries,
            entry_size,
            entries_raw: Vec::new(),
        });
    }
    let arr_len = (num_entries as usize).saturating_mul(entry_size as usize);
    let arr_off = entry_lba.saturating_mul(sector_size);
    let entries_raw = src.read_vec_at(arr_off, arr_len).unwrap_or_default();
    let array_crc_ok = entries_raw.len() == arr_len && crc32_ieee(&entries_raw) == stored_arr_crc;
    let valid = header_crc_ok && array_crc_ok && my_lba == header_lba;

    Some(ParsedGptHeader {
        header_crc_ok,
        array_crc_ok,
        valid,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        entry_lba,
        num_entries,
        entry_size,
        entries_raw,
    })
}

fn probe_slice(
    src: &mut dyn BlockSource,
    offset: u64,
    length: u64,
) -> Option<fs_recovery::DetectedFs> {
    let mut slice = SliceBlockSource::new(src, offset, length);
    fs_recovery::detect_filesystem(&mut slice)
}

fn parse_gpt_entries(
    src: &mut dyn BlockSource,
    gpt: &ParsedGptHeader,
    source_tag: &str,
    sector_size: u64,
) -> Vec<DiscoveredPartition> {
    let mut out = Vec::new();
    let es = gpt.entry_size as usize;
    if es < 128 {
        return out;
    }
    for i in 0..(gpt.num_entries as usize) {
        let off = i * es;
        if off + es > gpt.entries_raw.len() {
            break;
        }
        let e = &gpt.entries_raw[off..off + es];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let start_lba = le_u64(e, 32);
        let end_lba = le_u64(e, 40);
        if start_lba == 0 || end_lba < start_lba {
            continue;
        }
        let size_lbas = end_lba - start_lba + 1;
        let start_bytes = start_lba.saturating_mul(sector_size);
        let size_bytes = size_lbas.saturating_mul(sector_size);
        let name_words: Vec<u16> = (0..36)
            .map(|w| le_u16(e, 56 + w * 2))
            .take_while(|&w| w != 0)
            .collect();
        let gpt_name = String::from_utf16_lossy(&name_words).trim().to_owned();
        let det = probe_slice(src, start_bytes, size_bytes);
        let type_code = format_guid(&e[0..16]);
        let encrypted = det.as_ref().is_some_and(|d| d.encrypted);
        let container = det.as_ref().is_some_and(|d| d.container);
        out.push(DiscoveredPartition {
            id: format!("{source_tag}-{i}"),
            source: source_tag.into(),
            scheme: "gpt".into(),
            start_lba,
            size_lbas,
            start_bytes,
            size_bytes,
            filesystem: det.as_ref().map(|d| d.fs.clone()),
            label: if !gpt_name.is_empty() {
                Some(gpt_name)
            } else {
                det.and_then(|d| d.label)
            },
            type_code,
            confidence: if gpt.valid { 100 } else { 75 },
            overlaps_with: Vec::new(),
            selectable_for_restore: true,
            encrypted,
            container,
        });
    }
    out
}

fn parse_mbr_partitions(
    src: &mut dyn BlockSource,
    mbr: &[u8],
    sector_size: u64,
) -> (Vec<DiscoveredPartition>, bool) {
    if mbr.len() < 512 || mbr[510] != 0x55 || mbr[511] != 0xAA {
        return (Vec::new(), false);
    }
    let mut protective = false;
    let mut out = Vec::new();
    for slot in 0..4 {
        let e = &mbr[446 + slot * 16..446 + (slot + 1) * 16];
        let ptype = e[4];
        let start_lba = u64::from(le_u32(e, 8));
        let size_lbas = u64::from(le_u32(e, 12));
        if ptype == 0 || size_lbas == 0 {
            continue;
        }
        if ptype == 0xEE {
            protective = true;
            continue;
        }
        if ptype == 0x05 || ptype == 0x0F {
            // Walk bounded EBR extended partition chain.
            let ext_base = start_lba;
            let mut cur_lba = ext_base;
            let mut guard = 0usize;
            while guard < 32 {
                guard += 1;
                let Ok(ebr) = src.read_vec_at(cur_lba.saturating_mul(sector_size), 512) else {
                    break;
                };
                if ebr.len() < 512 || ebr[510] != 0x55 || ebr[511] != 0xAA {
                    break;
                }
                let l_type = ebr[446 + 4];
                let l_rel = u64::from(le_u32(&ebr, 446 + 8));
                let l_sz = u64::from(le_u32(&ebr, 446 + 12));
                if l_type != 0 && l_sz > 0 {
                    let abs_start = cur_lba.saturating_add(l_rel);
                    let start_bytes = abs_start.saturating_mul(sector_size);
                    let size_bytes = l_sz.saturating_mul(sector_size);
                    let det = probe_slice(src, start_bytes, size_bytes);
                    let encrypted = det.as_ref().is_some_and(|d| d.encrypted);
                    let container = det.as_ref().is_some_and(|d| d.container);
                    out.push(DiscoveredPartition {
                        id: format!("mbr-ext-{guard}"),
                        source: "mbr".into(),
                        scheme: "mbr".into(),
                        start_lba: abs_start,
                        size_lbas: l_sz,
                        start_bytes,
                        size_bytes,
                        filesystem: det.as_ref().map(|d| d.fs.clone()),
                        label: det.and_then(|d| d.label),
                        type_code: Some(format!("0x{l_type:02X}")),
                        confidence: 95,
                        overlaps_with: Vec::new(),
                        selectable_for_restore: true,
                        encrypted,
                        container,
                    });
                }
                let n_type = ebr[462 + 4];
                let n_rel = u64::from(le_u32(&ebr, 462 + 8));
                if (n_type == 0x05 || n_type == 0x0F) && n_rel > 0 {
                    cur_lba = ext_base.saturating_add(n_rel);
                } else {
                    break;
                }
            }
            continue;
        }
        let start_bytes = start_lba.saturating_mul(sector_size);
        let size_bytes = size_lbas.saturating_mul(sector_size);
        let det = probe_slice(src, start_bytes, size_bytes);
        let encrypted = det.as_ref().is_some_and(|d| d.encrypted);
        let container = det.as_ref().is_some_and(|d| d.container);
        out.push(DiscoveredPartition {
            id: format!("mbr-{slot}"),
            source: "mbr".into(),
            scheme: "mbr".into(),
            start_lba,
            size_lbas,
            start_bytes,
            size_bytes,
            filesystem: det.as_ref().map(|d| d.fs.clone()),
            label: det.and_then(|d| d.label),
            type_code: Some(format!("0x{ptype:02X}")),
            confidence: 100,
            overlaps_with: Vec::new(),
            selectable_for_restore: true,
            encrypted,
            container,
        });
    }
    (out, protective)
}

fn mark_overlaps(parts: &mut [DiscoveredPartition]) {
    let n = parts.len();
    for i in 0..n {
        let a_start = parts[i].start_lba;
        let a_end = a_start.saturating_add(parts[i].size_lbas);
        for j in (i + 1)..n {
            let b_start = parts[j].start_lba;
            let b_end = b_start.saturating_add(parts[j].size_lbas);
            if a_start < b_end && b_start < a_end {
                let id_j = parts[j].id.clone();
                let id_i = parts[i].id.clone();
                parts[i].overlaps_with.push(id_j);
                parts[j].overlaps_with.push(id_i);
            }
        }
    }
}

/// Strictly read-only MBR + Primary/Backup GPT + optional deep filesystem superblock scan.
pub fn scan_partitions(
    src: &mut dyn BlockSource,
    source_label: &str,
    source_kind: &str,
    deep: bool,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u8, &str, &str),
) -> Result<PartitionScanResult, String> {
    let disk_bytes = src.len();
    let sector_size = u64::from(src.sector_size().max(512));
    let total_lbas = disk_bytes / sector_size;
    let mut notes = Vec::new();

    progress(
        10,
        "MBR ve birincil/yedek GPT tabloları doğrulanıyor",
        "Validating MBR and primary/backup GPT headers",
    );

    let mbr = src.read_vec_at(0, 512).unwrap_or_default();
    let (mbr_parts, protective_mbr) = parse_mbr_partitions(src, &mbr, sector_size);

    let primary_gpt = parse_gpt_at(src, 1, sector_size);
    let backup_lba = primary_gpt
        .as_ref()
        .map(|g| g.alternate_lba)
        .filter(|&l| l > 1 && l < total_lbas)
        .unwrap_or_else(|| total_lbas.saturating_sub(1));
    let backup_gpt = if backup_lba > 1 {
        parse_gpt_at(src, backup_lba, sector_size).or_else(|| {
            let tail = total_lbas.saturating_sub(1);
            (tail > 1 && tail != backup_lba)
                .then(|| parse_gpt_at(src, tail, sector_size))
                .flatten()
        })
    } else {
        None
    };

    let primary_valid = primary_gpt.as_ref().is_some_and(|g| g.valid);
    let backup_valid = backup_gpt.as_ref().is_some_and(|g| g.valid);
    let can_repair_from_backup = !primary_valid && backup_valid;
    let ref_gpt = primary_gpt
        .as_ref()
        .filter(|g| g.valid)
        .or_else(|| backup_gpt.as_ref().filter(|g| g.valid))
        .or(primary_gpt.as_ref())
        .or(backup_gpt.as_ref());

    let gpt_health = GptHealth {
        present: primary_gpt.is_some() || backup_gpt.is_some(),
        primary_valid,
        backup_valid,
        primary_header_crc_ok: primary_gpt.as_ref().is_some_and(|g| g.header_crc_ok),
        primary_array_crc_ok: primary_gpt.as_ref().is_some_and(|g| g.array_crc_ok),
        backup_header_crc_ok: backup_gpt.as_ref().is_some_and(|g| g.header_crc_ok),
        backup_array_crc_ok: backup_gpt.as_ref().is_some_and(|g| g.array_crc_ok),
        can_repair_from_backup,
        usable_first_lba: ref_gpt.map_or(34, |g| g.first_usable_lba),
        usable_last_lba: ref_gpt
            .map_or_else(|| total_lbas.saturating_sub(34), |g| g.last_usable_lba),
        disk_guid: ref_gpt.and_then(|g| format_guid(&g.disk_guid)),
    };

    let mut existing_partitions = Vec::new();
    let mut recovered_candidates = Vec::new();
    let scheme = if primary_valid {
        if let Some(ref pg) = primary_gpt {
            existing_partitions = parse_gpt_entries(src, pg, "gpt_primary", sector_size);
        }
        "gpt".to_owned()
    } else if can_repair_from_backup {
        if let Some(ref bg) = backup_gpt {
            recovered_candidates = parse_gpt_entries(src, bg, "gpt_backup", sector_size);
        }
        notes.push("Primary GPT header or array is damaged, but Backup GPT CRC-32 passed and can repair it.".into());
        if protective_mbr {
            "protective_mbr_corrupt_gpt".to_owned()
        } else {
            "raw_or_unpartitioned".to_owned()
        }
    } else if !mbr_parts.is_empty() {
        existing_partitions = mbr_parts;
        "mbr".to_owned()
    } else if protective_mbr {
        notes.push(
            "Protective MBR found without a valid GPT table; deep superblock scan recommended."
                .into(),
        );
        "protective_mbr_corrupt_gpt".to_owned()
    } else {
        "raw_or_unpartitioned".to_owned()
    };

    // Always run deep superblock scan when requested OR when table is missing/corrupt.
    if deep || existing_partitions.is_empty() {
        progress(
            35,
            "Kayıp bölüm süperblokları taranıyor (NTFS / FAT32 / exFAT / ext4 / Btrfs)",
            "Scanning for lost partition superblocks (NTFS / FAT32 / exFAT / ext4 / Btrfs)",
        );
        let step = if disk_bytes <= 64 * 1024 * 1024 {
            64 * 1024u64
        } else {
            1024 * 1024u64
        };
        let mut offsets = vec![0u64, 63 * sector_size, 2048 * sector_size];
        let mut off = step;
        let max_scan = disk_bytes.min(256 * 1024 * 1024 * 1024);
        while off + 4096 < max_scan {
            offsets.push(off);
            off = off.saturating_add(step);
        }
        offsets.sort_unstable();
        offsets.dedup();

        let total_probes = offsets.len().max(1);
        for (idx, probe_off) in offsets.into_iter().enumerate() {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::process::CANCELLED.into());
            }
            if idx % 64 == 0 {
                let pct = 35 + ((idx * 55) / total_probes) as u8;
                progress(
                    pct.min(95),
                    "Süperblok imzaları aranıyor",
                    "Scanning superblock signatures",
                );
            }
            let max_len = disk_bytes.saturating_sub(probe_off);
            if max_len < 4096 {
                continue;
            }
            if let Some(det) = probe_slice(src, probe_off, max_len) {
                let start_lba = probe_off / sector_size;
                let already_known = existing_partitions.iter().any(|p| p.start_lba == start_lba)
                    || recovered_candidates
                        .iter()
                        .any(|p| p.start_lba == start_lba);
                if already_known {
                    continue;
                }
                let est_bytes = det
                    .size_bytes
                    .filter(|&s| s >= sector_size && s <= max_len)
                    .unwrap_or(max_len);
                let size_lbas = (est_bytes / sector_size).max(1);
                let conf = match (det.fs.as_str(), det.crc_ok) {
                    ("btrfs", Some(true)) => 96,
                    ("btrfs", Some(false)) => 62,
                    ("ntfs", _) | ("ext4", _) | ("xfs", _) => 90,
                    ("fat32", _) | ("exfat", _) | ("f2fs", _) | ("hfsplus", _) | ("refs", _) => 85,
                    ("bitlocker", _) | ("luks1", _) | ("luks2", _) => 92,
                    ("lvm2", _) | ("mdadm_raid", _) | ("zfs", _) | ("apfs", _) => 88,
                    _ => 70,
                };
                recovered_candidates.push(DiscoveredPartition {
                    id: format!("sb-{start_lba}"),
                    source: "superblock_scan".into(),
                    scheme: "raw".into(),
                    start_lba,
                    size_lbas,
                    start_bytes: probe_off,
                    size_bytes: size_lbas * sector_size,
                    filesystem: Some(det.fs),
                    label: det.label,
                    type_code: None,
                    confidence: conf,
                    overlaps_with: Vec::new(),
                    selectable_for_restore: start_lba >= 34
                        && start_lba + size_lbas <= total_lbas.saturating_sub(33)
                        && !det.encrypted
                        && !det.container,
                    encrypted: det.encrypted,
                    container: det.container,
                });
            }
        }
    }

    mark_overlaps(&mut recovered_candidates);
    if existing_partitions.iter().any(|p| p.encrypted)
        || recovered_candidates.iter().any(|p| p.encrypted)
    {
        notes.push(
            "Encrypted volume(s) detected (BitLocker / LUKS). Do not overwrite their partition entries unless verified."
                .into(),
        );
    }
    if existing_partitions.iter().any(|p| p.container)
        || recovered_candidates.iter().any(|p| p.container)
    {
        notes.push(
            "RAID or storage container header(s) detected (LVM2 / mdadm / ZFS / APFS). Assemble via OS tools before modifying tables."
                .into(),
        );
    }
    progress(100, "Bölüm taraması tamamlandı", "Partition scan completed");

    Ok(PartitionScanResult {
        source_label: source_label.to_owned(),
        source_kind: source_kind.to_owned(),
        disk_bytes,
        sector_size: sector_size as u32,
        scheme,
        gpt_health,
        existing_partitions,
        recovered_candidates,
        notes,
    })
}

fn build_protective_mbr(total_lbas: u64) -> [u8; 512] {
    let mut mbr = [0u8; 512];
    let e = &mut mbr[446..462];
    e[4] = 0xEE;
    e[8..12].copy_from_slice(&1u32.to_le_bytes());
    let span = total_lbas.saturating_sub(1).min(u32::MAX as u64) as u32;
    e[12..16].copy_from_slice(&span.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

#[allow(clippy::too_many_arguments)]
fn build_gpt_header(
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    entry_lba: u64,
    num_entries: u32,
    entry_size: u32,
    array_crc: u32,
) -> Vec<u8> {
    let mut hdr = vec![0u8; SECTOR as usize];
    hdr[0..8].copy_from_slice(GPT_SIG);
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&(GPT_HEADER_SIZE as u32).to_le_bytes());
    // CRC field [16..20] zeroed while hashing
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(&disk_guid);
    hdr[72..80].copy_from_slice(&entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
    hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
    hdr[88..92].copy_from_slice(&array_crc.to_le_bytes());
    let crc = crc32_ieee(&hdr[..GPT_HEADER_SIZE]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

fn save_binary_backup(
    src: &mut dyn BlockSource,
    backup_dir: &Path,
    sector_size: u64,
    mode: &str,
    target_label: &str,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(backup_dir)
        .map_err(|e| format!("Failed to create partition backup directory: {e}"))?;
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let backup_path = backup_dir.join(format!("partition-backup-{ts}.bin"));
    let meta_path = backup_dir.join(format!("partition-backup-{ts}.json"));
    let head_bytes = (34 * sector_size).min(src.len()) as usize;
    let tail_bytes = (33 * sector_size).min(src.len()) as usize;
    let head = src.read_vec_at(0, head_bytes)?;
    let tail_off = src.len().saturating_sub(tail_bytes as u64);
    let tail = src.read_vec_at(tail_off, tail_bytes)?;
    let mut f = File::create(&backup_path)
        .map_err(|e| format!("Failed to create mandatory partition backup: {e}"))?;
    f.write_all(&head)
        .and_then(|_| f.write_all(&tail))
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("Failed to write mandatory partition backup: {e}"))?;
    let meta = json!({
        "created_at": Utc::now().to_rfc3339(),
        "mode": mode,
        "target": target_label,
        "disk_bytes": src.len(),
        "sector_size": sector_size,
        "head_bytes": head.len(),
        "tail_offset": tail_off,
        "tail_bytes": tail.len(),
    });
    std::fs::write(&meta_path, meta.to_string())
        .map_err(|e| format!("Failed to write partition backup metadata: {e}"))?;
    Ok(backup_path)
}

fn validate_non_overlapping(
    candidates: &[PartitionRestoreCandidate],
    min_lba: u64,
    max_lba: u64,
) -> Result<Vec<PartitionRestoreCandidate>, String> {
    if candidates.is_empty() {
        return Err("Select at least one partition to restore.".into());
    }
    let mut sorted = candidates.to_vec();
    sorted.sort_by_key(|c| c.start_lba);
    let mut prev_end = 0u64;
    for (i, c) in sorted.iter().enumerate() {
        if c.size_lbas == 0 || c.start_lba < min_lba {
            return Err(format!(
                "Candidate partition at LBA {} is outside the usable range ({min_lba}..={max_lba}).",
                c.start_lba
            ));
        }
        let end = c
            .start_lba
            .checked_add(c.size_lbas)
            .and_then(|e| e.checked_sub(1))
            .ok_or("Partition LBA overflow.")?;
        if end > max_lba {
            return Err(format!(
                "Candidate partition ending at LBA {end} exceeds usable end LBA {max_lba}."
            ));
        }
        if i > 0 && c.start_lba <= prev_end {
            return Err("Selected partitions overlap; uncheck conflicting entries first.".into());
        }
        prev_end = end;
    }
    Ok(sorted)
}

/// Restores a partition table after saving a mandatory binary backup of head+tail sectors.
pub fn restore_partition_table(
    target: &SourceTarget,
    backup_dir: &Path,
    mode: &str,
    candidates: &[PartitionRestoreCandidate],
) -> Result<PartitionRestoreResult, String> {
    let mut ro = open_block_source(target, false)?;
    let disk_bytes = ro.len();
    let sector_size = u64::from(ro.sector_size().max(512));
    let total_lbas = disk_bytes / sector_size;
    if total_lbas < 100 {
        return Err("Target disk/image is too small for a partition table.".into());
    }

    let backup_path = save_binary_backup(
        &mut *ro,
        backup_dir,
        sector_size,
        mode,
        &target.display_label(),
    )?;

    match mode {
        "repair_gpt_from_backup" => {
            let backup_lba = total_lbas - 1;
            let bg = parse_gpt_at(&mut *ro, backup_lba, sector_size)
                .ok_or("No Backup GPT header found at end of disk/image.")?;
            if !bg.valid {
                return Err("Backup GPT header or partition array failed CRC-32 verification; refusing unsafe repair.".into());
            }
            let arr_crc = crc32_ieee(&bg.entries_raw);
            let new_primary = build_gpt_header(
                1,
                backup_lba,
                bg.first_usable_lba,
                bg.last_usable_lba,
                bg.disk_guid,
                2,
                bg.num_entries,
                bg.entry_size,
                arr_crc,
            );
            let mbr_buf = ro.read_vec_at(0, 512).unwrap_or_default();
            let has_prot = mbr_buf.len() == 512
                && mbr_buf[510] == 0x55
                && mbr_buf[511] == 0xAA
                && (0..4).any(|s| mbr_buf[446 + s * 16 + 4] == 0xEE);
            let written_parts = parse_gpt_entries(&mut *ro, &bg, "gpt_backup", sector_size).len();
            drop(ro);
            if !has_prot {
                let pmbr = build_protective_mbr(total_lbas);
                write_raw_sectors_to_target(target, 0, &pmbr)?;
            }
            write_raw_sectors_to_target(target, 2 * sector_size, &bg.entries_raw)?;
            write_raw_sectors_to_target(target, sector_size, &new_primary)?;
            Ok(PartitionRestoreResult {
                mode: mode.into(),
                backup_path: backup_path.to_string_lossy().into_owned(),
                written_partitions: written_parts,
                scheme: "gpt".into(),
                notes: vec![
                    "Primary GPT restored from verified Backup GPT header and entry array.".into(),
                ],
            })
        }
        "write_gpt_from_candidates" => {
            let first_usable = 34u64;
            let last_usable = total_lbas - 34;
            let sorted = validate_non_overlapping(candidates, first_usable, last_usable)?;
            if sorted.len() > GPT_DEFAULT_ENTRIES {
                return Err("Too many partitions for standard 128-entry GPT table.".into());
            }
            drop(ro);
            let mut entries = vec![0u8; GPT_ARRAY_BYTES];
            for (i, c) in sorted.iter().enumerate() {
                let slot = &mut entries[i * GPT_ENTRY_SIZE..(i + 1) * GPT_ENTRY_SIZE];
                let type_guid = match c.filesystem.as_deref() {
                    Some("ext4" | "btrfs") => LINUX_DATA_GUID,
                    _ => BASIC_DATA_GUID,
                };
                slot[0..16].copy_from_slice(&type_guid);
                slot[16..32].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
                let end_lba = c.start_lba + c.size_lbas - 1;
                slot[32..40].copy_from_slice(&c.start_lba.to_le_bytes());
                slot[40..48].copy_from_slice(&end_lba.to_le_bytes());
                let label = c.label.as_deref().unwrap_or("");
                for (ci, u) in label.encode_utf16().take(35).enumerate() {
                    slot[56 + ci * 2..56 + ci * 2 + 2].copy_from_slice(&u.to_le_bytes());
                }
            }
            let arr_crc = crc32_ieee(&entries);
            let disk_guid = *uuid::Uuid::new_v4().as_bytes();
            let backup_hdr_lba = total_lbas - 1;
            let backup_arr_lba = total_lbas - 1 - GPT_ARRAY_SECTORS;
            let pmbr = build_protective_mbr(total_lbas);
            let primary_hdr = build_gpt_header(
                1,
                backup_hdr_lba,
                first_usable,
                last_usable,
                disk_guid,
                2,
                GPT_DEFAULT_ENTRIES as u32,
                GPT_ENTRY_SIZE as u32,
                arr_crc,
            );
            let backup_hdr = build_gpt_header(
                backup_hdr_lba,
                1,
                first_usable,
                last_usable,
                disk_guid,
                backup_arr_lba,
                GPT_DEFAULT_ENTRIES as u32,
                GPT_ENTRY_SIZE as u32,
                arr_crc,
            );
            write_raw_sectors_to_target(target, 0, &pmbr)?;
            write_raw_sectors_to_target(target, 2 * sector_size, &entries)?;
            write_raw_sectors_to_target(target, sector_size, &primary_hdr)?;
            write_raw_sectors_to_target(target, backup_arr_lba * sector_size, &entries)?;
            write_raw_sectors_to_target(target, backup_hdr_lba * sector_size, &backup_hdr)?;
            Ok(PartitionRestoreResult {
                mode: mode.into(),
                backup_path: backup_path.to_string_lossy().into_owned(),
                written_partitions: sorted.len(),
                scheme: "gpt".into(),
                notes: vec!["Wrote Protective MBR, Primary GPT, and Backup GPT with valid CRC-32 checksums.".into()],
            })
        }
        "write_mbr_from_candidates" => {
            if candidates.len() > 4 {
                return Err(
                    "MBR supports at most 4 primary partitions; choose GPT for more.".into(),
                );
            }
            let max_lba = total_lbas.saturating_sub(1).min(u32::MAX as u64);
            let sorted = validate_non_overlapping(candidates, 1, max_lba)?;
            drop(ro);
            let mut mbr = [0u8; 512];
            for (i, c) in sorted.iter().enumerate() {
                if c.start_lba > u32::MAX as u64 || c.size_lbas > u32::MAX as u64 {
                    return Err(
                        "Selected partition exceeds MBR 2 TiB / 32-bit LBA limit; use GPT.".into(),
                    );
                }
                let ptype: u8 = match c.filesystem.as_deref() {
                    Some("ntfs" | "exfat") => 0x07,
                    Some("fat32") => 0x0C,
                    Some("ext4" | "btrfs") => 0x83,
                    _ => 0x07,
                };
                let e = &mut mbr[446 + i * 16..446 + (i + 1) * 16];
                e[4] = ptype;
                e[8..12].copy_from_slice(&(c.start_lba as u32).to_le_bytes());
                e[12..16].copy_from_slice(&(c.size_lbas as u32).to_le_bytes());
            }
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
            write_raw_sectors_to_target(target, 0, &mbr)?;
            Ok(PartitionRestoreResult {
                mode: mode.into(),
                backup_path: backup_path.to_string_lossy().into_owned(),
                written_partitions: sorted.len(),
                scheme: "mbr".into(),
                notes: vec!["Wrote primary MBR partition table at LBA 0.".into()],
            })
        }
        other => Err(format!("Unsupported partition restore mode: {other}")),
    }
}

pub fn run_scan_job(core: &Core, request: &JobRequest, disk: Option<&Disk>) -> Result<(), String> {
    let deep = request.options["mode"] == "deep";
    let source_image = request.options["source_image"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (target, source_kind) = if let Some(img) = source_image {
        (
            SourceTarget::ImageFile {
                path: PathBuf::from(img),
            },
            "image_file",
        )
    } else {
        let d = disk.ok_or("Select a live drive or open a disk image file.")?;
        if !platform::is_admin() {
            return Err(core
                .t(
                    "Fiziksel bölüm tablosu taraması için Yönetici (root) yetkisi gereklidir.",
                    "Administrator/root privileges are required to scan a physical drive's partition table.",
                )
                .into());
        }
        #[cfg(windows)]
        {
            let num = u32::try_from(
                d.os_disk_number
                    .ok_or("Physical drive number could not be verified.")?,
            )
            .map_err(|_| "Physical drive number out of range.")?;
            (
                SourceTarget::PhysicalDrive { disk_number: num },
                "physical_drive",
            )
        }
        #[cfg(not(windows))]
        {
            if !d.device.starts_with("/dev/") {
                return Err("Unsupported block device path.".into());
            }
            (
                SourceTarget::DevicePath {
                    path: PathBuf::from(&d.device),
                },
                "device_path",
            )
        }
    };

    let label = target.display_label();
    let mut src = open_block_source(&target, false)?;
    let mut on_progress = |pct: u8, tr: &str, en: &str| {
        phase_bi(core, tr, en);
        let mut job = lock(&core.job);
        job["progress"] = json!(pct);
        job["completed"] = json!(u64::from(pct) * 2);
        job["total"] = json!(200);
    };
    let result = scan_partitions(
        &mut *src,
        &label,
        source_kind,
        deep,
        &core.job_cancel,
        &mut on_progress,
    )?;
    cancelled(core)?;
    let mut job = lock(&core.job);
    job["partition_scan"] = serde_json::to_value(&result).map_err(|e| e.to_string())?;
    job["summary"] = json!({
        "existing_count": result.existing_partitions.len(),
        "recovered_count": result.recovered_candidates.len(),
        "can_repair_from_backup": result.gpt_health.can_repair_from_backup,
    });
    job["progress"] = json!(100);
    job["completed"] = json!(200);
    job["total"] = json!(200);
    Ok(())
}
