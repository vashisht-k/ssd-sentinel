//! Cross-platform, strictly read-only multi-filesystem recovery suite.
//!
//! Supports `ext2/ext3/ext4`, `Btrfs`, `FAT32`, `exFAT`, unmounted/RAW `NTFS`, and raw
//! signature carving over disk images (`.img`/`.dd`) or physical devices (`BlockSource`).

pub mod btrfs;
pub mod btrfs_decompress;
pub mod crc;
pub mod ext4;
pub mod fat_exfat;
pub mod ntfs_raw;
pub mod reader;

pub use reader::{
    open_block_source, open_block_source_with_options, open_partition_source,
    write_raw_sectors_to_target, BlockSource, FileBlockSource, MemBlockSource, RawReadOptions,
    SliceBlockSource, SourceTarget,
};

use crate::{
    media_repair,
    recovery::{
        category_for_file, detect_carved_signature, extension_of, shannon_entropy, RecoveredItem,
    },
};
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Write,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

pub const MAX_FS_RESTORE_BYTES: u64 = 512 * 1024 * 1024;
const DEFAULT_MAX_ITEMS: usize = 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedFs {
    pub fs: String,
    pub label: Option<String>,
    pub size_bytes: Option<u64>,
    pub crc_ok: Option<bool>,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub container: bool,
}

#[derive(Clone, Debug)]
pub struct FsSourceMeta {
    pub target: SourceTarget,
    pub partition_offset: u64,
    pub partition_len: u64,
    pub source_letter: String,
}

#[derive(Clone, Debug)]
pub struct FsScanOutput {
    pub filesystem: String,
    pub label: Option<String>,
    pub active_count: usize,
    pub deleted_count: usize,
    pub notes: Vec<String>,
    pub items: Vec<RecoveredItem>,
}

pub fn unix_to_rfc3339(secs: i64) -> Option<String> {
    if secs <= 0 {
        return None;
    }
    Utc.timestamp_opt(secs, 0)
        .single()
        .map(|dt| dt.to_rfc3339())
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("Invalid hex locator length.".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[i..i + 2], 16)
            .map_err(|_| "Invalid hex locator byte.".to_owned())?;
        out.push(byte);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_fs_item(
    meta: &FsSourceMeta,
    fs: &str,
    id: &str,
    name: &str,
    original_path: &str,
    size_bytes: u64,
    deleted_at: Option<String>,
    is_deleted: bool,
    confidence: u32,
    extents: &[(u64, u64)],
    inline_bytes: Option<&[u8]>,
    sample: &[u8],
    openable: bool,
    repair_note: Option<String>,
) -> RecoveredItem {
    let ext = extension_of(name);
    let (cat, base_sub) = category_for_file(&ext, original_path, sample, None);
    let fs_label = match fs {
        "ext4" => "ext4",
        "btrfs" => "Btrfs",
        "fat32" => "FAT32",
        "exfat" => "exFAT",
        "ntfs" => "NTFS",
        _ => "RAW",
    };
    let state_word = if is_deleted { "deleted" } else { "active" };
    let sub_type = format!("{fs_label} · {state_word} · {base_sub}");
    let (media_status, media_openable, media_note) =
        if openable && media_repair::is_supported_media_ext(&ext) && !sample.is_empty() {
            let (st, ok, note, _) =
                crate::recovery::inspect_media_bytes(&ext, sample, size_bytes, false);
            (st, ok, note)
        } else {
            (None, openable, repair_note)
        };
    let extents_json: Vec<Value> = extents
        .iter()
        .map(|&(off, len)| json!([off, len]))
        .collect();
    let inline_hex = inline_bytes.map(encode_hex);
    let status_label = if !media_openable {
        format!("{fs_label} · Unreadable / compressed")
    } else if is_deleted {
        format!("{fs_label} · Deleted (recoverable)")
    } else {
        format!("{fs_label} · Existing file (read-only)")
    };
    let ai_summary = if is_deleted {
        format!("Recovered read-only from {fs_label} metadata/slack.")
    } else {
        format!("Indexed read-only from {fs_label} filesystem.")
    };
    let target_val = serde_json::to_value(&meta.target).unwrap_or(Value::Null);
    RecoveredItem {
        id: id.to_owned(),
        name: name.to_owned(),
        original_path: original_path.to_owned(),
        extension: ext,
        category: cat.to_owned(),
        sub_type,
        product_name: None,
        publisher: None,
        size_bytes,
        deleted_at,
        source: "fs_recovery".into(),
        confidence: if media_openable {
            confidence
        } else {
            confidence.min(25)
        },
        status_label,
        entropy: shannon_entropy(&sample[..sample.len().min(4096)]),
        trim_zeroed: false,
        ai_summary,
        source_letter: meta.source_letter.clone(),
        locator: json!({
            "fs_locator": true,
            "target": target_val,
            "partition_offset": meta.partition_offset,
            "partition_len": meta.partition_len,
            "fs": fs,
            "size_bytes": size_bytes,
            "extents": extents_json,
            "inline_hex": inline_hex,
        }),
        media_status,
        openable: media_openable,
        repair_note: media_note,
    }
}

fn detect_special_superblock(src: &mut dyn BlockSource) -> Option<DetectedFs> {
    let head_len = src.len().min(8192) as usize;
    if head_len >= 512 {
        if let Ok(head) = src.read_vec_at(0, head_len) {
            // BitLocker encrypted volume (-FVE-FS- at boot sector offset 3..11)
            if head.len() >= 11 && &head[3..11] == b"-FVE-FS-" {
                return Some(DetectedFs {
                    fs: "bitlocker".into(),
                    label: Some("BitLocker".into()),
                    size_bytes: None,
                    crc_ok: None,
                    encrypted: true,
                    container: false,
                });
            }
            // ReFS (ReFS\0 at offset 3..8)
            if head.len() >= 8 && &head[3..8] == b"ReFS\0" {
                return Some(DetectedFs {
                    fs: "refs".into(),
                    label: None,
                    size_bytes: None,
                    crc_ok: None,
                    encrypted: false,
                    container: false,
                });
            }
            // LUKS1 / LUKS2 encrypted container (LUKS\xba\xbe at offset 0)
            if head.len() >= 8 && &head[0..6] == b"LUKS\xba\xbe" {
                let ver = u16::from_be_bytes([head[6], head[7]]);
                if ver == 1 || ver == 2 {
                    let label = (ver == 2 && head.len() >= 104).then(|| {
                        let raw = &head[72..104];
                        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        String::from_utf8_lossy(&raw[..nul]).trim().to_owned()
                    });
                    return Some(DetectedFs {
                        fs: format!("luks{ver}"),
                        label: label.filter(|s| !s.is_empty()),
                        size_bytes: None,
                        crc_ok: None,
                        encrypted: true,
                        container: false,
                    });
                }
            }
            // XFS (XFSB at offset 0, BE blocksize at 4..8, dblocks at 8..16, label at 108..120)
            if head.len() >= 120 && &head[0..4] == b"XFSB" {
                let bs = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                if bs.is_power_of_two() && (512..=65536).contains(&bs) {
                    let dblocks = u64::from_be_bytes([
                        head[8], head[9], head[10], head[11], head[12], head[13], head[14],
                        head[15],
                    ]);
                    let raw_lbl = &head[108..120];
                    let nul = raw_lbl
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(raw_lbl.len());
                    let lbl = String::from_utf8_lossy(&raw_lbl[..nul]).trim().to_owned();
                    return Some(DetectedFs {
                        fs: "xfs".into(),
                        label: (!lbl.is_empty()).then_some(lbl),
                        size_bytes: dblocks.checked_mul(u64::from(bs)),
                        crc_ok: None,
                        encrypted: false,
                        container: false,
                    });
                }
            }
            // APFS container superblock (NXSB at offset 32..36)
            if head.len() >= 48 && &head[32..36] == b"NXSB" {
                let bs = u32::from_le_bytes([head[36], head[37], head[38], head[39]]);
                let blocks = u64::from_le_bytes([
                    head[40], head[41], head[42], head[43], head[44], head[45], head[46], head[47],
                ]);
                if bs.is_power_of_two() && (4096..=65536).contains(&bs) {
                    return Some(DetectedFs {
                        fs: "apfs".into(),
                        label: None,
                        size_bytes: blocks.checked_mul(u64::from(bs)),
                        crc_ok: None,
                        encrypted: false,
                        container: true,
                    });
                }
            }
            // LVM2 PV label (LABELONE at offset 512, LVM2 001 at 536)
            if head.len() >= 544 && &head[512..520] == b"LABELONE" && &head[536..544] == b"LVM2 001"
            {
                return Some(DetectedFs {
                    fs: "lvm2".into(),
                    label: Some("LVM2 PV".into()),
                    size_bytes: None,
                    crc_ok: None,
                    encrypted: false,
                    container: true,
                });
            }
            // mdadm RAID v1.1 (offset 0) / v1.2 (offset 4096) magic 0xA92B4EFC
            for &md_off in &[4096usize, 0usize] {
                if head.len() >= md_off + 64 {
                    let magic = u32::from_le_bytes([
                        head[md_off],
                        head[md_off + 1],
                        head[md_off + 2],
                        head[md_off + 3],
                    ]);
                    if magic == 0xA92B_4EFC {
                        let raw_name = &head[md_off + 32..md_off + 64];
                        let nul = raw_name
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(raw_name.len());
                        let name = String::from_utf8_lossy(&raw_name[..nul]).trim().to_owned();
                        return Some(DetectedFs {
                            fs: "mdadm_raid".into(),
                            label: (!name.is_empty()).then_some(name),
                            size_bytes: None,
                            crc_ok: None,
                            encrypted: false,
                            container: true,
                        });
                    }
                }
            }
            // F2FS superblock magic 0xF2F52010 at offset 1024
            if head.len() >= 1028
                && u32::from_le_bytes([head[1024], head[1025], head[1026], head[1027]])
                    == 0xF2F5_2010
            {
                return Some(DetectedFs {
                    fs: "f2fs".into(),
                    label: None,
                    size_bytes: None,
                    crc_ok: None,
                    encrypted: false,
                    container: false,
                });
            }
            // HFS+ / HFSX volume header at offset 1024 ("H+" or "HX")
            if head.len() >= 1028 && (&head[1024..1026] == b"H+" || &head[1024..1026] == b"HX") {
                return Some(DetectedFs {
                    fs: "hfsplus".into(),
                    label: None,
                    size_bytes: None,
                    crc_ok: None,
                    encrypted: false,
                    container: false,
                });
            }
            // Linux swap header ("SWAPSPACE2" at offset 4086..4096)
            if head.len() >= 4096 && &head[4086..4096] == b"SWAPSPACE2" {
                return Some(DetectedFs {
                    fs: "linux_swap".into(),
                    label: Some("Swap".into()),
                    size_bytes: None,
                    crc_ok: None,
                    encrypted: false,
                    container: false,
                });
            }
        }
    }
    // ZFS uberblock magic (0x00BAB10C LE/BE) within label uberblock ring 0x20000..0x40000
    if src.len() >= 0x40000 {
        for off in (0x20000u64..0x40000u64).step_by(4096) {
            if let Ok(buf) = src.read_vec_at(off, 8) {
                if buf.len() == 8 {
                    let le = u64::from_le_bytes([
                        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                    ]);
                    let be = u64::from_be_bytes([
                        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                    ]);
                    if le == 0x00BA_B10C || be == 0x00BA_B10C {
                        return Some(DetectedFs {
                            fs: "zfs".into(),
                            label: Some("ZFS Pool".into()),
                            size_bytes: None,
                            crc_ok: None,
                            encrypted: false,
                            container: true,
                        });
                    }
                }
            }
        }
    }
    None
}

/// Probes the start of `src` for NTFS, BitLocker, LUKS, LVM2, mdadm, ZFS, XFS, APFS, HFS+, F2FS,
/// ReFS, Linux Swap, exFAT, FAT32, ext2/3/4, or Btrfs.
pub fn detect_filesystem(src: &mut dyn BlockSource) -> Option<DetectedFs> {
    // Check BitLocker before NTFS because BitLocker boot sectors also start with jump+OEM patterns.
    if let Ok(boot) = src.read_vec_at(0, 16) {
        if boot.len() >= 11 && &boot[3..11] == b"-FVE-FS-" {
            return Some(DetectedFs {
                fs: "bitlocker".into(),
                label: Some("BitLocker".into()),
                size_bytes: None,
                crc_ok: None,
                encrypted: true,
                container: false,
            });
        }
    }
    if let Some(info) = ntfs_raw::probe_ntfs(src) {
        return Some(DetectedFs {
            fs: "ntfs".into(),
            label: None,
            size_bytes: info.total_sectors.checked_mul(info.bytes_per_sector),
            crc_ok: None,
            encrypted: false,
            container: false,
        });
    }
    if let Some(_info) = fat_exfat::probe_exfat(src) {
        return Some(DetectedFs {
            fs: "exfat".into(),
            label: None,
            size_bytes: None,
            crc_ok: None,
            encrypted: false,
            container: false,
        });
    }
    if let Some(info) = fat_exfat::probe_fat32(src) {
        return Some(DetectedFs {
            fs: "fat32".into(),
            label: (!info.label.is_empty()).then_some(info.label),
            size_bytes: Some(
                u64::from(info.total_clusters).saturating_mul(info.cluster_bytes)
                    + info.data_start_byte,
            ),
            crc_ok: None,
            encrypted: false,
            container: false,
        });
    }
    if let Some(sb) = ext4::probe(src) {
        return Some(DetectedFs {
            fs: "ext4".into(),
            label: (!sb.volume_name.is_empty()).then_some(sb.volume_name),
            size_bytes: sb.blocks_count.checked_mul(sb.block_size),
            crc_ok: None,
            encrypted: false,
            container: false,
        });
    }
    if let Some(sb) = btrfs::probe(src) {
        return Some(DetectedFs {
            fs: "btrfs".into(),
            label: (!sb.label.is_empty()).then_some(sb.label),
            size_bytes: (sb.total_bytes > 0).then_some(sb.total_bytes),
            crc_ok: Some(sb.crc_ok),
            encrypted: false,
            container: false,
        });
    }
    detect_special_superblock(src)
}

/// Scans `src` for known file signatures (JPEG, PNG, PDF, ZIP, MP4, SQLite, PE, etc.)
/// strictly read-only at 512-byte sector strides.
pub fn carve_block_source(
    src: &mut dyn BlockSource,
    meta: &FsSourceMeta,
    max_items: usize,
    max_scan_bytes: u64,
    cancel: &AtomicBool,
) -> Result<FsScanOutput, String> {
    let limit = src.len().min(max_scan_bytes);
    let chunk_size = 1024 * 1024usize;
    let stride = 512usize;
    let mut items = Vec::new();
    let mut off = 0u64;
    let mut idx = 0usize;

    while off < limit && items.len() < max_items {
        if cancel.load(Ordering::SeqCst) {
            return Err(crate::process::CANCELLED.into());
        }
        let read_len = (limit - off).min(chunk_size as u64) as usize;
        let Ok(buf) = src.read_vec_at(off, read_len) else {
            off = off.saturating_add(chunk_size as u64);
            continue;
        };
        if buf.is_empty() {
            break;
        }
        let mut rel = 0usize;
        while rel + 32 <= buf.len() && items.len() < max_items {
            let slice = &buf[rel..];
            if let Some(sig) = detect_carved_signature(slice) {
                let abs_off = off.saturating_add(rel as u64);
                let avail = src.len().saturating_sub(abs_off);
                let est = sig.estimated_size.clamp(64, 64 * 1024 * 1024).min(avail);
                if est >= 64 {
                    idx += 1;
                    let name = sig
                        .suggested_name
                        .clone()
                        .unwrap_or_else(|| format!("carved_{idx:04}.{}", sig.ext));
                    let sample_len = (est as usize).min(slice.len()).min(64 * 1024);
                    let sample = &slice[..sample_len];
                    items.push(make_fs_item(
                        meta,
                        "raw",
                        &format!("rawcarve-{idx}"),
                        &name,
                        &format!("/$Carved/{name}"),
                        est,
                        None,
                        true,
                        if est > 0 { 70 } else { 40 },
                        &[(abs_off, est)],
                        None,
                        sample,
                        true,
                        None,
                    ));
                    // Jump past carved body (sector-aligned) so nested headers inside the same file aren't duplicated.
                    let jump = (est as usize).max(stride).div_ceil(stride) * stride;
                    rel = rel.saturating_add(jump);
                    continue;
                }
            }
            rel += stride;
        }
        off = off.saturating_add(buf.len() as u64);
    }

    Ok(FsScanOutput {
        filesystem: "carve".into(),
        label: None,
        active_count: 0,
        deleted_count: items.len(),
        notes: Vec::new(),
        items,
    })
}

/// Dispatches `"auto"`, `"ntfs"`, `"fat32"`, `"exfat"`, `"ext4"`, `"btrfs"`, or `"carve"`.
pub fn scan_filesystem(
    src: &mut dyn BlockSource,
    meta: &FsSourceMeta,
    fs: &str,
    include_active: bool,
    include_deleted: bool,
    max_items: usize,
    cancel: &AtomicBool,
) -> Result<FsScanOutput, String> {
    let limit = max_items.clamp(1, DEFAULT_MAX_ITEMS * 2);
    match fs.to_ascii_lowercase().as_str() {
        "ntfs" => ntfs_raw::scan(src, meta, include_active, include_deleted, limit, cancel),
        "fat32" => fat_exfat::scan_fat32(src, meta, include_active, include_deleted, limit, cancel),
        "exfat" => fat_exfat::scan_exfat(src, meta, include_active, include_deleted, limit, cancel),
        "ext4" | "ext3" | "ext2" => {
            ext4::scan(src, meta, include_active, include_deleted, limit, cancel)
        }
        "btrfs" => btrfs::scan(src, meta, include_active, include_deleted, limit, cancel),
        "carve" | "raw" => carve_block_source(src, meta, limit, 512 * 1024 * 1024, cancel),
        "auto" => {
            if let Some(det) = detect_filesystem(src) {
                if det.encrypted {
                    return Ok(FsScanOutput {
                        filesystem: det.fs.clone(),
                        label: det.label,
                        active_count: 0,
                        deleted_count: 0,
                        notes: vec![format!(
                            "Detected encrypted volume ({}). Unlock with OS tools before scanning files; raw carving cannot recover encrypted ciphertext.",
                            det.fs.to_ascii_uppercase()
                        )],
                        items: Vec::new(),
                    });
                }
                if det.container {
                    return Ok(FsScanOutput {
                        filesystem: det.fs.clone(),
                        label: det.label,
                        active_count: 0,
                        deleted_count: 0,
                        notes: vec![format!(
                            "Detected RAID/container volume ({}). Assemble the volume or pool before scanning individual filesystems.",
                            det.fs.to_ascii_uppercase()
                        )],
                        items: Vec::new(),
                    });
                }
                if !matches!(
                    det.fs.as_str(),
                    "ntfs" | "fat32" | "exfat" | "ext4" | "btrfs"
                ) {
                    return Ok(FsScanOutput {
                        filesystem: det.fs.clone(),
                        label: det.label,
                        active_count: 0,
                        deleted_count: 0,
                        notes: vec![format!(
                            "Detected {} filesystem header. Direct metadata browsing is not yet supported for this format; switch to Raw Signature Carving mode if needed.",
                            det.fs.to_ascii_uppercase()
                        )],
                        items: Vec::new(),
                    });
                }
                scan_filesystem(
                    src,
                    meta,
                    &det.fs,
                    include_active,
                    include_deleted,
                    limit,
                    cancel,
                )
            } else {
                let mut out = carve_block_source(src, meta, limit, 512 * 1024 * 1024, cancel)?;
                out.notes.push(
                    "No recognized filesystem header found; ran raw file-signature carving.".into(),
                );
                Ok(out)
            }
        }
        other => Err(format!("Unsupported filesystem recovery mode: {other}")),
    }
}

type ParsedFsLocator = (
    SourceTarget,
    u64,
    Option<u64>,
    u64,
    Vec<(u64, u64)>,
    Option<Vec<u8>>,
);

fn parse_fs_locator_extents(locator: &Value) -> Result<ParsedFsLocator, String> {
    let target: SourceTarget = serde_json::from_value(locator["target"].clone())
        .map_err(|e| format!("Invalid filesystem recovery target locator: {e}"))?;
    let partition_offset = locator["partition_offset"].as_u64().unwrap_or(0);
    let partition_len = locator["partition_len"].as_u64().filter(|&l| l > 0);
    let size_bytes = locator["size_bytes"].as_u64().unwrap_or(0);
    let inline = match locator["inline_hex"].as_str() {
        Some(hex) if !hex.is_empty() => Some(decode_hex(hex)?),
        _ => None,
    };
    let mut extents = Vec::new();
    if let Some(arr) = locator["extents"].as_array() {
        for pair in arr {
            if let (Some(off), Some(len)) = (pair[0].as_u64(), pair[1].as_u64()) {
                if len > 0 {
                    extents.push((off, len));
                }
            }
        }
    }
    Ok((
        target,
        partition_offset,
        partition_len,
        size_bytes,
        extents,
        inline,
    ))
}

/// Reads up to `max_bytes` strictly read-only from an `fs_recovery` locator (used by previews).
pub fn read_fs_locator_bytes(locator: &Value, max_bytes: usize) -> Result<(Vec<u8>, u64), String> {
    let (target, part_off, part_len, size_bytes, extents, inline) =
        parse_fs_locator_extents(locator)?;
    if let Some(data) = inline {
        let total = data.len() as u64;
        return Ok((data.into_iter().take(max_bytes).collect(), total));
    }
    if let Some(btrfs_exts) = locator["btrfs_extents"].as_array() {
        let sectorsize = locator["sectorsize"].as_u64().unwrap_or(4096) as usize;
        let mut src = open_partition_source(&target, part_off, part_len, false)?;
        let mut out = Vec::new();
        let target_len = if size_bytes > 0 {
            size_bytes.min(max_bytes as u64) as usize
        } else {
            max_bytes
        };
        for entry in btrfs_exts {
            if out.len() >= target_len {
                break;
            }
            let phys = entry["phys_offset"].as_u64().unwrap_or(0);
            let disk_len = entry["disk_len"].as_u64().unwrap_or(0);
            let comp = entry["compression"].as_u64().unwrap_or(0) as u8;
            let ram_bytes = entry["ram_bytes"].as_u64().unwrap_or(disk_len) as usize;
            let data_off = entry["data_offset"].as_u64().unwrap_or(0) as usize;
            let num_bytes = entry["num_bytes"].as_u64().unwrap_or(0) as usize;
            if disk_len == 0 || num_bytes == 0 || disk_len > 16 * 1024 * 1024 {
                continue;
            }
            let raw = src.read_vec_at(phys, disk_len as usize)?;
            let dec = btrfs_decompress::decompress_btrfs_extent(comp, &raw, sectorsize, ram_bytes)?;
            let start = data_off.min(dec.len());
            let end = start.saturating_add(num_bytes).min(dec.len());
            let take = (end - start).min(target_len - out.len());
            out.extend_from_slice(&dec[start..start + take]);
        }
        let total = if size_bytes > 0 {
            size_bytes
        } else {
            out.len() as u64
        };
        return Ok((out, total));
    }
    if extents.is_empty() {
        return Ok((Vec::new(), size_bytes));
    }
    let mut src = open_partition_source(&target, part_off, part_len, false)?;
    let mut out = Vec::new();
    let target_len = if size_bytes > 0 {
        size_bytes.min(max_bytes as u64) as usize
    } else {
        max_bytes
    };
    for (off, len) in extents {
        if out.len() >= target_len {
            break;
        }
        let want = (len as usize).min(target_len - out.len());
        let mut chunk = src.read_vec_at(off, want)?;
        if chunk.is_empty() {
            break;
        }
        out.append(&mut chunk);
    }
    let total = if size_bytes > 0 {
        size_bytes
    } else {
        out.len() as u64
    };
    Ok((out, total))
}

/// Streams an `fs_recovery` locator strictly read-only into `tmp_path` and updates `hasher`.
pub fn restore_fs_locator_to_file(
    locator: &Value,
    tmp_path: &Path,
    hasher: &mut Sha256,
) -> Result<u64, String> {
    let (target, part_off, part_len, size_bytes, extents, inline) =
        parse_fs_locator_extents(locator)?;
    let mut wf = File::create(tmp_path).map_err(|e| e.to_string())?;
    if let Some(data) = inline {
        wf.write_all(&data).map_err(|e| e.to_string())?;
        wf.sync_all().map_err(|e| e.to_string())?;
        hasher.update(&data);
        return Ok(data.len() as u64);
    }
    if let Some(btrfs_exts) = locator["btrfs_extents"].as_array() {
        let sectorsize = locator["sectorsize"].as_u64().unwrap_or(4096) as usize;
        let mut src = open_partition_source(&target, part_off, part_len, false)?;
        let limit = if size_bytes > 0 {
            size_bytes.min(MAX_FS_RESTORE_BYTES)
        } else {
            MAX_FS_RESTORE_BYTES
        };
        let mut written = 0u64;
        for entry in btrfs_exts {
            if written >= limit {
                break;
            }
            let phys = entry["phys_offset"].as_u64().unwrap_or(0);
            let disk_len = entry["disk_len"].as_u64().unwrap_or(0);
            let comp = entry["compression"].as_u64().unwrap_or(0) as u8;
            let ram_bytes = entry["ram_bytes"].as_u64().unwrap_or(disk_len) as usize;
            let data_off = entry["data_offset"].as_u64().unwrap_or(0) as usize;
            let num_bytes = entry["num_bytes"].as_u64().unwrap_or(0) as usize;
            if disk_len == 0 || num_bytes == 0 || disk_len > 64 * 1024 * 1024 {
                continue;
            }
            let raw = src.read_vec_at(phys, disk_len as usize)?;
            let dec = btrfs_decompress::decompress_btrfs_extent(comp, &raw, sectorsize, ram_bytes)?;
            let start = data_off.min(dec.len());
            let end = start.saturating_add(num_bytes).min(dec.len());
            let take = (end - start).min((limit - written) as usize);
            let slice = &dec[start..start + take];
            wf.write_all(slice).map_err(|e| e.to_string())?;
            hasher.update(slice);
            written += slice.len() as u64;
        }
        wf.sync_all().map_err(|e| e.to_string())?;
        return Ok(written);
    }
    if extents.is_empty() {
        return Err("No readable data extents found for this file record.".into());
    }
    let mut src = open_partition_source(&target, part_off, part_len, false)?;
    let limit = if size_bytes > 0 {
        size_bytes.min(MAX_FS_RESTORE_BYTES)
    } else {
        MAX_FS_RESTORE_BYTES
    };
    let mut written = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for (off, len) in extents {
        if written >= limit {
            break;
        }
        let mut ext_pos = 0u64;
        while ext_pos < len && written < limit {
            let want = (len - ext_pos).min(limit - written).min(buf.len() as u64) as usize;
            let got = src.read_at(off.saturating_add(ext_pos), &mut buf[..want])?;
            if got == 0 {
                break;
            }
            wf.write_all(&buf[..got]).map_err(|e| e.to_string())?;
            hasher.update(&buf[..got]);
            ext_pos += got as u64;
            written += got as u64;
        }
    }
    wf.sync_all().map_err(|e| e.to_string())?;
    Ok(written)
}
