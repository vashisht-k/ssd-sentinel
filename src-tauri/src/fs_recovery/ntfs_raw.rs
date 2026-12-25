//! Clean-room read-only raw NTFS parser over any [`BlockSource`] (unmounted RAW partitions,
//! damaged volumes, or `.img`/`.dd` disk images). Recovers both active and deleted MFT records.

use super::{make_fs_item, BlockSource, FsScanOutput, FsSourceMeta};
use crate::recovery::{
    decode_ntfs_data_runs, filetime_to_rfc3339, parse_mft_entry, reconstruct_mft_path, MftEntry,
};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_RECORDS: u64 = 250_000;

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

#[derive(Clone, Debug)]
pub struct NtfsInfo {
    pub bytes_per_sector: u64,
    pub sectors_per_cluster: u64,
    pub cluster_bytes: u64,
    pub total_sectors: u64,
    pub mft_lcn: u64,
}

pub fn probe_ntfs(src: &mut dyn BlockSource) -> Option<NtfsInfo> {
    if src.len() < 512 {
        return None;
    }
    let bpb = src.read_vec_at(0, 512).ok()?;
    if bpb.len() < 512 || &bpb[3..11] != b"NTFS    " || bpb[510] != 0x55 || bpb[511] != 0xAA {
        return None;
    }
    let bps = u64::from(le_u16(&bpb, 11));
    let spc = u64::from(bpb[13]);
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let cluster_bytes = bps.checked_mul(spc)?;
    let total_sectors = le_u64(&bpb, 40);
    let mft_lcn = le_u64(&bpb, 48);
    if total_sectors == 0 || mft_lcn == 0 {
        return None;
    }
    Some(NtfsInfo {
        bytes_per_sector: bps,
        sectors_per_cluster: spc,
        cluster_bytes,
        total_sectors,
        mft_lcn,
    })
}

fn apply_usa_fixup(record: &mut [u8]) -> bool {
    if record.len() < 1024 || &record[0..4] != b"FILE" {
        return false;
    }
    let usa_off = usize::from(le_u16(record, 4));
    let usa_cnt = usize::from(le_u16(record, 6));
    if usa_off < 42 || usa_cnt < 2 || usa_off + usa_cnt * 2 > record.len() {
        return true;
    }
    let usn = [record[usa_off], record[usa_off + 1]];
    for i in 1..usa_cnt {
        let sector_end = i * 512;
        if sector_end > record.len() {
            break;
        }
        if record[sector_end - 2..sector_end] != usn {
            return true;
        }
        record[sector_end - 2] = record[usa_off + i * 2];
        record[sector_end - 1] = record[usa_off + i * 2 + 1];
    }
    true
}

fn extract_mft_data_runs(record: &[u8]) -> Option<Vec<(i64, u64)>> {
    if record.len() < 1024 || &record[0..4] != b"FILE" {
        return None;
    }
    let mut off = usize::from(le_u16(record, 20));
    while off + 16 <= record.len() {
        let attr_type = le_u32(record, off);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = le_u32(record, off + 4) as usize;
        if attr_len < 16 || off + attr_len > record.len() {
            break;
        }
        let non_resident = record[off + 8];
        let name_len = record[off + 9];
        if attr_type == 0x80 && name_len == 0 && non_resident == 1 && attr_len >= 64 {
            let run_off = usize::from(le_u16(record, off + 32));
            if run_off < attr_len {
                let runs = decode_ntfs_data_runs(&record[off + run_off..off + attr_len]);
                if !runs.is_empty() {
                    return Some(runs);
                }
            }
        }
        off += attr_len;
    }
    None
}

struct ActiveNtfsFile {
    record_index: u64,
    parent_record: u64,
    name: String,
    size: u64,
    modified_at: Option<String>,
    resident: Option<Vec<u8>>,
    runs: Vec<(i64, u64)>,
}

fn parse_active_file_record(record: &[u8], record_index: u64) -> Option<ActiveNtfsFile> {
    if record.len() < 1024 || &record[0..4] != b"FILE" {
        return None;
    }
    let flags = le_u16(record, 22);
    // In use (0x01) and NOT a directory (0x02)
    if flags & 0x01 == 0 || flags & 0x02 != 0 {
        return None;
    }
    let mut off = usize::from(le_u16(record, 20));
    let mut best_name: Option<(u8, u64, String)> = None;
    let mut modified_at = None;
    let mut real_size = 0u64;
    let mut resident = None;
    let mut runs = Vec::new();
    let mut saw_data = false;

    while off + 16 <= record.len() {
        let attr_type = le_u32(record, off);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = le_u32(record, off + 4) as usize;
        if attr_len < 16 || off + attr_len > record.len() {
            break;
        }
        let non_resident = record[off + 8];
        let name_len = record[off + 9];
        if attr_type == 0x10 && non_resident == 0 && attr_len >= 48 {
            let val_off = usize::from(le_u16(record, off + 20));
            let val_len = le_u32(record, off + 16) as usize;
            if val_off + val_len <= attr_len && val_len >= 16 {
                let ft = i64::from_le_bytes(
                    record[off + val_off + 8..off + val_off + 16]
                        .try_into()
                        .ok()?,
                );
                modified_at = filetime_to_rfc3339(ft);
            }
        } else if attr_type == 0x30 && non_resident == 0 && attr_len >= 88 {
            let val_off = usize::from(le_u16(record, off + 20));
            let val_len = le_u32(record, off + 16) as usize;
            let body = off + val_off;
            if body + val_len <= off + attr_len && val_len >= 66 {
                let parent_ref = le_u64(record, body) & 0x0000_FFFF_FFFF_FFFF;
                let fname_len = usize::from(record[body + 64]);
                let ns = record[body + 65];
                let name_start = body + 66;
                if name_start + fname_len * 2 <= body + val_len {
                    let words: Vec<u16> = (0..fname_len)
                        .map(|i| le_u16(record, name_start + i * 2))
                        .collect();
                    let name = String::from_utf16_lossy(&words);
                    let rank = match ns {
                        1 => 3,
                        3 => 2,
                        0 => 1,
                        _ => 0,
                    };
                    if best_name.as_ref().is_none_or(|b| rank > b.0) {
                        best_name = Some((rank, parent_ref, name));
                    }
                }
            }
        } else if attr_type == 0x80 && name_len == 0 {
            saw_data = true;
            if non_resident == 0 && attr_len >= 24 {
                let val_off = usize::from(le_u16(record, off + 20));
                let val_len = le_u32(record, off + 16) as usize;
                if off + val_off + val_len <= off + attr_len {
                    let bytes = record[off + val_off..off + val_off + val_len].to_vec();
                    real_size = bytes.len() as u64;
                    resident = Some(bytes);
                }
            } else if non_resident == 1 && attr_len >= 64 {
                real_size = le_u64(record, off + 48);
                let run_off = usize::from(le_u16(record, off + 32));
                if run_off < attr_len {
                    runs = decode_ntfs_data_runs(&record[off + run_off..off + attr_len]);
                }
            }
        }
        off += attr_len;
    }

    let (_, parent_record, name) = best_name?;
    if !saw_data || name.starts_with('$') || name.is_empty() {
        return None;
    }
    Some(ActiveNtfsFile {
        record_index,
        parent_record,
        name,
        size: real_size,
        modified_at,
        resident,
        runs,
    })
}

fn runs_to_extents(
    runs: &[(i64, u64)],
    cluster_bytes: u64,
    size: u64,
    src_len: u64,
) -> Vec<(u64, u64)> {
    let mut extents = Vec::new();
    let mut remaining = size;
    for &(lcn, count) in runs {
        if remaining == 0 {
            break;
        }
        if lcn < 0 || count == 0 {
            continue;
        }
        let off = (lcn as u64).saturating_mul(cluster_bytes);
        let len = count.saturating_mul(cluster_bytes);
        if off >= src_len {
            continue;
        }
        let usable = len.min(remaining).min(src_len - off);
        if usable > 0 {
            extents.push((off, usable));
            remaining -= usable;
        }
    }
    extents
}

pub fn scan(
    src: &mut dyn BlockSource,
    meta: &FsSourceMeta,
    include_active: bool,
    include_deleted: bool,
    max_items: usize,
    cancel: &AtomicBool,
) -> Result<FsScanOutput, String> {
    let info = probe_ntfs(src).ok_or("No valid NTFS boot sector found.")?;
    let mft_start = info.mft_lcn.saturating_mul(info.cluster_bytes);
    let mut rec0 = src.read_vec_at(mft_start, 1024)?;
    if rec0.len() < 1024 {
        return Err("Unable to read NTFS $MFT record 0.".into());
    }
    apply_usa_fixup(&mut rec0);
    let mft_runs = extract_mft_data_runs(&rec0).unwrap_or_else(|| {
        let fallback_bytes = src.len().saturating_sub(mft_start).min(MAX_RECORDS * 1024);
        vec![(
            info.mft_lcn as i64,
            fallback_bytes.div_ceil(info.cluster_bytes).max(1),
        )]
    });

    let mut dirs: HashMap<u64, (u64, String)> = HashMap::new();
    let mut pending_active: Vec<ActiveNtfsFile> = Vec::new();
    let mut pending_deleted = Vec::new();
    let mut scanned = 0u64;

    'extents: for (lcn, cluster_cnt) in mft_runs {
        if lcn < 0 || cluster_cnt == 0 {
            continue;
        }
        let run_bytes = cluster_cnt.saturating_mul(info.cluster_bytes);
        let mut off_in_run = 0u64;
        while off_in_run < run_bytes && scanned < MAX_RECORDS {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::process::CANCELLED.into());
            }
            let take = (run_bytes - off_in_run).min(1024 * 1024) as usize;
            let Ok(mut chunk) = src.read_vec_at(
                (lcn as u64).saturating_mul(info.cluster_bytes) + off_in_run,
                take,
            ) else {
                break;
            };
            if chunk.len() < 1024 {
                break;
            }
            for r in 0..(chunk.len() / 1024) {
                let rec_idx = scanned + r as u64;
                let rec = &mut chunk[r * 1024..(r + 1) * 1024];
                if &rec[0..4] != b"FILE" {
                    continue;
                }
                apply_usa_fixup(rec);
                if let Some(entry) = parse_mft_entry(rec, rec_idx, info.cluster_bytes) {
                    match entry {
                        MftEntry::Directory {
                            record_index,
                            parent_record,
                            name,
                        } => {
                            dirs.insert(record_index, (parent_record, name));
                        }
                        MftEntry::DeletedFile(f) => {
                            if include_deleted && rec_idx >= 16 && !f.name.starts_with('$') {
                                pending_deleted.push(f);
                            }
                        }
                    }
                } else if include_active && rec_idx >= 16 {
                    if let Some(af) = parse_active_file_record(rec, rec_idx) {
                        pending_active.push(af);
                    }
                }
            }
            scanned += (chunk.len() / 1024) as u64;
            off_in_run += chunk.len() as u64;
            if pending_active.len() + pending_deleted.len() >= max_items * 4 {
                break 'extents;
            }
        }
    }

    let mut items = Vec::new();
    let mut active_count = 0usize;
    let mut deleted_count = 0usize;

    for f in pending_active {
        if items.len() >= max_items {
            break;
        }
        let full_path = reconstruct_mft_path("X", f.parent_record, &f.name, &dirs)
            .replacen("X:\\", "/", 1)
            .replace('\\', "/");
        let extents = runs_to_extents(&f.runs, info.cluster_bytes, f.size, src.len());
        if f.resident.is_none() && extents.is_empty() && f.size > 0 {
            continue;
        }
        let sample = if let Some(ref res) = f.resident {
            res[..res.len().min(4096)].to_vec()
        } else if let Some(&(off, len)) = extents.first() {
            src.read_vec_at(off, (len as usize).min(4096))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        items.push(make_fs_item(
            meta,
            "ntfs",
            &format!("ntfsraw-a-{}", f.record_index),
            &f.name,
            &full_path,
            f.size,
            f.modified_at,
            false,
            95,
            &extents,
            f.resident.as_deref(),
            &sample,
            true,
            None,
        ));
        active_count += 1;
    }

    for f in pending_deleted {
        if items.len() >= max_items {
            break;
        }
        let full_path = reconstruct_mft_path("X", f.parent_record, &f.name, &dirs)
            .replacen("X:\\", "/", 1)
            .replace('\\', "/");
        let extents = runs_to_extents(&f.runs, info.cluster_bytes, f.real_size, src.len());
        if f.resident_bytes.is_none() && extents.is_empty() && f.real_size > 0 {
            continue;
        }
        let sample = if let Some(ref res) = f.resident_bytes {
            res[..res.len().min(4096)].to_vec()
        } else if let Some(&(off, len)) = extents.first() {
            src.read_vec_at(off, (len as usize).min(4096))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        items.push(make_fs_item(
            meta,
            "ntfs",
            &format!("ntfsraw-d-{}", f.record_index),
            &f.name,
            &full_path,
            f.real_size,
            f.deleted_at,
            true,
            80,
            &extents,
            f.resident_bytes.as_deref(),
            &sample,
            true,
            None,
        ));
        deleted_count += 1;
    }

    Ok(FsScanOutput {
        filesystem: "ntfs".into(),
        label: None,
        active_count,
        deleted_count,
        notes: Vec::new(),
        items,
    })
}
