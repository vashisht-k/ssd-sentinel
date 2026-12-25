//! Clean-room read-only FAT32 and exFAT recovery engines.
//!
//! Supports Long File Names (LFN), FAT chain traversal with cycle protection, and deleted
//! directory entry recovery (`0xE5` in FAT32; `0x05`/`0x40`/`0x41` in exFAT).

use super::{make_fs_item, BlockSource, FsScanOutput, FsSourceMeta};
use chrono::{TimeZone, Utc};
use std::{
    collections::{HashSet, VecDeque},
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_DIRS: usize = 16_384;
const MAX_CHAIN: usize = 131_072;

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

fn dos_datetime_to_rfc3339(date: u16, time: u16) -> Option<String> {
    if date == 0 {
        return None;
    }
    let year = 1980 + i32::from((date >> 9) & 0x7F);
    let month = u32::from((date >> 5) & 0x0F);
    let day = u32::from(date & 0x1F);
    let hour = u32::from((time >> 11) & 0x1F);
    let min = u32::from((time >> 5) & 0x3F);
    let sec = u32::from((time & 0x1F) * 2);
    Utc.with_ymd_and_hms(year, month, day, hour, min, sec)
        .single()
        .map(|dt| dt.to_rfc3339())
}

// ============================================================================================
// FAT32
// ============================================================================================

#[derive(Clone, Debug)]
pub struct Fat32Info {
    pub bytes_per_sector: u64,
    pub sectors_per_cluster: u64,
    pub cluster_bytes: u64,
    pub reserved_sectors: u64,
    pub num_fats: u64,
    pub fat_size_sectors: u64,
    pub root_cluster: u32,
    pub data_start_byte: u64,
    pub fat_start_byte: u64,
    pub total_clusters: u32,
    pub label: String,
}

pub fn probe_fat32(src: &mut dyn BlockSource) -> Option<Fat32Info> {
    if src.len() < 512 {
        return None;
    }
    let sec = src.read_vec_at(0, 512).ok()?;
    if sec.len() < 512 || sec[510] != 0x55 || sec[511] != 0xAA {
        return None;
    }
    let bps = u64::from(le_u16(&sec, 11));
    let spc = u64::from(sec[13]);
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let reserved = u64::from(le_u16(&sec, 14));
    let num_fats = u64::from(sec[16]);
    let fat_size_16 = le_u16(&sec, 22);
    let fat_size_32 = u64::from(le_u32(&sec, 36));
    let root_cluster = le_u32(&sec, 44);
    let total_sectors_32 = u64::from(le_u32(&sec, 32));
    let is_fat32_sig = &sec[82..90] == b"FAT32   ";
    if reserved == 0 || num_fats == 0 || fat_size_16 != 0 || fat_size_32 == 0 || root_cluster < 2 {
        return None;
    }
    if !is_fat32_sig && total_sectors_32 == 0 {
        return None;
    }
    let fat_start_byte = reserved.checked_mul(bps)?;
    let data_start_sector = reserved.checked_add(num_fats.checked_mul(fat_size_32)?)?;
    let data_start_byte = data_start_sector.checked_mul(bps)?;
    let data_sectors = total_sectors_32.saturating_sub(data_start_sector);
    let total_clusters = (data_sectors / spc).min(u32::MAX as u64) as u32;
    let label = String::from_utf8_lossy(&sec[71..82])
        .trim()
        .trim_end_matches('\0')
        .to_owned();
    let label = if label.eq_ignore_ascii_case("NO NAME") {
        String::new()
    } else {
        label
    };
    Some(Fat32Info {
        bytes_per_sector: bps,
        sectors_per_cluster: spc,
        cluster_bytes: bps * spc,
        reserved_sectors: reserved,
        num_fats,
        fat_size_sectors: fat_size_32,
        root_cluster,
        data_start_byte,
        fat_start_byte,
        total_clusters,
        label,
    })
}

fn fat32_cluster_offset(info: &Fat32Info, cluster: u32) -> Option<u64> {
    if cluster < 2 {
        return None;
    }
    info.data_start_byte
        .checked_add(u64::from(cluster - 2).checked_mul(info.cluster_bytes)?)
}

fn fat32_next_cluster(src: &mut dyn BlockSource, info: &Fat32Info, cluster: u32) -> Option<u32> {
    let off = info.fat_start_byte.checked_add(u64::from(cluster) * 4)?;
    let raw = src.read_vec_at(off, 4).ok()?;
    if raw.len() < 4 {
        return None;
    }
    let val = le_u32(&raw, 0) & 0x0FFF_FFFF;
    if !(2..0x0FFF_FFF8).contains(&val) {
        None
    } else {
        Some(val)
    }
}

fn fat32_chain(
    src: &mut dyn BlockSource,
    info: &Fat32Info,
    start: u32,
    size: u64,
    deleted: bool,
) -> Vec<(u64, u64)> {
    if start < 2 || size == 0 {
        return Vec::new();
    }
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut remaining = size;
    let mut visited = HashSet::new();
    let mut cur = start;
    while remaining > 0 && visited.len() < MAX_CHAIN {
        if !visited.insert(cur) {
            break;
        }
        let Some(off) = fat32_cluster_offset(info, cur) else {
            break;
        };
        if off >= src.len() {
            break;
        }
        let take = info.cluster_bytes.min(remaining).min(src.len() - off);
        if let Some(last) = extents.last_mut() {
            if last.0 + last.1 == off {
                last.1 += take;
            } else {
                extents.push((off, take));
            }
        } else {
            extents.push((off, take));
        }
        remaining -= take;
        if remaining == 0 {
            break;
        }
        match fat32_next_cluster(src, info, cur) {
            Some(next) => cur = next,
            None if deleted => {
                // Deleted FAT32 entries normally have FAT=0; assume contiguous clusters.
                cur = cur.saturating_add(1);
            }
            None => break,
        }
    }
    extents
}

fn decode_lfn_fragment(entry: &[u8]) -> Vec<u16> {
    let mut words = Vec::with_capacity(13);
    for &(start, count) in &[(1usize, 5usize), (14, 6), (28, 2)] {
        for i in 0..count {
            let w = le_u16(entry, start + i * 2);
            if w == 0 || w == 0xFFFF {
                return words;
            }
            words.push(w);
        }
    }
    words
}

fn short_name_83(entry: &[u8], deleted: bool) -> String {
    let mut base = entry[0..8].to_vec();
    if deleted {
        base[0] = b'_';
    }
    let stem = String::from_utf8_lossy(&base).trim_end().to_owned();
    let ext = String::from_utf8_lossy(&entry[8..11]).trim_end().to_owned();
    if ext.is_empty() {
        stem
    } else {
        format!("{stem}.{ext}")
    }
}

pub fn scan_fat32(
    src: &mut dyn BlockSource,
    meta: &FsSourceMeta,
    include_active: bool,
    include_deleted: bool,
    max_items: usize,
    cancel: &AtomicBool,
) -> Result<FsScanOutput, String> {
    let info = probe_fat32(src).ok_or("No valid FAT32 boot sector found.")?;
    let mut items = Vec::new();
    let mut visited_dirs = HashSet::new();
    let mut queue = VecDeque::new();
    let mut active_count = 0usize;
    let mut deleted_count = 0usize;
    let mut seq = 0u64;

    visited_dirs.insert(info.root_cluster);
    queue.push_back((info.root_cluster, "/".to_owned()));

    while let Some((dir_cluster, dir_path)) = queue.pop_front() {
        if cancel.load(Ordering::SeqCst) {
            return Err(crate::process::CANCELLED.into());
        }
        if items.len() >= max_items {
            break;
        }
        let dir_extents = fat32_chain(src, &info, dir_cluster, 4 * 1024 * 1024, false);
        let mut dir_bytes = Vec::new();
        for (off, len) in dir_extents {
            if let Ok(mut chunk) = src.read_vec_at(off, len as usize) {
                dir_bytes.append(&mut chunk);
            }
        }
        let mut lfn_parts: Vec<(u8, Vec<u16>)> = Vec::new();
        let mut lfn_deleted = false;
        for chunk in dir_bytes.as_chunks::<32>().0 {
            if items.len() >= max_items {
                break;
            }
            let first = chunk[0];
            if first == 0x00 {
                break;
            }
            let attr = chunk[11];
            if attr == 0x0F {
                let is_del = first == 0xE5;
                let seq_num = if is_del { 0 } else { first & 0x3F };
                if !is_del && first & 0x40 != 0 {
                    lfn_parts.clear();
                    lfn_deleted = false;
                } else if is_del && !lfn_deleted {
                    lfn_parts.clear();
                    lfn_deleted = true;
                }
                lfn_parts.push((seq_num, decode_lfn_fragment(chunk)));
                continue;
            }
            let is_deleted = first == 0xE5;
            if attr & 0x08 != 0 {
                lfn_parts.clear();
                continue; // volume label
            }
            let name = if !lfn_parts.is_empty() && lfn_deleted == is_deleted {
                if !is_deleted {
                    lfn_parts.sort_by_key(|p| p.0);
                } else {
                    lfn_parts.reverse();
                }
                let mut utf16 = Vec::new();
                for (_, frag) in lfn_parts.drain(..) {
                    utf16.extend_from_slice(&frag);
                }
                let s = String::from_utf16_lossy(&utf16).trim().to_owned();
                if s.is_empty() {
                    short_name_83(chunk, is_deleted)
                } else {
                    s
                }
            } else {
                lfn_parts.clear();
                short_name_83(chunk, is_deleted)
            };
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            let start_cluster = (u32::from(le_u16(chunk, 20)) << 16) | u32::from(le_u16(chunk, 26));
            let file_size = u64::from(le_u32(chunk, 28));
            let wrt_time = le_u16(chunk, 22);
            let wrt_date = le_u16(chunk, 24);
            let ts = dos_datetime_to_rfc3339(wrt_date, wrt_time);
            let full_path = if dir_path == "/" {
                format!("/{name}")
            } else {
                format!("{dir_path}/{name}")
            };
            let is_dir = attr & 0x10 != 0;
            if is_dir && !is_deleted && start_cluster >= 2 && visited_dirs.len() < MAX_DIRS {
                if visited_dirs.insert(start_cluster) {
                    queue.push_back((start_cluster, full_path));
                }
                continue;
            }
            if is_dir || file_size == 0 || start_cluster < 2 {
                continue;
            }
            if (is_deleted && !include_deleted) || (!is_deleted && !include_active) {
                continue;
            }
            let extents = fat32_chain(src, &info, start_cluster, file_size, is_deleted);
            if extents.is_empty() {
                continue;
            }
            let sample = src
                .read_vec_at(extents[0].0, (extents[0].1 as usize).min(4096))
                .unwrap_or_default();
            seq += 1;
            items.push(make_fs_item(
                meta,
                "fat32",
                &format!("fat32-{}-{seq}", if is_deleted { "d" } else { "a" }),
                &name,
                &full_path,
                file_size,
                ts,
                is_deleted,
                if is_deleted { 78 } else { 95 },
                &extents,
                None,
                &sample,
                true,
                None,
            ));
            if is_deleted {
                deleted_count += 1;
            } else {
                active_count += 1;
            }
        }
    }

    Ok(FsScanOutput {
        filesystem: "fat32".into(),
        label: (!info.label.is_empty()).then_some(info.label),
        active_count,
        deleted_count,
        notes: Vec::new(),
        items,
    })
}

// ============================================================================================
// exFAT
// ============================================================================================

#[derive(Clone, Debug)]
pub struct ExFatInfo {
    pub bytes_per_sector: u64,
    pub cluster_bytes: u64,
    pub fat_start_byte: u64,
    pub heap_start_byte: u64,
    pub cluster_count: u32,
    pub root_cluster: u32,
}

pub fn probe_exfat(src: &mut dyn BlockSource) -> Option<ExFatInfo> {
    if src.len() < 512 {
        return None;
    }
    let sec = src.read_vec_at(0, 512).ok()?;
    if sec.len() < 512 || &sec[3..11] != b"EXFAT   " || sec[510] != 0x55 || sec[511] != 0xAA {
        return None;
    }
    let bps_shift = sec[108];
    let spc_shift = sec[109];
    if !(9..=12).contains(&bps_shift) || spc_shift > 25 - bps_shift {
        return None;
    }
    let bps = 1u64 << bps_shift;
    let cluster_bytes = bps << spc_shift;
    let fat_offset = u64::from(le_u32(&sec, 80));
    let heap_offset = u64::from(le_u32(&sec, 88));
    let cluster_count = le_u32(&sec, 92);
    let root_cluster = le_u32(&sec, 96);
    if cluster_count == 0 || root_cluster < 2 {
        return None;
    }
    Some(ExFatInfo {
        bytes_per_sector: bps,
        cluster_bytes,
        fat_start_byte: fat_offset.checked_mul(bps)?,
        heap_start_byte: heap_offset.checked_mul(bps)?,
        cluster_count,
        root_cluster,
    })
}

fn exfat_cluster_offset(info: &ExFatInfo, cluster: u32) -> Option<u64> {
    if cluster < 2 || cluster > info.cluster_count.saturating_add(1) {
        return None;
    }
    info.heap_start_byte
        .checked_add(u64::from(cluster - 2).checked_mul(info.cluster_bytes)?)
}

fn exfat_chain(
    src: &mut dyn BlockSource,
    info: &ExFatInfo,
    start: u32,
    size: u64,
    no_fat_chain: bool,
    deleted: bool,
) -> Vec<(u64, u64)> {
    if start < 2 || size == 0 {
        return Vec::new();
    }
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut remaining = size;
    let mut visited = HashSet::new();
    let mut cur = start;
    while remaining > 0 && visited.len() < MAX_CHAIN {
        if !visited.insert(cur) {
            break;
        }
        let Some(off) = exfat_cluster_offset(info, cur) else {
            break;
        };
        if off >= src.len() {
            break;
        }
        let take = info.cluster_bytes.min(remaining).min(src.len() - off);
        if let Some(last) = extents.last_mut() {
            if last.0 + last.1 == off {
                last.1 += take;
            } else {
                extents.push((off, take));
            }
        } else {
            extents.push((off, take));
        }
        remaining -= take;
        if remaining == 0 {
            break;
        }
        if no_fat_chain {
            cur = cur.saturating_add(1);
            continue;
        }
        let fat_off = info.fat_start_byte + u64::from(cur) * 4;
        let next = src
            .read_vec_at(fat_off, 4)
            .ok()
            .filter(|b| b.len() == 4)
            .map(|b| le_u32(&b, 0));
        match next {
            Some(n) if (2..0xFFFF_FFF7).contains(&n) => cur = n,
            _ if deleted => cur = cur.saturating_add(1),
            _ => break,
        }
    }
    extents
}

pub fn scan_exfat(
    src: &mut dyn BlockSource,
    meta: &FsSourceMeta,
    include_active: bool,
    include_deleted: bool,
    max_items: usize,
    cancel: &AtomicBool,
) -> Result<FsScanOutput, String> {
    let info = probe_exfat(src).ok_or("No valid exFAT boot sector found.")?;
    let mut items = Vec::new();
    let mut visited_dirs = HashSet::new();
    let mut queue = VecDeque::new();
    let mut active_count = 0usize;
    let mut deleted_count = 0usize;
    let mut label = None;
    let mut seq = 0u64;

    visited_dirs.insert(info.root_cluster);
    queue.push_back((info.root_cluster, false, "/".to_owned()));

    while let Some((dir_cluster, no_fat_chain, dir_path)) = queue.pop_front() {
        if cancel.load(Ordering::SeqCst) {
            return Err(crate::process::CANCELLED.into());
        }
        if items.len() >= max_items {
            break;
        }
        let dir_extents = exfat_chain(
            src,
            &info,
            dir_cluster,
            4 * 1024 * 1024,
            no_fat_chain,
            false,
        );
        let mut dir_bytes = Vec::new();
        for (off, len) in dir_extents {
            if let Ok(mut chunk) = src.read_vec_at(off, len as usize) {
                dir_bytes.append(&mut chunk);
            }
        }
        let n_entries = dir_bytes.len() / 32;
        let mut idx = 0usize;
        while idx < n_entries && items.len() < max_items {
            let e = &dir_bytes[idx * 32..(idx + 1) * 32];
            let etype = e[0];
            if etype == 0x00 {
                break;
            }
            // Volume label entry
            if etype == 0x83 && label.is_none() {
                let chars = usize::from(e[1]).min(11);
                let words: Vec<u16> = (0..chars).map(|i| le_u16(e, 2 + i * 2)).collect();
                let s = String::from_utf16_lossy(&words).trim().to_owned();
                if !s.is_empty() {
                    label = Some(s);
                }
                idx += 1;
                continue;
            }
            let is_file_entry = etype == 0x85 || etype == 0x05;
            if !is_file_entry {
                idx += 1;
                continue;
            }
            let is_deleted = etype == 0x05;
            let sec_count = usize::from(e[1]);
            let file_attr = le_u16(e, 4);
            let mod_ts = le_u32(e, 12);
            let ts = dos_datetime_to_rfc3339((mod_ts >> 16) as u16, (mod_ts & 0xFFFF) as u16);
            if sec_count < 2 || idx + sec_count >= n_entries {
                idx += 1;
                continue;
            }
            let stream = &dir_bytes[(idx + 1) * 32..(idx + 2) * 32];
            let expected_stream = if is_deleted { 0x40 } else { 0xC0 };
            if stream[0] != expected_stream {
                idx += 1;
                continue;
            }
            let flags = stream[1];
            let no_chain = flags & 0x02 != 0;
            let name_len = usize::from(stream[3]);
            let first_cluster = le_u32(stream, 20);
            let data_len = le_u64(stream, 24);
            let expected_name = if is_deleted { 0x41 } else { 0xC1 };
            let mut name_words = Vec::new();
            for s in 2..=sec_count {
                let ne = &dir_bytes[(idx + s) * 32..(idx + s + 1) * 32];
                if ne[0] != expected_name {
                    break;
                }
                for w in 0..15 {
                    name_words.push(le_u16(ne, 2 + w * 2));
                }
            }
            name_words.truncate(name_len);
            let name = String::from_utf16_lossy(&name_words);
            idx += sec_count + 1;
            if name.is_empty() || first_cluster < 2 {
                continue;
            }
            let full_path = if dir_path == "/" {
                format!("/{name}")
            } else {
                format!("{dir_path}/{name}")
            };
            let is_dir = file_attr & 0x10 != 0;
            if is_dir && !is_deleted && visited_dirs.len() < MAX_DIRS {
                if visited_dirs.insert(first_cluster) {
                    queue.push_back((first_cluster, no_chain, full_path));
                }
                continue;
            }
            if is_dir || data_len == 0 {
                continue;
            }
            if (is_deleted && !include_deleted) || (!is_deleted && !include_active) {
                continue;
            }
            let extents = exfat_chain(src, &info, first_cluster, data_len, no_chain, is_deleted);
            if extents.is_empty() {
                continue;
            }
            let sample = src
                .read_vec_at(extents[0].0, (extents[0].1 as usize).min(4096))
                .unwrap_or_default();
            seq += 1;
            items.push(make_fs_item(
                meta,
                "exfat",
                &format!("exfat-{}-{seq}", if is_deleted { "d" } else { "a" }),
                &name,
                &full_path,
                data_len,
                ts,
                is_deleted,
                if is_deleted { 78 } else { 95 },
                &extents,
                None,
                &sample,
                true,
                None,
            ));
            if is_deleted {
                deleted_count += 1;
            } else {
                active_count += 1;
            }
        }
    }

    Ok(FsScanOutput {
        filesystem: "exfat".into(),
        label,
        active_count,
        deleted_count,
        notes: Vec::new(),
        items,
    })
}
