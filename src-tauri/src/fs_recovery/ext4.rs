//! Clean-room read-only ext2/ext3/ext4 parser and deleted-file recovery engine.
//!
//! Supports extent-based files (`EXT4_EXTENTS_FL`), direct/indirect/double-indirect block
//! pointers, active directory tree traversal, deleted directory entry slack scanning, and
//! orphaned deleted inode recovery with file-signature sniffing.

use super::{make_fs_item, unix_to_rfc3339, BlockSource, FsScanOutput, FsSourceMeta};
use crate::recovery::RecoveredItem;
use std::{
    collections::{HashSet, VecDeque},
    sync::atomic::{AtomicBool, Ordering},
};

const EXT4_SUPER_OFFSET: u64 = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const S_IFMT: u16 = 0xF000;
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;
const ROOT_INODE: u64 = 2;
const MAX_DIRS: usize = 16_384;
const MAX_INODE_SCAN: u64 = 65_536;
const MAX_EXTENTS_PER_FILE: usize = 4_096;

#[derive(Clone, Debug)]
pub struct Ext4Superblock {
    pub inodes_count: u64,
    pub blocks_count: u64,
    pub first_data_block: u64,
    pub block_size: u64,
    pub blocks_per_group: u64,
    pub inodes_per_group: u64,
    pub rev_level: u32,
    pub inode_size: u64,
    pub feature_incompat: u32,
    pub desc_size: u64,
    pub volume_name: String,
    pub groups_count: u64,
}

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Probes `src` at byte offset 1024 for a valid ext2/ext3/ext4 superblock.
pub fn probe(src: &mut dyn BlockSource) -> Option<Ext4Superblock> {
    if src.len() < EXT4_SUPER_OFFSET + 1024 {
        return None;
    }
    let sb = src.read_vec_at(EXT4_SUPER_OFFSET, 1024).ok()?;
    if sb.len() < 264 {
        return None;
    }
    let magic = le_u16(&sb, 0x38);
    if magic != EXT4_SUPER_MAGIC {
        return None;
    }
    let log_block_size = le_u32(&sb, 0x18);
    if log_block_size > 6 {
        return None;
    }
    let block_size = 1024u64 << log_block_size;
    if !(1024..=65536).contains(&block_size) {
        return None;
    }
    let inodes_count = u64::from(le_u32(&sb, 0x00));
    let blocks_lo = u64::from(le_u32(&sb, 0x04));
    let first_data_block = u64::from(le_u32(&sb, 0x14));
    let blocks_per_group = u64::from(le_u32(&sb, 0x20));
    let inodes_per_group = u64::from(le_u32(&sb, 0x28));
    if inodes_count == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
        return None;
    }
    let rev_level = le_u32(&sb, 0x4C);
    let inode_size = if rev_level >= 1 {
        let s = u64::from(le_u16(&sb, 0x58));
        if s < 128 || !s.is_power_of_two() || s > block_size {
            return None;
        }
        s
    } else {
        128
    };
    let feature_incompat = le_u32(&sb, 0x60);
    let blocks_hi = if feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT != 0 {
        u64::from(le_u32(&sb, 0x150))
    } else {
        0
    };
    let blocks_count = blocks_lo | (blocks_hi << 32);
    if blocks_count == 0 {
        return None;
    }
    let desc_size = if feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT != 0 {
        let ds = u64::from(le_u16(&sb, 0xFE));
        if ds >= 32 {
            ds
        } else {
            64
        }
    } else {
        32
    };
    let name_bytes = &sb[0x78..0x88];
    let nul = name_bytes
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(name_bytes.len());
    let volume_name = String::from_utf8_lossy(&name_bytes[..nul])
        .trim()
        .to_owned();
    let groups_count = blocks_count
        .saturating_sub(first_data_block)
        .div_ceil(blocks_per_group)
        .max(1);
    Some(Ext4Superblock {
        inodes_count,
        blocks_count,
        first_data_block,
        block_size,
        blocks_per_group,
        inodes_per_group,
        rev_level,
        inode_size,
        feature_incompat,
        desc_size,
        volume_name,
        groups_count,
    })
}

#[derive(Clone, Debug)]
struct Ext4Inode {
    mode: u16,
    size: u64,
    mtime: u32,
    dtime: u32,
    links_count: u16,
    flags: u32,
    block_data: [u8; 60],
}

fn read_inode_table_block(
    src: &mut dyn BlockSource,
    sb: &Ext4Superblock,
    group: u64,
) -> Option<u64> {
    if group >= sb.groups_count {
        return None;
    }
    let gdt_offset = if sb.block_size == 1024 {
        2048
    } else {
        sb.block_size
    };
    let off = gdt_offset.checked_add(group.checked_mul(sb.desc_size)?)?;
    let desc = src.read_vec_at(off, sb.desc_size.min(64) as usize).ok()?;
    if desc.len() < 32 {
        return None;
    }
    let lo = u64::from(le_u32(&desc, 8));
    let hi = if sb.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT != 0 && desc.len() >= 44 {
        u64::from(le_u32(&desc, 40))
    } else {
        0
    };
    let blk = lo | (hi << 32);
    (blk > 0 && blk < sb.blocks_count).then_some(blk)
}

fn read_inode(src: &mut dyn BlockSource, sb: &Ext4Superblock, inode_num: u64) -> Option<Ext4Inode> {
    if inode_num == 0 || inode_num > sb.inodes_count {
        return None;
    }
    let idx = inode_num - 1;
    let group = idx / sb.inodes_per_group;
    let local_idx = idx % sb.inodes_per_group;
    let table_blk = read_inode_table_block(src, sb, group)?;
    let off = table_blk
        .checked_mul(sb.block_size)?
        .checked_add(local_idx.checked_mul(sb.inode_size)?)?;
    let raw = src.read_vec_at(off, sb.inode_size.min(256) as usize).ok()?;
    if raw.len() < 128 {
        return None;
    }
    let mode = le_u16(&raw, 0x00);
    let size_lo = u64::from(le_u32(&raw, 0x04));
    let mtime = le_u32(&raw, 0x10);
    let dtime = le_u32(&raw, 0x14);
    let links_count = le_u16(&raw, 0x1A);
    let flags = le_u32(&raw, 0x20);
    let mut block_data = [0u8; 60];
    block_data.copy_from_slice(&raw[0x28..0x64]);
    let size_hi = if (mode & S_IFMT) == S_IFREG {
        u64::from(le_u32(&raw, 0x6C))
    } else {
        0
    };
    let size = size_lo | (size_hi << 32);
    Some(Ext4Inode {
        mode,
        size,
        mtime,
        dtime,
        links_count,
        flags,
        block_data,
    })
}

fn collect_extents_node(
    src: &mut dyn BlockSource,
    sb: &Ext4Superblock,
    node: &[u8],
    depth_guard: u8,
    out: &mut Vec<(u64, u64)>,
) {
    if depth_guard == 0 || node.len() < 12 || out.len() >= MAX_EXTENTS_PER_FILE {
        return;
    }
    let magic = le_u16(node, 0);
    if magic != EXT4_EXTENT_MAGIC {
        return;
    }
    let entries = usize::from(le_u16(node, 2));
    let depth = le_u16(node, 6);
    if entries > (node.len() - 12) / 12 {
        return;
    }
    if depth == 0 {
        for i in 0..entries {
            if out.len() >= MAX_EXTENTS_PER_FILE {
                break;
            }
            let e = &node[12 + i * 12..12 + (i + 1) * 12];
            let ee_len_raw = le_u16(e, 4);
            // Skip unwritten extents (> 32768)
            if ee_len_raw == 0 || ee_len_raw > 32768 {
                continue;
            }
            let ee_len = u64::from(ee_len_raw);
            let start_hi = u64::from(le_u16(e, 6));
            let start_lo = u64::from(le_u32(e, 8));
            let phys_block = start_lo | (start_hi << 32);
            if phys_block == 0 || phys_block >= sb.blocks_count {
                continue;
            }
            let byte_off = phys_block.saturating_mul(sb.block_size);
            let byte_len = ee_len.saturating_mul(sb.block_size);
            out.push((byte_off, byte_len));
        }
    } else {
        for i in 0..entries {
            if out.len() >= MAX_EXTENTS_PER_FILE {
                break;
            }
            let e = &node[12 + i * 12..12 + (i + 1) * 12];
            let leaf_lo = u64::from(le_u32(e, 4));
            let leaf_hi = u64::from(le_u16(e, 8));
            let child_blk = leaf_lo | (leaf_hi << 32);
            if child_blk == 0 || child_blk >= sb.blocks_count {
                continue;
            }
            if let Ok(child) = src.read_vec_at(child_blk * sb.block_size, sb.block_size as usize) {
                collect_extents_node(src, sb, &child, depth_guard - 1, out);
            }
        }
    }
}

fn push_indirect_blocks(
    src: &mut dyn BlockSource,
    sb: &Ext4Superblock,
    blk: u64,
    level: u8,
    max_blocks: u64,
    out_blocks: &mut Vec<u64>,
) {
    if blk == 0 || blk >= sb.blocks_count || out_blocks.len() as u64 >= max_blocks {
        return;
    }
    if level == 0 {
        out_blocks.push(blk);
        return;
    }
    let Ok(data) = src.read_vec_at(blk * sb.block_size, sb.block_size as usize) else {
        return;
    };
    let count = data.len() / 4;
    for i in 0..count {
        if out_blocks.len() as u64 >= max_blocks {
            break;
        }
        let ptr = u64::from(le_u32(&data, i * 4));
        if ptr != 0 {
            push_indirect_blocks(src, sb, ptr, level - 1, max_blocks, out_blocks);
        }
    }
}

fn inode_extents(
    src: &mut dyn BlockSource,
    sb: &Ext4Superblock,
    inode: &Ext4Inode,
) -> Vec<(u64, u64)> {
    let mut raw_extents = Vec::new();
    if inode.flags & EXT4_EXTENTS_FL != 0 {
        collect_extents_node(src, sb, &inode.block_data, 6, &mut raw_extents);
    } else {
        let max_blocks = inode
            .size
            .div_ceil(sb.block_size)
            .clamp(1, MAX_EXTENTS_PER_FILE as u64);
        let mut blks = Vec::new();
        for i in 0..12 {
            if blks.len() as u64 >= max_blocks {
                break;
            }
            let ptr = u64::from(le_u32(&inode.block_data, i * 4));
            if ptr != 0 {
                blks.push(ptr);
            }
        }
        let ind = u64::from(le_u32(&inode.block_data, 12 * 4));
        if ind != 0 && (blks.len() as u64) < max_blocks {
            push_indirect_blocks(src, sb, ind, 1, max_blocks, &mut blks);
        }
        let dind = u64::from(le_u32(&inode.block_data, 13 * 4));
        if dind != 0 && (blks.len() as u64) < max_blocks {
            push_indirect_blocks(src, sb, dind, 2, max_blocks, &mut blks);
        }
        for b in blks {
            let off = b.saturating_mul(sb.block_size);
            if let Some(last) = raw_extents.last_mut() {
                if last.0 + last.1 == off {
                    last.1 += sb.block_size;
                    continue;
                }
            }
            raw_extents.push((off, sb.block_size));
        }
    }
    // Trim total extent bytes to inode.size
    let mut remaining = inode.size;
    let mut trimmed = Vec::new();
    for (off, len) in raw_extents {
        if remaining == 0 {
            break;
        }
        if off >= src.len() {
            break;
        }
        let usable = len.min(remaining).min(src.len() - off);
        if usable > 0 {
            trimmed.push((off, usable));
            remaining -= usable;
        }
    }
    trimmed
}

fn read_extent_prefix(
    src: &mut dyn BlockSource,
    extents: &[(u64, u64)],
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    for &(off, len) in extents {
        if out.len() >= max_bytes {
            break;
        }
        let take = (len as usize).min(max_bytes - out.len());
        match src.read_vec_at(off, take) {
            Ok(mut chunk) => {
                if chunk.is_empty() {
                    break;
                }
                out.append(&mut chunk);
            }
            Err(_) => break,
        }
    }
    out
}

fn is_valid_entry_name(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 255
        && !bytes.contains(&0)
        && !bytes.contains(&b'/')
        && std::str::from_utf8(bytes).is_ok()
        && bytes.iter().all(|&b| b >= 0x20 && b != 0x7F)
}

fn parse_slack_deleted(sb: &Ext4Superblock, slack: &[u8], out: &mut Vec<(u64, String, u8)>) {
    let mut pos = 0usize;
    while pos + 8 < slack.len() {
        let inode = u64::from(le_u32(slack, pos));
        let rec_len = usize::from(le_u16(slack, pos + 4));
        let name_len = usize::from(slack[pos + 6]);
        let file_type = slack[pos + 7];
        let min_len = (8 + name_len + 3) & !3;
        if inode >= 2
            && inode <= sb.inodes_count
            && name_len > 0
            && name_len <= 255
            && pos + 8 + name_len <= slack.len()
            && file_type <= 7
            && rec_len >= min_len
        {
            let name_bytes = &slack[pos + 8..pos + 8 + name_len];
            if name_bytes != b"." && name_bytes != b".." && is_valid_entry_name(name_bytes) {
                let name = String::from_utf8_lossy(name_bytes).into_owned();
                out.push((inode, name, file_type));
                pos += min_len;
                continue;
            }
        }
        pos += 4;
    }
}

pub fn scan(
    src: &mut dyn BlockSource,
    meta: &FsSourceMeta,
    include_active: bool,
    include_deleted: bool,
    max_items: usize,
    cancel: &AtomicBool,
) -> Result<FsScanOutput, String> {
    let sb = probe(src).ok_or("No valid ext2/ext3/ext4 superblock found.")?;
    let mut items: Vec<RecoveredItem> = Vec::new();
    let mut seen_inodes: HashSet<u64> = HashSet::new();
    let mut visited_dirs: HashSet<u64> = HashSet::new();
    let mut queue: VecDeque<(u64, String)> = VecDeque::new();
    let mut active_count = 0usize;
    let mut deleted_count = 0usize;

    visited_dirs.insert(ROOT_INODE);
    queue.push_back((ROOT_INODE, "/".into()));

    while let Some((dir_ino, dir_path)) = queue.pop_front() {
        if cancel.load(Ordering::SeqCst) {
            return Err(crate::process::CANCELLED.into());
        }
        if items.len() >= max_items {
            break;
        }
        let Some(inode) = read_inode(src, &sb, dir_ino) else {
            continue;
        };
        if (inode.mode & S_IFMT) != S_IFDIR || inode.size == 0 {
            continue;
        }
        let extents = inode_extents(src, &sb, &inode);
        let dir_bytes = read_extent_prefix(src, &extents, inode.size.min(4 * 1024 * 1024) as usize);
        let mut blk_off = 0usize;
        while blk_off + 8 <= dir_bytes.len() && items.len() < max_items {
            let block_end = (blk_off + sb.block_size as usize).min(dir_bytes.len());
            let mut pos = blk_off;
            let mut slack_entries = Vec::new();
            while pos + 8 <= block_end {
                let child_ino = u64::from(le_u32(&dir_bytes, pos));
                let rec_len = usize::from(le_u16(&dir_bytes, pos + 4));
                let name_len = usize::from(dir_bytes[pos + 6]);
                let file_type = dir_bytes[pos + 7];
                if rec_len < 8 || pos + rec_len > block_end {
                    break;
                }
                let actual_len = (8 + name_len + 3) & !3;
                if child_ino != 0 && name_len > 0 && pos + 8 + name_len <= pos + rec_len {
                    let name_bytes = &dir_bytes[pos + 8..pos + 8 + name_len];
                    if name_bytes != b"." && name_bytes != b".." && is_valid_entry_name(name_bytes)
                    {
                        let name = String::from_utf8_lossy(name_bytes).into_owned();
                        let full_path = if dir_path == "/" {
                            format!("/{name}")
                        } else {
                            format!("{dir_path}/{name}")
                        };
                        if let Some(child) = read_inode(src, &sb, child_ino) {
                            let is_dir = (child.mode & S_IFMT) == S_IFDIR || file_type == 2;
                            let is_reg = (child.mode & S_IFMT) == S_IFREG;
                            if is_dir
                                && visited_dirs.len() < MAX_DIRS
                                && visited_dirs.insert(child_ino)
                            {
                                queue.push_back((child_ino, full_path));
                            } else if is_reg && include_active && seen_inodes.insert(child_ino) {
                                let f_extents = inode_extents(src, &sb, &child);
                                let sample = read_extent_prefix(src, &f_extents, 4096);
                                let ts = unix_to_rfc3339(i64::from(child.mtime));
                                items.push(make_fs_item(
                                    meta,
                                    "ext4",
                                    &format!("ext4-a-{child_ino}"),
                                    &name,
                                    &full_path,
                                    child.size,
                                    ts,
                                    false,
                                    95,
                                    &f_extents,
                                    None,
                                    &sample,
                                    true,
                                    None,
                                ));
                                active_count += 1;
                            }
                        }
                    }
                    // Scan slack space between actual_len and rec_len for deleted dir entries.
                    if include_deleted && rec_len >= actual_len + 12 {
                        let slack = &dir_bytes[pos + actual_len..pos + rec_len];
                        parse_slack_deleted(&sb, slack, &mut slack_entries);
                    }
                } else if include_deleted && rec_len >= 12 {
                    // Completely unlinked entry whose inode was zeroed or merged into slack.
                    let slack = &dir_bytes[pos + 8..pos + rec_len];
                    parse_slack_deleted(&sb, slack, &mut slack_entries);
                }
                pos += rec_len;
            }
            for (del_ino, del_name, _ft) in slack_entries {
                if items.len() >= max_items {
                    break;
                }
                if !seen_inodes.insert(del_ino) {
                    continue;
                }
                let Some(child) = read_inode(src, &sb, del_ino) else {
                    continue;
                };
                if (child.mode & S_IFMT) != S_IFREG || child.size == 0 {
                    continue;
                }
                let f_extents = inode_extents(src, &sb, &child);
                if f_extents.is_empty() {
                    continue;
                }
                let sample = read_extent_prefix(src, &f_extents, 4096);
                let ts = if child.dtime != 0 {
                    unix_to_rfc3339(i64::from(child.dtime))
                } else {
                    unix_to_rfc3339(i64::from(child.mtime))
                };
                let full_path = if dir_path == "/" {
                    format!("/{del_name}")
                } else {
                    format!("{dir_path}/{del_name}")
                };
                items.push(make_fs_item(
                    meta,
                    "ext4",
                    &format!("ext4-d-{del_ino}"),
                    &del_name,
                    &full_path,
                    child.size,
                    ts,
                    true,
                    82,
                    &f_extents,
                    None,
                    &sample,
                    true,
                    None,
                ));
                deleted_count += 1;
            }
            blk_off = block_end;
        }
    }

    // Orphaned deleted inode sweep (ext4magic-style fallback when directory entry is gone).
    if include_deleted && items.len() < max_items {
        let scan_limit = sb.inodes_count.min(MAX_INODE_SCAN);
        for ino in 11..=scan_limit {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::process::CANCELLED.into());
            }
            if items.len() >= max_items {
                break;
            }
            if seen_inodes.contains(&ino) {
                continue;
            }
            let Some(child) = read_inode(src, &sb, ino) else {
                continue;
            };
            if (child.mode & S_IFMT) != S_IFREG || child.size == 0 {
                continue;
            }
            let looks_deleted = child.dtime != 0 || child.links_count == 0;
            if !looks_deleted {
                continue;
            }
            let f_extents = inode_extents(src, &sb, &child);
            if f_extents.is_empty() {
                continue;
            }
            let sample = read_extent_prefix(src, &f_extents, 4096);
            let ext = crate::recovery::detect_carved_signature(&sample)
                .map(|s| s.ext)
                .unwrap_or("bin");
            let name = format!("deleted_inode_{ino}.{ext}");
            let full_path = format!("/$Orphan/{name}");
            let ts = if child.dtime != 0 {
                unix_to_rfc3339(i64::from(child.dtime))
            } else {
                unix_to_rfc3339(i64::from(child.mtime))
            };
            seen_inodes.insert(ino);
            items.push(make_fs_item(
                meta,
                "ext4",
                &format!("ext4-o-{ino}"),
                &name,
                &full_path,
                child.size,
                ts,
                true,
                72,
                &f_extents,
                None,
                &sample,
                true,
                None,
            ));
            deleted_count += 1;
        }
    }

    Ok(FsScanOutput {
        filesystem: "ext4".into(),
        label: (!sb.volume_name.is_empty()).then_some(sb.volume_name),
        active_count,
        deleted_count,
        notes: Vec::new(),
        items,
    })
}
