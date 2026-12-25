//! Clean-room read-only Btrfs parser and backup-root recovery engine (`btrfs restore`-class).
//!
//! Validates primary (64 KiB) and backup (64 MiB / 256 GiB) superblocks with CRC-32C,
//! resolves logical→physical stripes via `sys_chunk_array` and the Chunk Tree (SINGLE/DUP/RAID1),
//! walks Root + FS trees for `INODE_ITEM`, `INODE_REF`, `DIR_INDEX`, and `EXTENT_DATA`, and
//! scans `super_roots` backup generations for deleted/older files.

use super::{
    btrfs_decompress, crc::crc32c, make_fs_item, unix_to_rfc3339, BlockSource, FsScanOutput,
    FsSourceMeta,
};
use crate::recovery::RecoveredItem;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicBool, Ordering},
};

const BTRFS_MAGIC: &[u8; 8] = b"_BHRfS_M";
const BTRFS_SB_OFFSETS: &[u64] = &[65_536, 0x400_0000, 0x40_0000_0000];
const BTRFS_HEADER_LEN: usize = 101;
const BTRFS_KEY_LEN: usize = 17;
const BTRFS_KEY_PTR_LEN: usize = 33;
const BTRFS_ITEM_LEN: usize = 25;

const BTRFS_INODE_ITEM_KEY: u8 = 1;
const BTRFS_INODE_REF_KEY: u8 = 12;
const BTRFS_DIR_INDEX_KEY: u8 = 96;
const BTRFS_EXTENT_DATA_KEY: u8 = 108;
const BTRFS_ROOT_ITEM_KEY: u8 = 132;
const BTRFS_CHUNK_ITEM_KEY: u8 = 228;
const BTRFS_FS_TREE_OBJECTID: u64 = 5;
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
const S_IFMT: u32 = 0xF000;
const S_IFREG: u32 = 0x8000;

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
struct ChunkEntry {
    logical: u64,
    length: u64,
    stripes: Vec<u64>, // physical byte offsets (mirror stripes for DUP/RAID1)
}

#[derive(Clone, Debug)]
pub struct BtrfsSuperblock {
    pub offset: u64,
    pub crc_ok: bool,
    pub root: u64,
    pub chunk_root: u64,
    pub total_bytes: u64,
    pub sectorsize: u32,
    pub nodesize: u32,
    pub label: String,
    sys_chunk_array: Vec<u8>,
    backup_tree_roots: Vec<u64>,
}

fn parse_superblock_at(src: &mut dyn BlockSource, off: u64) -> Option<BtrfsSuperblock> {
    if src.len() < off.saturating_add(4096) {
        return None;
    }
    let sb = src.read_vec_at(off, 4096).ok()?;
    if sb.len() < 4096 || &sb[0x40..0x48] != BTRFS_MAGIC {
        return None;
    }
    let stored_crc = le_u32(&sb, 0);
    let calc_crc = crc32c(&sb[32..4096]);
    let crc_ok = stored_crc == calc_crc;
    let root = le_u64(&sb, 0x50);
    let chunk_root = le_u64(&sb, 0x58);
    let total_bytes = le_u64(&sb, 0x70);
    let sectorsize = le_u32(&sb, 0x90);
    let nodesize = le_u32(&sb, 0x94);
    if !(4096..=65536).contains(&nodesize) || !nodesize.is_power_of_two() || sectorsize == 0 {
        return None;
    }
    let sys_len = (le_u32(&sb, 0xA0) as usize).min(2048);
    let sys_chunk_array = sb[0x32B..0x32B + sys_len].to_vec();
    let label_raw = &sb[0x12B..0x22B];
    let nul = label_raw
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(label_raw.len());
    let label = String::from_utf8_lossy(&label_raw[..nul]).trim().to_owned();
    let mut backup_tree_roots = Vec::new();
    for slot in 0..4 {
        let base = 0xB2B + slot * 168;
        if base + 24 <= sb.len() {
            let tr = le_u64(&sb, base);
            if tr != 0 && tr != root && !backup_tree_roots.contains(&tr) {
                backup_tree_roots.push(tr);
            }
        }
    }
    Some(BtrfsSuperblock {
        offset: off,
        crc_ok,
        root,
        chunk_root,
        total_bytes,
        sectorsize,
        nodesize,
        label,
        sys_chunk_array,
        backup_tree_roots,
    })
}

pub fn probe(src: &mut dyn BlockSource) -> Option<BtrfsSuperblock> {
    for &off in BTRFS_SB_OFFSETS {
        if let Some(sb) = parse_superblock_at(src, off) {
            return Some(sb);
        }
    }
    None
}

fn parse_chunk_item(logical: u64, data: &[u8]) -> Option<ChunkEntry> {
    if data.len() < 48 {
        return None;
    }
    let length = le_u64(data, 0);
    let num_stripes = usize::from(le_u16(data, 44));
    if length == 0 || num_stripes == 0 || data.len() < 48 + num_stripes * 32 {
        return None;
    }
    let mut stripes = Vec::with_capacity(num_stripes);
    for i in 0..num_stripes {
        let s_off = 48 + i * 32;
        let phys = le_u64(data, s_off + 8);
        if !stripes.contains(&phys) {
            stripes.push(phys);
        }
    }
    (!stripes.is_empty()).then_some(ChunkEntry {
        logical,
        length,
        stripes,
    })
}

fn parse_sys_chunk_array(buf: &[u8], chunks: &mut Vec<ChunkEntry>) {
    let mut pos = 0usize;
    while pos + BTRFS_KEY_LEN + 48 <= buf.len() {
        let key_type = buf[pos + 8];
        let logical = le_u64(buf, pos + 9);
        pos += BTRFS_KEY_LEN;
        if key_type != BTRFS_CHUNK_ITEM_KEY {
            break;
        }
        let num_stripes = usize::from(le_u16(buf, pos + 44));
        let item_len = 48 + num_stripes * 32;
        if num_stripes == 0 || pos + item_len > buf.len() {
            break;
        }
        if let Some(entry) = parse_chunk_item(logical, &buf[pos..pos + item_len]) {
            chunks.push(entry);
        }
        pos += item_len;
    }
}

fn map_logical(chunks: &[ChunkEntry], logical: u64) -> Vec<u64> {
    let mut out = Vec::new();
    for c in chunks {
        if logical >= c.logical && logical < c.logical.saturating_add(c.length) {
            let delta = logical - c.logical;
            for &s in &c.stripes {
                out.push(s.saturating_add(delta));
            }
            break;
        }
    }
    out
}

fn read_node(
    src: &mut dyn BlockSource,
    chunks: &[ChunkEntry],
    nodesize: u32,
    logical: u64,
) -> Option<Vec<u8>> {
    for phys in map_logical(chunks, logical) {
        if let Ok(buf) = src.read_vec_at(phys, nodesize as usize) {
            if buf.len() >= BTRFS_HEADER_LEN {
                let bytenr = le_u64(&buf, 0x30);
                if bytenr == logical {
                    return Some(buf);
                }
            }
        }
    }
    None
}

type LeafCallback<'a> = &'a mut dyn FnMut(u64, u8, u64, &[u8]);

fn walk_btree(
    src: &mut dyn BlockSource,
    chunks: &[ChunkEntry],
    nodesize: u32,
    logical: u64,
    depth_guard: u8,
    visited: &mut HashSet<u64>,
    on_item: LeafCallback<'_>,
) {
    if depth_guard == 0 || visited.len() > 8192 || !visited.insert(logical) {
        return;
    }
    let Some(node) = read_node(src, chunks, nodesize, logical) else {
        return;
    };
    let nritems = le_u32(&node, 0x60) as usize;
    let level = node[0x64];
    if level == 0 {
        let max_items = (node.len().saturating_sub(BTRFS_HEADER_LEN)) / BTRFS_ITEM_LEN;
        for i in 0..nritems.min(max_items) {
            let meta_off = BTRFS_HEADER_LEN + i * BTRFS_ITEM_LEN;
            let obj_id = le_u64(&node, meta_off);
            let item_type = node[meta_off + 8];
            let offset_key = le_u64(&node, meta_off + 9);
            let data_off = BTRFS_HEADER_LEN + le_u32(&node, meta_off + 17) as usize;
            let data_size = le_u32(&node, meta_off + 21) as usize;
            if data_off.saturating_add(data_size) <= node.len() {
                on_item(
                    obj_id,
                    item_type,
                    offset_key,
                    &node[data_off..data_off + data_size],
                );
            }
        }
    } else {
        let max_ptrs = (node.len().saturating_sub(BTRFS_HEADER_LEN)) / BTRFS_KEY_PTR_LEN;
        for i in 0..nritems.min(max_ptrs) {
            let ptr_off = BTRFS_HEADER_LEN + i * BTRFS_KEY_PTR_LEN;
            let child = le_u64(&node, ptr_off + BTRFS_KEY_LEN);
            walk_btree(
                src,
                chunks,
                nodesize,
                child,
                depth_guard - 1,
                visited,
                on_item,
            );
        }
    }
}

#[derive(Clone, Debug)]
struct BtrfsExtentRec {
    file_offset: u64,
    compression: u8,
    disk_bytenr: u64,
    disk_num_bytes: u64,
    ram_bytes: u64,
    extent_offset: u64,
    num_bytes: u64,
}

#[derive(Default)]
struct BtrfsInodeRec {
    size: u64,
    mode: u32,
    mtime: i64,
    parent: Option<(u64, String)>,
    inline_bytes: Option<Vec<u8>>,
    inline_compression: u8,
    inline_ram_bytes: u64,
    extents: Vec<BtrfsExtentRec>,
}

#[allow(clippy::too_many_arguments)]
fn collect_fs_tree(
    src: &mut dyn BlockSource,
    chunks: &[ChunkEntry],
    sectorsize: u32,
    nodesize: u32,
    tree_bytenr: u64,
    meta: &FsSourceMeta,
    tree_tag: &str,
    from_backup: bool,
    max_items: usize,
    seen_sigs: &mut HashSet<String>,
    items: &mut Vec<RecoveredItem>,
    notes: &mut Vec<String>,
) -> usize {
    let mut inodes: HashMap<u64, BtrfsInodeRec> = HashMap::new();
    let mut dir_children: HashMap<(u64, u64), String> = HashMap::new();
    let mut visited = HashSet::new();
    walk_btree(
        src,
        chunks,
        nodesize,
        tree_bytenr,
        8,
        &mut visited,
        &mut |obj_id, item_type, offset_key, data| match item_type {
            BTRFS_INODE_ITEM_KEY if data.len() >= 136 => {
                let rec = inodes.entry(obj_id).or_default();
                rec.size = le_u64(data, 16);
                rec.mode = le_u32(data, 52);
                rec.mtime = le_u64(data, 128) as i64;
            }
            BTRFS_INODE_REF_KEY if data.len() >= 10 => {
                let name_len = usize::from(le_u16(data, 8));
                if 10 + name_len <= data.len() {
                    let name = String::from_utf8_lossy(&data[10..10 + name_len]).into_owned();
                    let rec = inodes.entry(obj_id).or_default();
                    rec.parent = Some((offset_key, name));
                }
            }
            BTRFS_DIR_INDEX_KEY if data.len() >= 30 => {
                let child_obj = le_u64(data, 0);
                let name_len = usize::from(le_u16(data, 27));
                if 30 + name_len <= data.len() {
                    let name = String::from_utf8_lossy(&data[30..30 + name_len]).into_owned();
                    dir_children.insert((obj_id, child_obj), name);
                }
            }
            BTRFS_EXTENT_DATA_KEY if data.len() >= 21 => {
                let rec = inodes.entry(obj_id).or_default();
                let ram_bytes = le_u64(data, 8);
                let compression = data[16];
                let extent_type = data[20];
                if extent_type == 0 {
                    if data.len() > 21 {
                        rec.inline_compression = compression;
                        rec.inline_ram_bytes = if ram_bytes > 0 { ram_bytes } else { rec.size };
                        rec.inline_bytes = Some(data[21..].to_vec());
                    }
                } else if extent_type == 1 && data.len() >= 53 {
                    let disk_bytenr = le_u64(data, 21);
                    let disk_num_bytes = le_u64(data, 29);
                    let ext_off = le_u64(data, 37);
                    let num_bytes = le_u64(data, 45);
                    if disk_bytenr != 0 && num_bytes > 0 {
                        rec.extents.push(BtrfsExtentRec {
                            file_offset: offset_key,
                            compression,
                            disk_bytenr,
                            disk_num_bytes: if disk_num_bytes > 0 {
                                disk_num_bytes
                            } else {
                                num_bytes
                            },
                            ram_bytes: if ram_bytes > 0 {
                                ram_bytes
                            } else {
                                ext_off.saturating_add(num_bytes)
                            },
                            extent_offset: ext_off,
                            num_bytes,
                        });
                    }
                }
            }
            _ => {}
        },
    );

    let mut parent_map: HashMap<u64, (u64, String)> = HashMap::new();
    for (&ino, rec) in &inodes {
        if let Some(p) = &rec.parent {
            parent_map.insert(ino, p.clone());
        }
    }
    for (&(parent, child), name) in &dir_children {
        parent_map.entry(child).or_insert((parent, name.clone()));
    }

    let build_path = |ino: u64| -> (String, String) {
        let mut parts = Vec::new();
        let mut cur = ino;
        let mut guard = 0;
        while let Some((parent, name)) = parent_map.get(&cur) {
            if guard > 64 || cur == BTRFS_FIRST_FREE_OBJECTID || name.is_empty() {
                break;
            }
            parts.push(name.clone());
            cur = *parent;
            guard += 1;
        }
        parts.reverse();
        let fname = parts
            .last()
            .cloned()
            .unwrap_or_else(|| format!("inode_{ino}.bin"));
        let full = if parts.is_empty() {
            format!("/{fname}")
        } else {
            format!("/{}", parts.join("/"))
        };
        (fname, full)
    };

    let mut added = 0usize;
    let mut keys: Vec<u64> = inodes.keys().copied().collect();
    keys.sort_unstable();
    for ino in keys {
        if items.len() >= max_items {
            break;
        }
        let rec = &inodes[&ino];
        if (rec.mode & S_IFMT) != S_IFREG {
            continue;
        }
        let (name, full_path) = build_path(ino);
        let sig = format!("{tree_tag}:{ino}:{full_path}:{}", rec.size);
        if !seen_sigs.insert(sig) {
            continue;
        }
        let mut phys_extents = Vec::new();
        let mut comp_extents_json = Vec::new();
        let mut has_compressed = rec.inline_compression != 0;
        let mut sample = Vec::new();
        let mut openable = true;
        let mut repair_note = None;
        let mut inline_for_item: Option<Vec<u8>> = None;

        if let Some(ref inline_raw) = rec.inline_bytes {
            if rec.inline_compression == 0 {
                sample = inline_raw[..inline_raw.len().min(4096)].to_vec();
                inline_for_item = Some(inline_raw.clone());
            } else {
                match btrfs_decompress::decompress_btrfs_extent(
                    rec.inline_compression,
                    inline_raw,
                    sectorsize as usize,
                    rec.inline_ram_bytes.max(rec.size) as usize,
                ) {
                    Ok(dec) => {
                        sample = dec[..dec.len().min(4096)].to_vec();
                        inline_for_item = Some(dec);
                    }
                    Err(err) => {
                        openable = false;
                        repair_note = Some(format!(
                            "Compressed inline Btrfs extent decode failed: {err}"
                        ));
                    }
                }
            }
        } else {
            let mut sorted = rec.extents.clone();
            sorted.sort_by_key(|e| e.file_offset);
            let mut remaining = rec.size;
            for ext in sorted {
                if remaining == 0 {
                    break;
                }
                if ext.compression != 0 {
                    has_compressed = true;
                    if let Some(&phys) = map_logical(chunks, ext.disk_bytenr).first() {
                        if phys < src.len() && ext.disk_num_bytes > 0 {
                            let clamped_disk = ext.disk_num_bytes.min(src.len() - phys);
                            let take = ext.num_bytes.min(remaining);
                            if sample.is_empty() && clamped_disk <= 8 * 1024 * 1024 {
                                if let Ok(raw) = src.read_vec_at(phys, clamped_disk as usize) {
                                    match btrfs_decompress::decompress_btrfs_extent(
                                        ext.compression,
                                        &raw,
                                        sectorsize as usize,
                                        ext.ram_bytes as usize,
                                    ) {
                                        Ok(dec) => {
                                            let start = (ext.extent_offset as usize).min(dec.len());
                                            let end =
                                                start.saturating_add(take as usize).min(dec.len());
                                            sample = dec
                                                [start..start.saturating_add(4096).min(end)]
                                                .to_vec();
                                        }
                                        Err(err) => {
                                            openable = false;
                                            repair_note = Some(format!(
                                                "Compressed Btrfs extent decode failed: {err}"
                                            ));
                                        }
                                    }
                                }
                            }
                            comp_extents_json.push(json!({
                                "phys_offset": phys,
                                "disk_len": clamped_disk,
                                "compression": ext.compression,
                                "ram_bytes": ext.ram_bytes,
                                "data_offset": ext.extent_offset,
                                "num_bytes": take
                            }));
                            remaining = remaining.saturating_sub(take);
                        }
                    }
                } else {
                    let logical = ext.disk_bytenr.saturating_add(ext.extent_offset);
                    if let Some(&phys) = map_logical(chunks, logical).first() {
                        let take = ext.num_bytes.min(remaining);
                        if phys < src.len() && take > 0 {
                            let clamped = take.min(src.len() - phys);
                            phys_extents.push((phys, clamped));
                            comp_extents_json.push(json!({
                                "phys_offset": phys,
                                "disk_len": clamped,
                                "compression": 0,
                                "ram_bytes": clamped,
                                "data_offset": 0,
                                "num_bytes": clamped
                            }));
                            remaining -= clamped;
                        }
                    }
                }
            }
            if sample.is_empty() {
                if let Some(&(first_off, first_len)) = phys_extents.first() {
                    sample = src
                        .read_vec_at(first_off, (first_len as usize).min(4096))
                        .unwrap_or_default();
                }
            }
        }
        let ts = unix_to_rfc3339(rec.mtime);
        let mut item = make_fs_item(
            meta,
            "btrfs",
            &format!("btrfs-{tree_tag}-{ino}"),
            &name,
            &full_path,
            rec.size,
            ts,
            from_backup,
            if !openable {
                35
            } else if from_backup {
                76
            } else {
                95
            },
            &phys_extents,
            inline_for_item.as_deref(),
            &sample,
            openable,
            repair_note,
        );
        if has_compressed && !comp_extents_json.is_empty() {
            item.locator["btrfs_extents"] = json!(comp_extents_json);
            item.locator["sectorsize"] = json!(sectorsize);
            if openable && !notes.iter().any(|n| n.contains("Decompressed Btrfs")) {
                notes.push(
                    "Decompressed Btrfs extents (zlib/lzo/zstd) are supported read-only.".into(),
                );
            }
        }
        items.push(item);
        added += 1;
    }
    added
}

pub fn scan(
    src: &mut dyn BlockSource,
    meta: &FsSourceMeta,
    include_active: bool,
    include_deleted: bool,
    max_items: usize,
    cancel: &AtomicBool,
) -> Result<FsScanOutput, String> {
    let sb = probe(src).ok_or("No valid Btrfs superblock found.")?;
    let mut notes = Vec::new();
    if !sb.crc_ok {
        notes.push(
            "Btrfs superblock CRC-32C mismatch; attempting best-effort read-only recovery.".into(),
        );
    }
    let mut chunks = Vec::new();
    parse_sys_chunk_array(&sb.sys_chunk_array, &mut chunks);

    // Walk chunk tree to gather all data/metadata chunk mappings.
    let mut chunk_visited = HashSet::new();
    let mut extra_chunks = Vec::new();
    walk_btree(
        src,
        &chunks,
        sb.nodesize,
        sb.chunk_root,
        8,
        &mut chunk_visited,
        &mut |_obj_id, item_type, logical, data| {
            if item_type == BTRFS_CHUNK_ITEM_KEY {
                if let Some(c) = parse_chunk_item(logical, data) {
                    extra_chunks.push(c);
                }
            }
        },
    );
    for c in extra_chunks {
        if !chunks.iter().any(|existing| existing.logical == c.logical) {
            chunks.push(c);
        }
    }

    let mut items = Vec::new();
    let mut seen_sigs = HashSet::new();
    let mut active_count = 0usize;
    let mut deleted_count = 0usize;

    if include_active {
        let mut fs_trees = Vec::new();
        let mut root_visited = HashSet::new();
        walk_btree(
            src,
            &chunks,
            sb.nodesize,
            sb.root,
            8,
            &mut root_visited,
            &mut |obj_id, item_type, _off, data| {
                if item_type == BTRFS_ROOT_ITEM_KEY
                    && data.len() >= 184
                    && (obj_id == BTRFS_FS_TREE_OBJECTID || obj_id >= BTRFS_FIRST_FREE_OBJECTID)
                {
                    let bytenr = le_u64(data, 176);
                    if bytenr != 0 {
                        fs_trees.push((obj_id, bytenr));
                    }
                }
            },
        );
        for (obj_id, bytenr) in fs_trees {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::process::CANCELLED.into());
            }
            if items.len() >= max_items {
                break;
            }
            active_count += collect_fs_tree(
                src,
                &chunks,
                sb.sectorsize,
                sb.nodesize,
                bytenr,
                meta,
                &format!("t{obj_id}"),
                false,
                max_items,
                &mut seen_sigs,
                &mut items,
                &mut notes,
            );
        }
    }

    if include_deleted && items.len() < max_items {
        for (slot, &backup_root) in sb.backup_tree_roots.iter().enumerate() {
            if cancel.load(Ordering::SeqCst) {
                return Err(crate::process::CANCELLED.into());
            }
            let mut backup_fs_trees = Vec::new();
            let mut visited = HashSet::new();
            walk_btree(
                src,
                &chunks,
                sb.nodesize,
                backup_root,
                8,
                &mut visited,
                &mut |obj_id, item_type, _off, data| {
                    if item_type == BTRFS_ROOT_ITEM_KEY
                        && data.len() >= 184
                        && (obj_id == BTRFS_FS_TREE_OBJECTID || obj_id >= BTRFS_FIRST_FREE_OBJECTID)
                    {
                        let bytenr = le_u64(data, 176);
                        if bytenr != 0 {
                            backup_fs_trees.push((obj_id, bytenr));
                        }
                    }
                },
            );
            for (obj_id, bytenr) in backup_fs_trees {
                if items.len() >= max_items {
                    break;
                }
                deleted_count += collect_fs_tree(
                    src,
                    &chunks,
                    sb.sectorsize,
                    sb.nodesize,
                    bytenr,
                    meta,
                    &format!("b{slot}t{obj_id}"),
                    true,
                    max_items,
                    &mut seen_sigs,
                    &mut items,
                    &mut notes,
                );
            }
        }
    }

    Ok(FsScanOutput {
        filesystem: "btrfs".into(),
        label: (!sb.label.is_empty()).then_some(sb.label),
        active_count,
        deleted_count,
        notes,
        items,
    })
}
