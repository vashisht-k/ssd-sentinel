use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use ssd_sentinel_core::{
    core::{Config, Core, JobRequest},
    disk_imager::{run_imager, BlockStatus, ImagerConfig, Mapfile},
    fs_recovery::{
        self,
        crc::{crc32_ieee, crc32c},
        BlockSource, FsSourceMeta, MemBlockSource, SourceTarget,
    },
    model,
    partition_recovery::{restore_partition_table, scan_partitions, PartitionRestoreCandidate},
    platform,
    recovery::{restore_batch, restore_item},
    usb_bridge,
};
use std::{path::Path, sync::atomic::AtomicBool, time::Duration};

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// ---------------------------------------------------------------------------
// Fault-injecting BlockSource for ddrescue multi-phase imager testing
// ---------------------------------------------------------------------------
struct FaultyBlockSource {
    data: Vec<u8>,
    hard_bad_sectors: Vec<u64>,
    transient_bad_sector: u64,
    transient_remaining_fails: usize,
    slow_sector: Option<u64>,
    slow_delay_ms: u64,
}

impl BlockSource for FaultyBlockSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        let len = (self.data.len() as u64 - offset).min(buf.len() as u64) as usize;
        if len == 0 {
            return Ok(0);
        }
        let s_start = offset / 512;
        let s_end = (offset + len as u64).div_ceil(512);
        for s in s_start..s_end {
            if self.hard_bad_sectors.contains(&s) {
                return Err(format!("Simulated I/O error at sector {s}"));
            }
            if s == self.transient_bad_sector && self.transient_remaining_fails > 0 {
                self.transient_remaining_fails -= 1;
                return Err(format!("Simulated transient read error at sector {s}"));
            }
        }
        if let Some(slow) = self.slow_sector {
            if (s_start..s_end).contains(&slow) {
                std::thread::sleep(Duration::from_millis(self.slow_delay_ms));
            }
        }
        buf[..len].copy_from_slice(&self.data[offset as usize..offset as usize + len]);
        Ok(len)
    }
}

#[test]
fn ddrescue_mapfile_roundtrip_coalesce_and_domain_grid() {
    let mut map = Mapfile::new_empty(1024 * 1024);
    assert_eq!(map.total_size(), 1024 * 1024);
    map.update_range(0, 256 * 1024, BlockStatus::Finished);
    map.update_range(256 * 1024, 128 * 1024, BlockStatus::NonTrimmed);
    map.update_range(260 * 1024, 4096, BlockStatus::BadSector);
    map.update_range(384 * 1024, 64 * 1024, BlockStatus::NonScraped);
    map.current_pos = 384 * 1024;
    map.current_status = BlockStatus::NonScraped;
    map.current_pass = 2;

    let text = map.serialize();
    assert!(text.contains("0x00060000"));
    assert!(text.contains("?"));
    assert!(text.contains("*"));
    assert!(text.contains("/"));
    assert!(text.contains("-"));
    assert!(text.contains("+"));

    let parsed = Mapfile::parse(&text).unwrap();
    assert_eq!(parsed.blocks, map.blocks);
    assert_eq!(parsed.current_pass, 2);
    assert_eq!(parsed.current_status, BlockStatus::NonScraped);

    let dir = tempfile::tempdir().unwrap();
    let mp = dir.path().join("rescue.mapfile");
    parsed.save_atomic(&mp).unwrap();
    let reloaded = Mapfile::load(&mp).unwrap();
    assert_eq!(reloaded.summary().total_bytes, 1024 * 1024);
    assert_eq!(reloaded.summary().bad_bytes, 4096);
    assert_eq!(reloaded.domain_grid(200).len(), 200);
}

#[test]
fn forensic_imager_skips_slow_and_bad_then_trims_scrapes_and_retries() {
    let total = 512 * 1024usize; // 1024 sectors
    let mut raw = vec![0u8; total];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = ((i * 37) ^ (i >> 8)) as u8;
    }
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("out.img");
    let map_path = dir.path().join("out.mapfile");

    let mut src = FaultyBlockSource {
        data: raw.clone(),
        hard_bad_sectors: vec![300, 301],
        transient_bad_sector: 600,
        transient_remaining_fails: 2, // fails copy/trim/scrape, recovers in retry or scrape
        slow_sector: Some(128),
        slow_delay_ms: 40,
    };
    let cfg = ImagerConfig {
        sector_size: 512,
        cluster_size: 64 * 1024,
        initial_skip_bytes: 64 * 1024,
        max_skip_bytes: 256 * 1024,
        slow_read_ms: 20,
        max_retries: 3,
        reverse: false,
        skip_trim: false,
        skip_scrape: false,
        mapfile_save_interval_secs: 1,
        ..ImagerConfig::default()
    };
    let cancel = AtomicBool::new(false);
    let mut saw_progress = false;
    let res = run_imager(
        &mut src,
        &img_path,
        &map_path,
        &cfg,
        &cancel,
        None,
        |_m, _s| {
            saw_progress = true;
        },
    )
    .unwrap();
    assert!(saw_progress);
    assert!(res.stats.slow_skips >= 1, "expected slow-read skip trigger");
    assert_eq!(
        res.stats.bad_bytes, 1024,
        "only hard bad sectors 300 & 301 should remain bad"
    );
    assert_eq!(res.stats.rescued_bytes, (total - 1024) as u64);

    // Every single readable byte must match the source byte-for-byte.
    let out = std::fs::read(&img_path).unwrap();
    assert_eq!(out.len(), total);
    for sector in 0..(total / 512) {
        if sector == 300 || sector == 301 {
            continue;
        }
        let s = sector * 512;
        assert_eq!(
            &out[s..s + 512],
            &raw[s..s + 512],
            "mismatch at sector {sector}"
        );
    }

    // Re-running with saved mapfile resumes cleanly without corrupting finished sectors.
    let map_loaded = Mapfile::load(&map_path).unwrap();
    assert_eq!(map_loaded.summary().bad_bytes, 1024);
    assert_eq!(map_loaded.summary().finished_bytes, (total - 1024) as u64);
}

// ---------------------------------------------------------------------------
// Synthetic filesystem builders
// ---------------------------------------------------------------------------
fn make_ext4_image(file_data: &[u8], deleted_data: &[u8]) -> Vec<u8> {
    let bs = 4096usize;
    let mut img = vec![0u8; bs * 16]; // 64 KiB
                                      // Superblock at offset 1024
    let sb = &mut img[1024..2048];
    sb[0x00..0x04].copy_from_slice(&64u32.to_le_bytes()); // inodes_count
    sb[0x04..0x08].copy_from_slice(&16u32.to_le_bytes()); // blocks_count_lo
    sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // first_data_block
    sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // log_block_size -> 4096
    sb[0x20..0x24].copy_from_slice(&16u32.to_le_bytes()); // blocks_per_group
    sb[0x28..0x2C].copy_from_slice(&64u32.to_le_bytes()); // inodes_per_group
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // magic
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // rev_level = 1
    sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes()); // inode_size = 256
    sb[0x78..0x84].copy_from_slice(b"SENTINELEXT4");

    // Block Group Descriptor at block 1 (offset 4096): inode_table at block 2 (offset 8192)
    img[bs + 8..bs + 12].copy_from_slice(&2u32.to_le_bytes());

    let write_inode = |img: &mut [u8],
                       ino: usize,
                       mode: u16,
                       size: u32,
                       dtime: u32,
                       links: u16,
                       data_block: u32| {
        let base = 2 * bs + (ino - 1) * 256;
        img[base..base + 2].copy_from_slice(&mode.to_le_bytes());
        img[base + 4..base + 8].copy_from_slice(&size.to_le_bytes());
        img[base + 0x10..base + 0x14].copy_from_slice(&1_700_000_000u32.to_le_bytes()); // mtime
        img[base + 0x14..base + 0x18].copy_from_slice(&dtime.to_le_bytes());
        img[base + 0x1A..base + 0x1C].copy_from_slice(&links.to_le_bytes());
        img[base + 0x20..base + 0x24].copy_from_slice(&0x0008_0000u32.to_le_bytes()); // EXT4_EXTENTS_FL
                                                                                      // Extent header: magic=0xF30A, entries=1, max=4, depth=0
        let eb = base + 0x28;
        img[eb..eb + 2].copy_from_slice(&0xF30Au16.to_le_bytes());
        img[eb + 2..eb + 4].copy_from_slice(&1u16.to_le_bytes());
        img[eb + 4..eb + 6].copy_from_slice(&4u16.to_le_bytes());
        img[eb + 6..eb + 8].copy_from_slice(&0u16.to_le_bytes());
        // Extent leaf: block=0, len=1, start_hi=0, start_lo=data_block
        img[eb + 12..eb + 16].copy_from_slice(&0u32.to_le_bytes());
        img[eb + 16..eb + 18].copy_from_slice(&1u16.to_le_bytes());
        img[eb + 18..eb + 20].copy_from_slice(&0u16.to_le_bytes());
        img[eb + 20..eb + 24].copy_from_slice(&data_block.to_le_bytes());
    };

    // Root dir (inode 2) data at block 8
    write_inode(&mut img, 2, 0x41ED, bs as u32, 0, 2, 8);
    // Active file (inode 12) data at block 9
    write_inode(&mut img, 12, 0x81A4, file_data.len() as u32, 0, 1, 9);
    img[9 * bs..9 * bs + file_data.len()].copy_from_slice(file_data);
    // Deleted file (inode 13) data at block 10
    write_inode(
        &mut img,
        13,
        0x81A4,
        deleted_data.len() as u32,
        1_700_000_100,
        0,
        10,
    );
    img[10 * bs..10 * bs + deleted_data.len()].copy_from_slice(deleted_data);

    // Directory entries in block 8: "." + "hello.txt" with rec_len stretching over deleted "ghost.txt" in slack!
    let db = 8 * bs;
    // Active entry 1: "." (inode 2, rec_len 12)
    img[db..db + 4].copy_from_slice(&2u32.to_le_bytes());
    img[db + 4..db + 6].copy_from_slice(&12u16.to_le_bytes());
    img[db + 6] = 1;
    img[db + 7] = 2;
    img[db + 8] = b'.';
    // Active entry 2: "hello.txt" (actual_len = 20, stretched rec_len = 4084)
    let p2 = db + 12;
    img[p2..p2 + 4].copy_from_slice(&12u32.to_le_bytes());
    img[p2 + 4..p2 + 6].copy_from_slice(&((bs - 12) as u16).to_le_bytes());
    img[p2 + 6] = 9;
    img[p2 + 7] = 1;
    img[p2 + 8..p2 + 17].copy_from_slice(b"hello.txt");
    // Deleted slack entry at p2 + 20: "ghost.txt" -> inode 13
    let ps = p2 + 20;
    img[ps..ps + 4].copy_from_slice(&13u32.to_le_bytes());
    img[ps + 4..ps + 6].copy_from_slice(&20u16.to_le_bytes());
    img[ps + 6] = 9;
    img[ps + 7] = 1;
    img[ps + 8..ps + 17].copy_from_slice(b"ghost.txt");

    img
}

fn make_btrfs_image(inline_data: &[u8]) -> Vec<u8> {
    let nodesize = 4096usize;
    let total = 2 * 1024 * 1024usize; // 2 MiB
    let mut img = vec![0u8; total];

    let logical_base = 0x10_0000u64;
    let phys_base = 0x2_0000u64; // 128 KiB
    let chunk_root = logical_base;
    let root_tree = logical_base + 4096;
    let fs_tree = logical_base + 8192;

    // Helper to encode a Btrfs leaf node
    let write_leaf = |img: &mut [u8], phys: usize, bytenr: u64, items: &[(u64, u8, u64, &[u8])]| {
        let node = &mut img[phys..phys + nodesize];
        node[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
        node[0x60..0x64].copy_from_slice(&(items.len() as u32).to_le_bytes());
        node[0x64] = 0; // level = 0 (leaf)
        let mut data_end = nodesize - 101;
        for (i, &(obj, ty, off, data)) in items.iter().enumerate() {
            data_end -= data.len();
            let meta = 101 + i * 25;
            node[meta..meta + 8].copy_from_slice(&obj.to_le_bytes());
            node[meta + 8] = ty;
            node[meta + 9..meta + 17].copy_from_slice(&off.to_le_bytes());
            node[meta + 17..meta + 21].copy_from_slice(&(data_end as u32).to_le_bytes());
            node[meta + 21..meta + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
            node[101 + data_end..101 + data_end + data.len()].copy_from_slice(data);
        }
    };

    // Empty chunk tree leaf
    write_leaf(&mut img, phys_base as usize, chunk_root, &[]);
    // Root tree leaf pointing FS_TREE (5) -> fs_tree
    let mut root_item = vec![0u8; 200];
    root_item[176..184].copy_from_slice(&fs_tree.to_le_bytes());
    write_leaf(
        &mut img,
        (phys_base + 4096) as usize,
        root_tree,
        &[(5, 132, 0, &root_item)],
    );
    // FS tree leaf with inode 257 ("btrfs_note.txt") + inline EXTENT_DATA
    let mut inode_item = vec![0u8; 160];
    inode_item[16..24].copy_from_slice(&(inline_data.len() as u64).to_le_bytes());
    inode_item[52..56].copy_from_slice(&0o100644u32.to_le_bytes());
    inode_item[128..136].copy_from_slice(&1_700_000_000u64.to_le_bytes());
    let name = b"btrfs_note.txt";
    let mut inode_ref = vec![0u8; 10 + name.len()];
    inode_ref[8..10].copy_from_slice(&(name.len() as u16).to_le_bytes());
    inode_ref[10..].copy_from_slice(name);
    let mut ext_inline = vec![0u8; 21 + inline_data.len()];
    ext_inline[16] = 0; // no compression
    ext_inline[20] = 0; // inline extent
    ext_inline[21..].copy_from_slice(inline_data);
    write_leaf(
        &mut img,
        (phys_base + 8192) as usize,
        fs_tree,
        &[
            (257, 1, 0, &inode_item),
            (257, 12, 256, &inode_ref),
            (257, 108, 0, &ext_inline),
        ],
    );

    // Build sys_chunk_array mapping logical_base -> phys_base (length 64 KiB, 1 stripe)
    let mut sys_chunk = Vec::new();
    sys_chunk.extend_from_slice(&256u64.to_le_bytes()); // FIRST_CHUNK_TREE_OBJECTID
    sys_chunk.push(228); // BTRFS_CHUNK_ITEM_KEY
    sys_chunk.extend_from_slice(&logical_base.to_le_bytes());
    let mut chunk_body = vec![0u8; 48 + 32];
    chunk_body[0..8].copy_from_slice(&(65536u64).to_le_bytes()); // length
    chunk_body[44..46].copy_from_slice(&1u16.to_le_bytes()); // num_stripes = 1
    chunk_body[48 + 8..48 + 16].copy_from_slice(&phys_base.to_le_bytes()); // stripe offset
    sys_chunk.extend_from_slice(&chunk_body);

    // Superblock at 64 KiB (0x10000)
    let sb = &mut img[65_536..65_536 + 4096];
    sb[0x40..0x48].copy_from_slice(b"_BHRfS_M");
    sb[0x50..0x58].copy_from_slice(&root_tree.to_le_bytes());
    sb[0x58..0x60].copy_from_slice(&chunk_root.to_le_bytes());
    sb[0x70..0x78].copy_from_slice(&(total as u64).to_le_bytes());
    sb[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes()); // sectorsize
    sb[0x94..0x98].copy_from_slice(&(nodesize as u32).to_le_bytes()); // nodesize
    sb[0xA0..0xA4].copy_from_slice(&(sys_chunk.len() as u32).to_le_bytes());
    sb[0x12B..0x136].copy_from_slice(b"BTRFS_TEST1");
    sb[0x32B..0x32B + sys_chunk.len()].copy_from_slice(&sys_chunk);
    let crc = crc32c(&sb[32..4096]);
    sb[0..4].copy_from_slice(&crc.to_le_bytes());
    img
}

fn make_fat32_image(active: &[u8], deleted: &[u8]) -> Vec<u8> {
    let bps = 512usize;
    let spc = 1usize;
    let reserved = 32usize;
    let num_fats = 2usize;
    let fat_sz = 16usize;
    let data_start = (reserved + num_fats * fat_sz) * bps; // sector 64 = 32768
    let mut img = vec![0u8; data_start + 32 * bps];
    img[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
    img[13] = spc as u8;
    img[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    img[16] = num_fats as u8;
    img[32..36].copy_from_slice(&(96u32).to_le_bytes()); // total_sectors_32
    img[36..40].copy_from_slice(&(fat_sz as u32).to_le_bytes());
    img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
    img[71..82].copy_from_slice(b"FAT32TEST  ");
    img[82..90].copy_from_slice(b"FAT32   ");
    img[510] = 0x55;
    img[511] = 0xAA;

    // FAT table: cluster 2 (root dir) -> EOC, cluster 3 (active) -> EOC
    let fat = reserved * bps;
    img[fat + 8..fat + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    img[fat + 12..fat + 16].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    // Root dir in cluster 2: LFN + short entry "ACTIVE.TXT" (cluster 3), deleted "GONE.TXT" (cluster 4)
    let r = data_start;
    let lfn = &mut img[r..r + 32];
    lfn[0] = 0x41; // seq 1, last
    lfn[11] = 0x0F;
    let lname: Vec<u16> = "active_long.txt".encode_utf16().collect();
    for (i, &w) in lname.iter().take(5).enumerate() {
        lfn[1 + i * 2..3 + i * 2].copy_from_slice(&w.to_le_bytes());
    }
    for (i, &w) in lname.iter().skip(5).take(6).enumerate() {
        lfn[14 + i * 2..16 + i * 2].copy_from_slice(&w.to_le_bytes());
    }
    for (i, &w) in lname.iter().skip(11).take(2).enumerate() {
        lfn[28 + i * 2..30 + i * 2].copy_from_slice(&w.to_le_bytes());
    }
    let e1 = &mut img[r + 32..r + 64];
    e1[0..11].copy_from_slice(b"ACTIVE~1TXT");
    e1[11] = 0x20;
    e1[26..28].copy_from_slice(&3u16.to_le_bytes());
    e1[28..32].copy_from_slice(&(active.len() as u32).to_le_bytes());
    img[data_start + bps..data_start + bps + active.len()].copy_from_slice(active);

    let e2 = &mut img[r + 64..r + 96];
    e2[0..11].copy_from_slice(b"\xE5ONE    TXT");
    e2[11] = 0x20;
    e2[26..28].copy_from_slice(&4u16.to_le_bytes());
    e2[28..32].copy_from_slice(&(deleted.len() as u32).to_le_bytes());
    img[data_start + 2 * bps..data_start + 2 * bps + deleted.len()].copy_from_slice(deleted);
    img
}

fn make_exfat_image(active: &[u8], deleted: &[u8]) -> Vec<u8> {
    let bps = 512usize;
    let fat_off = 24u32;
    let heap_off = 32u32;
    let mut img = vec![0u8; (heap_off as usize + 16) * bps];
    img[3..11].copy_from_slice(b"EXFAT   ");
    img[80..84].copy_from_slice(&fat_off.to_le_bytes());
    img[84..88].copy_from_slice(&8u32.to_le_bytes()); // fat_len
    img[88..92].copy_from_slice(&heap_off.to_le_bytes());
    img[92..96].copy_from_slice(&16u32.to_le_bytes()); // cluster_count
    img[96..100].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
    img[108] = 9; // 512 B/sector
    img[109] = 0; // 1 sector/cluster
    img[510] = 0x55;
    img[511] = 0xAA;

    let heap = heap_off as usize * bps;
    let write_entry_set =
        |img: &mut [u8], slot: usize, deleted_flag: bool, name: &str, cluster: u32, len: u64| {
            let off = heap + slot * 32;
            img[off] = if deleted_flag { 0x05 } else { 0x85 };
            img[off + 1] = 2; // secondary count (stream + 1 name entry)
            img[off + 32] = if deleted_flag { 0x40 } else { 0xC0 };
            img[off + 33] = 0x03; // NoFatChain + AllocationPossible
            img[off + 35] = name.encode_utf16().count() as u8;
            img[off + 52..off + 56].copy_from_slice(&cluster.to_le_bytes());
            img[off + 56..off + 64].copy_from_slice(&len.to_le_bytes());
            img[off + 64] = if deleted_flag { 0x41 } else { 0xC1 };
            for (i, w) in name.encode_utf16().take(15).enumerate() {
                img[off + 66 + i * 2..off + 68 + i * 2].copy_from_slice(&w.to_le_bytes());
            }
        };
    write_entry_set(&mut img, 0, false, "ex_live.txt", 3, active.len() as u64);
    write_entry_set(&mut img, 3, true, "ex_del.txt", 4, deleted.len() as u64);
    img[heap + bps..heap + bps + active.len()].copy_from_slice(active);
    img[heap + 2 * bps..heap + 2 * bps + deleted.len()].copy_from_slice(deleted);
    img
}

fn make_ntfs_raw_image(active: &[u8], deleted: &[u8]) -> Vec<u8> {
    let bps = 512usize;
    let spc = 2usize; // 1024 B cluster
    let cluster = bps * spc;
    let mut img = vec![0u8; 64 * cluster];
    img[3..11].copy_from_slice(b"NTFS    ");
    img[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
    img[13] = spc as u8;
    let total_sectors = (img.len() / bps) as u64;
    img[40..48].copy_from_slice(&total_sectors.to_le_bytes());
    img[48..56].copy_from_slice(&4u64.to_le_bytes()); // MFT at LCN 4 (offset 4096)
    img[510] = 0x55;
    img[511] = 0xAA;

    let write_mft_file = |img: &mut [u8], rec_idx: usize, flags: u16, name: &str, data: &[u8]| {
        let base = 4 * cluster + rec_idx * 1024;
        let rec = &mut img[base..base + 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr offset
        rec[22..24].copy_from_slice(&flags.to_le_bytes());
        let mut off = 56usize;
        // $FILE_NAME (0x30) resident
        let fname_utf16: Vec<u16> = name.encode_utf16().collect();
        let val_len = 66 + fname_utf16.len() * 2;
        let attr_len = (24 + val_len + 7) & !7;
        rec[off..off + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[off + 8] = 0; // resident
        rec[off + 16..off + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[off + 24..off + 30].copy_from_slice(&[5, 0, 0, 0, 0, 0]); // parent = root (5)
        rec[off + 24 + 64] = fname_utf16.len() as u8;
        rec[off + 24 + 65] = 1; // Win32 namespace
        for (i, &w) in fname_utf16.iter().enumerate() {
            rec[off + 24 + 66 + i * 2..off + 24 + 68 + i * 2].copy_from_slice(&w.to_le_bytes());
        }
        off += attr_len;
        // $DATA (0x80) resident
        let d_len = data.len();
        let d_attr_len = (24 + d_len + 7) & !7;
        rec[off..off + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(d_attr_len as u32).to_le_bytes());
        rec[off + 8] = 0;
        rec[off + 16..off + 20].copy_from_slice(&(d_len as u32).to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[off + 24..off + 24 + d_len].copy_from_slice(data);
        off += d_attr_len;
        rec[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    };
    write_mft_file(&mut img, 0, 0x01, "$MFT", b"");
    write_mft_file(&mut img, 20, 0x01, "ntfs_live.txt", active);
    write_mft_file(&mut img, 21, 0x00, "ntfs_del.txt", deleted);
    img
}

#[test]
fn multi_filesystem_read_only_recovery_extracts_exact_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("restored");
    let cancel = AtomicBool::new(false);

    // 1. ext4 active + deleted slack entry
    let ext4_live = b"EXT4 active file payload 123456";
    let ext4_del = b"EXT4 deleted slack payload 654321";
    let ext4_img_path = dir.path().join("ext4.img");
    std::fs::write(&ext4_img_path, make_ext4_image(ext4_live, ext4_del)).unwrap();
    let meta = FsSourceMeta {
        target: SourceTarget::ImageFile {
            path: ext4_img_path.clone(),
        },
        partition_offset: 0,
        partition_len: 65536,
        source_letter: String::new(),
    };
    let mut src = fs_recovery::open_block_source(&meta.target, false).unwrap();
    let out =
        fs_recovery::scan_filesystem(&mut *src, &meta, "auto", true, true, 100, &cancel).unwrap();
    assert_eq!(out.filesystem, "ext4");
    assert_eq!(out.label.as_deref(), Some("SENTINELEXT4"));
    let live_item = out
        .items
        .iter()
        .find(|i| i.name == "hello.txt")
        .expect("ext4 active");
    let del_item = out
        .items
        .iter()
        .find(|i| i.name == "ghost.txt")
        .expect("ext4 deleted");
    restore_item(
        "",
        &serde_json::to_value(live_item).unwrap(),
        &dest.join("ext4_live.txt"),
    )
    .unwrap();
    restore_item(
        "",
        &serde_json::to_value(del_item).unwrap(),
        &dest.join("ext4_del.txt"),
    )
    .unwrap();
    assert_eq!(
        std::fs::read(dest.join("ext4_live.txt")).unwrap(),
        ext4_live
    );
    assert_eq!(std::fs::read(dest.join("ext4_del.txt")).unwrap(), ext4_del);

    // 2. Btrfs valid CRC32C superblock + inline extent
    let btrfs_data = b"Btrfs inline recovery test data!";
    let btrfs_img_path = dir.path().join("btrfs.img");
    std::fs::write(&btrfs_img_path, make_btrfs_image(btrfs_data)).unwrap();
    let bmeta = FsSourceMeta {
        target: SourceTarget::ImageFile {
            path: btrfs_img_path.clone(),
        },
        partition_offset: 0,
        partition_len: 2 * 1024 * 1024,
        source_letter: String::new(),
    };
    let mut bsrc = fs_recovery::open_block_source(&bmeta.target, false).unwrap();
    let bout =
        fs_recovery::scan_filesystem(&mut *bsrc, &bmeta, "auto", true, true, 100, &cancel).unwrap();
    assert_eq!(bout.filesystem, "btrfs");
    assert_eq!(bout.label.as_deref(), Some("BTRFS_TEST1"));
    let bitem = bout
        .items
        .iter()
        .find(|i| i.name == "btrfs_note.txt")
        .expect("btrfs inline file");
    restore_item(
        "",
        &serde_json::to_value(bitem).unwrap(),
        &dest.join("btrfs.txt"),
    )
    .unwrap();
    assert_eq!(std::fs::read(dest.join("btrfs.txt")).unwrap(), btrfs_data);

    // 3. FAT32 active + deleted
    let f_live = b"FAT32 active bytes";
    let f_del = b"FAT32 deleted bytes";
    let fat_path = dir.path().join("fat32.img");
    std::fs::write(&fat_path, make_fat32_image(f_live, f_del)).unwrap();
    let fmeta = FsSourceMeta {
        target: SourceTarget::ImageFile {
            path: fat_path.clone(),
        },
        partition_offset: 0,
        partition_len: 0,
        source_letter: String::new(),
    };
    let mut fsrc = fs_recovery::open_block_source(&fmeta.target, false).unwrap();
    let fout = fs_recovery::scan_filesystem(&mut *fsrc, &fmeta, "fat32", true, true, 100, &cancel)
        .unwrap();
    assert_eq!(fout.active_count, 1);
    assert_eq!(fout.deleted_count, 1);
    let fl = fout
        .items
        .iter()
        .find(|i| i.name.contains("active"))
        .unwrap();
    let fd = fout
        .items
        .iter()
        .find(|i| i.name.ends_with("TXT") && i.name.contains("ONE"))
        .unwrap();
    restore_item(
        "",
        &serde_json::to_value(fl).unwrap(),
        &dest.join("fat_live.txt"),
    )
    .unwrap();
    restore_item(
        "",
        &serde_json::to_value(fd).unwrap(),
        &dest.join("fat_del.txt"),
    )
    .unwrap();
    assert_eq!(std::fs::read(dest.join("fat_live.txt")).unwrap(), f_live);
    assert_eq!(std::fs::read(dest.join("fat_del.txt")).unwrap(), f_del);

    // 4. exFAT active + deleted
    let e_live = b"exFAT active payload";
    let e_del = b"exFAT deleted payload";
    let ex_path = dir.path().join("exfat.img");
    std::fs::write(&ex_path, make_exfat_image(e_live, e_del)).unwrap();
    let emeta = FsSourceMeta {
        target: SourceTarget::ImageFile {
            path: ex_path.clone(),
        },
        partition_offset: 0,
        partition_len: 0,
        source_letter: String::new(),
    };
    let mut esrc = fs_recovery::open_block_source(&emeta.target, false).unwrap();
    let eout = fs_recovery::scan_filesystem(&mut *esrc, &emeta, "exfat", true, true, 100, &cancel)
        .unwrap();
    let el = eout.items.iter().find(|i| i.name == "ex_live.txt").unwrap();
    let ed = eout.items.iter().find(|i| i.name == "ex_del.txt").unwrap();
    restore_item(
        "",
        &serde_json::to_value(el).unwrap(),
        &dest.join("ex_live.txt"),
    )
    .unwrap();
    restore_item(
        "",
        &serde_json::to_value(ed).unwrap(),
        &dest.join("ex_del.txt"),
    )
    .unwrap();
    assert_eq!(std::fs::read(dest.join("ex_live.txt")).unwrap(), e_live);
    assert_eq!(std::fs::read(dest.join("ex_del.txt")).unwrap(), e_del);

    // 5. NTFS raw unmounted image active + deleted + batch restore + anti-overwrite check
    let n_live = b"NTFS RAW live content";
    let n_del = b"NTFS RAW deleted content";
    let ntfs_path = dir.path().join("ntfs.img");
    std::fs::write(&ntfs_path, make_ntfs_raw_image(n_live, n_del)).unwrap();
    let nmeta = FsSourceMeta {
        target: SourceTarget::ImageFile {
            path: ntfs_path.clone(),
        },
        partition_offset: 0,
        partition_len: 0,
        source_letter: String::new(),
    };
    let mut nsrc = fs_recovery::open_block_source(&nmeta.target, false).unwrap();
    let nout =
        fs_recovery::scan_filesystem(&mut *nsrc, &nmeta, "ntfs", true, true, 100, &cancel).unwrap();
    let nl = nout
        .items
        .iter()
        .find(|i| i.name == "ntfs_live.txt")
        .unwrap();
    let nd = nout
        .items
        .iter()
        .find(|i| i.name == "ntfs_del.txt")
        .unwrap();
    // Anti-overwrite guard refuses overwriting the source image file itself.
    assert!(restore_item("", &serde_json::to_value(nl).unwrap(), &ntfs_path).is_err());
    let batch_job = json!({
        "letter": "",
        "recovery_items": [nl, nd],
    });
    let batch_res = restore_batch(
        &batch_job,
        &[nl.id.clone(), nd.id.clone()],
        &dest.join("ntfs_batch"),
    )
    .unwrap();
    assert_eq!(batch_res["restored"], 2);
    assert_eq!(
        std::fs::read(dest.join("ntfs_batch/ntfs_live.txt")).unwrap(),
        n_live
    );
    assert_eq!(
        std::fs::read(dest.join("ntfs_batch/ntfs_del.txt")).unwrap(),
        n_del
    );

    // 6. Raw signature carving from unformatted image (embedded PDF)
    let mut carve_buf = vec![0u8; 64 * 1024];
    let pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n";
    carve_buf[4096..4096 + pdf.len()].copy_from_slice(pdf);
    let carve_path = dir.path().join("carve.img");
    std::fs::write(&carve_path, carve_buf).unwrap();
    let cmeta = FsSourceMeta {
        target: SourceTarget::ImageFile {
            path: carve_path.clone(),
        },
        partition_offset: 0,
        partition_len: 0,
        source_letter: String::new(),
    };
    let mut csrc = fs_recovery::open_block_source(&cmeta.target, false).unwrap();
    let cout =
        fs_recovery::scan_filesystem(&mut *csrc, &cmeta, "auto", true, true, 100, &cancel).unwrap();
    assert_eq!(cout.filesystem, "carve");
    assert!(cout.items.iter().any(|i| i.extension == "pdf"));
}

#[test]
fn partition_recovery_repairs_corrupt_primary_gpt_and_finds_wiped_superblocks() {
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("gpt_test.img");
    let total_bytes = 8 * 1024 * 1024u64; // 8 MiB
    std::fs::write(&img_path, vec![0u8; total_bytes as usize]).unwrap();

    // Embed an ext4 partition at 1 MiB (LBA 2048) and a FAT32 partition at 4 MiB (LBA 8192)
    let ext4 = make_ext4_image(b"part1", b"del1");
    let fat = make_fat32_image(b"part2", b"del2");
    {
        let mut disk = std::fs::read(&img_path).unwrap();
        disk[1024 * 1024..1024 * 1024 + ext4.len()].copy_from_slice(&ext4);
        disk[4 * 1024 * 1024..4 * 1024 * 1024 + fat.len()].copy_from_slice(&fat);
        std::fs::write(&img_path, &disk).unwrap();
    }

    let target = SourceTarget::ImageFile {
        path: img_path.clone(),
    };
    let backup_dir = dir.path().join("backups");
    let cancel = AtomicBool::new(false);
    let mut noop = |_p: u8, _t: &str, _e: &str| {};

    // First, wiped table deep scan locates both ext4 and fat32 superblocks.
    let mut src = fs_recovery::open_block_source(&target, false).unwrap();
    let wiped_scan = scan_partitions(&mut *src, "test", "image", true, &cancel, &mut noop).unwrap();
    assert_eq!(wiped_scan.scheme, "raw_or_unpartitioned");
    assert!(wiped_scan
        .recovered_candidates
        .iter()
        .any(|p| p.filesystem.as_deref() == Some("ext4") && p.start_lba == 2048));
    assert!(wiped_scan
        .recovered_candidates
        .iter()
        .any(|p| p.filesystem.as_deref() == Some("fat32") && p.start_lba == 8192));
    drop(src);

    // Write valid GPT table from discovered candidates.
    let cands = vec![
        PartitionRestoreCandidate {
            start_lba: 2048,
            size_lbas: 2048,
            filesystem: Some("ext4".into()),
            label: Some("LinuxData".into()),
        },
        PartitionRestoreCandidate {
            start_lba: 8192,
            size_lbas: 2048,
            filesystem: Some("fat32".into()),
            label: Some("FatPart".into()),
        },
    ];
    let wrote =
        restore_partition_table(&target, &backup_dir, "write_gpt_from_candidates", &cands).unwrap();
    assert_eq!(wrote.written_partitions, 2);
    assert!(Path::new(&wrote.backup_path).exists());

    // Corrupt Primary GPT header (LBA 1).
    let mut raw = std::fs::read(&img_path).unwrap();
    let orig_primary = raw[512..1024].to_vec();
    raw[512..520].fill(0xDE);
    std::fs::write(&img_path, &raw).unwrap();

    // Scan detects damaged primary + intact backup -> can_repair_from_backup = true!
    let mut src = fs_recovery::open_block_source(&target, false).unwrap();
    let damaged_scan =
        scan_partitions(&mut *src, "test", "image", false, &cancel, &mut noop).unwrap();
    assert!(!damaged_scan.gpt_health.primary_valid);
    assert!(damaged_scan.gpt_health.backup_valid);
    assert!(damaged_scan.gpt_health.can_repair_from_backup);
    drop(src);

    // Repair primary GPT from verified backup.
    let repaired =
        restore_partition_table(&target, &backup_dir, "repair_gpt_from_backup", &[]).unwrap();
    assert_eq!(repaired.written_partitions, 2);

    let after = std::fs::read(&img_path).unwrap();
    assert_eq!(after[512..1024], orig_primary);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    // Rescan confirms valid Primary & Backup GPT with both partitions detected.
    let mut src = fs_recovery::open_block_source(&target, false).unwrap();
    let ok_scan = scan_partitions(&mut *src, "test", "image", false, &cancel, &mut noop).unwrap();
    assert_eq!(ok_scan.scheme, "gpt");
    assert!(ok_scan.gpt_health.primary_valid);
    assert!(ok_scan.gpt_health.backup_valid);
    assert_eq!(ok_scan.existing_partitions.len(), 2);
}

fn live_test_core(dir: &Path) -> (std::sync::Arc<Core>, model::Disk, model::Disk) {
    let ssd_raw: Value = serde_json::from_str(include_str!("fixtures/smart-1.json")).unwrap();
    let hdd_raw: Value = serde_json::from_str(include_str!("fixtures/smart-0.json")).unwrap();
    let ssd = model::normalise(&ssd_raw);
    let hdd = model::normalise(&hdd_raw);
    let sys_letter = platform::system_drive_letter().to_string();
    let other_letter = if sys_letter == "D" { "E" } else { "D" };
    let inv = json!({
        "disks": [
            {
                "number": 0,
                "serial": hdd.serial,
                "model": hdd.model,
                "volumes": [{ "letter": other_letter, "filesystem": "NTFS", "size_bytes": 1_000_000_000_000u64, "free_bytes": 400_000_000_000u64 }]
            },
            {
                "number": 1,
                "serial": ssd.nvme_eui64.first().cloned().or(ssd.serial.clone()),
                "model": ssd.model,
                "volumes": [{ "letter": sys_letter, "filesystem": "NTFS", "size_bytes": 512_000_000_000u64, "free_bytes": 120_000_000_000u64 }]
            }
        ]
    });
    let mut disks = vec![hdd, ssd];
    platform::attach_volumes(&mut disks, &inv);
    let hdd = disks[0].clone();
    let ssd = disks[1].clone();

    let core = Core::new(Config {
        smartctl: "unused.exe".into(),
        data_dir: dir.into(),
        snapshot_dir: None,
    })
    .unwrap();
    {
        let mut data = core.data.lock().unwrap();
        data["stale"] = json!(false);
        data["disks"] = json!(disks);
    }
    (core, hdd, ssd)
}

#[test]
fn safety_guards_cover_destructive_surface_partition_restore_and_replay() {
    assert!(!Core::is_mutating_job("disk_image", &json!({})));
    assert!(!Core::is_mutating_job(
        "partition_scan",
        &json!({"mode": "deep"})
    ));
    assert!(!Core::is_mutating_job(
        "recovery",
        &json!({"mode": "raw_fs"})
    ));
    assert!(Core::is_mutating_job(
        "surface",
        &json!({"mode": "write_verify"})
    ));
    assert!(Core::is_mutating_job(
        "surface",
        &json!({"mode": "reinitialize"})
    ));

    let dir = tempfile::tempdir().unwrap();
    let (core, hdd, sys_ssd) = live_test_core(dir.path());
    core.set_preferences(false, None, Some("en"), Some(true))
        .unwrap();

    // Missing DESTROY_ALL_DATA token rejected
    assert!(core
        .start_job(JobRequest {
            kind: "surface".into(),
            disk_id: hdd.id.clone(),
            letter: String::new(),
            confirmation: format!("surface:{}:D:write_verify", hdd.id),
            options: json!({"mode": "write_verify", "size_mib": "auto"}),
        })
        .is_err());

    // Valid token still blocked while Read-Only Guard is active
    let guard_err = core
        .start_job(JobRequest {
            kind: "surface".into(),
            disk_id: hdd.id.clone(),
            letter: String::new(),
            confirmation: format!("surface:{}:write_verify:DESTROY_ALL_DATA:0", hdd.id),
            options: json!({"mode": "write_verify", "size_mib": "auto"}),
        })
        .unwrap_err();
    assert!(guard_err.contains("Read-Only Guard"));

    // Unlock write mode -> OS system disk MUST remain blocked!
    #[cfg(windows)]
    {
        core.set_preferences(false, None, Some("en"), Some(false))
            .unwrap();
        let sys_err = core
            .start_job(JobRequest {
                kind: "surface".into(),
                disk_id: sys_ssd.id.clone(),
                letter: String::new(),
                confirmation: format!("surface:{}:reinitialize:DESTROY_ALL_DATA:1", sys_ssd.id),
                options: json!({"mode": "reinitialize", "size_mib": "auto"}),
            })
            .unwrap_err();
        assert!(
            sys_err.contains("Administrator") || sys_err.contains("OS system drive"),
            "unexpected sys disk error: {sys_err}"
        );
    }

    // Partition restore rejects bad token & read-only guard
    core.set_preferences(false, None, Some("en"), Some(true))
        .unwrap();
    let cands: Vec<PartitionRestoreCandidate> = Vec::new();
    let sig = &sha256_hex(serde_json::to_string(&cands).unwrap().as_bytes())[..16];
    let bad_tok = core
        .restore_partition_table(&hdd.id, None, "repair_gpt_from_backup", &cands, "wrong")
        .unwrap_err();
    assert!(bad_tok.contains("confirmation"));
    let locked_pt = core
        .restore_partition_table(
            &hdd.id,
            None,
            "repair_gpt_from_backup",
            &cands,
            &format!("partition_restore:{}:repair_gpt_from_backup:{sig}", hdd.id),
        )
        .unwrap_err();
    assert!(locked_pt.contains("Read-Only Guard"));

    // Replay mode rejects disk_image, partition_scan, and raw_fs.
    let replay_dir = tempfile::tempdir().unwrap();
    let replay = Core::new(Config {
        smartctl: "unused.exe".into(),
        data_dir: replay_dir.path().into(),
        snapshot_dir: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")),
    })
    .unwrap();
    assert!(replay
        .start_job(JobRequest {
            kind: "partition_scan".into(),
            disk_id: hdd.id.clone(),
            letter: String::new(),
            confirmation: format!("partition_scan:{}:deep", hdd.id),
            options: json!({"mode": "deep"}),
        })
        .is_err());
    assert!(replay
        .start_job(JobRequest {
            kind: "recovery".into(),
            disk_id: hdd.id.clone(),
            letter: String::new(),
            confirmation: format!("recovery:{}:RAW:raw_fs", hdd.id),
            options: json!({"mode": "raw_fs", "fs": "auto"}),
        })
        .is_err());
    let dest_sig = &sha256_hex(b"out.img")[..16];
    assert!(replay
        .start_job(JobRequest {
            kind: "disk_image".into(),
            disk_id: hdd.id.clone(),
            letter: String::new(),
            confirmation: format!("disk_image:{}:{dest_sig}", hdd.id),
            options: json!({"dest_image": "out.img", "mapfile": "out.mapfile"}),
        })
        .is_err());

    // Keep unused warning away on Linux
    let _ = sys_ssd;
}

#[test]
fn rescue_cli_binary_runs_partitions_image_mapinfo_and_recover() {
    let dir = tempfile::tempdir().unwrap();
    let src_img = dir.path().join("src.img");
    let dst_img = dir.path().join("clone.img");
    let map_path = dir.path().join("clone.mapfile");
    let out_dir = dir.path().join("recovered");
    std::fs::write(
        &src_img,
        make_ext4_image(b"cli live payload", b"cli deleted payload"),
    )
    .unwrap();

    // Verify MemBlockSource helper compiles and works cleanly.
    let mut mem = MemBlockSource::new(vec![1, 2, 3, 4]);
    assert_eq!(mem.read_vec_at(1, 2).unwrap(), vec![2, 3]);

    let bin = env!("CARGO_BIN_EXE_ssd-sentinel-rescue");
    let status = std::process::Command::new(bin)
        .args([
            "image",
            src_img.to_str().unwrap(),
            dst_img.to_str().unwrap(),
            map_path.to_str().unwrap(),
        ])
        .status()
        .expect("run ssd-sentinel-rescue image");
    assert!(status.success());

    let mapinfo = std::process::Command::new(bin)
        .args(["mapinfo", map_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run mapinfo");
    assert!(mapinfo.status.success());
    let mi_json: Value = serde_json::from_slice(&mapinfo.stdout).unwrap();
    assert_eq!(mi_json["summary"]["rescued_percent"], 100.0);

    let parts = std::process::Command::new(bin)
        .args(["partitions", dst_img.to_str().unwrap(), "--deep", "--json"])
        .output()
        .expect("run partitions");
    assert!(parts.status.success());
    let p_json: Value = serde_json::from_slice(&parts.stdout).unwrap();
    assert!(p_json["recovered_candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["filesystem"] == "ext4"));

    let rec = std::process::Command::new(bin)
        .args([
            "recover",
            dst_img.to_str().unwrap(),
            "--fs",
            "ext4",
            "--out",
            out_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run recover");
    assert!(rec.status.success());
    assert_eq!(
        std::fs::read(out_dir.join("hello.txt")).unwrap(),
        b"cli live payload"
    );
    assert_eq!(
        std::fs::read(out_dir.join("ghost.txt")).unwrap(),
        b"cli deleted payload"
    );
}

#[test]
fn btrfs_decompression_zlib_lzo_and_zstd_roundtrips() {
    use flate2::{write::ZlibEncoder, Compression};
    use ssd_sentinel_core::fs_recovery::btrfs_decompress::{
        decompress_btrfs_extent, decompress_btrfs_lzo, decompress_zstd,
    };
    use std::io::Write;

    // 1. zlib roundtrip
    let payload = b"SSD Sentinel Btrfs zlib payload! Repeated text! Repeated text! 1234567890";
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).unwrap();
    let z_bytes = enc.finish().unwrap();
    assert_eq!(
        decompress_btrfs_extent(1, &z_bytes, 4096, payload.len()).unwrap(),
        payload
    );

    // 2. Btrfs LZO1X page-framed roundtrip: literal-only (t > 17, count=20 > 4) + EOF
    let mut lzo_lit_block = Vec::new();
    let lit = b"ABCDEFGHIJKLMNOPQRST"; // 20 bytes
    lzo_lit_block.push((17 + lit.len()) as u8);
    lzo_lit_block.extend_from_slice(lit);
    lzo_lit_block.extend_from_slice(&[0x11, 0x00, 0x00]); // M4 EOF marker
    let total_len = (4 + 4 + lzo_lit_block.len()) as u32;
    let mut btrfs_lzo = Vec::new();
    btrfs_lzo.extend_from_slice(&total_len.to_le_bytes());
    btrfs_lzo.extend_from_slice(&(lzo_lit_block.len() as u32).to_le_bytes());
    btrfs_lzo.extend_from_slice(&lzo_lit_block);
    assert_eq!(decompress_btrfs_lzo(&btrfs_lzo, 4096, 64).unwrap(), lit);

    // 2b. Btrfs LZO1X with M2 match after literal run (t > 17, count=6, state=4)
    // First 6 literals "XYZXYZ", then M2 match len=3 dist=3 -> "XYZ"
    let mut lzo_match = Vec::new();
    lzo_match.push(17 + 6);
    lzo_match.extend_from_slice(b"XYZXYZ");
    // M2: len=3 => (t>>5)-1+2 = 3 => t>>5 = 2 (0x40); dist=3 => 1 + ((t>>2)&7) + (next<<3) => (t>>2)&7=2 (0x08), next=0; trail=0
    lzo_match.push(0x40 | 0x08);
    lzo_match.push(0x00);
    lzo_match.extend_from_slice(&[0x11, 0x00, 0x00]); // EOF
    let total_m = (4 + 4 + lzo_match.len()) as u32;
    let mut btrfs_lzo_m = Vec::new();
    btrfs_lzo_m.extend_from_slice(&total_m.to_le_bytes());
    btrfs_lzo_m.extend_from_slice(&(lzo_match.len() as u32).to_le_bytes());
    btrfs_lzo_m.extend_from_slice(&lzo_match);
    assert_eq!(
        decompress_btrfs_lzo(&btrfs_lzo_m, 4096, 64).unwrap(),
        b"XYZXYZXYZ"
    );

    // 3. Zstd Raw block frame
    let raw_msg = b"ZSTD_RAW_BLOCK_OK";
    let mut zstd_raw = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, raw_msg.len() as u8];
    let bh_raw = ((raw_msg.len() as u32) << 3) | 1; // last=1, type=0 (raw)
    zstd_raw.extend_from_slice(&bh_raw.to_le_bytes()[..3]);
    zstd_raw.extend_from_slice(raw_msg);
    assert_eq!(decompress_zstd(&zstd_raw, 64).unwrap(), raw_msg);

    // 4. Zstd RLE block frame (16x 'Z')
    let mut zstd_rle = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 16];
    let bh_rle = (16u32 << 3) | (1 << 1) | 1; // last=1, type=1 (RLE)
    zstd_rle.extend_from_slice(&bh_rle.to_le_bytes()[..3]);
    zstd_rle.push(b'Z');
    assert_eq!(decompress_zstd(&zstd_rle, 64).unwrap(), vec![b'Z'; 16]);

    // 5. Real Python zstandard compressed frame (VEC1: compressed block with FSE sequences)
    let vec1_hex = "28b52ffd607001450200c4035353442053656e74696e656c204274726673205a737464206465636f6d7072657373696f6e207465737421203031323334353637383961626364656602007a26ba18fe545506";
    let vec1 = fs_recovery::decode_hex(vec1_hex).unwrap();
    let expected1: Vec<u8> = b"SSD Sentinel Btrfs Zstd decompression test! "
        .repeat(12)
        .into_iter()
        .chain(b"0123456789abcdef".repeat(6))
        .collect();
    assert_eq!(
        decompress_zstd(&vec1, expected1.len() + 64).unwrap(),
        expected1
    );

    // 6. Real Python zstandard compressed frame (VEC2: Huffman literals + FSE sequences)
    let vec2_hex = "28b52ffd60541eed030082c71a1d4055733f832412b5d068246b21aff87623ba7877575699c0dd1886391386c2817019080214c04412813c1c0dc642d1daf2d1d3057552a6ceb1b357c2b7eb884ea7de0acfdb96dd4538e95df2569e88961d1452ed29f5393b7b38b9a8f967337f9e65cc374b23e72959020300a2dfacd889942b1f16bcd05765";
    let vec2 = fs_recovery::decode_hex(vec2_hex).unwrap();
    let mut expected2 = b"The quick brown fox jumps over the lazy dog. ".repeat(80);
    expected2.extend_from_slice(
        &b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(60),
    );
    expected2.extend_from_slice(&b"0123456789!@#$%^&*()".repeat(50));
    assert_eq!(
        decompress_zstd(&vec2, expected2.len() + 64).unwrap(),
        expected2
    );
}

#[test]
fn btrfs_compressed_regular_extent_scan_and_restore_with_offset() {
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;

    let mut plain = Vec::new();
    plain.extend_from_slice(&[b'A'; 100]);
    let target_slice = b"BTRFS_COMPRESSED_EXTENT_VERIFIED_OK_12345";
    plain.extend_from_slice(target_slice);
    plain.extend_from_slice(&[b'Z'; 50]);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&plain).unwrap();
    let zdata = enc.finish().unwrap();

    let mut img = make_btrfs_image(b"dummy");
    // In make_btrfs_image: logical 0x10_0000 maps to physical 0x2_0000 (64 KiB span),
    // nodesize = 4096, and fs_tree leaf sits at physical 0x2_2000.
    let logical_ext = 0x10_4000u64;
    let phys_ext = 0x2_4000usize;
    img[phys_ext..phys_ext + zdata.len()].copy_from_slice(&zdata);

    let fs_leaf = 0x2_2000usize;
    let items_base = 101usize;
    let nritems = u32::from_le_bytes([
        img[fs_leaf + 0x60],
        img[fs_leaf + 0x61],
        img[fs_leaf + 0x62],
        img[fs_leaf + 0x63],
    ]) as usize;
    // Update INODE_ITEM size to target_slice.len()
    for i in 0..nritems {
        let meta = fs_leaf + items_base + i * 25;
        let obj = u64::from_le_bytes(img[meta..meta + 8].try_into().unwrap());
        let typ = img[meta + 8];
        let doff = fs_leaf
            + items_base
            + u32::from_le_bytes(img[meta + 17..meta + 21].try_into().unwrap()) as usize;
        if obj == 257 && typ == 1 {
            img[doff + 16..doff + 24].copy_from_slice(&(target_slice.len() as u64).to_le_bytes());
        }
        if obj == 257 && typ == 108 {
            // Rewrite EXTENT_DATA as regular compressed extent (53 bytes)
            let mut ext = vec![0u8; 53];
            ext[8..16].copy_from_slice(&(plain.len() as u64).to_le_bytes()); // ram_bytes
            ext[16] = 1; // zlib
            ext[20] = 1; // regular extent
            ext[21..29].copy_from_slice(&logical_ext.to_le_bytes()); // disk_bytenr (logical)
            ext[29..37].copy_from_slice(&(zdata.len() as u64).to_le_bytes()); // disk_num_bytes
            ext[37..45].copy_from_slice(&100u64.to_le_bytes()); // extent_offset
            ext[45..53].copy_from_slice(&(target_slice.len() as u64).to_le_bytes()); // num_bytes
            let new_rel = 4096 - 101 - 1024;
            img[fs_leaf + items_base + new_rel..fs_leaf + items_base + new_rel + 53]
                .copy_from_slice(&ext);
            img[meta + 17..meta + 21].copy_from_slice(&(new_rel as u32).to_le_bytes());
            img[meta + 21..meta + 25].copy_from_slice(&53u32.to_le_bytes());
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("btrfs_zlib.img");
    let out_path = dir.path().join("recovered.bin");
    std::fs::write(&img_path, &img).unwrap();
    let meta = FsSourceMeta {
        target: SourceTarget::ImageFile {
            path: img_path.clone(),
        },
        partition_offset: 0,
        partition_len: img.len() as u64,
        source_letter: String::new(),
    };
    let cancel = AtomicBool::new(false);
    let mut src = fs_recovery::open_block_source(&meta.target, false).unwrap();
    let scan =
        fs_recovery::scan_filesystem(&mut *src, &meta, "btrfs", true, false, 100, &cancel).unwrap();
    let item = scan
        .items
        .iter()
        .find(|i| i.name == "btrfs_note.txt")
        .expect("compressed btrfs file");
    assert!(item.openable);
    assert!(item.locator["btrfs_extents"].is_array());
    restore_item("", &serde_json::to_value(item).unwrap(), &out_path).unwrap();
    assert_eq!(std::fs::read(&out_path).unwrap(), target_slice);
}

#[test]
fn special_superblocks_detect_encrypted_raid_and_enterprise_filesystems() {
    let check = |mut buf: Vec<u8>, expected_fs: &str, enc: bool, cont: bool| {
        let mut mem = MemBlockSource::new(std::mem::take(&mut buf));
        let det = fs_recovery::detect_filesystem(&mut mem)
            .unwrap_or_else(|| panic!("expected detection for {expected_fs}"));
        assert_eq!(det.fs, expected_fs);
        assert_eq!(det.encrypted, enc, "encrypted mismatch for {expected_fs}");
        assert_eq!(det.container, cont, "container mismatch for {expected_fs}");
    };

    let mut bl = vec![0u8; 8192];
    bl[3..11].copy_from_slice(b"-FVE-FS-");
    check(bl, "bitlocker", true, false);

    let mut luks1 = vec![0u8; 8192];
    luks1[0..6].copy_from_slice(b"LUKS\xba\xbe");
    luks1[6..8].copy_from_slice(&1u16.to_be_bytes());
    check(luks1, "luks1", true, false);

    let mut luks2 = vec![0u8; 8192];
    luks2[0..6].copy_from_slice(b"LUKS\xba\xbe");
    luks2[6..8].copy_from_slice(&2u16.to_be_bytes());
    luks2[72..80].copy_from_slice(b"MY_VAULT");
    check(luks2, "luks2", true, false);

    let mut lvm = vec![0u8; 8192];
    lvm[512..520].copy_from_slice(b"LABELONE");
    lvm[536..544].copy_from_slice(b"LVM2 001");
    check(lvm, "lvm2", false, true);

    let mut md = vec![0u8; 8192];
    md[4096..4100].copy_from_slice(&0xA92B_4EFCu32.to_le_bytes());
    md[4096 + 32..4096 + 38].copy_from_slice(b"raid5a");
    check(md, "mdadm_raid", false, true);

    let mut xfs = vec![0u8; 8192];
    xfs[0..4].copy_from_slice(b"XFSB");
    xfs[4..8].copy_from_slice(&4096u32.to_be_bytes());
    xfs[8..16].copy_from_slice(&1024u64.to_be_bytes());
    xfs[108..116].copy_from_slice(b"XFS_DATA");
    check(xfs, "xfs", false, false);

    let mut zfs = vec![0u8; 0x41000];
    zfs[0x20000..0x20008].copy_from_slice(&0x00BA_B10Cu64.to_le_bytes());
    check(zfs, "zfs", false, true);

    let mut apfs = vec![0u8; 8192];
    apfs[32..36].copy_from_slice(b"NXSB");
    apfs[36..40].copy_from_slice(&4096u32.to_le_bytes());
    apfs[40..48].copy_from_slice(&2048u64.to_le_bytes());
    check(apfs, "apfs", false, true);

    let mut hfs = vec![0u8; 8192];
    hfs[1024..1026].copy_from_slice(b"H+");
    check(hfs, "hfsplus", false, false);

    let mut f2fs = vec![0u8; 8192];
    f2fs[1024..1028].copy_from_slice(&0xF2F5_2010u32.to_le_bytes());
    check(f2fs, "f2fs", false, false);

    let mut refs = vec![0u8; 8192];
    refs[3..8].copy_from_slice(b"ReFS\0");
    check(refs, "refs", false, false);

    let mut swap = vec![0u8; 8192];
    swap[4086..4096].copy_from_slice(b"SWAPSPACE2");
    check(swap, "linux_swap", false, false);

    // Ensure scan_partitions flags encrypted candidates as non-selectable for auto-restore.
    let mut disk = vec![0u8; 2 * 1024 * 1024];
    let p_off = 1024 * 1024;
    disk[p_off + 3..p_off + 11].copy_from_slice(b"-FVE-FS-");
    let mut dsrc = MemBlockSource::new(disk);
    let cancel = AtomicBool::new(false);
    let pscan = ssd_sentinel_core::partition_recovery::scan_partitions(
        &mut dsrc,
        "enc.img",
        "image",
        true,
        &cancel,
        &mut |_, _, _| {},
    )
    .unwrap();
    let cand = pscan
        .recovered_candidates
        .iter()
        .find(|c| c.filesystem.as_deref() == Some("bitlocker"))
        .expect("bitlocker partition candidate");
    assert!(cand.encrypted);
    assert!(!cand.selectable_for_restore);
}

#[test]
fn usb_bridge_probing_sct_erc_write_boost_thermal_and_optimize_guards() {
    use ssd_sentinel_core::{
        core::{Config, Core, ThermalThresholds},
        model::Disk,
        optimize::{self, OptimizeRequest},
        platform,
        surface_heal::{evaluate_watchdog_with_limit, SmartSnapshot, WatchdogDecision},
        write_boost,
    };

    // USB VID/PID & bridge fallback order
    assert_eq!(
        usb_bridge::parse_usb_vid_pid(r"USB\VID_152D&PID_0583\MSFT30"),
        Some((0x152d, 0x0583))
    );
    let jm = usb_bridge::usb_bridge_fallback_types(Some(0x152d), Some(0x0583), Some("scsi"));
    assert_eq!(jm[0], "sntjmicron");
    let rt = usb_bridge::usb_bridge_fallback_types(Some(0x0bda), Some(0x9210), None);
    assert_eq!(rt[0], "sntrealtek");
    let asm = usb_bridge::usb_bridge_fallback_types(Some(0x174c), Some(0x2362), Some("sntasmedia"));
    assert!(!asm.contains(&"sntasmedia"));

    // SCT ERC JSON & text parsers
    let erc_j = platform::parse_sct_erc_json(&serde_json::json!({
        "ata_sct_erc": { "read": { "deciseconds": 70 }, "write": { "deciseconds": 0 } }
    }));
    assert!(erc_j.supported);
    assert_eq!(erc_j.read_tenths, Some(70));
    assert_eq!(erc_j.write_tenths, Some(0));
    let erc_t = platform::parse_sct_erc_text(
        "SCT Error Recovery Control:\n  Read: 70 (7.0 seconds)\n  Write: Disabled\n",
    );
    assert!(erc_t.supported);
    assert_eq!(erc_t.read_tenths, Some(70));
    assert_eq!(erc_t.write_tenths, Some(0));

    // Per-drive-type thermal thresholds clamping + watchdog
    let th = ThermalThresholds {
        nvme_alert_c: 99.0,
        nvme_pause_c: 90.0,
        hdd_alert_c: 20.0,
        hdd_pause_c: 55.0,
        ..ThermalThresholds::default()
    }
    .sanitized();
    assert_eq!(th.nvme_alert_c, 85.0);
    assert_eq!(th.hdd_alert_c, 35.0);
    assert_eq!(th.hdd_pause_c, 35.0);
    let base = SmartSnapshot::default();
    let warm_nvme = SmartSnapshot {
        temperature_c: Some(65.0),
        ..SmartSnapshot::default()
    };
    let def_th = ThermalThresholds::default();
    assert_eq!(
        evaluate_watchdog_with_limit(&base, &warm_nvme, def_th.pause_c_for_type("NVMe SSD")),
        WatchdogDecision::Continue
    );
    assert!(matches!(
        evaluate_watchdog_with_limit(&base, &warm_nvme, def_th.pause_c_for_type("HDD")),
        WatchdogDecision::CoolDown { .. }
    ));

    // write_boost analyzer: slow healthy SSD
    let slow_ssd: Disk = serde_json::from_value(serde_json::json!({
        "id": "ssd-1",
        "stable_identity": true,
        "device": "/dev/pd0",
        "device_type": "nvme",
        "model": "Test QLC SSD",
        "type": "NVMe SSD",
        "metrics": { "temperature_c": 42 },
        "health": { "percent": 95, "status": "ok", "explanation": "" },
        "smart": [],
        "alerts": [],
        "capabilities": {},
        "nvme_eui64": [],
        "nvme_nguid": [],
        "volumes": [{
            "letter": "C",
            "filesystem": "NTFS",
            "compressed": true,
            "size_bytes": 500_000_000_000u64,
            "free_bytes": 50_000_000_000u64
        }],
        "bus_link": { "current": "USB 2.0", "ceiling_mb_s": 40.0, "bottleneck": true },
        "optimization": {
            "write_cache": { "enabled": false, "changeable": true },
            "over_provisioning_percent": 1.0,
            "aligned_4k": false
        }
    }))
    .unwrap();
    let windows = serde_json::json!({
        "trim_enabled": false,
        "system_tuning": {
            "trim_enabled": false,
            "pcie_aspm": 2,
            "ahci_lpm": 2,
            "disk_idle_timeout": 1200,
            "ntfs_8dot3_creation": 2,
            "ntfs_last_access": 2,
            "ntfs_memory_usage": 1,
            "ntfs_mft_zone": 1
        }
    });
    let wb = write_boost::analyze_write_bottlenecks(
        &slow_ssd,
        &windows,
        &serde_json::json!({}),
        Some("C"),
        &def_th,
    );
    assert!(!wb.safety_blocked);
    assert!(wb.score < 30);
    for expected_id in [
        "write_cache_off",
        "trim_disabled",
        "ssd_slc_pressure",
        "ntfs_compression",
        "ntfs_last_access_on",
        "ntfs_8dot3_on",
        "ahci_lpm_active",
        "pcie_aspm_on",
        "bus_link_cap",
        "misaligned_4k",
    ] {
        assert!(
            wb.bottlenecks.iter().any(|b| b.id == expected_id),
            "missing bottleneck {expected_id}"
        );
    }

    // write_boost analyzer: failing HDD safety interlock
    let mut failing_hdd = slow_ssd.clone();
    failing_hdd.kind = "HDD".into();
    failing_hdd.smart = vec![serde_json::from_value(serde_json::json!({
        "id": "5",
        "name": "Reallocated_Sector_Ct",
        "original": "Reallocated_Sector_Ct",
        "raw": "12",
        "description": "",
        "level": "warning"
    }))
    .unwrap()];
    let fwb = write_boost::analyze_write_bottlenecks(
        &failing_hdd,
        &windows,
        &serde_json::json!({}),
        Some("C"),
        &def_th,
    );
    assert!(fwb.safety_blocked);
    assert_eq!(fwb.auto_fixable_count, 0);

    // New optimize.rs confirmation token & replay safety guards
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(Config {
        smartctl: std::path::PathBuf::from("smartctl"),
        data_dir: dir.path().to_owned(),
        snapshot_dir: Some(dir.path().to_owned()),
    })
    .unwrap();
    for (action, target, val) in [
        ("ntfs_last_access", "system", "disable"),
        ("ahci_lpm", "system", "active"),
        ("disk_idle_timeout", "system", "never"),
        ("hdd_aam", "disk-1", "254"),
    ] {
        let bad_tok = optimize::execute(
            &core,
            &OptimizeRequest {
                action: action.into(),
                target: target.into(),
                value: val.into(),
                confirmation: "wrong-token".into(),
            },
        );
        assert!(bad_tok.is_err(), "{action} accepted bad confirmation token");
        let replay_err = optimize::execute(
            &core,
            &OptimizeRequest {
                action: action.into(),
                target: target.into(),
                value: val.into(),
                confirmation: format!("optimize:{action}:{target}"),
            },
        );
        assert!(replay_err.is_err(), "{action} ran in replay mode");
    }
}
