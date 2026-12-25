//! Read-only file recovery scanning (`$MFT`, VSS shadow copies, Recycle Bin / XDG Trash, header
//! carving) and SHA-256-verified external-volume restoration with anti-overwrite guards.

#[cfg(test)]
use crate::forensics::AppDataEntry;
#[cfg(any(windows, test))]
use crate::forensics::ForensicAppTrace;
use crate::{
    core::{lock, Core, JobRequest},
    forensics,
    jobs::{cancelled, phase_bi},
    media_repair,
    model::Disk,
    platform,
};
use serde_json::{json, Value};
#[cfg(any(windows, target_os = "linux"))]
use sha2::{Digest, Sha256};
#[cfg(any(windows, target_os = "linux"))]
use std::io::Write;
#[cfg(windows)]
use std::sync::atomic::Ordering;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::Instant,
};

mod bundles;
mod carving;
mod classifier;
mod codecs;
mod mft;
mod names_vol;
mod pe_intel;
mod preview;
mod priority;
mod ranking;
mod recycle_bin;
mod recycle_scan;
mod restore;
mod types;
#[cfg(test)]
use types::WINDOWS_EPOCH_OFFSET_100NS;

pub use bundles::build_deleted_app_bundles;
pub use carving::{classify_buffer_ai, detect_carved_signature, inspect_media_bytes};
pub use classifier::{
    category_for_extension, category_for_file, is_dev_project_file, is_env_filename,
    is_junk_noise_path, is_sensitive_dev_file,
};
#[cfg(target_os = "linux")]
use codecs::decode_hex;
#[cfg(windows)]
use codecs::decode_utf16le;
#[cfg(any(windows, target_os = "linux", test))]
use codecs::encode_hex;
pub use codecs::filetime_to_rfc3339;
#[cfg(any(windows, target_os = "linux"))]
use mft::extract_mft_runs;
pub use mft::{decode_ntfs_data_runs, parse_mft_entry, parse_mft_record, reconstruct_mft_path};
#[cfg(test)]
use names_vol::drive_letter_of;
use names_vol::sanitize_filename;
pub use names_vol::{extension_of, semantic_name_from_bytes};
pub use pe_intel::{
    analyze_pe_binary, extract_pe_metadata, extract_utf16_version_field, shannon_entropy,
};
pub use preview::{mask_sensitive_lines, preview_item};
pub(crate) use ranking::annotate_recovery_file_kinds;
use ranking::prioritize_recovery_results;
#[cfg(any(windows, target_os = "linux"))]
use ranking::{candidate_priority, limit_mft_candidates, MftCandidate};
pub use recycle_bin::parse_recycle_i_bytes;
use recycle_scan::scan_recycle_bin;
pub use recycle_scan::scan_recycle_bin_dir;
#[cfg(target_os = "linux")]
use recycle_scan::{build_recycle_file_item, walk_recycled_dir};
pub use restore::{restore_batch, restore_item};
#[cfg(windows)]
use types::MAX_APPS;
#[cfg(test)]
use types::MAX_RESULTS;
pub use types::{
    CarvedSignature, DeletedAppBundle, MftEntry, ParsedMftDeleted, PeIntelligence, RecoveredItem,
};
use types::{
    FULL_SCAN_CAP_BYTES, MAX_CARVED_ITEMS, MAX_MEDIA_INSPECT_BYTES, MAX_MFT_COLLECT, MAX_MFT_DIRS,
    MAX_RESTORE_BYTES, MAX_SYSTEM_CARVED,
};

pub fn run(core: &Core, request: &JobRequest, disk: &Disk, root: &Path) -> Result<(), String> {
    let mode = request.options["mode"].as_str().unwrap_or("quick");
    if mode == "deep" && !platform::is_admin() {
        #[cfg(target_os = "linux")]
        if !linux_rec::can_read_volume_device(&request.letter) {
            return Err("Derin ham sektör imza kazıma taraması Yönetici yetkisi veya aygıt okuma izni gerektirir.".into());
        }
        #[cfg(not(target_os = "linux"))]
        return Err("Derin ham sektör imza kazıma taraması Yönetici yetkisi gerektirir.".into());
    }
    let is_ssd = disk.kind != "HDD";
    let mut items = Vec::new();
    let mut mft_scanned = 0u64;
    let mut dir_map: HashMap<u64, (u64, String)> = HashMap::new();
    #[allow(unused_mut)]
    let mut usn_deleted_count = 0usize;
    let mut indx_ghost_count = 0usize;

    #[cfg(target_os = "linux")]
    phase_bi(
        core,
        "1/5 · XDG Çöp Kutusu, Btrfs/ZFS/Timeshift anlık görüntüleri ve Linux adli kaynakları taranıyor",
        "1/5 · Scanning XDG Trash, Btrfs/ZFS/Timeshift snapshots and Linux forensic sources",
    );
    #[cfg(not(target_os = "linux"))]
    phase_bi(
        core,
        "1/5 · Geri Dönüşüm Kutusu (dosya & klasörler), VSS Gölge Kopyaları ve adli kaynaklar taranıyor",
        "1/5 · Scanning Recycle Bin (files & folders), VSS shadow copies and forensic sources",
    );
    items.extend(scan_recycle_bin(core, root, &request.letter, is_ssd));

    // Also inspect SystemDrive $Recycle.Bin for deleted apps/installers if user scanned a secondary drive
    #[cfg(windows)]
    {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let sys_letter = sys_drive.trim_end_matches(':').to_ascii_uppercase();
        if !sys_letter.eq_ignore_ascii_case(&request.letter) {
            let sys_root = PathBuf::from(format!("{sys_letter}:\\"));
            let cancel_fn =
                || core.job_cancel.load(Ordering::SeqCst) || core.stop.load(Ordering::SeqCst);
            items.extend(scan_recycle_bin_dir(
                &sys_root,
                &sys_letter,
                true,
                true,
                &cancel_fn,
            ));
        }
    }

    #[allow(unused_mut)]
    let mut forensic = forensics::collect_forensic_sweep(&request.letter);
    let mut vss_by_path: HashMap<String, String> = HashMap::new();
    let mut head_probe = vec![0u8; 64 * 1024];

    for vf in &forensic.vss_files {
        let ext = extension_of(&vf.original_path);
        let n = File::open(&vf.vss_path)
            .and_then(|mut f| f.read(&mut head_probe))
            .unwrap_or(0);
        let sample = &head_probe[..n];
        let pe = analyze_pe_binary(sample);
        let (cat, mut sub_type) = category_for_file(&ext, &vf.original_path, sample, pe.as_ref());
        let (media_status, openable, repair_note, dims) =
            if media_repair::is_supported_media_ext(&ext) {
                let media_buf = if vf.size_bytes <= MAX_MEDIA_INSPECT_BYTES as u64 {
                    std::fs::read(&vf.vss_path).unwrap_or_else(|_| sample.to_vec())
                } else {
                    sample.to_vec()
                };
                inspect_media_bytes(&ext, &media_buf, vf.size_bytes, true)
            } else {
                (None, true, None, None)
            };
        if let Some((w, h)) = dims {
            if !sub_type.contains('×') {
                sub_type = format!("{sub_type} ({w}×{h})");
            }
        }
        let name = Path::new(&vf.original_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("dosya")
            .to_owned();
        let id = format!("vss-{}", uuid::Uuid::new_v4().simple());
        vss_by_path.insert(vf.original_path.to_ascii_lowercase(), id.clone());
        items.push(RecoveredItem {
            id,
            name,
            original_path: vf.original_path.clone(),
            extension: ext,
            category: cat.to_owned(),
            sub_type,
            product_name: pe.as_ref().and_then(|p| p.product_name.clone()),
            publisher: pe.as_ref().and_then(|p| p.company_name.clone()),
            size_bytes: vf.size_bytes,
            deleted_at: vf.modified_at.clone(),
            source: "vss_shadow".into(),
            confidence: if openable { 100 } else { 15 },
            status_label: "VSS Gölge Kopya (%100 Sağlam · TRIM Korumalı)".into(),
            entropy: shannon_entropy(&sample[..n.min(4096)]),
            trim_zeroed: false,
            ai_summary: "Windows Volume Shadow Copy anlık görüntüsünde eksiksiz bulundu; SSD TRIM'den etkilenmeden %100 kurtarılabilir.".into(),
            source_letter: vf.drive_letter.clone(),
            locator: json!({"src_path": vf.vss_path}),
            media_status,
            openable,
            repair_note,
        });
    }
    for msi in &forensic.cached_msis {
        let fname = format!("{}.msi", sanitize_filename(&msi.product_name));
        let msi_letter = forensics::extract_drive_letter(&msi.msi_path)
            .unwrap_or_else(|| request.letter.clone());
        items.push(RecoveredItem {
            id: format!("msi-{}", uuid::Uuid::new_v4().simple()),
            name: fname,
            original_path: msi.msi_path.clone(),
            extension: "msi".into(),
            category: "exe_setup".into(),
            sub_type: "Windows Installer Önbelleği (.msi)".into(),
            product_name: Some(msi.product_name.clone()),
            publisher: msi.publisher.clone(),
            size_bytes: msi.size_bytes,
            deleted_at: None,
            source: "installer_cache".into(),
            confidence: 100,
            status_label: "MSI Kurulum Önbelleği (%100 Sağlam)".into(),
            entropy: 6.0,
            trim_zeroed: false,
            ai_summary:
                "C:\\Windows\\Installer gizli kurulum önbelleğinden doğrudan yeniden kurulabilir."
                    .into(),
            source_letter: msi_letter,
            locator: json!({"src_path": msi.msi_path}),
            media_status: None,
            openable: true,
            repair_note: None,
        });
    }
    lock(&core.job)["progress"] = json!(15);

    #[cfg(windows)]
    {
        if platform::is_admin()
            && disk
                .volumes
                .iter()
                .any(|v| v["letter"] == request.letter && v["filesystem"] == "NTFS")
        {
            phase_bi(core, "2/5 · NTFS $MFT tam kapsam dizin ağacı ve $UsnJrnl:$J silinme günlüğü okunuyor", "2/5 · Reading the full NTFS $MFT directory tree and the $UsnJrnl:$J deletion journal");
            let max_records = if mode == "deep" { 1_200_000 } else { 350_000 };
            if let Ok((mft_items, scanned, dirs)) = win::scan_ntfs_mft(
                core,
                &request.letter,
                mode == "apps_only",
                mode == "dev",
                is_ssd,
                max_records,
            ) {
                items.extend(mft_items);
                mft_scanned = scanned;
                dir_map = dirs;
            }
            // Enrich & supplement with NTFS $UsnJrnl:$J deleted records (DFIR)
            let usn_records = forensics::read_usn_deleted_records(&request.letter, 400);
            usn_deleted_count = usn_records.len();
            let mut mft_ts_map: HashMap<u64, String> = HashMap::new();
            let mut existing_paths: HashSet<String> = items
                .iter()
                .map(|i| i.original_path.to_ascii_lowercase())
                .collect();
            for rec in &usn_records {
                if let Some(ref ts) = rec.deleted_at {
                    mft_ts_map.entry(rec.file_ref).or_insert_with(|| ts.clone());
                }
            }
            for item in &mut items {
                if let Some(mft_str) = item.id.strip_prefix("mft-") {
                    if let Ok(rec_idx) = mft_str.parse::<u64>() {
                        if let Some(usn_ts) = mft_ts_map.get(&rec_idx) {
                            item.deleted_at = Some(usn_ts.clone());
                        }
                    }
                }
            }
            let mut usn_added = 0usize;
            for rec in usn_records {
                if usn_added >= 80 {
                    break;
                }
                let ext = extension_of(&rec.file_name);
                let full_path =
                    reconstruct_mft_path(&request.letter, rec.parent_ref, &rec.file_name, &dir_map);
                if is_junk_noise_path(&full_path, &ext) {
                    continue;
                }
                if mode == "apps_only" && !matches!(ext.as_str(), "exe" | "msi" | "msix") {
                    continue;
                }
                if mode == "dev" && !is_dev_project_file(&full_path, &ext) {
                    continue;
                }
                if existing_paths.insert(full_path.to_ascii_lowercase()) {
                    let (cat, sub_type) = category_for_file(&ext, &full_path, &[], None);
                    if cat == "system_lib" || cat == "other" {
                        continue;
                    }
                    usn_added += 1;
                    items.push(RecoveredItem {
                        id: format!("usn-{}-{}", rec.file_ref, usn_added),
                        name: rec.file_name,
                        original_path: full_path,
                        extension: ext,
                        category: cat.to_owned(),
                        sub_type,
                        product_name: None,
                        publisher: None,
                        size_bytes: 0,
                        deleted_at: rec.deleted_at,
                        source: "usn_journal".into(),
                        confidence: 35,
                        status_label: "$UsnJrnl Silinme Kaydı (MFT Yeniden Kullanılmış)".into(),
                        entropy: 0.0,
                        trim_zeroed: false,
                        ai_summary: "NTFS $UsnJrnl:$J işlem günlüğünde silinme zamanı tespit edildi; içerik için Derin Sektör Kazıma önerilir.".into(),
                        source_letter: request.letter.clone(),
                        locator: json!({"metadata_only": true, "file_ref": rec.file_ref}),
                        media_status: None,
                        openable: true,
                        repair_note: None,
                    });
                }
            }
        }
        lock(&core.job)["progress"] = json!(45);

        if (mode == "deep" || mode == "apps_only") && platform::is_admin() {
            let size_mib = request.options["size_mib"].as_u64().unwrap_or(16_384);
            let budget_bytes = if size_mib == 0 {
                FULL_SCAN_CAP_BYTES
            } else if mode == "apps_only" {
                4 * 1024 * 1024 * 1024u64
            } else {
                size_mib * 1024 * 1024
            };
            phase_bi(
                core,
                if mode == "apps_only" {
                    "3/5 · Boş kümelerde kayıp EXE/MSI kurulum imzaları aranıyor"
                } else {
                    "3/5 · Derin boş sektör imza kazıma ve medya onarım analizi (PE / Foto / Video / Belge / $I30)"
                },
                if mode == "apps_only" {
                    "3/5 · Searching free clusters for lost EXE/MSI installer signatures"
                } else {
                    "3/5 · Deep free-sector signature carving and media repair analysis (PE / Photo / Video / Document / $I30)"
                },
            );
            if let Ok((carved, ghosts)) = win::scan_signature_carving(
                core,
                &request.letter,
                budget_bytes,
                mode == "apps_only",
                is_ssd,
                &dir_map,
            ) {
                indx_ghost_count = ghosts;
                items.extend(carved);
            }
        }
        lock(&core.job)["progress"] = json!(85);
    }

    #[cfg(target_os = "linux")]
    {
        let raw_readable = linux_rec::can_read_volume_device(&request.letter);
        let is_ntfs = disk.volumes.iter().any(|v| {
            v["letter"] == request.letter
                && v["filesystem"]
                    .as_str()
                    .is_some_and(|fs| fs.to_ascii_lowercase().contains("ntfs"))
        });
        if is_ntfs && (platform::is_admin() || raw_readable) {
            phase_bi(
                core,
                "2/5 · NTFS $MFT tam kapsam dizin ağacı okunuyor",
                "2/5 · Reading the full NTFS $MFT directory tree",
            );
            let max_records = if mode == "deep" { 1_200_000 } else { 350_000 };
            if let Ok((mft_items, scanned, dirs)) = linux_rec::scan_ntfs_mft(
                core,
                &request.letter,
                mode == "apps_only",
                mode == "dev",
                is_ssd,
                max_records,
            ) {
                items.extend(mft_items);
                mft_scanned = scanned;
                dir_map = dirs;
            }
        }
        lock(&core.job)["progress"] = json!(45);

        if (mode == "deep" || mode == "apps_only") && (platform::is_admin() || raw_readable) {
            let size_mib = request.options["size_mib"].as_u64().unwrap_or(16_384);
            let budget_bytes = if size_mib == 0 {
                FULL_SCAN_CAP_BYTES
            } else if mode == "apps_only" {
                4 * 1024 * 1024 * 1024u64
            } else {
                size_mib * 1024 * 1024
            };
            phase_bi(
                core,
                if mode == "apps_only" {
                    "3/5 · Ham sektörlerde kayıp uygulama/paket imzaları aranıyor"
                } else {
                    "3/5 · Derin ham sektör imza kazıma ve medya onarım analizi (ELF / PE / Foto / Video / Belge)"
                },
                if mode == "apps_only" {
                    "3/5 · Scanning raw sectors for lost application/package signatures"
                } else {
                    "3/5 · Deep raw-sector signature carving and media repair analysis (ELF / PE / Photo / Video / Document)"
                },
            );
            if let Ok((carved, ghosts)) = linux_rec::scan_signature_carving(
                core,
                &request.letter,
                budget_bytes,
                mode == "apps_only",
                is_ssd,
                &dir_map,
            ) {
                indx_ghost_count = ghosts;
                items.extend(carved);
            }
        }
        lock(&core.job)["progress"] = json!(85);
    }

    cancelled(core)?;
    #[cfg(target_os = "linux")]
    phase_bi(
        core,
        "4/5 · Linux adli uygulama korelasyonu (XBEL, .desktop, Steam/Lutris/Heroic, paket günlükleri, anlık görüntüler)",
        "4/5 · Linux forensic app correlation (XBEL, .desktop, Steam/Lutris/Heroic, package logs, snapshots)",
    );
    #[cfg(not(target_os = "linux"))]
    phase_bi(core, "4/5 · 11 Kaynaklı Kayıp Uygulama Korelasyonu (Firewall, GameConfigStore, Prefetch, ShimCache, UserAssist, BAM, AppData, VSS)", "4/5 · 11-source lost-app correlation (Firewall, GameConfigStore, Prefetch, ShimCache, UserAssist, BAM, AppData, VSS)");

    // Append MuiCache / AppCompatFlags traces (across ALL local drive letters!)
    #[cfg(windows)]
    {
        for (exe_path, friendly_name) in win::scan_deleted_app_registry() {
            if is_junk_noise_path(&exe_path, "exe")
                || forensics::is_noise_app_exe(&exe_path, Some(&friendly_name))
            {
                continue;
            }
            let dl = forensics::extract_drive_letter(&exe_path)
                .unwrap_or_else(|| request.letter.to_ascii_uppercase());
            let clean_name = forensics::clean_app_display_name(&friendly_name, &exe_path);
            *forensic
                .source_counts
                .entry("MuiCache / AppCompat".into())
                .or_insert(0) += 1;
            forensic.traces.push(ForensicAppTrace {
                install_dir: forensics::extract_install_dir(&exe_path),
                exe_path,
                name: clean_name,
                publisher: None,
                sources: vec!["MuiCache / AppCompat".into()],
                run_count: None,
                last_run_at: None,
                vss_path: None,
                drive_letter: dl,
                is_game: false,
                appdata_paths: Vec::new(),
                leftover_bytes: 0,
            });
        }
    }

    // Correlate live Downloads installers ONLY when they match a detected deleted app!
    let mut detected_keys: HashSet<String> = forensic
        .traces
        .iter()
        .map(|t| forensics::canonical_app_key(&t.name))
        .filter(|k| k.len() >= 2)
        .collect();
    for item in &items {
        if matches!(item.category.as_str(), "exe_setup" | "game_portable")
            || matches!(
                item.extension.as_str(),
                "exe" | "msi" | "msix" | "appimage" | "deb" | "rpm"
            )
        {
            let k =
                forensics::canonical_app_key(item.product_name.as_deref().unwrap_or(&item.name));
            if k.len() >= 2 {
                detected_keys.insert(k);
            }
        }
    }
    for dl_inst in &forensic.downloads_installers {
        let k = forensics::canonical_app_key(&dl_inst.file_name);
        if k.len() >= 2 && detected_keys.contains(&k) {
            let ext = extension_of(&dl_inst.file_name);
            let n = File::open(&dl_inst.path)
                .and_then(|mut f| f.read(&mut head_probe))
                .unwrap_or(0);
            let pe = analyze_pe_binary(&head_probe[..n]);
            let (_, sub_type) =
                category_for_file(&ext, &dl_inst.path, &head_probe[..n], pe.as_ref());
            items.push(RecoveredItem {
                id: format!("dl-{}", uuid::Uuid::new_v4().simple()),
                name: dl_inst.file_name.clone(),
                original_path: dl_inst.path.clone(),
                extension: ext,
                category: "exe_setup".into(),
                sub_type,
                product_name: pe.as_ref().and_then(|p| p.product_name.clone()),
                publisher: pe.as_ref().and_then(|p| p.company_name.clone()),
                size_bytes: dl_inst.size_bytes,
                deleted_at: dl_inst.modified_at.clone(),
                source: "installer_cache".into(),
                confidence: 100,
                status_label: "İndirilenler Kurulum Dosyası (%100 Sağlam)".into(),
                entropy: 6.5,
                trim_zeroed: false,
                ai_summary: "İndirilenler klasöründe bu silinmiş uygulamanın orijinal kurulum dosyası mevcut.".into(),
                source_letter: dl_inst.drive_letter.clone(),
                locator: json!({"src_path": dl_inst.path}),
                media_status: None,
                openable: true,
                repair_note: None,
            });
        }
    }

    let apps = build_deleted_app_bundles(
        &request.letter,
        &items,
        &forensic.traces,
        &forensic.appdata_entries,
        &vss_by_path,
    );

    phase_bi(
        core,
        "5/5 · Sonuçlar önem, açılabilirlik ve bütünlüğe göre sıralanıyor",
        "5/5 · Ranking results by importance, openability and integrity",
    );
    if mode == "apps_only" {
        items.retain(|i| matches!(i.category.as_str(), "exe_setup" | "game_portable"));
    } else if mode == "dev" {
        items.retain(|i| {
            i.category == "database_code"
                || is_dev_project_file(&i.original_path, &i.extension)
                || is_dev_project_file(&i.name, &i.extension)
        });
    }
    prioritize_recovery_results(&mut items, &apps, mode == "dev");

    let dev_files_found = items
        .iter()
        .filter(|i| {
            i.category == "database_code"
                || is_dev_project_file(&i.original_path, &i.extension)
                || is_dev_project_file(&i.name, &i.extension)
        })
        .count();
    let high_conf = items
        .iter()
        .filter(|i| i.openable && i.confidence >= 75 && i.category != "system_lib")
        .count();
    let exe_found = items
        .iter()
        .filter(|i| matches!(i.category.as_str(), "exe_setup" | "game_portable") && !i.trim_zeroed)
        .count();
    let vss_found = items.iter().filter(|i| i.source == "vss_shadow").count();
    let trim_count = items.iter().filter(|i| i.trim_zeroed).count();
    let media_repairable = items
        .iter()
        .filter(|i| {
            matches!(
                i.media_status.as_deref(),
                Some("repaired" | "thumbnail_rescued")
            )
        })
        .count();
    let media_unrecoverable = items.iter().filter(|i| !i.openable).count();

    let mut recovery_items = json!(items);
    annotate_recovery_file_kinds(&mut recovery_items);
    let mut job = lock(&core.job);
    job["progress"] = json!(100);
    job["recovery_items"] = recovery_items;
    job["deleted_apps"] = json!(apps);
    job["repair_summary"] = json!({
        "mode": mode,
        "total_items": items.len(),
        "high_confidence": high_conf,
        "exe_found": exe_found,
        "mft_scanned": mft_scanned,
        "vss_shadows": forensic.vss_shadows_found,
        "vss_found": vss_found,
        "usn_deleted": usn_deleted_count,
        "indx_ghosts": indx_ghost_count,
        "forensic_sources": forensic.source_counts,
        "trim_zeroed": trim_count,
        "media_repairable": media_repairable,
        "media_unrecoverable": media_unrecoverable,
        "deleted_apps": apps.len(),
        "dev_files_found": dev_files_found,
        "scope": if cfg!(target_os = "linux") {
            if core.is_en() {
                "Linux forensic detection and media repair engine (XDG Trash, Btrfs/ZFS/Timeshift snapshots, NTFS $MFT, raw sector carving, XBEL recently-used, .desktop, Steam/Lutris/Heroic, package logs, orphaned ~/.config)."
            } else {
                "Linux adli tespit ve medya onarım motoru (XDG Çöp Kutusu, Btrfs/ZFS/Timeshift anlık görüntüleri, NTFS $MFT, ham sektör kazıma, XBEL, .desktop, Steam/Lutris/Heroic, paket günlükleri, yetim ~/.config)."
            }
        } else if core.is_en() {
            "11-source forensic detection and media repair engine (VSS, Recycle Bin, $MFT, $UsnJrnl, $I30, PE/Media carving, Prefetch, GameConfigStore, Firewall, ShimCache, UserAssist, BAM, AppData, .lnk, orphan records)."
        } else {
            "11 kaynaklı adli tespit ve medya onarım motoru (VSS, Geri Dönüşüm, $MFT, $UsnJrnl, $I30, PE/Medya Kazıma, Prefetch, GameConfigStore, Güvenlik Duvarı, ShimCache, UserAssist, BAM, AppData, .lnk, Yetim Kayıt)."
        }
    });
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
impl CarvedSignature {
    fn original_filename_missing(&self) -> bool {
        self.suggested_name.is_none()
    }
}

#[cfg(windows)]
mod win;

#[cfg(target_os = "linux")]
pub mod linux_rec;

pub fn run_raw_fs(core: &Core, request: &JobRequest, disk: Option<&Disk>) -> Result<(), String> {
    use crate::fs_recovery::{self, FsSourceMeta, SourceTarget};

    let fs_mode = request.options["fs"].as_str().unwrap_or("auto");
    let include_active = request.options["include_active"].as_bool().unwrap_or(true);
    let include_deleted = request.options["include_deleted"].as_bool().unwrap_or(true);
    let part_off = request.options["partition_offset"].as_u64().unwrap_or(0);
    let part_len = request.options["partition_len"].as_u64().filter(|&l| l > 0);
    let source_image = request.options["source_image"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (target, source_kind, source_letter) = if let Some(img) = source_image {
        (
            SourceTarget::ImageFile {
                path: PathBuf::from(img),
            },
            "image_file",
            String::new(),
        )
    } else if !request.letter.is_empty() && cfg!(windows) {
        let ch = request
            .letter
            .chars()
            .next()
            .filter(|c| c.is_ascii_alphabetic())
            .map(|c| c.to_ascii_uppercase())
            .ok_or("Invalid volume letter.")?;
        (
            SourceTarget::VolumeLetter { letter: ch },
            "volume",
            ch.to_string(),
        )
    } else {
        let d =
            disk.ok_or("A live drive or image file is required for RAW filesystem recovery.")?;
        if !platform::is_admin() {
            return Err(core
                .t(
                    "Ham disk / bölüm kurtarma için Yönetici (root) yetkisi gereklidir.",
                    "Administrator/root privileges are required for raw drive/partition recovery.",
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
                String::new(),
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
                String::new(),
            )
        }
    };

    phase_bi(
        core,
        "1/2 · Dosya sistemi başlığı inceleniyor (ext4 / Btrfs / FAT32 / exFAT / NTFS)",
        "1/2 · Inspecting filesystem header (ext4 / Btrfs / FAT32 / exFAT / NTFS)",
    );
    lock(&core.job)["progress"] = json!(15);

    let mut src = fs_recovery::open_partition_source(&target, part_off, part_len, false)?;
    let actual_len = src.len();
    let meta = FsSourceMeta {
        target,
        partition_offset: part_off,
        partition_len: actual_len,
        source_letter,
    };

    phase_bi(
        core,
        &format!("2/2 · Salt-okunur {fs_mode} taraması sürüyor"),
        &format!("2/2 · Running read-only {fs_mode} scan"),
    );
    lock(&core.job)["progress"] = json!(35);

    let output = fs_recovery::scan_filesystem(
        &mut *src,
        &meta,
        fs_mode,
        include_active,
        include_deleted,
        types::MAX_RESULTS,
        &core.job_cancel,
    )?;

    cancelled(core)?;
    let high_conf = output.items.iter().filter(|i| i.confidence >= 75).count();
    let mut items_val = json!(output.items);
    annotate_recovery_file_kinds(&mut items_val);

    let mut job = lock(&core.job);
    job["recovery_items"] = items_val;
    job["deleted_apps"] = json!([]);
    job["read_bytes"] = json!(actual_len.min(64 * 1024 * 1024));
    job["progress"] = json!(100);
    job["completed"] = json!(200);
    job["total"] = json!(200);
    job["repair_summary"] = json!({
        "mode": "raw_fs",
        "detected_fs": output.filesystem,
        "label": output.label,
        "source_kind": source_kind,
        "partition_offset": part_off,
        "partition_len": actual_len,
        "active_count": output.active_count,
        "deleted_count": output.deleted_count,
        "high_confidence": high_conf,
        "mft_scanned": 0,
        "vss_found": 0,
        "notes": output.notes,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_recovery_rows_are_annotated_using_existing_metadata() {
        let mut rows = json!([
            { "name": "Screenshot (4).png", "original_path": "D:\\Pictures\\Screenshot (4).png", "category": "photo" },
            { "name": "video.prproj", "original_path": "D:\\Video\\video.prproj", "category": "other" },
            { "name": "Cargo.lock", "original_path": "D:\\App\\Cargo.lock", "category": "other" },
            { "name": "Screenshot.png", "extension": "png", "source": "carved", "category": "photo" }
        ]);
        annotate_recovery_file_kinds(&mut rows);
        assert_eq!(rows[0]["file_kind"], "screenshot");
        assert_eq!(rows[1]["file_kind"], "project");
        assert_eq!(rows[2]["file_kind"], "infrastructure");
        assert_eq!(rows[3]["file_kind"], "photo");
        assert_eq!(rows[1]["category"], "other");
        assert!(!is_junk_noise_path(r"D:\App\Cargo.lock", "lock"));
        assert!(is_junk_noise_path(r"D:\App\stale.lock", "lock"));
    }

    #[test]
    fn priority_puts_usable_screenshots_first_and_retains_projects_and_app_targets_at_the_limit() {
        let item = |id: &str, name: &str, extension: &str, category: &str| RecoveredItem {
            id: id.into(),
            name: name.into(),
            original_path: format!("D:\\Work\\{name}"),
            extension: extension.into(),
            category: category.into(),
            sub_type: String::new(),
            product_name: None,
            publisher: None,
            size_bytes: 10_000,
            deleted_at: None,
            source: "mft_resident".into(),
            confidence: 85,
            status_label: String::new(),
            entropy: 0.0,
            trim_zeroed: false,
            ai_summary: String::new(),
            source_letter: "D".into(),
            locator: Value::Null,
            media_status: None,
            openable: true,
            repair_note: None,
        };
        let mut infrastructure = item("support", "package.json", "json", "database_code");
        infrastructure.source = "vss_shadow".into();
        infrastructure.confidence = 100;
        let mut broken = item("broken", "Screenshot broken.png", "png", "photo");
        broken.trim_zeroed = true;
        let mut items = vec![
            infrastructure,
            item("installer", "EditorSetup.exe", "exe", "exe_setup"),
            item("project", "edit.prproj", "prproj", "database_code"),
            item("photo", "IMG_123.png", "png", "photo"),
            item("screen", "Screenshot 011.png", "png", "photo"),
            broken,
        ];
        let app = serde_json::from_value(json!({
            "name": "Editor", "exe_path": "D:\\Work\\EditorSetup.exe", "installer_found": true,
            "recoverable_item_id": "installer", "appdata_paths": [], "winget_hint": "", "confidence": 85
        })).unwrap();
        let apps = [app];
        prioritize_recovery_results(&mut items, &apps, false);
        assert_eq!(
            items
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            [
                "screen",
                "project",
                "photo",
                "installer",
                "support",
                "broken"
            ]
        );

        for n in 0..MAX_RESULTS {
            let id = format!("screen-{n}");
            items.push(item(&id, "Screenshot 012.png", "png", "photo"));
        }
        prioritize_recovery_results(&mut items, &apps, false);
        assert_eq!(items.len(), MAX_RESULTS);
        assert_eq!(items[MAX_RESULTS - 2].id, "project");
        assert_eq!(items[MAX_RESULTS - 1].id, "installer");
    }

    fn push_version_kv(out: &mut Vec<u8>, key: &str, val: &str) {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        let key_u16: Vec<u16> = key.encode_utf16().chain(Some(0)).collect();
        let val_u16: Vec<u16> = val.encode_utf16().chain(Some(0)).collect();
        let start = out.len();
        out.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
        out.extend_from_slice(&(val_u16.len() as u16).to_le_bytes()); // wValueLength
        out.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
        for u in key_u16 {
            out.extend_from_slice(&u.to_le_bytes());
        }
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        for u in val_u16 {
            out.extend_from_slice(&u.to_le_bytes());
        }
        let len = (out.len() - start) as u16;
        out[start..start + 2].copy_from_slice(&len.to_le_bytes());
    }

    fn build_test_pe(is_dll: bool, nsis: bool) -> Vec<u8> {
        let mut pe = vec![0u8; 8192];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
        pe[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // PE32+ opt header
        let chars: u16 = if is_dll { 0x2002 } else { 0x0002 };
        pe[coff + 18..coff + 20].copy_from_slice(&chars.to_le_bytes());
        let opt = coff + 20;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 36..opt + 40].copy_from_slice(&512u32.to_le_bytes()); // FileAlignment
        pe[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // GUI subsystem

        let sec_tbl = opt + 240;
        pe[sec_tbl..sec_tbl + 5].copy_from_slice(b".text");
        pe[sec_tbl + 16..sec_tbl + 20].copy_from_slice(&1024u32.to_le_bytes());
        pe[sec_tbl + 20..sec_tbl + 24].copy_from_slice(&1024u32.to_le_bytes());

        let s2 = sec_tbl + 40;
        pe[s2..s2 + 5].copy_from_slice(b".rsrc");
        pe[s2 + 16..s2 + 20].copy_from_slice(&2048u32.to_le_bytes());
        pe[s2 + 20..s2 + 24].copy_from_slice(&2048u32.to_le_bytes());

        let mut rsrc = Vec::new();
        push_version_kv(&mut rsrc, "OriginalFilename", "RufusSetup.exe");
        push_version_kv(&mut rsrc, "ProductName", "Rufus Kurulum");
        push_version_kv(&mut rsrc, "CompanyName", "Akeo Consulting");
        pe[2048..2048 + rsrc.len()].copy_from_slice(&rsrc);

        if nsis {
            // Valid NSIS FirstHeader at overlay 4096: flags(4) + magic(16) + header_len(4) + archive_len(4)
            let ov = 4096;
            pe[ov + 4..ov + 20].copy_from_slice(b"\xEF\xBE\xAD\xDENullsoftInst");
            pe[ov + 24..ov + 28].copy_from_slice(&1_500_000u32.to_le_bytes());
        }
        pe
    }

    fn build_minimal_png() -> Vec<u8> {
        // Valid 1x1 PNG (IHDR + IDAT + IEND)
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1A\n");
        // IHDR
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1u32.to_be_bytes());
        png.extend_from_slice(&1u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
        png.extend_from_slice(&[0x90, 0x77, 0x53, 0xDE]);
        // IDAT (zlib minimal valid payload for 1x1 RGB)
        let idat: &[u8] = &[
            0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00,
        ];
        png.extend_from_slice(&(idat.len() as u32).to_be_bytes());
        png.extend_from_slice(b"IDAT");
        png.extend_from_slice(idat);
        png.extend_from_slice(&[0x18, 0xDD, 0x8D, 0xB4]);
        // IEND
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND\xAE\x42\x60\x82");
        png
    }

    fn build_truncated_jpeg() -> Vec<u8> {
        // Valid SOI + APP0 + DQT + SOF0 + DHT + SOS + scan data WITHOUT trailing FF D9
        let mut jpg = Vec::new();
        jpg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        jpg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]); // APP0 len=16
        jpg.extend_from_slice(b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
        jpg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]); // DQT len=67
        jpg.extend_from_slice(&[16u8; 64]);
        jpg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00,
        ]); // SOF0 8x8
        jpg.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x00]); // DHT
        jpg.extend_from_slice(&[0u8; 17]);
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]); // SOS
        jpg.extend_from_slice(&[0x55, 0xAA, 0x33, 0x77, 0x11, 0x22]); // Truncated entropy scan (missing FF D9!)
        jpg
    }

    #[test]
    fn recycle_bin_i_parser_supports_v1_and_v2_headers() {
        let path_u16: Vec<u16> = "D:\\Belgeler\\Rapor.pdf".encode_utf16().collect();
        let mut v2 = Vec::new();
        v2.extend_from_slice(&2u64.to_le_bytes());
        v2.extend_from_slice(&4096u64.to_le_bytes());
        v2.extend_from_slice(
            &(WINDOWS_EPOCH_OFFSET_100NS + 1_700_000_000 * 10_000_000).to_le_bytes(),
        );
        v2.extend_from_slice(&(path_u16.len() as u32).to_le_bytes());
        for w in &path_u16 {
            v2.extend_from_slice(&w.to_le_bytes());
        }
        v2.extend_from_slice(&0u16.to_le_bytes());

        let (sz, dt, path) = parse_recycle_i_bytes(&v2).unwrap();
        assert_eq!(sz, 4096);
        assert!(dt.unwrap().starts_with("2023-11-14"));
        assert_eq!(path, "D:\\Belgeler\\Rapor.pdf");

        let mut v1 = Vec::new();
        v1.extend_from_slice(&1u64.to_le_bytes());
        v1.extend_from_slice(&1234u64.to_le_bytes());
        v1.extend_from_slice(
            &(WINDOWS_EPOCH_OFFSET_100NS + 1_700_000_000 * 10_000_000).to_le_bytes(),
        );
        for w in &path_u16 {
            v1.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(parse_recycle_i_bytes(&v1).unwrap().0, 1234);
    }

    #[test]
    fn deep_recycle_bin_scan_recovers_deleted_app_folders_and_files() {
        let tmp = tempfile::tempdir().unwrap();
        let sid_dir = tmp.path().join("$Recycle.Bin").join("S-1-5-21-999");
        std::fs::create_dir_all(&sid_dir).unwrap();

        // Build $I metadata pointing to a deleted game folder D:\Games\HollowKnight
        let orig_dir = "D:\\Games\\HollowKnight";
        let path_u16: Vec<u16> = orig_dir.encode_utf16().collect();
        let mut i_bytes = Vec::new();
        i_bytes.extend_from_slice(&2u64.to_le_bytes());
        i_bytes.extend_from_slice(&8192u64.to_le_bytes());
        i_bytes.extend_from_slice(
            &(WINDOWS_EPOCH_OFFSET_100NS + 1_740_000_000 * 10_000_000).to_le_bytes(),
        );
        i_bytes.extend_from_slice(&(path_u16.len() as u32).to_le_bytes());
        for w in &path_u16 {
            i_bytes.extend_from_slice(&w.to_le_bytes());
        }
        i_bytes.extend_from_slice(&0u16.to_le_bytes());
        std::fs::write(sid_dir.join("$IGAME01"), &i_bytes).unwrap();

        let r_dir = sid_dir.join("$RGAME01");
        std::fs::create_dir_all(&r_dir).unwrap();
        std::fs::write(r_dir.join("HollowKnight.exe"), build_test_pe(false, false)).unwrap();

        let items = scan_recycle_bin_dir(tmp.path(), "D", false, false, &|| false);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "HollowKnight.exe");
        assert_eq!(
            items[0].original_path,
            "D:\\Games\\HollowKnight\\HollowKnight.exe"
        );
        assert_eq!(items[0].source, "recycle_bin");
        assert_eq!(items[0].confidence, 100);
    }

    #[test]
    fn deduplication_merges_setup_exe_and_appdata_into_single_deleted_app_bundle() {
        let items = vec![RecoveredItem {
            id: "rb-spotify-setup".into(),
            name: "SpotifySetup.exe".into(),
            original_path: "C:\\Users\\Ali\\Downloads\\SpotifySetup.exe".into(),
            extension: "exe".into(),
            category: "exe_setup".into(),
            sub_type: "64-bit Masaüstü Uygulaması".into(),
            product_name: Some("Spotify".into()),
            publisher: Some("Spotify AB".into()),
            size_bytes: 1_800_000,
            deleted_at: Some("2026-05-01T12:00:00+00:00".into()),
            source: "recycle_bin".into(),
            confidence: 100,
            status_label: "Geri Dönüşüm Kutusu (%100 Sağlam)".into(),
            entropy: 6.8,
            trim_zeroed: false,
            ai_summary: "Sağlam".into(),
            source_letter: "C".into(),
            locator: json!({"r_path": "C:\\$Recycle.Bin\\$R1.exe"}),
            media_status: None,
            openable: true,
            repair_note: None,
        }];

        let traces = vec![
            ForensicAppTrace {
                exe_path: "C:\\Users\\Ali\\AppData\\Roaming\\Spotify\\Spotify.exe".into(),
                name: "Spotify".into(),
                publisher: None,
                sources: vec!["Prefetch".into(), "Güvenlik Duvarı".into()],
                run_count: Some(42),
                last_run_at: Some("2026-05-02T14:00:00+00:00".into()),
                vss_path: None,
                drive_letter: "C".into(),
                is_game: false,
                install_dir: Some("C:\\Users\\Ali\\AppData\\Roaming\\Spotify".into()),
                appdata_paths: Vec::new(),
                leftover_bytes: 0,
            },
            // Noise trace must be ruthlessly filtered out
            ForensicAppTrace {
                exe_path: "C:\\Windows\\System32\\svchost.exe".into(),
                name: "svchost".into(),
                publisher: None,
                sources: vec!["Prefetch".into()],
                run_count: Some(500),
                last_run_at: None,
                vss_path: None,
                drive_letter: "C".into(),
                is_game: false,
                install_dir: None,
                appdata_paths: Vec::new(),
                leftover_bytes: 0,
            },
            // GameConfigStore game on D:
            ForensicAppTrace {
                exe_path: "D:\\Games\\Hades\\x64\\Hades.exe".into(),
                name: "Hades".into(),
                publisher: Some("Supergiant Games".into()),
                sources: vec!["GameConfigStore".into()],
                run_count: Some(15),
                last_run_at: Some("2026-05-03T18:00:00+00:00".into()),
                vss_path: None,
                drive_letter: "D".into(),
                is_game: true,
                install_dir: Some("D:\\Games\\Hades".into()),
                appdata_paths: Vec::new(),
                leftover_bytes: 0,
            },
        ];

        let appdata = vec![AppDataEntry {
            folder_name: "Spotify".into(),
            path: "C:\\Users\\Ali\\AppData\\Roaming\\Spotify".into(),
            size_bytes: 45_000_000,
            scope: "AppData Kalıntısı".into(),
            is_installed: false,
            has_registry_key: true,
            modified_at: None,
        }];

        let bundles = build_deleted_app_bundles("D", &items, &traces, &appdata, &HashMap::new());
        assert_eq!(
            bundles.len(),
            2,
            "Expected Spotify (merged) + Hades; svchost dropped"
        );

        let spotify = bundles.iter().find(|b| b.name == "Spotify").unwrap();
        assert_eq!(spotify.recovery_status, "full_restore");
        assert_eq!(spotify.category, "Uygulama");
        assert_eq!(
            spotify.exe_path,
            "C:\\Users\\Ali\\AppData\\Roaming\\Spotify\\Spotify.exe"
        );
        assert_eq!(
            spotify.recoverable_item_id.as_deref(),
            Some("rb-spotify-setup")
        );
        assert_eq!(spotify.leftover_bytes, 45_000_000);
        assert_eq!(spotify.run_count, Some(42));
        assert_eq!(spotify.drive_letter, "C");
        assert_eq!(
            spotify.winget_hint,
            "winget install --id Spotify.Spotify -e"
        );
        assert!(spotify.sources.iter().any(|s| s == "Geri Dönüşüm Kutusu"));
        assert!(spotify.sources.iter().any(|s| s == "Prefetch"));
        assert!(spotify.sources.iter().any(|s| s == "Güvenlik Duvarı"));
        assert!(spotify.sources.iter().any(|s| s == "AppData Kalıntısı"));

        let hades = bundles.iter().find(|b| b.name == "Hades").unwrap();
        assert_eq!(hades.category, "Oyun");
        assert_eq!(hades.recovery_status, "reinstall_only");
        assert_eq!(hades.drive_letter, "D");
    }

    #[test]
    fn preview_item_handles_text_image_binary_and_unavailable_readonly() {
        let tmp = tempfile::tempdir().unwrap();
        let png_path = tmp.path().join("photo.png");
        std::fs::write(&png_path, build_minimal_png()).unwrap();

        let trunc_jpg_path = tmp.path().join("broken.jpg");
        std::fs::write(&trunc_jpg_path, build_truncated_jpeg()).unwrap();

        let big_text = "Merhaba SSD Sentinel! ".repeat(1000); // > 16 KiB
        let txt_path = tmp.path().join("notes.txt");
        std::fs::write(&txt_path, &big_text).unwrap();

        let job = json!({
            "letter": "D",
            "recovery_items": [
                {
                    "id": "img-1",
                    "name": "photo.png",
                    "extension": "png",
                    "category": "photo",
                    "size_bytes": 70,
                    "source": "recycle_bin",
                    "trim_zeroed": false,
                    "source_letter": "D",
                    "locator": { "r_path": png_path.to_string_lossy() }
                },
                {
                    "id": "img-trunc",
                    "name": "broken.jpg",
                    "extension": "jpg",
                    "category": "photo",
                    "size_bytes": 200,
                    "source": "recycle_bin",
                    "trim_zeroed": false,
                    "source_letter": "D",
                    "locator": { "r_path": trunc_jpg_path.to_string_lossy() }
                },
                {
                    "id": "txt-1",
                    "name": "notes.txt",
                    "extension": "txt",
                    "category": "document",
                    "size_bytes": big_text.len(),
                    "source": "recycle_bin",
                    "trim_zeroed": false,
                    "source_letter": "D",
                    "locator": { "r_path": txt_path.to_string_lossy() }
                },
                {
                    "id": "bin-1",
                    "name": "RufusSetup.exe",
                    "extension": "exe",
                    "category": "exe_setup",
                    "sub_type": "64-bit NSIS Kurulum Paketi",
                    "product_name": "Rufus",
                    "publisher": "Akeo Consulting",
                    "status_label": "Geri Dönüşüm Kutusu",
                    "size_bytes": 1400000,
                    "source": "recycle_bin",
                    "trim_zeroed": false,
                    "source_letter": "D",
                    "locator": { "r_path": "nonexistent.exe" }
                },
                {
                    "id": "trim-1",
                    "name": "gone.jpg",
                    "extension": "jpg",
                    "category": "photo",
                    "size_bytes": 4096,
                    "source": "carved",
                    "trim_zeroed": true,
                    "source_letter": "D",
                    "locator": { "offset_bytes": 4096 }
                },
                {
                    "id": "usn-1",
                    "name": "ghost.pdf",
                    "extension": "pdf",
                    "category": "document",
                    "size_bytes": 0,
                    "source": "usn_journal",
                    "trim_zeroed": false,
                    "source_letter": "D",
                    "locator": { "metadata_only": true }
                }
            ]
        });

        let img_res = preview_item(&job, "img-1").unwrap();
        assert_eq!(img_res["kind"], "image");
        assert_eq!(img_res["mime"], "image/png");
        assert!(img_res["data_url"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64,"));

        // Truncated JPEG is actively repaired in preview_item into an openable image!
        let trunc_res = preview_item(&job, "img-trunc").unwrap();
        assert_eq!(trunc_res["kind"], "image");
        assert_eq!(trunc_res["mime"], "image/jpeg");
        assert_eq!(trunc_res["repaired"], true);

        let txt_res = preview_item(&job, "txt-1").unwrap();
        assert_eq!(txt_res["kind"], "text");
        assert_eq!(txt_res["truncated"], true);
        assert!(txt_res["text"]
            .as_str()
            .unwrap()
            .starts_with("Merhaba SSD Sentinel!"));

        let bin_res = preview_item(&job, "bin-1").unwrap();
        assert_eq!(bin_res["kind"], "binary");
        assert_eq!(bin_res["metadata"]["product_name"], "Rufus");
        assert_eq!(bin_res["metadata"]["publisher"], "Akeo Consulting");

        let trim_res = preview_item(&job, "trim-1").unwrap();
        assert_eq!(trim_res["kind"], "unavailable");

        let usn_res = preview_item(&job, "usn-1").unwrap();
        assert_eq!(usn_res["kind"], "unavailable");

        assert!(preview_item(&job, "does-not-exist").is_err());
    }

    #[test]
    fn restore_batch_enforces_anti_overwrite_collision_safety_and_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let dst_dir = tmp.path().join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let same_letter = drive_letter_of(dst_dir.as_path()).unwrap_or('C');
        let other_letter = if same_letter == 'D' { 'Z' } else { 'D' };

        // 1. Same-drive anti-overwrite refusal for mft_resident
        let blocked_job = json!({
            "letter": same_letter.to_string(),
            "recovery_items": [
                {
                    "id": "mft-1",
                    "name": "secret.txt",
                    "extension": "txt",
                    "source": "mft_resident",
                    "trim_zeroed": false,
                    "source_letter": same_letter.to_string(),
                    "locator": { "resident_hex": encode_hex(b"sensitive") }
                }
            ]
        });
        assert!(restore_batch(&blocked_job, &["mft-1".into()], &dst_dir).is_err());
        assert!(!dst_dir.join("secret.txt").exists());

        // 2. Multi-file restore with duplicate filename collision, skipped TRIM item, and auto-repaired JPEG
        let jpg_src = src_dir.join("$RJPG.jpg");
        std::fs::write(&jpg_src, build_truncated_jpeg()).unwrap();

        let ok_job = json!({
            "letter": other_letter.to_string(),
            "recovery_items": [
                {
                    "id": "mft-a",
                    "name": "notes.txt",
                    "extension": "txt",
                    "source": "mft_resident",
                    "trim_zeroed": false,
                    "source_letter": other_letter.to_string(),
                    "locator": { "resident_hex": encode_hex(b"first file") }
                },
                {
                    "id": "mft-b",
                    "name": "notes.txt",
                    "extension": "txt",
                    "source": "mft_resident",
                    "trim_zeroed": false,
                    "source_letter": other_letter.to_string(),
                    "locator": { "resident_hex": encode_hex(b"second file") }
                },
                {
                    "id": "rb-jpg",
                    "name": "holiday.jpg",
                    "extension": "jpg",
                    "source": "recycle_bin",
                    "trim_zeroed": false,
                    "source_letter": other_letter.to_string(),
                    "locator": { "r_path": jpg_src.to_string_lossy() }
                },
                {
                    "id": "trim-skip",
                    "name": "zeroed.bin",
                    "extension": "bin",
                    "source": "carved",
                    "trim_zeroed": true,
                    "source_letter": other_letter.to_string(),
                    "locator": { "offset_bytes": 4096 }
                }
            ]
        });

        let res = restore_batch(
            &ok_job,
            &[
                "mft-a".into(),
                "mft-b".into(),
                "rb-jpg".into(),
                "trim-skip".into(),
            ],
            &dst_dir,
        )
        .unwrap();
        assert_eq!(res["saved"], true);
        assert_eq!(res["restored"], 3);
        assert_eq!(res["skipped"], 1);
        assert_eq!(res["failed"], 0);
        assert_eq!(res["repaired"], true);
        assert_eq!(res["repaired_count"], 1);
        assert_eq!(
            std::fs::read(dst_dir.join("notes.txt")).unwrap(),
            b"first file"
        );
        assert_eq!(
            std::fs::read(dst_dir.join("notes_2.txt")).unwrap(),
            b"second file"
        );
        let saved_jpg = std::fs::read(dst_dir.join("holiday.jpg")).unwrap();
        assert!(
            saved_jpg.ends_with(&[0xFF, 0xD9]),
            "Repaired JPEG must end with EOI FF D9"
        );
    }

    #[test]
    fn ntfs_data_runs_and_deleted_mft_record_parse_resident_and_nonresident() {
        let run_bytes = [0x11, 0x04, 0x64, 0x11, 0x02, 0xEC, 0x00];
        let runs = decode_ntfs_data_runs(&run_bytes);
        assert_eq!(runs, vec![(100, 4), (80, 2)]);

        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[20..22].copy_from_slice(&56u16.to_le_bytes());
        rec[22..24].copy_from_slice(&0u16.to_le_bytes());

        rec[48..50].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[50..52].copy_from_slice(b"AB");
        rec[52..54].copy_from_slice(b"CD");
        rec[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x1234u16.to_le_bytes());

        let name_u16: Vec<u16> = "secret.txt".encode_utf16().collect();
        let fn_len = 24 + 66 + name_u16.len() * 2;
        rec[56..60].copy_from_slice(&0x30u32.to_le_bytes());
        rec[60..64].copy_from_slice(&(fn_len as u32).to_le_bytes());
        rec[56 + 20..56 + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[56 + 24..56 + 32].copy_from_slice(&(420u64 | (1u64 << 48)).to_le_bytes());
        rec[56 + 24 + 64] = name_u16.len() as u8;
        rec[56 + 24 + 65] = 1;
        for (i, w) in name_u16.iter().enumerate() {
            rec[56 + 24 + 66 + i * 2..56 + 24 + 68 + i * 2].copy_from_slice(&w.to_le_bytes());
        }

        let data_off = 56 + fn_len;
        let payload = b"hello world";
        let data_len = 24 + payload.len();
        rec[data_off..data_off + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[data_off..data_off + 8][4..8].copy_from_slice(&(data_len as u32).to_le_bytes());
        rec[data_off + 16..data_off + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec[data_off + 20..data_off + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[data_off + 24..data_off + 24 + payload.len()].copy_from_slice(payload);

        let end_off = data_off + data_len;
        rec[end_off..end_off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        let parsed = parse_mft_record(&rec, 42, 4096).unwrap();
        assert_eq!(parsed.name, "secret.txt");
        assert_eq!(parsed.parent_record, 420);
        assert_eq!(parsed.resident_bytes.unwrap(), payload);

        let mut dirs = HashMap::new();
        dirs.insert(420, (5u64, "Belgeler".to_owned()));
        assert_eq!(
            reconstruct_mft_path("D", parsed.parent_record, &parsed.name, &dirs),
            "D:\\Belgeler\\secret.txt"
        );
        assert!(is_junk_noise_path(
            "C:\\Users\\Demo\\AppData\\Local\\Temp\\abc.tmp",
            "tmp"
        ));
        assert!(!is_junk_noise_path("D:\\Downloads\\Rufus.exe", "exe"));
    }

    #[test]
    fn pe_intelligence_extracts_utf16_metadata_and_separates_exe_from_dll() {
        let setup_exe = build_test_pe(false, true);
        let sig = detect_carved_signature(&setup_exe).unwrap();
        assert_eq!(sig.ext, "exe");
        assert_eq!(sig.category, "exe_setup");
        assert_eq!(sig.suggested_name.as_deref(), Some("RufusSetup.exe"));
        assert_eq!(sig.product_name.as_deref(), Some("Rufus Kurulum"));
        assert_eq!(sig.publisher.as_deref(), Some("Akeo Consulting"));
        assert_eq!(sig.estimated_size, 4096 + 1_500_000);
        assert!(sig.sub_type.contains("NSIS"));

        let lib_dll = build_test_pe(true, false);
        let dll_sig = detect_carved_signature(&lib_dll).unwrap();
        assert_eq!(dll_sig.ext, "dll");
        assert_eq!(dll_sig.category, "system_lib");
        assert!(dll_sig.sub_type.contains("DLL"));
    }

    #[test]
    fn carved_formats_distinguish_docx_7z_sqlite_and_png_dimensions() {
        let mut docx = Vec::from(&b"PK\x03\x04\x14\x00\x00\x00\x08\x00"[..]);
        docx.resize(26, 0);
        docx.extend_from_slice(&17u16.to_le_bytes()); // file name len
        docx.extend_from_slice(&0u16.to_le_bytes());
        docx.extend_from_slice(b"word/document.xml");
        docx.resize(128, 0x41);
        let docx_sig = detect_carved_signature(&docx).unwrap();
        assert_eq!(docx_sig.ext, "docx");
        assert_eq!(docx_sig.category, "document");

        let mut png = vec![0u8; 128];
        png[0..8].copy_from_slice(b"\x89PNG\r\n\x1A\n");
        png[8..12].copy_from_slice(&13u32.to_be_bytes());
        png[12..16].copy_from_slice(b"IHDR");
        png[16..20].copy_from_slice(&1920u32.to_be_bytes());
        png[20..24].copy_from_slice(&1080u32.to_be_bytes());
        let png_sig = detect_carved_signature(&png).unwrap();
        assert_eq!(png_sig.ext, "png");
        assert_eq!(png_sig.category, "photo");
        assert!(png_sig.sub_type.contains("1920×1080"));

        let mut sql = vec![0u8; 128];
        sql[0..16].copy_from_slice(b"SQLite format 3\0");
        sql[16..18].copy_from_slice(&4096u16.to_be_bytes());
        sql[28..32].copy_from_slice(&25u32.to_be_bytes());
        let sql_sig = detect_carved_signature(&sql).unwrap();
        assert_eq!(sql_sig.ext, "sqlite3");
        assert_eq!(sql_sig.category, "database_code");
        assert_eq!(sql_sig.estimated_size, 4096 * 25);
    }

    #[test]
    fn offline_ai_detects_trim_zeroes_and_extracts_semantic_names() {
        let zeroes = vec![0u8; 4096];
        let (_cat, conf, trim, _msg) = classify_buffer_ai(&zeroes, "exe", "carved", true, true);
        assert!(trim);
        assert_eq!(conf, 0);

        let pdf = b"%PDF-1.7\n/Title (Fatura 2026) /Producer";
        let name = semantic_name_from_bytes(pdf, "pdf", 3);
        assert_eq!(name, "Fatura_2026_003.pdf");

        let (cat, conf2, trim2, _) = classify_buffer_ai(pdf, "pdf", "carved", true, false);
        assert_eq!(cat, "document");
        assert!(!trim2);
        assert!(conf2 >= 70);
    }

    #[test]
    fn restore_item_blocks_same_drive_overwrite_and_restores_cross_drive_or_recycle() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let dst_dir = tmp.path().join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let same_letter = drive_letter_of(dst_dir.as_path()).unwrap_or('C');
        let other_letter = if same_letter == 'D' { 'Z' } else { 'D' };

        let mft_res_item = json!({
            "source": "mft_resident",
            "trim_zeroed": false,
            "locator": { "resident_hex": encode_hex(b"kurtarilan icerik") }
        });
        assert!(restore_item(
            &same_letter.to_string(),
            &mft_res_item,
            &dst_dir.join("out.txt")
        )
        .is_err());
        let ok = restore_item(
            &other_letter.to_string(),
            &mft_res_item,
            &dst_dir.join("out.txt"),
        )
        .unwrap();
        assert_eq!(ok["saved"], true);
        assert_eq!(
            std::fs::read(dst_dir.join("out.txt")).unwrap(),
            b"kurtarilan icerik"
        );

        let r_file = src_dir.join("$RABC.txt");
        std::fs::write(&r_file, b"cop kutusu").unwrap();
        let rb_item = json!({
            "source": "recycle_bin",
            "trim_zeroed": false,
            "locator": { "r_path": r_file.to_string_lossy() }
        });
        let rb_ok = restore_item(
            &same_letter.to_string(),
            &rb_item,
            &dst_dir.join("from_rb.txt"),
        )
        .unwrap();
        assert_eq!(rb_ok["bytes"], 10);
        assert_eq!(
            std::fs::read(dst_dir.join("from_rb.txt")).unwrap(),
            b"cop kutusu"
        );
    }

    #[test]
    fn dev_recovery_classifies_dotfiles_and_masks_secret_previews_without_touching_disk() {
        assert_eq!(
            category_for_file("", "C:\\Dev\\App\\.env", b"", None).0,
            "database_code"
        );
        assert_eq!(
            category_for_file("local", "C:\\Dev\\App\\.env.local", b"", None).0,
            "database_code"
        );
        assert_eq!(
            category_for_file("", "C:\\Dev\\App\\Dockerfile", b"", None).0,
            "database_code"
        );
        assert_eq!(
            category_for_file("tsx", "C:\\Dev\\App\\src\\App.tsx", b"", None).0,
            "database_code"
        );
        assert_eq!(
            category_for_file("prisma", "C:\\Dev\\App\\prisma\\schema.prisma", b"", None).0,
            "database_code"
        );
        assert_eq!(
            category_for_file("duckdb", "C:\\Dev\\App\\dev.duckdb", b"", None).0,
            "database_code"
        );
        assert!(is_dev_project_file("C:\\Dev\\App\\.env", ""));
        assert!(is_dev_project_file("C:\\Dev\\App\\.gitignore", "gitignore"));
        assert!(!is_dev_project_file("C:\\Photos\\vacation.jpg", "jpg"));

        let env_raw = "NODE_ENV=development\nPORT=3000\nOPENAI_API_KEY=sk-proj-12345\nDATABASE_URL=postgres://user:pass@localhost/db\n";
        let (masked_env, count_env) = mask_sensitive_lines(env_raw, true);
        assert_eq!(count_env, 2);
        assert!(masked_env.contains("NODE_ENV=development"));
        assert!(masked_env.contains("PORT=3000"));
        assert!(masked_env.contains("OPENAI_API_KEY=••••••••"));
        assert!(masked_env.contains("DATABASE_URL=••••••••"));
        assert!(!masked_env.contains("sk-proj-12345"));

        let json_raw = "{\n  \"port\": 8080,\n  \"api_key\": \"top-secret\",\n  \"pem\": \"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\"\n}\n";
        let (masked_json, count_json) = mask_sensitive_lines(json_raw, false);
        assert!(count_json >= 1);
        assert!(masked_json.contains("\"port\": 8080"));
        assert!(!masked_json.contains("top-secret"));

        let tmp = tempfile::tempdir().unwrap();
        let env_file = tmp.path().join(".env.local");
        std::fs::write(&env_file, env_raw).unwrap();
        let job = json!({
            "letter": "D",
            "recovery_items": [{
                "id": "dev-env-1",
                "name": ".env.local",
                "original_path": "D:\\Dev\\App\\.env.local",
                "extension": "local",
                "category": "database_code",
                "source": "recycle_bin",
                "size_bytes": env_raw.len(),
                "trim_zeroed": false,
                "source_letter": "D",
                "locator": { "r_path": env_file.to_string_lossy() }
            }]
        });
        let preview = preview_item(&job, "dev-env-1").unwrap();
        assert_eq!(preview["kind"], "text");
        assert_eq!(preview["secrets_masked"], 2);
        assert!(!preview["text"].as_str().unwrap().contains("sk-proj-12345"));
        assert!(preview["raw_text"]
            .as_str()
            .unwrap()
            .contains("sk-proj-12345"));
        assert_eq!(std::fs::read_to_string(&env_file).unwrap(), env_raw);

        assert!(crate::jobs::validate_options(
            "recovery",
            &json!({ "mode": "dev", "size_mib": "auto" })
        )
        .is_ok());
    }
}
