use super::codecs::decode_hex;
#[cfg(target_os = "linux")]
use super::linux_rec;
use super::names_vol::{same_source_volume, sanitize_dest_filename, unique_dest_path};
use super::types::MAX_MEDIA_REPAIR_BYTES;
#[cfg(windows)]
use super::win;
use crate::{media_repair, platform};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

fn nearest_existing_canonical(path: &Path) -> PathBuf {
    let mut cur = path;
    while !cur.exists() {
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => return path.to_path_buf(),
        }
    }
    cur.canonicalize().unwrap_or_else(|_| cur.to_path_buf())
}

struct TempCleanup(PathBuf);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn create_exclusive_temp(path: &Path) -> Result<File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|e| e.to_string())
}

pub fn restore_item(source_letter: &str, item: &Value, dest_path: &Path) -> Result<Value, String> {
    if item["trim_zeroed"] == true {
        return Err(
            "Bu dosyanın sektörleri SSD TRIM tarafından sıfırlandığı için içerik kurtarılamaz."
                .into(),
        );
    }
    let source = item["source"].as_str().unwrap_or("");
    let src_trim = source_letter.trim();
    if src_trim.is_empty() && source != "fs_recovery" {
        return Err("Kaynak bölüm bilgisi geçersiz.".into());
    }
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("Geçersiz hedef klasör.")?;
    let file_name = dest_path.file_name().ok_or("Hedef dosya adı eksik.")?;
    let pre_canon_parent = nearest_existing_canonical(parent);
    let pre_dest_check = pre_canon_parent.join(file_name);
    if !src_trim.is_empty()
        && !matches!(source, "recycle_bin" | "vss_shadow" | "installer_cache")
        && same_source_volume(src_trim, &pre_dest_check)
    {
        return Err(
            "Silinen sektörlerin üzerine yazılmasını önlemek için kurtarılan dosyayı FARKLI bir diske veya USB belleğe kaydedin."
                .into(),
        );
    }
    if source == "fs_recovery" && item["locator"]["target"]["kind"].as_str() == Some("image_file") {
        if let Some(img_path) = item["locator"]["target"]["path"].as_str() {
            let img_canon = Path::new(img_path)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(img_path));
            if pre_dest_check == img_canon {
                return Err(
                    "Kaynak disk imaj dosyasının üzerine yazılamaz. Farklı bir hedef klasör seçin."
                        .into(),
                );
            }
        }
    }
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let canon_parent = parent
        .canonicalize()
        .unwrap_or_else(|_| parent.to_path_buf());
    let dest_check = canon_parent.join(file_name);
    if !src_trim.is_empty()
        && !matches!(source, "recycle_bin" | "vss_shadow" | "installer_cache")
        && same_source_volume(src_trim, &dest_check)
    {
        return Err(
            "Silinen sektörlerin üzerine yazılmasını önlemek için kurtarılan dosyayı FARKLI bir diske veya USB belleğe kaydedin."
                .into(),
        );
    }
    if source == "fs_recovery" && item["locator"]["target"]["kind"].as_str() == Some("image_file") {
        if let Some(img_path) = item["locator"]["target"]["path"].as_str() {
            let img_canon = Path::new(img_path)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(img_path));
            if dest_check == img_canon {
                return Err(
                    "Kaynak disk imaj dosyasının üzerine yazılamaz. Farklı bir hedef klasör seçin."
                        .into(),
                );
            }
        }
    }

    let tmp = parent.join(format!(
        ".sentinel-restore-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let _tmp_guard = TempCleanup(tmp.clone());
    let mut hasher = Sha256::new();
    let mut written_bytes: u64 = match source {
        "recycle_bin" | "vss_shadow" | "installer_cache" => {
            let src_str = item["locator"]["r_path"]
                .as_str()
                .or_else(|| item["locator"]["src_path"].as_str())
                .ok_or("Kaynak kurtarma dosya yolu eksik.")?;
            let src_file = PathBuf::from(src_str);
            if !src_file.exists() || platform::reparse(&src_file) {
                return Err(
                    "Kaynak dosya (Geri Dönüşüm / VSS / MSI Önbelleği) artık erişilebilir değil."
                        .into(),
                );
            }
            let mut rf = File::open(&src_file).map_err(|e| e.to_string())?;
            let mut wf = create_exclusive_temp(&tmp)?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut total = 0u64;
            loop {
                let n = rf.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                wf.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                hasher.update(&buf[..n]);
                total += n as u64;
            }
            wf.sync_all().map_err(|e| e.to_string())?;
            total
        }
        "usn_journal" | "indx_slack" => {
            return Err(
                "Bu kayıt yalnızca $UsnJrnl / $I30 dizin günlüğü izidir; dosya içeriğini kurtarmak için 'Derin Sektör İmza Kazıma' çalıştırın."
                    .into(),
            );
        }
        "mft_resident" => {
            let hex = item["locator"]["resident_hex"]
                .as_str()
                .ok_or("MFT resident verisi bulunamadı.")?;
            let data = decode_hex(hex)?;
            let mut wf = create_exclusive_temp(&tmp)?;
            wf.write_all(&data).map_err(|e| e.to_string())?;
            wf.sync_all().map_err(|e| e.to_string())?;
            hasher.update(&data);
            data.len() as u64
        }
        "mft_nonresident" | "carved" => {
            #[cfg(windows)]
            {
                let src_char = src_trim
                    .chars()
                    .next()
                    .map(|c| c.to_ascii_uppercase())
                    .ok_or("Kaynak bölüm harfi geçersiz.")?;
                win::restore_raw_from_volume(src_char, item, &tmp, &mut hasher)?
            }
            #[cfg(target_os = "linux")]
            {
                linux_rec::restore_raw_from_volume(src_trim, item, &tmp, &mut hasher)?
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (&src_trim, &tmp);
                return Err(
                    "Ham disk kümesi kurtarma bu işletim sisteminde desteklenmiyor.".into(),
                );
            }
        }
        "fs_recovery" => {
            crate::fs_recovery::restore_fs_locator_to_file(&item["locator"], &tmp, &mut hasher)?
        }
        _ => return Err("Desteklenmeyen kurtarma kaynağı.".into()),
    };

    // Automatic media repair pass on recovered photos & videos (<= 64 MiB)
    let ext = item["extension"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .unwrap_or_else(|| {
            dest_path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase()
        });
    let mut repaired = false;
    let mut repair_note: Option<String> = None;
    let mut media_status: Option<String> = None;
    let mut final_sha256 = format!("{:x}", hasher.finalize());

    if media_repair::is_supported_media_ext(&ext)
        && written_bytes > 0
        && written_bytes <= MAX_MEDIA_REPAIR_BYTES
    {
        if let Ok(raw) = std::fs::read(&tmp) {
            let (fixed, rep) = media_repair::repair_media(&ext, &raw);
            media_status = Some(rep.status.clone());
            if !rep.note_tr.is_empty() {
                repair_note = Some(rep.note_tr.clone());
            }
            if rep.repaired && rep.openable && !fixed.is_empty() {
                let mut wf = File::create(&tmp).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                })?;
                wf.write_all(&fixed).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                })?;
                wf.sync_all().map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                })?;
                let mut new_hasher = Sha256::new();
                new_hasher.update(&fixed);
                final_sha256 = format!("{:x}", new_hasher.finalize());
                written_bytes = fixed.len() as u64;
                repaired = true;
            }
        }
    }

    std::fs::rename(&tmp, dest_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })?;
    Ok(json!({
        "saved": true,
        "path": dest_path.to_string_lossy(),
        "bytes": written_bytes,
        "sha256": final_sha256,
        "repaired": repaired,
        "repair_note": repair_note,
        "media_status": media_status
    }))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Batch-restores multiple recovered items into `dest_dir` with anti-overwrite enforcement,
/// collision-safe filenames, automatic photo/video repair, and post-write SHA-256 verification.
pub fn restore_batch(job: &Value, item_ids: &[String], dest_dir: &Path) -> Result<Value, String> {
    if item_ids.is_empty() {
        return Err("Toplu kurtarma için en az bir dosya seçin.".into());
    }
    let pre_canon_dest = nearest_existing_canonical(dest_dir);

    let mut by_id: HashMap<&str, &Value> = HashMap::new();
    if let Some(arr) = job["recovery_items"].as_array() {
        for item in arr {
            if let Some(id) = item["id"].as_str() {
                by_id.insert(id, item);
            }
        }
    }

    let mut unique_ids = Vec::with_capacity(item_ids.len());
    let mut seen = HashSet::new();
    for id in item_ids {
        if seen.insert(id.as_str()) {
            unique_ids.push(id.as_str());
        }
    }

    // Pre-flight anti-overwrite check BEFORE creating any directory or writing any file:
    // Refuse if destination drive matches source drive for any raw/MFT/carved item.
    for &id in &unique_ids {
        let Some(&item) = by_id.get(id) else {
            continue;
        };
        let source = item["source"].as_str().unwrap_or("");
        if item["trim_zeroed"] == true
            || matches!(source, "usn_journal" | "indx_slack")
            || item["locator"]["metadata_only"] == true
        {
            continue;
        }
        let item_letter = item["source_letter"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| job["letter"].as_str())
            .unwrap_or("");
        if !matches!(source, "recycle_bin" | "vss_shadow" | "installer_cache")
            && same_source_volume(item_letter, &pre_canon_dest)
        {
            return Err(
                "Silinen sektörlerin üzerine yazılmasını önlemek için kurtarma klasörü olarak FARKLI bir disk veya USB bellek seçin."
                    .into(),
            );
        }
    }
    std::fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;

    let mut restored = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut repaired_count = 0usize;
    let mut paths: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for &id in &unique_ids {
        let Some(&item) = by_id.get(id) else {
            failed += 1;
            errors.push(format!("{id}: Kurtarma kaydı bulunamadı."));
            continue;
        };
        let source = item["source"].as_str().unwrap_or("");
        if item["trim_zeroed"] == true
            || matches!(source, "usn_journal" | "indx_slack")
            || item["locator"]["metadata_only"] == true
        {
            skipped += 1;
            continue;
        }
        let item_letter = item["source_letter"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| job["letter"].as_str())
            .unwrap_or("");
        let safe_name = sanitize_dest_filename(item["name"].as_str().unwrap_or("dosya.bin"));
        let target = unique_dest_path(dest_dir, &safe_name);
        match restore_item(item_letter, item, &target) {
            Ok(res) => {
                let expected_sha = res["sha256"].as_str().unwrap_or("");
                match sha256_file(&target) {
                    Ok(actual_sha) if !expected_sha.is_empty() && actual_sha == expected_sha => {
                        restored += 1;
                        if res["repaired"] == true {
                            repaired_count += 1;
                        }
                        paths.push(target.to_string_lossy().into_owned());
                    }
                    Ok(_) => {
                        let _ = std::fs::remove_file(&target);
                        failed += 1;
                        errors.push(format!("{safe_name}: SHA-256 doğrulaması başarısız."));
                    }
                    Err(e) => {
                        failed += 1;
                        errors.push(format!("{safe_name}: Doğrulama okuma hatası: {e}"));
                    }
                }
            }
            Err(e) => {
                failed += 1;
                errors.push(format!("{safe_name}: {e}"));
            }
        }
    }

    let repair_note = if repaired_count > 0 {
        Some(format!(
            "{repaired_count} bozuk/eksik fotoğraf veya video otomatik onarılarak açılabilir hale getirildi."
        ))
    } else {
        None
    };

    Ok(json!({
        "saved": restored > 0,
        "cancelled": false,
        "restored": restored,
        "failed": failed,
        "skipped": skipped,
        "dest_dir": dest_dir.to_string_lossy(),
        "paths": paths,
        "errors": errors,
        "repaired": repaired_count > 0,
        "repaired_count": repaired_count,
        "repair_note": repair_note,
    }))
}
