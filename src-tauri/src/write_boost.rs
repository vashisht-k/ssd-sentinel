//! Slow-write (~50 MB/s) bottleneck analyzer and 1-click reversible write-acceleration pipeline.
//!
//! `analyze_write_bottlenecks` is strictly read-only and safe to run in replay mode or with
//! Read-Only Guard active. `run_job` runs a guarded Before -> Apply Safe Reversible Fixes ->
//! After benchmark sequence while refusing to touch failing drives.

#[cfg(windows)]
use crate::jobs::OwnedArea;
use crate::{
    core::{lock, Core, JobRequest, ThermalThresholds},
    jobs::{cancelled, phase_bi},
    model::Disk,
    optimize::{self, OptimizeRequest},
    platform, process,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(windows)]
use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::time::Instant;
use std::{path::Path, time::Duration};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WriteBottleneck {
    pub id: String,
    pub severity: String, // "critical" | "high" | "medium" | "low"
    pub category: String, // "safety" | "cache" | "ntfs" | "power" | "nand" | "hdd" | "bus" | "thermal"
    pub auto_fixable: bool,
    pub action: Option<String>,
    pub target: Option<String>,
    pub recommended_value: Option<String>,
    pub title_tr: String,
    pub title_en: String,
    pub detail_tr: String,
    pub detail_en: String,
    pub estimated_impact_tr: String,
    pub estimated_impact_en: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WriteBoostAnalysis {
    pub disk_id: String,
    pub disk_type: String,
    pub letter: Option<String>,
    pub safety_blocked: bool,
    pub safety_reason_tr: Option<String>,
    pub safety_reason_en: Option<String>,
    pub score: u32,
    pub auto_fixable_count: usize,
    pub bottlenecks: Vec<WriteBottleneck>,
    pub current_write_mb_s: Option<f64>,
    pub estimated_ceiling_mb_s: Option<f64>,
}

fn smart_attr_u64(disk: &Disk, id: &str) -> u64 {
    disk.smart
        .iter()
        .find(|r| r.id == id)
        .and_then(|r| {
            r.raw
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<u128>().ok())
        })
        .map(|v| (v & 0xffff_ffff) as u64)
        .unwrap_or(0)
}

fn is_failing_media(disk: &Disk) -> Option<(String, String)> {
    let realloc = smart_attr_u64(disk, "5");
    let pending = smart_attr_u64(disk, "197");
    let uncorr = smart_attr_u64(disk, "198");
    let media_err = smart_attr_u64(disk, "media_errors");
    if disk.health.status == "critical" || realloc > 0 || pending > 0 || uncorr > 0 || media_err > 0
    {
        let tr = format!(
            "Diskte medya/sağlık uyarısı tespit edildi (#5={realloc}, #197={pending}, #198={uncorr}, media_errors={media_err}). Yazma hızlandırma yerine önce salt-okunur disk imajı (ddrescue) alın."
        );
        let en = format!(
            "Media/health warning detected (#5={realloc}, #197={pending}, #198={uncorr}, media_errors={media_err}). Take a read-only disk image (ddrescue) before applying write tuning."
        );
        return Some((tr, en));
    }
    None
}

fn pick_target_volume<'a>(disk: &'a Disk, letter: Option<&str>) -> Option<&'a Value> {
    if let Some(l) = letter.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(v) = disk.volumes.iter().find(|v| {
            v["letter"]
                .as_str()
                .is_some_and(|vl| vl.eq_ignore_ascii_case(l))
        }) {
            return Some(v);
        }
    }
    disk.volumes.iter().max_by_key(|v| {
        let size = v["size_bytes"].as_u64().unwrap_or(0);
        let free = v["free_bytes"].as_u64().unwrap_or(0);
        if size > 0 {
            (((size.saturating_sub(free)) as f64 / size as f64) * 1000.0) as u64
        } else {
            0
        }
    })
}

fn current_perf_write_mb_s(disk: &Disk, performance: &Value) -> Option<f64> {
    let os_num = disk.os_disk_number?.to_string();
    let entry = performance["disks"]
        .as_array()?
        .iter()
        .find(|d| d["name"].as_str() == Some(os_num.as_str()))?;
    entry["write_bps"]
        .as_f64()
        .or_else(|| entry["write_bytes_per_sec"].as_f64())
        .filter(|&v| v > 0.0)
        .map(|bps| bps / (1024.0 * 1024.0))
}

#[allow(clippy::too_many_arguments)]
fn push_item(
    list: &mut Vec<WriteBottleneck>,
    id: &str,
    severity: &str,
    category: &str,
    auto_fixable: bool,
    action: Option<(&str, &str, &str)>,
    title_tr: &str,
    title_en: &str,
    detail_tr: &str,
    detail_en: &str,
    impact_tr: &str,
    impact_en: &str,
) {
    let (act, tgt, rec) = match action {
        Some((a, t, v)) => (Some(a.to_owned()), Some(t.to_owned()), Some(v.to_owned())),
        None => (None, None, None),
    };
    list.push(WriteBottleneck {
        id: id.to_owned(),
        severity: severity.to_owned(),
        category: category.to_owned(),
        auto_fixable,
        action: act,
        target: tgt,
        recommended_value: rec,
        title_tr: title_tr.to_owned(),
        title_en: title_en.to_owned(),
        detail_tr: detail_tr.to_owned(),
        detail_en: detail_en.to_owned(),
        estimated_impact_tr: impact_tr.to_owned(),
        estimated_impact_en: impact_en.to_owned(),
    });
}

/// Strictly read-only bottleneck analyzer for both SSD and HDD slow-write (~50 MB/s) symptoms.
pub fn analyze_write_bottlenecks(
    disk: &Disk,
    windows: &Value,
    performance: &Value,
    letter: Option<&str>,
    thresholds: &ThermalThresholds,
) -> WriteBoostAnalysis {
    let is_hdd = disk.kind.eq_ignore_ascii_case("HDD");
    let is_nvme = disk.kind.to_ascii_uppercase().contains("NVME");
    let tuning = &windows["system_tuning"];
    let target_vol = pick_target_volume(disk, letter);
    let chosen_letter = target_vol
        .and_then(|v| v["letter"].as_str())
        .map(str::to_owned)
        .or_else(|| letter.filter(|s| !s.is_empty()).map(str::to_owned));

    let mut bottlenecks = Vec::new();
    let mut safety_blocked = false;
    let mut safety_reason_tr = None;
    let mut safety_reason_en = None;

    if let Some((tr, en)) = is_failing_media(disk) {
        safety_blocked = true;
        safety_reason_tr = Some(tr.clone());
        safety_reason_en = Some(en.clone());
        push_item(
            &mut bottlenecks,
            "safety_failing_drive",
            "critical",
            "safety",
            false,
            None,
            "Arızalı medya koruması devrede",
            "Failing media safety interlock active",
            &tr,
            &en,
            "Önce veri güvenliği",
            "Data safety first",
        );
    }

    // 1. Hardware Write Cache disabled
    let wc_enabled = disk.optimization["write_cache"]["enabled"].as_bool();
    let wc_changeable = disk.optimization["write_cache"]["changeable"]
        .as_bool()
        .unwrap_or(false);
    if wc_enabled == Some(false) {
        push_item(
            &mut bottlenecks,
            "write_cache_off",
            "high",
            "cache",
            wc_changeable && !safety_blocked,
            wc_changeable.then_some(("write_cache", disk.id.as_str(), "enable")),
            "Donanım yazma önbelleği kapalı",
            "Hardware write cache is disabled",
            "Write-through modu küçük ve sıralı yazmaları doğrudan medya gecikmesine düşürerek hızı 30–60 MB/sn bandına çekebilir.",
            "Write-through mode forces every write straight to media latency and often caps throughput around 30–60 MB/s.",
            "+%30–200 yazma hızı",
            "+30–200% write speed",
        );
    }

    // 2. Windows TRIM disabled (SSD only)
    let trim_enabled = tuning["trim_enabled"]
        .as_bool()
        .or_else(|| windows["trim_enabled"].as_bool());
    if !is_hdd && trim_enabled == Some(false) {
        push_item(
            &mut bottlenecks,
            "trim_disabled",
            "high",
            "nand",
            !safety_blocked,
            Some(("ntfs_trim", "system", "enable")),
            "Windows TRIM devre dışı",
            "Windows TRIM is disabled",
            "Silinen bloklar SSD denetleyicisine bildirilmediği için yeni yazmalarda anlık sil-yaz (read-modify-write) çöküşü oluşur.",
            "Deleted blocks are not freed on the SSD controller, causing severe write amplification and stalling writes.",
            "SLC/TLC geri kazanımı",
            "Restores free NAND blocks",
        );
    }

    // 3. SSD fill >= 80% / SLC collapse / low Over-Provisioning
    let op_pct = disk.optimization["over_provisioning_percent"]
        .as_f64()
        .unwrap_or(0.0);
    if !is_hdd {
        if let Some(vol) = target_vol {
            let size = vol["size_bytes"].as_u64().unwrap_or(0);
            let free = vol["free_bytes"].as_u64().unwrap_or(0);
            if size > 0 {
                let fill_pct = ((size.saturating_sub(free)) as f64 / size as f64) * 100.0;
                if fill_pct >= 80.0 || (op_pct < 5.0 && fill_pct >= 70.0) {
                    let tr = format!(
                        "{}: bölümü %{fill_pct:.0} dolu (OP %{op_pct:.1}). QLC/DRAM-less SSD'lerde dinamik SLC önbelleği tükendiğinde doğrudan katlama hızı 40–80 MB/sn'ye düşer. Yer açıp ReTrim veya %7–10 Over-Provisioning uygulayın.",
                        vol["letter"].as_str().unwrap_or("?")
                    );
                    let en = format!(
                        "Volume {}: is {fill_pct:.0}% full (OP {op_pct:.1}%). Once dynamic SLC cache collapses on QLC/DRAM-less SSDs, direct folding drops to 40–80 MB/s. Free space, ReTrim, or reserve 7–10% Over-Provisioning.",
                        vol["letter"].as_str().unwrap_or("?")
                    );
                    push_item(
                        &mut bottlenecks,
                        "ssd_slc_pressure",
                        "high",
                        "nand",
                        false,
                        None,
                        "SSD doluluk / SLC önbellek baskısı",
                        "SSD fill & dynamic SLC cache pressure",
                        &tr,
                        &en,
                        "Sürekli yazmada 2–5x iyileşme",
                        "2–5x sustained write gain",
                    );
                }
            }
        }
    }

    // 4. NTFS Volume Compression enabled
    if let Some(vol) = target_vol {
        if vol["compressed"].as_bool() == Some(true) {
            let l = vol["letter"].as_str().unwrap_or("?");
            push_item(
                &mut bottlenecks,
                "ntfs_compression",
                "high",
                "ntfs",
                false,
                None,
                "NTFS birim sıkıştırması açık",
                "NTFS volume compression is enabled",
                &format!(
                    "{l}: biriminde CPU tabanlı NTFS sıkıştırma etkin; büyük dosya yazımlarında hızı tek çekirdek sıkıştırma tavanına (~40–60 MB/sn) düşürür."
                ),
                &format!(
                    "Volume {l}: uses CPU-bound NTFS compression, often capping large writes near ~40–60 MB/s."
                ),
                "CPU darboğazını kaldırır",
                "Removes CPU write bottleneck",
            );
        }
    }

    // 5. NTFS LastAccessTime enabled
    if let Some(la) = tuning["ntfs_last_access"].as_u64() {
        let mode = la & 3;
        if mode == 0 || mode == 2 {
            push_item(
                &mut bottlenecks,
                "ntfs_last_access_on",
                "medium",
                "ntfs",
                !safety_blocked,
                Some(("ntfs_last_access", "system", "disable")),
                "NTFS son erişim zamanı güncelleniyor",
                "NTFS LastAccessTime updates enabled",
                "Her dosya okumasında NTFS metadata yazımı tetikler; yoğun küçük dosyalarda ve HDD'lerde rastgele I/O kuyruğunu şişirir.",
                "Triggers NTFS metadata writes on reads, inflating random I/O queues on small files and HDDs.",
                "Daha düşük metadata I/O",
                "Lower metadata I/O overhead",
            );
        }
    }

    // 6. NTFS 8.3 short names enabled
    if tuning["ntfs_8dot3_creation"].is_number()
        && tuning["ntfs_8dot3_creation"].as_u64() != Some(1)
    {
        push_item(
            &mut bottlenecks,
            "ntfs_8dot3_on",
            "medium",
            "ntfs",
            !safety_blocked,
            Some(("ntfs_8dot3", "system", "disable")),
            "NTFS 8.3 kısa ad üretimi açık",
            "NTFS 8.3 short-name generation enabled",
            "npm, Cargo ve arşiv açma gibi binlerce dosyalık yazmalarda fazladan dizin girdisi yazdırır.",
            "Adds duplicate directory-entry writes during installs, builds, and archive extraction.",
            "Küçük dosya yazımında hızlanma",
            "Faster small-file creation",
        );
    }

    // 7. NTFS Memory Usage pool low
    if tuning["ntfs_memory_usage"].is_number() && tuning["ntfs_memory_usage"].as_u64() != Some(2) {
        push_item(
            &mut bottlenecks,
            "ntfs_memory_default",
            "low",
            "ntfs",
            !safety_blocked,
            Some(("ntfs_memory_usage", "system", "high")),
            "NTFS metadata bellek havuzu varsayılan",
            "NTFS metadata memory pool is default",
            "Bellek havuzunu seviye 2'ye çıkarmak büyük dizinlerde $MFT sayfalarının diske tekrar yazılma sıklığını azaltır.",
            "Raising memoryusage to 2 keeps more NTFS metadata cached in RAM and reduces repeat disk lookups.",
            "Daha akıcı dizin işlemleri",
            "Smoother large-tree writes",
        );
    }

    // 8. NTFS MFT zone reservation small
    if tuning["ntfs_mft_zone"].is_number() && tuning["ntfs_mft_zone"].as_u64().unwrap_or(1) < 2 {
        push_item(
            &mut bottlenecks,
            "ntfs_mft_zone_small",
            "low",
            "ntfs",
            !safety_blocked,
            Some(("ntfs_mft_zone", "system", "2")),
            "NTFS MFT bölge rezervasyonu düşük",
            "NTFS MFT zone reservation is small",
            "MFT bölgesini büyütmek (seviye 2) yeni dosya yazımlarında $MFT parçalanmasını azaltır.",
            "Increasing MFT zone reservation to level 2 reduces $MFT fragmentation on growing volumes.",
            "Uzun vadeli I/O kararlılığı",
            "Long-term metadata stability",
        );
    }

    // 9. AHCI Link Power Management (HIPM/DIPM)
    if let Some(lpm) = tuning["ahci_lpm"].as_u64() {
        if lpm != 0 {
            push_item(
                &mut bottlenecks,
                "ahci_lpm_active",
                "medium",
                "power",
                !safety_blocked,
                Some(("ahci_lpm", "system", "active")),
                "AHCI bağlantı güç tasarrufu açık (HIPM/DIPM)",
                "AHCI Link Power Management enabled",
                "SATA bağlantısını uyku modlarına geçirerek ani yazma başlangıçlarında yüzlerce ms gecikme ve takılma yaratır.",
                "Places SATA links into low-power states, adding wake latency stalls on bursty writes.",
                "Daha düşük gecikme",
                "Eliminates link wake stalls",
            );
        }
    }

    // 10. PCIe ASPM enabled (NVMe)
    if is_nvme {
        if let Some(aspm) = tuning["pcie_aspm"].as_u64() {
            if aspm != 0 {
                push_item(
                    &mut bottlenecks,
                    "pcie_aspm_on",
                    "medium",
                    "power",
                    !safety_blocked,
                    Some(("pcie_aspm", "system", "off")),
                    "PCIe ASPM güç tasarrufu etkin",
                    "PCIe ASPM power saving enabled",
                    "NVMe kontrolcüsünü L0s/L1 uykusuna sokarak rastgele yazma gecikmesini artırır.",
                    "Drops NVMe links into L0s/L1 sleep states, raising random-write tail latency.",
                    "Daha kararlı NVMe gecikmesi",
                    "Steadier NVMe write latency",
                );
            }
        }
    }

    // 11. AC disk idle spin-down active
    if let Some(idle_secs) = tuning["disk_idle_timeout"].as_u64() {
        if idle_secs > 0 {
            push_item(
                &mut bottlenecks,
                "disk_idle_spin_down",
                "medium",
                "power",
                !safety_blocked,
                Some(("disk_idle_timeout", "system", "never")),
                "AC disk uyku zaman aşımı açık",
                "AC disk idle spin-down timeout active",
                &format!(
                    "Disk {idle_secs} sn boşta kalınca kapatılıyor; yeniden uyanma sırasında yazma hızı geçici olarak sıfırlanır."
                ),
                &format!(
                    "Drive spins down after {idle_secs}s idle on AC power, causing multi-second stalls on subsequent writes."
                ),
                "Takılmasız yazma başlangıcı",
                "No spin-up stalls",
            );
        }
    }

    // 12. HDD APM & background contention
    if is_hdd {
        push_item(
            &mut bottlenecks,
            "hdd_apm_tuning",
            "low",
            "hdd",
            !safety_blocked,
            Some(("hdd_apm", disk.id.as_str(), "254")),
            "HDD APM kafa park profili (254 önerilir)",
            "HDD APM head-parking tuning (254 recommended)",
            "Agresif APM kafa park etme, küçük yazmalarda 30–60 MB/sn düşüşlere ve mekanik gecikmeye yol açar.",
            "Aggressive APM head parking causes seek stalls and 30–60 MB/s write dips on mechanical HDDs.",
            "Daha stabil HDD yazması",
            "Steadier HDD throughput",
        );
        if tuning["sysmain_running"].as_bool() == Some(true)
            || tuning["wsearch_running"].as_bool() == Some(true)
        {
            push_item(
                &mut bottlenecks,
                "hdd_bg_contention",
                "medium",
                "hdd",
                false,
                None,
                "Arka plan SysMain / Arama indeksi yükü",
                "Background SysMain / Search indexing contention",
                "Mekanik HDD'de SysMain ve Windows Search eşzamanlı rastgele okuma/yazma yaparak sıralı yazma hızını yarıya indirebilir.",
                "SysMain and Windows Search compete for HDD seek bandwidth and can cut sequential write speeds roughly in half.",
                "İndeks kapsamını daraltın",
                "Trim indexing scope",
            );
        }
    }

    // 13. 4K partition misalignment
    if disk.optimization["aligned_4k"].as_bool() == Some(false) {
        push_item(
            &mut bottlenecks,
            "misaligned_4k",
            "high",
            "ntfs",
            false,
            None,
            "4K bölüm hizalaması bozuk",
            "4K partition misalignment",
            "Bölüm başlangıcı 4096 bayt sınırında değil; her yazma iki fiziksel sektöre bölünerek hızı ciddi biçimde düşürür.",
            "Partition start is not 4096-byte aligned, splitting writes across two physical sectors and slashing throughput.",
            "Yedek sonrası yeniden hizalayın",
            "Re-align after full backup",
        );
    }

    // 14. Bus link bottleneck / USB 2.0 cap
    let ceiling_mb_s = disk.bus_link["ceiling_mb_s"].as_f64();
    if disk.bus_link["bottleneck"].as_bool() == Some(true)
        || ceiling_mb_s.is_some_and(|c| c > 0.0 && c <= 65.0)
    {
        let link_desc = disk.bus_link["current"].as_str().unwrap_or("USB / PCIe");
        push_item(
            &mut bottlenecks,
            "bus_link_cap",
            "high",
            "bus",
            false,
            None,
            "Bağlantı hattı tavanı (USB 2.0 / düşük hız)",
            "Bus link speed ceiling (USB 2.0 / downgraded link)",
            &format!(
                "Aktif hat '{link_desc}' fiziksel hız sınırı oluşturuyor (USB 2.0 ~40 MB/sn, SATA I ~150 MB/sn). Farklı kablo veya USB 3.x / anakart portu deneyin."
            ),
            &format!(
                "Active link '{link_desc}' physically caps throughput (USB 2.0 ~40 MB/s, SATA I ~150 MB/s). Try a USB 3.x/motherboard port or replacement cable."
            ),
            "Donanım tavanını kaldırır",
            "Removes physical link cap",
        );
    }

    // 15. Thermal throttling
    let pause_c = thresholds.pause_c_for_type(&disk.kind);
    if let Some(temp_c) = disk.metrics["temperature_c"].as_f64() {
        if temp_c >= pause_c {
            push_item(
                &mut bottlenecks,
                "thermal_throttle",
                "high",
                "thermal",
                false,
                None,
                "Termal yavaşlama (throttling) eşiği aşıldı",
                "Thermal throttling threshold reached",
                &format!(
                    "Disk sıcaklığı {temp_c:.0} °C (sınır {pause_c:.0} °C). Denetleyici ısınmayı önlemek için yazma hızını düşürüyor."
                ),
                &format!(
                    "Drive temperature is {temp_c:.0} °C (limit {pause_c:.0} °C). Controller may throttle writes to shed heat."
                ),
                "Soğutma hızı geri getirir",
                "Cooling restores burst rate",
            );
        }
    }

    // 16. SATA CRC errors (#199)
    let crc_199 = smart_attr_u64(disk, "199");
    if crc_199 > 0 {
        push_item(
            &mut bottlenecks,
            "sata_crc_errors",
            "medium",
            "bus",
            false,
            None,
            "SATA kablo / bağlantı CRC hataları (#199)",
            "SATA cable / link CRC errors (#199)",
            &format!(
                "UltraDMA CRC hata sayacı {crc_199}. Veri yeniden iletimi yazma akışını kesintiye uğratabilir; SATA veri kablosunu veya portu kontrol edin."
            ),
            &format!(
                "UltraDMA CRC error counter is {crc_199}. Link retries interrupt write flow; inspect or replace the SATA cable/port."
            ),
            "DMA tekrarlarını önler",
            "Stops link DMA retries",
        );
    }

    let mut score: i32 = 100;
    for b in &bottlenecks {
        score -= match b.severity.as_str() {
            "critical" => 35,
            "high" => 20,
            "medium" => 10,
            _ => 5,
        };
    }
    let auto_fixable_count = bottlenecks.iter().filter(|b| b.auto_fixable).count();

    WriteBoostAnalysis {
        disk_id: disk.id.clone(),
        disk_type: disk.kind.clone(),
        letter: chosen_letter,
        safety_blocked,
        safety_reason_tr,
        safety_reason_en,
        score: score.clamp(0, 100) as u32,
        auto_fixable_count,
        bottlenecks,
        current_write_mb_s: current_perf_write_mb_s(disk, performance),
        estimated_ceiling_mb_s: ceiling_mb_s,
    }
}

#[cfg(windows)]
fn measure_write_baseline(root: &Path, core: &Core) -> Result<(f64, f64), String> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Storage::FileSystem::{
        SetFilePointerEx, WriteFile, FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    };

    const SEQ_BYTES: usize = 64 * 1024 * 1024;
    const CHUNK_BYTES: usize = 1024 * 1024;
    const RND_OPS: usize = 256;
    const RND_BLOCK: usize = 4096;

    let mut area = OwnedArea::create(root)?;
    let file = area.open_with_flags(FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH)?;
    let h = file.as_raw_handle();

    let buf_ptr = unsafe {
        VirtualAlloc(
            null(),
            CHUNK_BYTES,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as *mut u8;
    if buf_ptr.is_null() {
        drop(file);
        let _ = area.cleanup();
        return Err("Failed to allocate aligned benchmark buffer.".into());
    }
    let slice = unsafe { std::slice::from_raw_parts_mut(buf_ptr, CHUNK_BYTES) };
    // Pseudo-random incompressible pattern prevents SSD/controller zero-page deduplication cheats.
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in slice.as_chunks_mut::<8>().0 {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *chunk = rng.to_le_bytes();
    }

    let mut seq_written = 0usize;
    let seq_start = Instant::now();
    let mut seq_err = None;
    while seq_written < SEQ_BYTES {
        if core.job_cancel.load(Ordering::SeqCst) {
            seq_err = Some(process::CANCELLED.to_owned());
            break;
        }
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                h,
                buf_ptr.cast(),
                CHUNK_BYTES as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            seq_err = Some(format!(
                "Direct-I/O sequential write failed: {}",
                std::io::Error::last_os_error()
            ));
            break;
        }
        seq_written += written as usize;
    }
    let seq_elapsed = seq_start.elapsed().as_secs_f64().max(0.001);

    let mut rnd_err = None;
    let rnd_start = Instant::now();
    let mut rnd_written = 0usize;
    if seq_err.is_none() {
        let slots = (SEQ_BYTES / RND_BLOCK) as u64;
        for i in 0..RND_OPS {
            if core.job_cancel.load(Ordering::SeqCst) {
                rnd_err = Some(process::CANCELLED.to_owned());
                break;
            }
            rng = rng
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493 + i as u64);
            let target_off = ((rng >> 12) % slots) * RND_BLOCK as u64;
            let mut new_pos = 0i64;
            let seek_ok =
                unsafe { SetFilePointerEx(h, target_off as i64, &mut new_pos, FILE_BEGIN) };
            if seek_ok == 0 {
                rnd_err = Some(format!(
                    "Direct-I/O random seek failed: {}",
                    std::io::Error::last_os_error()
                ));
                break;
            }
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    h,
                    buf_ptr.cast(),
                    RND_BLOCK as u32,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                rnd_err = Some(format!(
                    "Direct-I/O random write failed: {}",
                    std::io::Error::last_os_error()
                ));
                break;
            }
            rnd_written += written as usize;
        }
    }
    let rnd_elapsed = rnd_start.elapsed().as_secs_f64().max(0.001);

    unsafe {
        VirtualFree(buf_ptr.cast(), 0, MEM_RELEASE);
    }
    drop(file);
    let cleanup_res = area.cleanup();

    if let Some(err) = seq_err.or(rnd_err) {
        return Err(err);
    }
    cleanup_res?;
    let seq_mb_s = (seq_written as f64 / (1024.0 * 1024.0)) / seq_elapsed;
    let rnd_mb_s = (rnd_written as f64 / (1024.0 * 1024.0)) / rnd_elapsed;
    Ok((seq_mb_s, rnd_mb_s))
}

#[cfg(not(windows))]
fn measure_write_baseline(_root: &Path, _core: &Core) -> Result<(f64, f64), String> {
    Err("Native Direct-I/O write boost is supported on Windows only.".into())
}

fn delta_percent(before: f64, after: f64) -> f64 {
    if before <= 0.01 {
        0.0
    } else {
        ((after - before) / before) * 100.0
    }
}

/// Runs the guarded Before -> Apply Safe Reversible Fixes -> After write-acceleration pipeline.
pub fn run_job(core: &Core, request: &JobRequest, disk: &Disk, root: &Path) -> Result<(), String> {
    let windows = lock(&core.data)["windows"].clone();
    let perf = lock(&core.data)["performance"].clone();
    let thresholds = core.thermal_thresholds();
    let pre = analyze_write_bottlenecks(disk, &windows, &perf, Some(&request.letter), &thresholds);
    if pre.safety_blocked {
        return Err(if core.is_en() {
            pre.safety_reason_en
                .unwrap_or_else(|| "Failing drive protection blocked write optimization.".into())
        } else {
            pre.safety_reason_tr
                .unwrap_or_else(|| "Arızalı disk koruması yazma hızlandırmayı engelledi.".into())
        });
    }

    let is_hdd = disk.kind.eq_ignore_ascii_case("HDD");
    let is_nvme = disk.kind.to_ascii_uppercase().contains("NVME");
    let skip_write_cache = request.options["skip_write_cache"]
        .as_bool()
        .unwrap_or(false);
    let include_defrag = request.options["include_defrag"].as_bool().unwrap_or(false);

    // Stage 1: Before baseline
    phase_bi(
        core,
        "Önceki yazma hızı ölçülüyor (64 MiB Direct-I/O)",
        "Measuring pre-boost write baseline (64 MiB Direct-I/O)",
    );
    {
        let mut job = lock(&core.job);
        job["status"] = json!("running");
        job["progress"] = json!(10);
    }
    cancelled(core)?;
    let (before_seq, before_rnd) = measure_write_baseline(root, core)?;

    // Stage 2: Apply safe reversible optimizations
    let mut plan: Vec<(&str, String, &str)> = Vec::new();
    let wc_changeable = disk.optimization["write_cache"]["changeable"]
        .as_bool()
        .unwrap_or(false);
    if !skip_write_cache
        && wc_changeable
        && disk.optimization["write_cache"]["enabled"].as_bool() == Some(false)
    {
        plan.push(("write_cache", disk.id.clone(), "enable"));
    }
    if !is_hdd {
        plan.push(("ntfs_trim", "system".into(), "enable"));
    }
    plan.push(("ntfs_last_access", "system".into(), "disable"));
    plan.push(("ntfs_8dot3", "system".into(), "disable"));
    plan.push(("ntfs_memory_usage", "system".into(), "high"));
    plan.push(("ntfs_mft_zone", "system".into(), "2"));
    plan.push(("ahci_lpm", "system".into(), "active"));
    if is_nvme {
        plan.push(("pcie_aspm", "system".into(), "off"));
    }
    plan.push(("disk_idle_timeout", "system".into(), "never"));
    if is_hdd {
        plan.push(("hdd_apm", disk.id.clone(), "254"));
        plan.push(("hdd_aam", disk.id.clone(), "254"));
    }

    let mut applied_fixes: Vec<Value> = Vec::new();
    let mut skipped_fixes: Vec<Value> = Vec::new();
    let total_steps = plan.len().max(1) as f64;
    for (idx, (action, target, value)) in plan.into_iter().enumerate() {
        cancelled(core)?;
        phase_bi(
            core,
            &format!("Güvenli politika uygulanıyor ({action})"),
            &format!("Applying reversible policy ({action})"),
        );
        lock(&core.job)["progress"] =
            json!(20 + ((idx as f64 / total_steps) * 45.0).round() as u64);
        let req = OptimizeRequest {
            action: action.into(),
            target: target.clone(),
            value: value.into(),
            confirmation: format!("optimize:{action}:{target}"),
        };
        match optimize::execute_unlocked(core, &req) {
            Ok(res) => applied_fixes.push(json!({
                "action": action,
                "target": target,
                "value": value,
                "rollback_key": format!("{action}:{target}"),
                "message": res["message"]
            })),
            Err(err) => skipped_fixes.push(json!({
                "action": action,
                "target": target,
                "value": value,
                "reason": err
            })),
        }
    }

    // SSD ReTrim or optional HDD defrag
    if !is_hdd {
        cancelled(core)?;
        phase_bi(
            core,
            &format!("{}: bölümünde ReTrim çalıştırılıyor", request.letter),
            &format!("Running ReTrim on volume {}:", request.letter),
        );
        lock(&core.job)["progress"] = json!(70);
        let out = process::run(
            &platform::system_executable("defrag.exe"),
            &[format!("{}:", request.letter), "/L".into()],
            Duration::from_secs(180),
            &core.job_cancel,
        );
        match out {
            Ok(r) if r.code == 0 => applied_fixes.push(json!({
                "action": "retrim",
                "target": request.letter,
                "value": "/L",
                "rollback_key": Value::Null,
                "message": core.t("ReTrim tamamlandı.", "ReTrim completed.")
            })),
            Ok(r) => skipped_fixes.push(json!({
                "action": "retrim",
                "target": request.letter,
                "value": "/L",
                "reason": format!("defrag /L exit {}: {}", r.code, r.stderr.trim())
            })),
            Err(e) => {
                if e == process::CANCELLED {
                    return Err(e);
                }
                skipped_fixes.push(json!({
                    "action": "retrim",
                    "target": request.letter,
                    "value": "/L",
                    "reason": e
                }));
            }
        }
    } else if include_defrag {
        cancelled(core)?;
        phase_bi(
            core,
            &format!("{}: HDD birleştirme (/O /X) çalışıyor", request.letter),
            &format!(
                "Running HDD optimize & consolidate (/O /X) on {}:",
                request.letter
            ),
        );
        lock(&core.job)["progress"] = json!(70);
        let out = process::run(
            &platform::system_executable("defrag.exe"),
            &[format!("{}:", request.letter), "/O".into(), "/X".into()],
            Duration::from_secs(900),
            &core.job_cancel,
        );
        match out {
            Ok(r) if r.code == 0 => applied_fixes.push(json!({
                "action": "hdd_defrag",
                "target": request.letter,
                "value": "/O /X",
                "rollback_key": Value::Null,
                "message": core.t("HDD birleştirme tamamlandı.", "HDD optimization completed.")
            })),
            Ok(r) => skipped_fixes.push(json!({
                "action": "hdd_defrag",
                "target": request.letter,
                "value": "/O /X",
                "reason": format!("defrag /O /X exit {}: {}", r.code, r.stderr.trim())
            })),
            Err(e) => {
                if e == process::CANCELLED {
                    return Err(e);
                }
                skipped_fixes.push(json!({
                    "action": "hdd_defrag",
                    "target": request.letter,
                    "value": "/O /X",
                    "reason": e
                }));
            }
        }
    }

    // Stage 3: After baseline
    cancelled(core)?;
    phase_bi(
        core,
        "Sonraki yazma hızı ölçülüyor (64 MiB Direct-I/O)",
        "Measuring post-boost write baseline (64 MiB Direct-I/O)",
    );
    lock(&core.job)["progress"] = json!(85);
    let (after_seq, after_rnd) = measure_write_baseline(root, core)?;

    let summary = json!({
        "before_seq_mb_s": (before_seq * 10.0).round() / 10.0,
        "after_seq_mb_s": (after_seq * 10.0).round() / 10.0,
        "seq_delta_percent": (delta_percent(before_seq, after_seq) * 10.0).round() / 10.0,
        "before_rnd4k_mb_s": (before_rnd * 100.0).round() / 100.0,
        "after_rnd4k_mb_s": (after_rnd * 100.0).round() / 100.0,
        "rnd4k_delta_percent": (delta_percent(before_rnd, after_rnd) * 10.0).round() / 10.0,
        "applied_fixes": applied_fixes,
        "skipped_fixes": skipped_fixes,
        "pre_score": pre.score,
        "advisory_count": pre.bottlenecks.iter().filter(|b| !b.auto_fixable).count(),
        "note": core.t(
            "NTFS bellek havuzu (memoryusage) gibi çekirdek ayarları yeniden başlatma sonrası tam etkinleşir.",
            "Kernel policies such as NTFS memoryusage take full effect after a system reboot.",
        )
    });

    let mut job = lock(&core.job);
    job["write_boost"] = summary.clone();
    job["summary"] = summary;
    job["progress"] = json!(100);
    Ok(())
}
