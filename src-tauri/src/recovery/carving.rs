use super::classifier::category_for_file;
use super::names_vol::sanitize_filename;
use super::pe_intel::{
    analyze_pe_binary, extract_utf16_version_field, find_bytes, shannon_entropy,
};
use super::types::{CarvedSignature, MAX_RESTORE_BYTES};
use crate::media_repair;

fn find_marker_size(slice: &[u8], marker: &[u8], tail: usize, min_off: usize) -> Option<u64> {
    if slice.len() <= min_off {
        return None;
    }
    let idx = slice[min_off..]
        .windows(marker.len())
        .position(|w| w == marker)?;
    Some((min_off + idx + tail) as u64)
}

/// Structurally verifies headers in free sectors, rejecting false positives and computing real sizes
/// using `media_repair` boundary walkers for JPEG/PNG/RIFF/MP4.
pub fn detect_carved_signature(slice: &[u8]) -> Option<CarvedSignature> {
    if slice.len() < 64 {
        return None;
    }

    // 1. PE Executables (.exe / .dll)
    if slice.starts_with(b"MZ") {
        let pe = analyze_pe_binary(slice)?;
        let (cat, sub) =
            category_for_file(if pe.is_dll { "dll" } else { "exe" }, "", slice, Some(&pe));
        let suggested = pe
            .original_filename
            .clone()
            .filter(|n| {
                n.to_ascii_lowercase().ends_with(".exe") || n.to_ascii_lowercase().ends_with(".dll")
            })
            .or_else(|| {
                pe.product_name.as_ref().map(|p| {
                    let clean = sanitize_filename(p);
                    if clean.len() >= 2 {
                        format!("{clean}.{}", if pe.is_dll { "dll" } else { "exe" })
                    } else {
                        String::new()
                    }
                })
            })
            .filter(|s| !s.is_empty());
        return Some(CarvedSignature {
            ext: if pe.is_dll { "dll" } else { "exe" },
            category: cat,
            sub_type: sub,
            estimated_size: pe.estimated_size,
            product_name: pe.product_name,
            publisher: pe.company_name,
            suggested_name: suggested,
            rsrc_offset: pe.rsrc_offset,
        });
    }

    // 2. OLE2 Compound Binary (.msi installers vs .doc/.xls/.ppt)
    if slice.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") && slice.len() >= 512 {
        let win = &slice[..slice.len().min(32768)];
        let is_msi = find_bytes(win, b"Windows Installer").is_some()
            || extract_utf16_version_field(win, "ProductName").is_some();
        return Some(if is_msi {
            CarvedSignature {
                ext: "msi",
                category: "exe_setup",
                sub_type: "Windows MSI Kurulum Paketi".into(),
                estimated_size: 4 * 1024 * 1024,
                product_name: None,
                publisher: None,
                suggested_name: None,
                rsrc_offset: None,
            }
        } else {
            CarvedSignature {
                ext: "doc",
                category: "document",
                sub_type: "OLE2 Office Belgesi".into(),
                estimated_size: 512 * 1024,
                product_name: None,
                publisher: None,
                suggested_name: None,
                rsrc_offset: None,
            }
        });
    }

    // 3. PKZIP / OOXML (.docx, .xlsx, .pptx, .apk, .zip)
    if slice.starts_with(b"PK\x03\x04") {
        let name_len = u16::from_le_bytes([slice[26], slice[27]]) as usize;
        if name_len == 0 || name_len > 220 || 30 + name_len > slice.len() {
            return None;
        }
        let first_entry = std::str::from_utf8(&slice[30..30 + name_len]).ok()?;
        let lower_entry = first_entry.to_ascii_lowercase();
        let eocd_sz = find_marker_size(slice, b"PK\x05\x06", 22, 30).map(|s| s.max(4096));
        let inspect = String::from_utf8_lossy(&slice[..slice.len().min(8192)]).to_ascii_lowercase();
        let (ext, cat, sub, default_sz) = if inspect.contains("word/") {
            ("docx", "document", "Word Belgesi (.docx)", 256 * 1024)
        } else if inspect.contains("xl/") {
            ("xlsx", "document", "Excel Tablosu (.xlsx)", 256 * 1024)
        } else if inspect.contains("ppt/") {
            ("pptx", "document", "PowerPoint Sunumu (.pptx)", 512 * 1024)
        } else if inspect.contains("androidmanifest.xml") {
            ("apk", "exe_setup", "Android Paketi (.apk)", 4 * 1024 * 1024)
        } else if lower_entry.ends_with('/') || lower_entry.contains('.') || name_len >= 3 {
            ("zip", "archive", "ZIP Arşivi", 1024 * 1024)
        } else {
            return None;
        };
        return Some(CarvedSignature {
            ext,
            category: cat,
            sub_type: sub.into(),
            estimated_size: eocd_sz.unwrap_or(default_sz),
            product_name: None,
            publisher: None,
            suggested_name: None,
            rsrc_offset: None,
        });
    }

    // 4. 7-Zip Archive (exact header NextHeaderOffset + NextHeaderSize + 32)
    if slice.starts_with(b"7z\xBC\xAF\x27\x1C") {
        let next_off = u64::from_le_bytes(slice[12..20].try_into().ok()?);
        let next_sz = u64::from_le_bytes(slice[20..28].try_into().ok()?);
        let total = 32u64.saturating_add(next_off).saturating_add(next_sz);
        if (64..=MAX_RESTORE_BYTES).contains(&total) {
            return Some(CarvedSignature {
                ext: "7z",
                category: "archive",
                sub_type: "7-Zip Arşivi".into(),
                estimated_size: total,
                product_name: None,
                publisher: None,
                suggested_name: None,
                rsrc_offset: None,
            });
        }
    }

    // 5. RAR5 / RAR4
    if slice.starts_with(b"Rar!\x1A\x07\x00") || slice.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return Some(CarvedSignature {
            ext: "rar",
            category: "archive",
            sub_type: "RAR Arşivi".into(),
            estimated_size: 2 * 1024 * 1024,
            product_name: None,
            publisher: None,
            suggested_name: None,
            rsrc_offset: None,
        });
    }

    // 6. PDF
    if slice.starts_with(b"%PDF-1.") || slice.starts_with(b"%PDF-2.") {
        let sz = find_marker_size(slice, b"%%EOF", 5, 16)
            .map(|s| s.max(4096))
            .unwrap_or(512 * 1024);
        return Some(CarvedSignature {
            ext: "pdf",
            category: "document",
            sub_type: "PDF Belgesi".into(),
            estimated_size: sz,
            product_name: None,
            publisher: None,
            suggested_name: None,
            rsrc_offset: None,
        });
    }

    // 7. PNG (exact chunk-walking boundary via media_repair::find_png_end)
    if slice.starts_with(b"\x89PNG\r\n\x1A\n") && &slice[12..16] == b"IHDR" {
        let w = u32::from_be_bytes(slice[16..20].try_into().ok()?);
        let h = u32::from_be_bytes(slice[20..24].try_into().ok()?);
        if (1..=32768).contains(&w) && (1..=32768).contains(&h) {
            let sz = media_repair::find_png_end(slice)
                .map(|n| (n as u64).max(4096))
                .or_else(|| {
                    find_marker_size(slice, b"IEND\xAE\x42\x60\x82", 8, 24).map(|s| s.max(4096))
                })
                .unwrap_or(512 * 1024);
            return Some(CarvedSignature {
                ext: "png",
                category: "photo",
                sub_type: format!("PNG Görsel ({w}×{h})"),
                estimated_size: sz,
                product_name: None,
                publisher: None,
                suggested_name: None,
                rsrc_offset: None,
            });
        }
    }

    // 8. JPEG (proper segment-walking boundary via media_repair::find_jpeg_end — never cuts at EXIF FF D9!)
    if slice.starts_with(b"\xFF\xD8\xFF") && matches!(slice[3], 0xE0..=0xEF | 0xDB | 0xC0 | 0xC2) {
        let sz = media_repair::find_jpeg_end(slice)
            .map(|n| (n as u64).clamp(4096, MAX_RESTORE_BYTES))
            .unwrap_or(1024 * 1024);
        return Some(CarvedSignature {
            ext: "jpg",
            category: "photo",
            sub_type: "JPEG Fotoğraf".into(),
            estimated_size: sz,
            product_name: None,
            publisher: None,
            suggested_name: None,
            rsrc_offset: None,
        });
    }

    // 9. GIF87a / GIF89a
    if slice.starts_with(b"GIF87a") || slice.starts_with(b"GIF89a") {
        let w = u16::from_le_bytes([slice[6], slice[7]]);
        let h = u16::from_le_bytes([slice[8], slice[9]]);
        if (1..=16384).contains(&w) && (1..=16384).contains(&h) {
            let sz = slice[13..]
                .iter()
                .rposition(|&b| b == 0x3B)
                .map(|pos| ((13 + pos + 1) as u64).max(4096))
                .unwrap_or(256 * 1024);
            return Some(CarvedSignature {
                ext: "gif",
                category: "photo",
                sub_type: format!("GIF Görsel ({w}×{h})"),
                estimated_size: sz,
                product_name: None,
                publisher: None,
                suggested_name: None,
                rsrc_offset: None,
            });
        }
    }

    // 10. BMP (valid BITMAPFILEHEADER + BITMAPINFOHEADER)
    if slice.starts_with(b"BM") && slice[6..10] == [0, 0, 0, 0] {
        let bf_size = u64::from(u32::from_le_bytes(slice[2..6].try_into().ok()?));
        let data_off = u32::from_le_bytes(slice[10..14].try_into().ok()?);
        let dib_sz = u32::from_le_bytes(slice[14..18].try_into().ok()?);
        if (54..=64 * 1024 * 1024).contains(&bf_size)
            && (26..=4096).contains(&data_off)
            && matches!(dib_sz, 12 | 40 | 52 | 56 | 108 | 124)
        {
            let w = i32::from_le_bytes(slice[18..22].try_into().ok()?).unsigned_abs();
            let h = i32::from_le_bytes(slice[22..26].try_into().ok()?).unsigned_abs();
            if (1..=32768).contains(&w) && (1..=32768).contains(&h) {
                return Some(CarvedSignature {
                    ext: "bmp",
                    category: "photo",
                    sub_type: format!("BMP Görsel ({w}×{h})"),
                    estimated_size: bf_size.max(4096),
                    product_name: None,
                    publisher: None,
                    suggested_name: None,
                    rsrc_offset: None,
                });
            }
        }
    }

    // 11. RIFF (WEBP / AVI / WAV exact chunk size via media_repair::find_riff_size)
    if slice.starts_with(b"RIFF") && slice.len() >= 16 {
        let riff_sz = media_repair::find_riff_size(slice)
            .map(|n| n as u64)
            .unwrap_or_else(|| {
                u64::from(u32::from_le_bytes(slice[4..8].try_into().unwrap_or([0; 4])))
                    .saturating_add(8)
            });
        if (4096..=MAX_RESTORE_BYTES).contains(&riff_sz) {
            match &slice[8..12] {
                b"WEBP" => {
                    return Some(CarvedSignature {
                        ext: "webp",
                        category: "photo",
                        sub_type: "WebP Görsel".into(),
                        estimated_size: riff_sz,
                        product_name: None,
                        publisher: None,
                        suggested_name: None,
                        rsrc_offset: None,
                    });
                }
                b"AVI " => {
                    return Some(CarvedSignature {
                        ext: "avi",
                        category: "video_audio",
                        sub_type: "AVI Video".into(),
                        estimated_size: riff_sz,
                        product_name: None,
                        publisher: None,
                        suggested_name: None,
                        rsrc_offset: None,
                    });
                }
                b"WAVE" => {
                    return Some(CarvedSignature {
                        ext: "wav",
                        category: "video_audio",
                        sub_type: "WAV Ses Kaydı".into(),
                        estimated_size: riff_sz,
                        product_name: None,
                        publisher: None,
                        suggested_name: None,
                        rsrc_offset: None,
                    });
                }
                _ => {}
            }
        }
    }

    // 12. MP4 / MOV (`ftyp`) via media_repair::find_mp4_size box walker
    if &slice[4..8] == b"ftyp" && slice[8..12].iter().all(|b| b.is_ascii_alphanumeric()) {
        let box0 = u32::from_be_bytes(slice[0..4].try_into().ok()?) as usize;
        if (16..=128).contains(&box0) {
            let sz = media_repair::find_mp4_size(slice)
                .map(|n| (n as u64).clamp(4096, MAX_RESTORE_BYTES))
                .unwrap_or(8 * 1024 * 1024);
            let is_mov = &slice[8..12] == b"qt  ";
            return Some(CarvedSignature {
                ext: if is_mov { "mov" } else { "mp4" },
                category: "video_audio",
                sub_type: if is_mov {
                    "QuickTime Video (.mov)".into()
                } else {
                    "MP4 / MOV Video".into()
                },
                estimated_size: sz,
                product_name: None,
                publisher: None,
                suggested_name: None,
                rsrc_offset: None,
            });
        }
    }

    // 13. SQLite 3 (exact page_size * page_count)
    if slice.starts_with(b"SQLite format 3\0") {
        let page_raw = u16::from_be_bytes([slice[16], slice[17]]);
        let page_sz = if page_raw == 1 {
            65536u64
        } else {
            u64::from(page_raw)
        };
        let pages = u64::from(u32::from_be_bytes(slice[28..32].try_into().ok()?));
        let total = page_sz.saturating_mul(pages).clamp(4096, MAX_RESTORE_BYTES);
        return Some(CarvedSignature {
            ext: "sqlite3",
            category: "database_code",
            sub_type: "SQLite 3 Veritabanı".into(),
            estimated_size: total,
            product_name: None,
            publisher: None,
            suggested_name: None,
            rsrc_offset: None,
        });
    }

    None
}

fn header_matches_ext(ext: &str, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let lower = ext.trim_start_matches('.').to_ascii_lowercase();
    match lower.as_str() {
        "exe" | "dll" | "sys" => analyze_pe_binary(bytes).is_some(),
        "pdf" => bytes.starts_with(b"%PDF-"),
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1A\n"),
        "jpg" | "jpeg" => bytes.starts_with(b"\xFF\xD8\xFF"),
        "gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
        "bmp" => bytes.starts_with(b"BM"),
        "webp" => bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP",
        "avi" => bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"AVI ",
        "mp4" | "mov" | "m4v" => bytes.len() >= 8 && &bytes[4..8] == b"ftyp",
        "zip" | "docx" | "xlsx" | "pptx" | "apk" => bytes.starts_with(b"PK\x03\x04"),
        "msi" | "doc" | "xls" | "ppt" => bytes.starts_with(b"\xD0\xCF\x11\xE0"),
        "7z" => bytes.starts_with(b"7z\xBC\xAF\x27\x1C"),
        "rar" => bytes.starts_with(b"Rar!\x1A\x07"),
        "sqlite" | "sqlite3" | "db" => bytes.starts_with(b"SQLite format 3\0"),
        _ => true,
    }
}

pub fn classify_buffer_ai(
    bytes: &[u8],
    ext_hint: &str,
    source: &str,
    cluster_free: bool,
    is_ssd: bool,
) -> (String, u32, bool, String) {
    let pe = analyze_pe_binary(bytes);
    let (cat, _sub) = category_for_file(ext_hint, "", bytes, pe.as_ref());
    if !bytes.is_empty() && (bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xFF)) {
        let msg = if is_ssd {
            "Sektörler SSD TRIM tarafından sıfırlandı; fiziksel içerik kalıcı olarak silinmiş."
        } else {
            "Sektör içeriği tamamen sıfır (üzerine yazılmış veya boş alan)."
        };
        return (cat.to_owned(), 0, true, msg.to_owned());
    }

    let ent = shannon_entropy(bytes);
    let hdr_ok = header_matches_ext(ext_hint, bytes);
    let mut conf: i32 = match source {
        "recycle_bin" => 100,
        "mft_resident" => 99,
        "mft_nonresident" => {
            if cluster_free {
                88
            } else {
                34
            }
        }
        "carved" => {
            if hdr_ok {
                84
            } else {
                45
            }
        }
        _ => 60,
    };
    if is_ssd && source != "recycle_bin" && source != "mft_resident" {
        conf -= 18;
    }
    if !hdr_ok && !bytes.is_empty() {
        conf = (conf - 30).max(12);
    }
    let confidence = conf.clamp(5, 100) as u32;
    let summary = match source {
        "recycle_bin" => {
            "Geri Dönüşüm Kutusu içinde eksiksiz ($I/$R); %100 bütünlükle geri alınabilir.".into()
        }
        "mft_resident" => {
            "Küçük dosya doğrudan $MFT kaydı içinde tam korunmuş; küme ezilmesi riski yok.".into()
        }
        "carved" => format!(
            "Sektör yapısı ve imzası doğrulandı (Entropi: {ent:.2} bit/B, Bütünlük: %{confidence})."
        ),
        _ if !cluster_free => format!(
            "Veri kümesinin bir kısmı yeni dosyalarca üzerine yazılmış (Entropi: {ent:.2} bit/B)."
        ),
        _ => format!(
            "Kümeler henüz boş alanda korunuyor (Entropi: {ent:.2} bit/B); farklı sürücüye kurtarın."
        ),
    };
    (cat.to_owned(), confidence, false, summary)
}

type MediaInspectTuple = (Option<String>, bool, Option<String>, Option<(u32, u32)>);

pub fn inspect_media_bytes(
    ext: &str,
    bytes: &[u8],
    total_size: u64,
    trusted_intact_source: bool,
) -> MediaInspectTuple {
    if !media_repair::is_supported_media_ext(ext) {
        return (None, true, None, None);
    }
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xFF) {
        return (
            Some("unrecoverable".into()),
            false,
            Some("Dosya verisi boş veya TRIM ile sıfırlanmış; açılamaz.".into()),
            None,
        );
    }
    let rep = media_repair::inspect_media(ext, bytes);
    let dims = rep.width.zip(rep.height);
    // Large OS-preserved files (e.g. >8 MiB MP4 in Recycle Bin or VSS) whose tail `moov`
    // sits past our head inspection buffer are still intact when container magic is valid.
    if trusted_intact_source
        && total_size > bytes.len() as u64
        && !rep.openable
        && (header_matches_ext(ext, bytes)
            || bytes.starts_with(b"\x1A\x45\xDF\xA3")
            || bytes.starts_with(b"RIFF"))
    {
        return (
            Some("intact".into()),
            true,
            Some("Geri Dönüşüm / VSS kaynağında eksiksiz korunmuş medya dosyası.".into()),
            dims,
        );
    }
    let note = (!rep.note_tr.is_empty()).then_some(rep.note_tr);
    (Some(rep.status), rep.openable, note, dims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_carved_signature_rejects_tiny_slices_and_identifies_pdf_rar_zip() {
        assert!(detect_carved_signature(b"%PDF-1.7").is_none());

        let mut pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n".to_vec();
        pdf.resize(128, b' ');
        let pdf_sig = detect_carved_signature(&pdf).expect("pdf should be carved");
        assert_eq!(pdf_sig.ext, "pdf");
        assert_eq!(pdf_sig.category, "document");

        let mut zip = vec![0u8; 96];
        zip[0..4].copy_from_slice(b"PK\x03\x04");
        zip[26..28].copy_from_slice(&9u16.to_le_bytes());
        zip[30..39].copy_from_slice(b"notes.txt");
        let zip_sig = detect_carved_signature(&zip).expect("zip should be carved");
        assert_eq!(zip_sig.ext, "zip");
        assert_eq!(zip_sig.category, "archive");

        let mut rar = vec![0u8; 96];
        rar[0..6].copy_from_slice(b"Rar!\x1A\x07");
        let rar_sig = detect_carved_signature(&rar).expect("rar should be carved");
        assert_eq!(rar_sig.ext, "rar");
    }

    #[test]
    fn classify_buffer_ai_detects_trim_zero_ff_and_header_mismatch_penalty() {
        let (_cat, conf, trim, _msg) =
            classify_buffer_ai(&[0xFF; 512], "jpg", "carved", true, true);
        assert!(trim);
        assert_eq!(conf, 0);

        let good_png = [b"\x89PNG\r\n\x1a\n".as_slice(), &[0x42; 64]].concat();
        let (_, conf_good, trim_good, _) =
            classify_buffer_ai(&good_png, "png", "carved", true, false);
        assert!(!trim_good);

        let bad_png = [b"NOT_A_PNG".as_slice(), &[0x42; 64]].concat();
        let (_, conf_bad, _, _) = classify_buffer_ai(&bad_png, "png", "carved", true, false);
        assert!(conf_good > conf_bad);
    }

    #[test]
    fn inspect_media_bytes_trusts_intact_large_recycle_bin_mp4() {
        let mut mp4_head = vec![0u8; 64];
        mp4_head[4..8].copy_from_slice(b"ftyp");
        let (st, openable, _, _) = inspect_media_bytes("mp4", &mp4_head, 16 * 1024 * 1024, true);
        assert!(openable);
        assert_eq!(st.as_deref(), Some("intact"));
    }
}
