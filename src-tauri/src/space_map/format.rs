use super::SpaceBreakdownReport;

pub const VALID_CATEGORIES: &[&str] = &[
    "source_code",
    "archives_images",
    "media",
    "documents",
    "databases_models",
    "binaries_packages",
    "other",
];

pub fn normalize_category_filter(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if VALID_CATEGORIES.contains(&norm.as_str()) {
        Ok(norm)
    } else {
        Err(format!(
            "Invalid category '{raw}'. Valid categories: {}",
            VALID_CATEGORIES.join(", ")
        ))
    }
}

pub fn classify_extension(ext: &str) -> &'static str {
    let norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    match norm.as_str() {
        "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "py" | "go" | "c" | "cc" | "cpp"
        | "cxx" | "h" | "hpp" | "java" | "kt" | "cs" | "rb" | "php" | "swift" | "sh" | "bash"
        | "ps1" | "psm1" | "sql" | "json" | "toml" | "yaml" | "yml" | "xml" | "html" | "htm"
        | "css" | "scss" | "md" | "mdx" | "lock" | "cmake" => "source_code",
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "iso" | "img"
        | "vhdx" | "vhd" | "vmdk" | "qcow2" | "cab" => "archives_images",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "ico" | "avif" | "heic"
        | "mp4" | "mkv" | "mov" | "avi" | "webm" | "mp3" | "flac" | "wav" | "ogg" | "m4a" => {
            "media"
        }
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "txt" | "csv"
        | "tsv" | "log" | "rtf" | "epub" => "documents",
        "sqlite" | "sqlite3" | "db" | "db-wal" | "db-shm" | "sqlite-wal" | "sqlite-shm"
        | "sqlite3-wal" | "sqlite3-shm" | "parquet" | "arrow" | "gguf" | "safetensors" | "onnx"
        | "pt" | "pth" | "ckpt" | "rdb" => "databases_models",
        "exe" | "dll" | "sys" | "so" | "dylib" | "a" | "rlib" | "o" | "obj" | "pdb" | "deb"
        | "rpm" | "msi" | "appimage" | "whl" | "jar" | "wasm" | "crate" => "binaries_packages",
        _ => "other",
    }
}

pub fn format_human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub(super) fn hardlink_warning(files: u64, saved: u64) -> Option<String> {
    (files > 0 && saved > 0).then(|| {
        format!(
            "{files} hardlinked file entries deduplicated by inode (saved {saved} apparent bytes from double-counting)."
        )
    })
}

pub fn format_text_report(report: &SpaceBreakdownReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Space Breakdown: {} ({} in {} files, {} dirs, {} ms)\n",
        report.root,
        format_human_bytes(report.deduplicated_bytes),
        report.file_count,
        report.dir_count,
        report.duration_ms
    ));
    if report.hardlink_dedup_bytes > 0 {
        out.push_str(&format!(
            "  Hardlink deduplication: apparent {} -> unique {} (saved {})\n",
            format_human_bytes(report.apparent_bytes),
            format_human_bytes(report.deduplicated_bytes),
            format_human_bytes(report.hardlink_dedup_bytes)
        ));
    }
    // The savings line above already covers the hardlink notice in the JSON report.
    let savings = hardlink_warning(report.hardlinked_files, report.hardlink_dedup_bytes);
    for warning in &report.warnings {
        if Some(warning) != savings.as_ref() {
            out.push_str(&format!("  Warning: {warning}\n"));
        }
    }
    if !report.top_dirs.is_empty() {
        out.push_str("\nTop Directories:\n");
        for d in &report.top_dirs {
            out.push_str(&format!(
                "  {:>10}  {} ({} files)\n",
                format_human_bytes(d.bytes),
                d.path,
                d.file_count
            ));
        }
    }
    if !report.top_files.is_empty() {
        out.push_str("\nTop Files:\n");
        for f in &report.top_files {
            out.push_str(&format!(
                "  {:>10}  {}\n",
                format_human_bytes(f.bytes),
                f.path
            ));
        }
    }
    if !report.categories.is_empty() {
        out.push_str("\nCategories:\n");
        for c in &report.categories {
            out.push_str(&format!(
                "  {:<18} {:>10} ({} files)\n",
                c.category,
                format_human_bytes(c.bytes),
                c.file_count
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{CategoryStat, SpaceNode, TopEntry};
    use super::*;

    #[test]
    fn classify_extension_and_format_human_bytes_cover_all_buckets() {
        assert_eq!(classify_extension("rs"), "source_code");
        assert_eq!(classify_extension("vhdx"), "archives_images");
        assert_eq!(classify_extension("mp4"), "media");
        assert_eq!(classify_extension("pdf"), "documents");
        assert_eq!(classify_extension("parquet"), "databases_models");
        assert_eq!(classify_extension("exe"), "binaries_packages");
        assert_eq!(classify_extension("binaries"), "other");
        assert_eq!(classify_extension("RS"), "source_code");
        assert_eq!(classify_extension(".PDF"), "documents");
        assert_eq!(classify_extension(" .Mp4 "), "media");
        assert_eq!(classify_extension("VHDX"), "archives_images");
        // SQLite WAL/SHM sidecars count with their databases, any case.
        for ext in [
            "db-wal",
            "db-shm",
            "sqlite-wal",
            "sqlite-shm",
            "sqlite3-wal",
            "sqlite3-shm",
            "DB-WAL",
            "Sqlite-Shm",
            "SQLITE3-WAL",
        ] {
            assert_eq!(classify_extension(ext), "databases_models", "{ext}");
        }
        // Unrelated names ending in -wal/-shm keep their own category.
        assert_eq!(classify_extension("txt"), "documents");
        assert_eq!(classify_extension("notes-wal"), "other");

        assert_eq!(format_human_bytes(512), "512 B");
        assert_eq!(format_human_bytes(1024), "1.00 KiB");
        assert_eq!(format_human_bytes(3 * 1024 * 1024), "3.00 MiB");
        assert_eq!(format_human_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");
    }

    #[test]
    fn format_text_report_renders_hardlink_savings_and_sections() {
        let mut rep = SpaceBreakdownReport {
            root: "/data".into(),
            same_filesystem: true,
            max_depth: 3,
            top_limit: 5,
            min_file_bytes: None,
            category_filter: None,
            total_bytes: 2048,
            deduplicated_bytes: 2048,
            apparent_bytes: 4096,
            hardlink_dedup_bytes: 2048,
            file_count: 2,
            file_entries: 4,
            dir_count: 1,
            symlink_count: 0,
            hardlinked_files: 2,
            skipped_entries: 0,
            subvolume_boundaries_crossed: 0,
            is_btrfs: false,
            duration_ms: 12,
            warnings: Vec::new(),
            tree: SpaceNode {
                name: "/data".into(),
                path: "/data".into(),
                apparent_bytes: 4096,
                deduplicated_bytes: 2048,
                file_entries: 4,
                dir_count: 1,
                truncated_children: false,
                children: Vec::new(),
            },
            top_dirs: vec![TopEntry {
                path: "/data/sub".into(),
                name: "sub".into(),
                bytes: 2048,
                apparent_bytes: 4096,
                file_count: 2,
                depth: 1,
            }],
            top_files: vec![TopEntry {
                path: "/data/sub/big.bin".into(),
                name: "big.bin".into(),
                bytes: 2048,
                apparent_bytes: 2048,
                file_count: 1,
                depth: 2,
            }],
            extensions: Vec::new(),
            categories: vec![CategoryStat {
                category: "other".into(),
                bytes: 2048,
                apparent_bytes: 4096,
                file_count: 2,
            }],
        };
        let rendered = format_text_report(&rep);
        assert!(rendered.contains("Hardlink deduplication:"));
        assert!(rendered.contains("Top Directories:"));
        assert!(rendered.contains("Top Files:"));
        assert!(rendered.contains("Categories:"));
        assert!(!rendered.contains("Warning:"));

        let boundary = "Skipped 1 mount or Btrfs subvolume boundary/boundaries (--same-fs).";
        let skipped = "2 unreadable or boundary-excluded entry/entries skipped cleanly.";
        rep.subvolume_boundaries_crossed = 1;
        rep.skipped_entries = 2;
        rep.warnings = vec![
            "2 hardlinked file entries deduplicated by inode (saved 2048 apparent bytes from double-counting).".into(),
            boundary.into(),
            skipped.into(),
        ];
        let partial = format_text_report(&rep);
        assert_eq!(partial.matches(boundary).count(), 1);
        assert_eq!(partial.matches(skipped).count(), 1);
        assert_eq!(partial.matches("Hardlink deduplication:").count(), 1);
        assert!(!partial.contains("deduplicated by inode"));
    }

    #[test]
    fn normalize_category_filter_accepts_case_insensitive_and_rejects_unknown() {
        assert_eq!(normalize_category_filter("  Media ").unwrap(), "media");
        assert_eq!(
            normalize_category_filter("SOURCE_CODE").unwrap(),
            "source_code"
        );
        let err = normalize_category_filter("unknown_bucket").unwrap_err();
        assert!(err.contains("Invalid category"));
        assert!(err.contains("source_code"));
    }
}
