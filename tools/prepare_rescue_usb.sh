#!/usr/bin/env bash
set -euo pipefail

BINARY=""
OUT_DIR=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: prepare_rescue_usb.sh [--binary <path>] [--out <usb-mount-dir>] [--dry-run]

Packages the static ssd-sentinel-rescue CLI binary and a bilingual (TR/EN)
RESCUE_QUICKSTART.txt runbook onto a Live Linux USB directory.
If --out is omitted, the script defaults to --dry-run.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      BINARY="${2:-}"
      shift 2
      ;;
    --out)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$BINARY" ]]; then
  for candidate in \
    "./ssd-sentinel-rescue" \
    "src-tauri/target/x86_64-unknown-linux-musl/release/ssd-sentinel-rescue" \
    "src-tauri/target/release/ssd-sentinel-rescue"; do
    if [[ -f "$candidate" ]]; then
      BINARY="$candidate"
      break
    fi
  done
fi

if [[ -z "$OUT_DIR" ]]; then
  DRY_RUN=1
fi

echo "=== SSD Sentinel Live Linux Rescue USB Packager ==="
echo "Binary : ${BINARY:-<not found>}"
echo "Output : ${OUT_DIR:-<dry-run only>}"
echo "Mode   : $([[ $DRY_RUN -eq 1 ]] && echo DRY-RUN || echo COPY)"

if [[ $DRY_RUN -eq 1 ]]; then
  echo "[DRY-RUN] Would copy binary to: ${OUT_DIR:-<usb>/ssd-sentinel}/ssd-sentinel-rescue"
  echo "[DRY-RUN] Would write runbook  : ${OUT_DIR:-<usb>/ssd-sentinel}/RESCUE_QUICKSTART.txt"
  exit 0
fi

if [[ -z "$BINARY" || ! -f "$BINARY" ]]; then
  echo "Error: ssd-sentinel-rescue binary not found. Pass --binary <path>." >&2
  exit 1
fi

TARGET_DIR="$OUT_DIR/ssd-sentinel"
mkdir -p "$TARGET_DIR"
cp "$BINARY" "$TARGET_DIR/ssd-sentinel-rescue"
chmod 755 "$TARGET_DIR/ssd-sentinel-rescue"

cat > "$TARGET_DIR/RESCUE_QUICKSTART.txt" <<'EOF'
SSD Sentinel — Live Linux Rescue Quickstart (TR / EN)
=====================================================

IMPORTANT / ÖNEMLİ:
- Always write destination images (.img) and recovered files to a DIFFERENT drive.
  Hedef imaj (.img) ve kurtarılan dosyaları her zaman FARKLI bir diske kaydedin.
- Identify drives carefully first: `lsblk -o NAME,SIZE,MODEL,SERIAL`

1) Sector-skipping forensic disk image (GNU ddrescue mapfile compatible):
   sudo ./ssd-sentinel-rescue image --source /dev/sdX --dest /mnt/backup/disk.img --mapfile /mnt/backup/disk.mapfile

2) Inspect mapfile summary:
   ./ssd-sentinel-rescue mapinfo /mnt/backup/disk.mapfile

3) Read-only partition table & superblock scan (MBR/GPT/BitLocker/LUKS/RAID/XFS/ZFS/APFS/ext4/Btrfs):
   sudo ./ssd-sentinel-rescue partitions --source /mnt/backup/disk.img --deep

4) Read-only file recovery (supports Btrfs zlib/lzo/zstd, ext4, FAT32, exFAT, raw NTFS, carving):
   sudo ./ssd-sentinel-rescue recover --source /mnt/backup/disk.img --fs auto --out /mnt/backup/recovered
EOF

echo "Packaged rescue kit in: $TARGET_DIR"
