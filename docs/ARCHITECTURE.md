# SSD Sentinel — System Architecture Specification

> **Clean-Room Engineering Statement:** SSD Sentinel is implemented from scratch in Rust, TypeScript, CSS, and PowerShell against documented Windows Win32/NTFS kernel interfaces (`CreateFileW`, `DeviceIoControl`, `FSCTL_*`, `IOCTL_*`, `SetupDi*`, `WinHttp`), documented Linux kernel/freedesktop interfaces (`io_uring`, `O_DIRECT`, `/sys`, `/proc`, `FS_IOC_FIEMAP`, `UDisks2`, `Polkit`, XDG Desktop Portals), and upstream GPLv2+ `smartmontools` (`smartctl`). No proprietary third-party code or runtime binaries are embedded or reverse-engineered into the codebase.

---

## 1. Layered System Topology

```mermaid
flowchart TB
    subgraph UI["Desktop Shells & Headless CLI"]
        TS["Windows: WebView2 Sandbox (src/main.ts + views/*.ts + styles/*.css + ui.ts + i18n.ts)"]
        Egui["Linux: Pure-Rust Native GUI (src-tauri/src/native_gui/)"]
        CLI["Cross-Platform CLI: ssd-sentinel --cli / ssd-sentinel-cli"]
    end

    subgraph IPC["IPC & Dispatch Layer"]
        Cmd["Tauri 2 IPC Bridge (desktop.rs) + Tray + WinHTTP Updater"]
        CLIDispatch["Headless CLI Dispatcher (cli/) + EphemeralWriteUnlock"]
    end

    subgraph Core["Rust Safety & Execution Core (src-tauri/src/core/)"]
        Guard["Default Read-Only Guard (read_only_guard: AtomicBool)"]
        Token["Deterministic IPC Token & Serde deny_unknown_fields"]
        Permit["Single-Flight Concurrency Permit (Mutex + Condvar)"]
        Store["SQLite History & Rollback Store (src-tauri/src/store.rs · 12 tables)"]
    end

    subgraph Engines["Specialized Storage Engines"]
        RO["Read-Only: model/, forensics/, recovery/, media_repair/, space_map/, surface_triage.rs"]
        RW["Guarded Mutating: jobs/ (IOCP / io_uring), surface_heal/, tiering/, dev_workspace/, optimize/"]
    end

    subgraph OS["OS Storage Stacks & Tooling"]
        Win32["Windows: Win32 File/Device I/O, IOCTL/FSCTL, System32 Tools, Bundled smartctl.exe"]
        Linux["Linux: io_uring/O_DIRECT (io_linux.rs), NVMe/ATA ioctl SMART (nvme_ioctl/), UDisks2 (linux_udisks.rs), pkexec --privileged-helper (linux_priv.rs), sysfs/procfs"]
    end

    TS -->|"invoke() + token"| Cmd
    Egui -->|"UiCommand + token"| Guard
    CLI --> CLIDispatch
    Cmd --> Guard
    CLIDispatch --> Guard
    Guard --> Token
    Token --> Permit
    Permit --> RO
    Permit --> RW
    Core <--> Store
    RO --> Win32
    RO --> Linux
    RW --> Win32
    RW --> Linux
```

### Trust & Privilege Boundaries

1. **WebView2 UI (`src/`)** runs under a strict Content Security Policy defined in [`tauri.conf.json`](../src-tauri/tauri.conf.json):
   `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'`.
2. **IPC Boundary (`desktop.rs` / `core/`)** deserializes structured requests (`JobRequest`, `OptimizeRequest`) with `#[serde(deny_unknown_fields)]`, validates option allowlists, checks deterministic confirmation tokens, enforces `read_only_guard` on all mutating paths, and binds operations to a unique physical drive identity verified against live Windows volume geometry.
3. **Host Storage Stack** is only accessed from Rust using fixed-argument `Command::arg` invocations (`smartctl.exe`, `System32\chkdsk.exe`, `defrag.exe`, `fsutil.exe`, `powercfg.exe`) or direct Win32 FFI calls (`windows-sys`). Shell string interpolation (`cmd.exe /c`) is never used.

---

## 2. Rust Module Inventory & Read/Write Matrix

| Module | Role | Disk Access | Network Access | Requires Write Guard Unlocked |
|---|---|---|---|---|
| [`core/`](../src-tauri/src/core/mod.rs) | App state, `Permit` lock, `read_only_guard`, confirmation verification, SMART discovery (`discovery`), prefs (`preferences`), recovery (`recovery_ops`), tiering (`tiering_ops`), space/dev ops (`workspace_ops`) | Config/SQLite only | None | Enforces guard |
| [`desktop.rs`](../src-tauri/src/desktop.rs) | Tauri 2 IPC commands, tray, native dialogs, explicit GitHub updater | Temp update dir only | User-clicked HTTPS (`WinHttp`) | N/A |
| [`model/`](../src-tauri/src/model/mod.rs) | SMART JSON normalization (`types`, `fields`), health scoring (`health`), 7-day forecast (`forecast`) | None (pure data) | None | No |
| [`platform/`](../src-tauri/src/platform/mod.rs) | `smartctl` spawn, SetupAPI/CfgMgr PCIe queries (`win32`), NVMe binary builders (`nvme_win`), 3-tier identity mapping (`mapping`) | Read-only queries (`ReTrim` gated) | None | Only `ReTrim` |
| [`process.rs`](../src-tauri/src/process.rs) | Bounded child process runner with timeout & cancellation reaping | None | None | No |
| [`store.rs`](../src-tauri/src/store.rs) | Local SQLite persistence (`%LOCALAPPDATA%\SSD Sentinel\history.sqlite3`) | Local SQLite DB | None | No |
| [`i18n.rs`](../src-tauri/src/i18n.rs) | `pick(en, tr, en_str)`: the single place the Rust core chooses between Turkish and English text (used by `Core::t`, `phase_bi`, errors, notifications, HTML report) | None | None | No |
| [`report.rs`](../src-tauri/src/report.rs) | JSON / HTML diagnostic export & serial/WWN redaction | User-picked path | None | No |
| [`surface_triage.rs`](../src-tauri/src/surface_triage.rs) | Deterministic adaptive latency baseline & repair planning (zero AI/ML) | None (pure math/rules) | None | No |
| [`forensics/`](../src-tauri/src/forensics/mod.rs) | `$UsnJrnl`, `$I30` slack, Prefetch, ShimCache, UserAssist, VSS, Linux trash/snapshots parsing | **Strictly Read-Only** | None | No |
| [`recovery/`](../src-tauri/src/recovery/mod.rs) | `$MFT` / Recycle Bin / VSS / header carving, external restoration (`sha256` verified) | Read-only source; writes only to user-picked dest | None | No |
| [`media_repair/`](../src-tauri/src/media_repair/mod.rs) | In-memory JPEG/PNG/GIF/BMP/WEBP/MP4/AVI/MKV/WAV structural repair | Memory buffers only | None | No |
| [`jobs/`](../src-tauri/src/jobs/mod.rs) | Win32 IOCP Direct-I/O benchmark, options/profiles (`options`), verified temp area (`area`), Autopilot workflows (`autopilot`) | Temp payload on target volume | None | **Yes** (except `defrag /A`) |
| [`surface_heal/`](../src-tauri/src/surface_heal/mod.rs) | Raw LBA 200-zone scan, 4K sector micro-probe, pinpoint relocation, quarantine | `physical_scan`: Read-only; repair/isolate: Mutating | None | **Yes** for repair/isolate |
| [`tiering/`](../src-tauri/src/tiering/mod.rs) | Hot/cold candidate scoring, SHA-256 relocation, NTFS junctions / POSIX symlinks | Analysis: Read-only; relocate/rollback/tier job: Mutating | None | **Yes** for relocate/rollback/tier jobs |
| [`cow_fs.rs`](../src-tauri/src/cow_fs.rs) | Hardlink `(dev, ino)` deduplication, Btrfs subvolume boundary detection (`statfs` / `ino == 256`), and Linux `FICLONE` reflink awareness | **Strictly Read-Only** (`try_ficlone` opt-in helper) | None | No |
| [`dev_workspace/`](../src-tauri/src/dev_workspace/mod.rs) | Developer project artifact radar, AI model/package cache & WSL/Docker VHDX discovery, allowlisted safe cleaning | Analysis: Read-only; `clean_dev_artifact`: Mutating | None | **Yes** for `clean_dev_artifact` |
| [`space_map/`](../src-tauri/src/space_map/mod.rs) | Parallel read-only space breakdown, treemap (`--depth`/`--top`/`--min-size`/`--category`/`--same-fs`), `cow_fs` hardlink deduplication, and extension/category summaries | **Strictly Read-Only** (`symlink_metadata` + `read_dir`) | None | No |
| [`usb_bridge.rs`](../src-tauri/src/usb_bridge.rs) | Ordered USB-SATA/USB-NVMe `smartctl -d` bridge probing with curated VID/PID bridge hints (`USB_BRIDGE_HINTS`) and SQLite cache/invalidation | Read-only SMART probe | None | No |
| [`write_boost.rs`](../src-tauri/src/write_boost.rs) | Slow-write (~50 MB/s) bottleneck analyzer and guarded Before → Reversible Fixes → After 64 MiB Direct-I/O write accelerator | Analysis: Read-only; `write_boost` job: Mutating | None | **Yes** for job |
| [`disk_imager.rs`](../src-tauri/src/disk_imager.rs) | GNU `ddrescue`-compatible 4-phase sector-skipping forensic disk imager with atomic `.mapfile`, optional SCSI `READ(16)` timeouts, and SCT ERC RAII guard | Read-only source; writes only destination `.img` and `.mapfile` | None | No |
| [`partition_recovery.rs`](../src-tauri/src/partition_recovery.rs) | MBR/GPT CRC-32 validator, deep superblock scanner (NTFS/FAT32/exFAT/ext4/Btrfs + encrypted/RAID container detection), and backup-first table restoration | Scan: Read-only; restore: Mutating | None | **Yes** for restore |
| [`fs_recovery/`](../src-tauri/src/fs_recovery/mod.rs) | Cross-platform strictly read-only multi-filesystem recovery (`ext4`, `Btrfs` incl. `zlib`/`LZO1X`/`zstd`, `FAT32`, `exFAT`, unmounted `NTFS`, carving) | **Strictly Read-Only** (`GENERIC_READ` / `O_RDONLY`) | None | No |
| [`ssd_sentinel_rescue.rs`](../src-tauri/src/bin/ssd_sentinel_rescue.rs) | Standalone zero-GUI rescue CLI (`image`, `partitions`, `recover`, `mapinfo`) packaged for Live Linux USB (`tools/prepare_rescue_usb.sh`) | Read-only source | None | N/A |
| [`optimize/`](../src-tauri/src/optimize/mod.rs) | Write cache IOCTL, TRIM/`fstrim.timer`, PCIe ASPM, hibernation/`vm.swappiness`, `io_scheduler`, OP shrink/extend, `long_paths`, `ntfs_8dot3`, `ntfs_last_access`, `ntfs_memory_usage`, `ntfs_mft_zone`, `ahci_lpm`, `disk_idle_timeout`, `hdd_apm`, `hdd_aam`, `compact_wsl_vhdx` (`types`, `helpers`) | `query_op_bounds`: Read-only; mutations: Mutating | None | **Yes** (except `query_op_bounds`, `autostart`) |
| [`platform_linux.rs`](../src-tauri/src/platform_linux.rs) | `/sys/block`, `/sys/class/nvme`, `/proc/self/mountinfo`, `/proc/diskstats`, `FS_IOC_FIEMAP`, `FITRIM` | Read-only hardware telemetry (`fstrim` gated) | None | Only `FITRIM` |
| [`nvme_ioctl/`](../src-tauri/src/nvme_ioctl/mod.rs) | Native Linux `NVME_IOCTL_ADMIN_CMD` & `SG_IO` (`0x2285`) ATA PASS-THROUGH(16) SMART parsers + `S_IFBLK`-verified `ioctl` runner with `smartctl` fallback | **Strictly Read-Only** (`O_RDONLY`) | None | No (uses Polkit helper only if elevated) |
| [`linux_udisks.rs`](../src-tauri/src/linux_udisks.rs) | Pure-Rust `zbus` D-Bus `org.freedesktop.UDisks2` SMART telemetry | Read-only D-Bus query | None | No |
| [`linux_priv.rs`](../src-tauri/src/linux_priv.rs) | On-demand `pkexec ssd-sentinel --privileged-helper` stdio JSON-RPC helper (`S_IFBLK` / path allowlists, native `ioctl`s) | Scoped privileged block/sysfs/tool ops | None | Enforced by core & helper allowlist |
| [`io_linux.rs`](../src-tauri/src/io_linux.rs) | Asynchronous `io_uring` + 4K-aligned `O_DIRECT` benchmark engine with `pread`/`pwrite` fallback | Temp benchmark payload | None | **Yes** |
| [`monitor/`](../src-tauri/src/monitor/mod.rs) | Headless threshold watcher (`--cli watch`) & multi-target webhook dispatcher (`generic`, Discord, Slack, ntfy, Gotify, Telegram) | Read-only polling | Opt-in webhook POST | No |
| [`exporter/`](../src-tauri/src/exporter/mod.rs) | Zero-crate loopback/HTTP Prometheus `/metrics` & `/healthz` exporter (`--cli exporter`, including `ssd_sentinel_build_info`) | Read-only polling | Loopback/bound HTTP | No |
| [`native_gui/`](../src-tauri/src/native_gui/mod.rs) | Pure-Rust Linux desktop shell (`eframe`/`egui`), 6 tabs (including `views/space.rs` Space Map), XDG Portal pickers/theme, `zbus` StatusNotifierItem tray, `ureq` updater | Config/SQLite + user-clicked updates | User-clicked GitHub HTTPS | Enforces guard & Dry-Run modal |
| [`cli/`](../src-tauri/src/cli/mod.rs) & [`ssd_sentinel_cli.rs`](../src-tauri/src/bin/ssd_sentinel_cli.rs) | Headless CLI (`status`, `check`, `watch`, `exporter`, `space`, `perf`, `smart`, `bench`, `dev`, `tier`, `report`) & console-subsystem Windows companion binary | Read-only except `bench --confirm` (ephemeral unlock) | None | `--confirm` + `EphemeralWriteUnlock` for `bench` |

Frontend views and styles follow the same modular layout: `src/styles/{base,layout,overview,components,surface,performance,recovery-modal,tiering,workspace,write-boost,rescue-lab}.css` (imported in cascade order by [`src/style.css`](../src/style.css)) and `src/views/{helpers,overview,smart,performance,surface,tiering,optimize,write_boost,recovery,rescue_lab,history,tools,shell,modals}.ts` orchestrated by [`src/main.ts`](../src/main.ts).

See [`docs/LINUX.md`](LINUX.md) and [`docs/CLI.md`](CLI.md) for Linux desktop compatibility, privilege separation, and CLI contracts.

---

## 3. Verified Windows Kernel API & Tooling Inventory

| Interface / Binary | Module(s) | Direction & Purpose |
|---|---|---|
| `CreateFileW` + `FILE_FLAG_NO_BUFFERING \| FILE_FLAG_OVERLAPPED` + IOCP | `jobs/`, `surface_heal/` | Unbuffered direct raw LBA read scans and controlled benchmark throughput measurement |
| `FSCTL_GET_VOLUME_BITMAP` (`0x0009006F`) | `surface_heal/`, `tiering/` | Queries free cluster spans before locating safe relocation/outer-track destinations |
| `FSCTL_GET_RETRIEVAL_POINTERS` (`0x00090073`) | `surface_heal/`, `tiering/` | Maps file cluster extents (`LCN`) without modifying data |
| `FSCTL_MOVE_FILE` (`0x00090074`) | `surface_heal/`, `tiering/` | Atomically relocates file clusters off slow/weak regions or onto outer tracks via NTFS |
| `FSCTL_SET_REPARSE_POINT` (`0x000900A4`) | `tiering/` | Creates `IO_REPARSE_TAG_MOUNT_POINT` NTFS Directory Junctions natively (no `mklink` shell) |
| `IOCTL_DISK_GET_CACHE_INFORMATION` / `IOCTL_DISK_SET_CACHE_INFORMATION` | `optimize/` | Reads and updates storage controller write-caching policy (`PhysicalDriveN`) |
| `SetupDiGetClassDevsW`, `CM_Get_Parent`, `CM_Get_DevNode_PropertyW` | `platform/` | Queries PCIe link width & speed properties (`DEVPKEY_PciDevice_*`) read-only |
| `WinHttp*` (`WinHttpOpen`, `WinHttpConnect`, etc.) | `desktop.rs` | HTTPS release checks at startup when enabled or on demand, plus user-confirmed, SHA-256-verified downloads from allowed GitHub hosts |
| `smartctl.exe` (`--scan-open`, `-i -H -A`, `-a`, `-t`, `-X`, `-s apm`) | `core/`, `platform/`, `optimize/` | SMART JSON telemetry, log reading, firmware self-test triggers, HDD APM level |
| `RegSetKeyValueW` (`LongPathsEnabled`) | `optimize/` | Enables/disables Win32 >260-character path support with SQLite rollback |
| `chkdsk.exe /scan`, `defrag.exe /A /O /X /L`, `fsutil.exe`, `powercfg.exe` | `jobs/`, `surface_heal/`, `tiering/`, `optimize/` | Invoked strictly via `System32` absolute path + `Command::arg` vectors |
| `wsl.exe --shutdown` + `diskpart.exe /s` (`compact vdisk`) | `optimize/`, `dev_workspace/` | Shuts down WSL and compacts validated WSL2 / Docker `ext4.vhdx` / `docker_data.vhdx` virtual disks read-only |

---

## 4. Local SQLite Persistence (`store.rs`)

All operational history, checkpoints, and rollback baselines stay in `%LOCALAPPDATA%\SSD Sentinel\history.sqlite3` across **12 tables**:

- **Telemetry & Alerts:** `samples` (90-day retention, up to 720 samples per disk queried), `events` (up to 200 latest threshold/counter deltas), `usb_bridge_cache` (TTL-backed `(usb_id, serial/device) -> smartctl -d` mappings).
- **Job Archives (latest 20 per table):** `benchmarks`, `surface_scans`, `defrag_jobs`, `autopilot_jobs`, `recovery_jobs`, `tier_jobs`.
- **Crash-Safe Resumption & Rollback State:**
  - `surface_checkpoints` — persisted every 5 completed LBA zones so interrupted full scans can resume safely (`resume: true`).
  - `optimizations` — records original pre-change values (`write_cache`, `ntfs_trim`, `pcie_aspm`, `hibernation`, `hdd_apm`, `op`, `tail`, `quarantine`) for one-click revert.
  - `tier_moves` — tracks cross-volume SHA-256 relocations and NTFS Directory Junction metadata for verified one-click rollback.

---

### Storage locations (installed vs. portable)

`desktop::resolve_storage_paths` decides where everything lives. Installed builds use `%LOCALAPPDATA%\com.ssdsentinel.desktop` (data) and Tauri's default WebView2 profile. **Portable mode** (`portable.txt` / `portable` marker beside the exe, `--portable`, or `SSD_SENTINEL_PORTABLE=1`) keeps everything inside the application folder:

| Item | Installed | Portable |
|---|---|---|
| SQLite history | `%LOCALAPPDATA%\...\history.sqlite3` | `<exe dir>\data\history.sqlite3` |
| Preferences | `%LOCALAPPDATA%\...\preferences.json` | `<exe dir>\data\preferences.json` |
| WebView2 profile | Tauri default (`%LOCALAPPDATA%`) | `<exe dir>\data\webview2` |
| Downloaded updates | `%TEMP%\ssd-sentinel-update\*-setup.exe` | `<exe dir>\data\updates\*-portable.zip` |

The main window is created in `.setup(..)` (`"create": false` in `tauri.conf.json`) so the WebView2 `data_directory` is set before Tauri can create a profile; in portable mode `%LOCALAPPDATA%` is never touched. `--data-dir` and `WEBVIEW2_USER_DATA_FOLDER` still override both locations. The data folder is exposed to the UI as `state.portable` / `state.data_dir` (the path is redacted from exported reports).

### Bilingual (TR / EN) pipeline

- The Rust core speaks the active UI language for everything it generates live (`Core::t`, `phase_bi`, job steps, optimize messages, tray notifications, HTML report).
- Text saved by older builds and the deep forensic engines is Turkish; `src/i18n_backend.ts` translates it at the UI boundary from a table generated by `npm run gen:i18n` (`tools/gen_backend_i18n.mjs` collects every `core.t` / `phase_bi` / `pick` pair plus `tools/backend_i18n_manual.mjs`).
- `npm run check:i18n` (`tools/check_i18n.mjs`) fails CI when a Turkish string appears outside `L(tr, en)` / a Turkish branch, when `L()` lacks an English text, when a Rust progress text bypasses `phase_bi`, when the generated table is stale, or when a new Turkish Rust string has no English counterpart. `tools/smoke_tauri.mjs` additionally renders every view in English with Turkish backend data and asserts zero Turkish text.

## 5. CI/CD, Staging & Provenance Pipeline

```mermaid
flowchart LR
    PR["Push / Pull Request (main)"] --> CI1["check-and-test: npm test, vite build, rustfmt, clippy -D warnings, core + desktop tests, export_fixture + Playwright smoke"]
    PR --> CI2["vhdx-ntfs-integration: Temp 128MB NTFS VHDX attach, FSCTL_SET_REPARSE_POINT junction + rollback"]
    PR --> CI3["security-and-supply-chain: npm audit --omit=dev + cargo audit"]

    Dispatch["Manual workflow_dispatch"] --> Stage["Staging Build: NSIS installer + SHA256SUMS.txt uploaded as private GitHub Action Artifact"]
    RCTag["Tag v*-rc.* / v*-beta.*"] --> VerifyGate["Full Tests + Smoke + VHDX + NSIS Build"] --> Attest["SLSA Build Provenance Attestation"] --> PreRel["GitHub Pre-Release (Staging Channel)"]
    ProdTag["Tag vX.Y.Z"] --> VerifyGate --> Attest --> ProdRel["GitHub Production Release + SHA256SUMS.txt"]
```

- **Reproducible Offline Replay:** Developers and reviewers can inspect the full application and Rust IPC boundary without touching physical disks using `--snapshot-dir src-tauri/tests/fixtures`.
- **Verification Reports:** Every release verifies native WebView2 and unit/integration suites documented in [`docs/VERIFICATION.md`](VERIFICATION.md).
