import { L, type Lang } from "../i18n.ts";
import { icon } from "../icons.ts";
import type {
  DiscoveredPartition,
  Disk,
  ImagerSummary,
  Job,
  PartitionScanResult,
} from "../types";
import {
  bytes,
  canAccessRawDisk,
  escape as e,
  format,
  isFailingDrive,
  isSystemDisk,
  isWriteLocked,
} from "../ui.ts";

export interface RescueUiState {
  partitionSourceImage: string;
  partitionDeep: boolean;
  selectedPartitionIds: Set<string>;
  imagerDestPath: string;
  imagerMapfilePath: string;
  imagerClusterKib: number;
  imagerSlowReadMs: number;
  imagerMaxRetries: number;
  imagerReverse: boolean;
  imagerDirectIo: boolean;
  imagerScsiPassthrough: boolean;
  imagerIoTimeoutSecs: number;
  imagerEnableSctErc: boolean;
  imagerPreview: ImagerSummary | null;
  rawFsSourceImage: string;
  rawFsType: string;
  rawFsOffset: number;
  rawFsLength: number | null;
}

export function createInitialRescueUiState(): RescueUiState {
  return {
    partitionSourceImage: "",
    partitionDeep: true,
    selectedPartitionIds: new Set<string>(),
    imagerDestPath: "",
    imagerMapfilePath: "",
    imagerClusterKib: 64,
    imagerSlowReadMs: 1500,
    imagerMaxRetries: 1,
    imagerReverse: false,
    imagerDirectIo: true,
    imagerScsiPassthrough: false,
    imagerIoTimeoutSecs: 5,
    imagerEnableSctErc: false,
    imagerPreview: null,
    rawFsSourceImage: "",
    rawFsType: "auto",
    rawFsOffset: 0,
    rawFsLength: null,
  };
}

export function renderFailingDriveBanner(d: Disk, lang: Lang): string {
  if (!isFailingDrive(d)) return "";
  return `<div class="failing-drive-banner" role="alert">
    <div class="failing-drive-banner-main">
      ${icon("alert")}
      <div>
        <strong>${L(
          "Uyarı: Bu diskte arıza / bozuk sektör belirtisi tespit edildi",
          "Warning: SMART indicates failing health or damaged sectors on this drive",
          lang,
        )}</strong>
        <p>${L(
          "Verilerinizi yedeklemeden yazma kilidini açmayın, hız testi veya yüzey onarımı başlatmayın. Önce salt-okunur disk imajı (ddrescue) alın.",
          "Do not unlock write mode or run benchmarks/repairs before backing up data. Take a read-only sector-skipping image first.",
          lang,
        )}</p>
      </div>
    </div>
    <button type="button" class="button compact primary" data-action="goto-imager">${icon("recover")}<span>${L("Disk İmajı Al", "Image Drive First", lang)}</span></button>
  </div>`;
}

export function renderPartitionRecoveryPanel(
  d: Disk,
  state: {
    source?: string;
    stale?: boolean;
    busy?: boolean;
    admin?: boolean;
    read_only_guard?: boolean;
  } | null,
  job: Job | null,
  ui: RescueUiState,
  pending: boolean,
  lang: Lang,
): string {
  const result: PartitionScanResult | null = job?.partition_scan ?? null;
  const usingImage = !!ui.partitionSourceImage.trim();
  const canScan =
    !pending &&
    !state?.busy &&
    state?.source === "live" &&
    !state.stale &&
    (usingImage || (canAccessRawDisk(state, d) && !!state.admin));
  const sysDisk = !usingImage && isSystemDisk(d);
  const canWriteTable =
    !pending &&
    !state?.busy &&
    state?.source === "live" &&
    !state.stale &&
    !isWriteLocked(state) &&
    !sysDisk &&
    (usingImage || (canAccessRawDisk(state, d) && !!state.admin));

  const gpt = result?.gpt_health;
  const existing = result?.existing_partitions ?? [];
  const recovered = result?.recovered_candidates ?? [];
  const allRows: DiscoveredPartition[] = [...existing, ...recovered];
  const hasEncryptedOrContainer = allRows.some((p) => p.encrypted || p.container);

  const schemeLabel = (scheme: string) =>
    scheme === "gpt"
      ? "GPT"
      : scheme === "mbr"
        ? "MBR"
        : scheme === "protective_mbr_corrupt_gpt"
          ? L("Bozuk GPT (Protective MBR)", "Corrupt GPT (Protective MBR)", lang)
          : L("RAW / Bölümsüz", "RAW / Unpartitioned", lang);

  const selectedCount = recovered.filter((p) => ui.selectedPartitionIds.has(p.id) && p.selectable_for_restore).length;
  const sourceBadge = usingImage
    ? ui.partitionSourceImage
    : `${d.model} (${d.os_disk_number != null ? `Disk ${d.os_disk_number}` : d.device})`;

  return `<div class="rec-tab-panel rescue-panel" id="rec-panel-partitions" role="tabpanel" aria-labelledby="rec-tab-partitions">
    <div class="rescue-section-head">
      <div>
        <h2>${L("Bölüm Tablosu Kurtarma (MBR / GPT)", "Partition Table Recovery (MBR / GPT)", lang)}</h2>
        <p>${L(
          "Salt-okunur olarak MBR, Birincil/Yedek GPT CRC-32 ve kayıp süperblokları (NTFS, FAT32, exFAT, ext4, Btrfs) tarar.",
          "Reads MBR, Primary/Backup GPT CRC-32 checksums, and lost filesystem superblocks (NTFS, FAT32, exFAT, ext4, Btrfs).",
          lang,
        )}</p>
      </div>
      <span class="pill ${gpt?.can_repair_from_backup ? "warning" : gpt?.primary_valid ? "ok" : ""}">${e(
        result ? schemeLabel(result.scheme) : L("Tarama bekleniyor", "Awaiting scan", lang),
      )}</span>
    </div>

    <div class="rescue-controls">
      <div class="rescue-field rescue-field-wide">
        <label>${L("Kaynak (Ham Disk veya İmaj)", "Source (Raw Drive or Disk Image)", lang)}</label>
        <div class="rescue-path-row">
          <code class="mono rescue-path-value" title="${e(sourceBadge)}">${e(sourceBadge)}</code>
          <button type="button" class="button compact quiet" data-action="pick-part-image" ${pending ? "disabled" : ""}>${icon("folder")}<span>${L("İmaj Aç (.img/.dd)", "Open Image (.img/.dd)", lang)}</span></button>
          ${usingImage ? `<button type="button" class="button compact quiet" data-action="clear-part-image" ${pending ? "disabled" : ""}>${icon("close")}<span>${L("Diske Dön", "Use Drive", lang)}</span></button>` : ""}
        </div>
      </div>
      <label class="rescue-checkbox">
        <input type="checkbox" id="part-deep-scan" ${ui.partitionDeep ? "checked" : ""}>
        <span>${L("Derin süperblok taraması", "Deep superblock scan", lang)}</span>
      </label>
      <button type="button" class="button primary" data-action="start-partition-scan" ${canScan ? "" : "disabled"}>${icon("search")}<span>${L("Bölümleri Tara", "Scan Partitions", lang)}</span></button>
    </div>

    ${
      !usingImage && !state?.admin && state?.source === "live"
        ? `<p class="form-hint">${L("Fiziksel bölüm taraması için uygulamayı Yönetici (root) olarak açın veya bir .img/.dd dosyası seçin.", "Run as Administrator/root to scan a physical drive, or open a .img/.dd image file.", lang)}</p>`
        : ""
    }

    ${
      hasEncryptedOrContainer
        ? `<div class="rescue-warning-banner" role="status">
            ${icon("lock")}
            <div>
              <strong>${L("Şifreli veya RAID / kapsayıcı bölüm tespit edildi", "Encrypted or RAID / container volume detected", lang)}</strong>
              <p>${L(
                "LUKS, BitLocker, LVM veya mdadm kapsayıcıları ham dosya sistemi olarak taranamaz; önce kilidi açın veya kurtarma anahtarını sağlayın.",
                "LUKS, BitLocker, LVM, or mdadm containers cannot be parsed directly as plain filesystems; unlock or assemble them first.",
                lang,
              )}</p>
            </div>
          </div>`
        : ""
    }

    ${
      gpt?.present
        ? `<div class="rescue-gpt-card ${gpt.can_repair_from_backup ? "is-warning" : gpt.primary_valid ? "is-ok" : ""}">
            <div class="rescue-gpt-stats">
              <div><span>${L("Birincil GPT (LBA 1)", "Primary GPT (LBA 1)", lang)}</span><strong>${gpt.primary_valid ? L("Sağlam (CRC ✓)", "Valid (CRC ✓)", lang) : L("Hasarlı / Eksik", "Damaged / Missing", lang)}</strong></div>
              <div><span>${L("Yedek GPT (Disk Sonu)", "Backup GPT (End)", lang)}</span><strong>${gpt.backup_valid ? L("Sağlam (CRC ✓)", "Valid (CRC ✓)", lang) : L("Hasarlı / Eksik", "Damaged / Missing", lang)}</strong></div>
              <div><span>${L("Kullanılabilir LBA", "Usable LBA Range", lang)}</span><strong class="mono">${format(gpt.usable_first_lba, 0, lang)} – ${format(gpt.usable_last_lba, 0, lang)}</strong></div>
            </div>
            ${
              gpt.can_repair_from_backup
                ? `<button type="button" class="button compact primary" data-action="repair-gpt-backup" ${canWriteTable ? "" : "disabled"}>${icon("shield")}<span>${L("Yedek GPT'den Birincil GPT'yi Onar", "Repair Primary GPT from Backup", lang)}</span></button>`
                : ""
            }
          </div>`
        : ""
    }

    ${
      allRows.length
        ? `<div class="table-wrap">
            <table class="rescue-table">
              <thead>
                <tr>
                  <th class="recovery-check-col"><span class="sr-only">${L("Seç", "Select", lang)}</span></th>
                  <th>${L("Kaynak", "Source", lang)}</th>
                  <th>${L("Dosya Sistemi", "Filesystem", lang)}</th>
                  <th>${L("Etiket", "Label", lang)}</th>
                  <th>${L("Başlangıç LBA", "Start LBA", lang)}</th>
                  <th>${L("Boyut", "Size", lang)}</th>
                  <th>${L("Güven", "Confidence", lang)}</th>
                  <th>${L("İşlem", "Action", lang)}</th>
                </tr>
              </thead>
              <tbody>
                ${allRows
                  .map((p) => {
                    const isCandidate = p.source !== "mbr" && p.source !== "gpt_primary";
                    const srcLabel =
                      p.source === "gpt_primary"
                        ? L("GPT (Birincil)", "GPT (Primary)", lang)
                        : p.source === "gpt_backup"
                          ? L("GPT (Yedek)", "GPT (Backup)", lang)
                          : p.source === "mbr"
                            ? "MBR"
                            : L("Süperblok", "Superblock", lang);
                    const overlap = p.overlaps_with.length > 0;
                    const fsCls = p.encrypted ? "critical" : p.container ? "warning" : p.filesystem ? "ok" : "";
                    return `<tr class="${overlap ? "row-overlap" : ""}">
                      <td class="recovery-check-col">
                        ${isCandidate ? `<input type="checkbox" class="rec-checkbox" data-part-select="${e(p.id)}" ${ui.selectedPartitionIds.has(p.id) ? "checked" : ""} ${p.selectable_for_restore ? "" : "disabled"} aria-label="${e(p.id)}">` : ""}
                      </td>
                      <td>${e(srcLabel)}${overlap ? ` <span class="pill warning">${L("Çakışma", "Overlap", lang)}</span>` : ""}${p.encrypted ? ` <span class="pill critical">${L("Şifreli", "Encrypted", lang)}</span>` : ""}${p.container ? ` <span class="pill warning">${L("RAID / Kapsayıcı", "RAID / Container", lang)}</span>` : ""}</td>
                      <td><span class="pill ${fsCls}">${e(p.filesystem ? p.filesystem.toUpperCase() : "RAW")}</span></td>
                      <td>${e(p.label ?? "—")}</td>
                      <td class="mono">${format(p.start_lba, 0, lang)}</td>
                      <td>${bytes(p.size_bytes, lang)}</td>
                      <td>${p.confidence}%</td>
                      <td>
                        <button type="button" class="button compact quiet" data-scan-part-offset="${p.start_bytes}" data-scan-part-len="${p.size_bytes}" data-scan-part-fs="${e(p.filesystem ?? "auto")}" ${pending || p.encrypted || p.container ? "disabled" : ""}>${icon("search")}<span>${L("Dosyaları Tara", "Scan Files", lang)}</span></button>
                      </td>
                    </tr>`;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>
          ${
            recovered.length
              ? `<div class="rescue-table-actions">
                  <small>${L(
                    "Yazmadan önce mevcut ilk 34 ve son 33 sektörün ikili yedeği otomatik kaydedilir.",
                    "A mandatory binary backup of the first 34 and last 33 sectors is saved before any write.",
                    lang,
                  )}${sysDisk ? ` ${L("İşletim sistemi diskine yazma kilitlidir.", "Writes are blocked on the OS drive.", lang)}` : ""}</small>
                  <div class="inline-actions">
                    <button type="button" class="button compact quiet" data-action="write-mbr-table" ${canWriteTable && selectedCount >= 1 && selectedCount <= 4 ? "" : "disabled"}>${L(`MBR Yaz (${selectedCount})`, `Write MBR (${selectedCount})`, lang)}</button>
                    <button type="button" class="button compact primary" data-action="write-gpt-table" ${canWriteTable && selectedCount >= 1 ? "" : "disabled"}>${L(`GPT Yaz (${selectedCount})`, `Write GPT (${selectedCount})`, lang)}</button>
                  </div>
                </div>`
              : ""
          }`
        : `<div class="rescue-inline-empty">${icon("smart")}${L(
            "Henüz bölüm taraması çalıştırılmadı. Kaynak seçip “Bölümleri Tara” düğmesine basın.",
            "No partition scan run yet. Choose a source and click “Scan Partitions”.",
            lang,
          )}</div>`
    }
    ${
      result?.notes?.length
        ? `<ul class="rescue-notes">${result.notes.map((n) => `<li>${e(n)}</li>`).join("")}</ul>`
        : ""
    }
  </div>`;
}

export function renderForensicImagerPanel(
  d: Disk,
  state: {
    source?: string;
    stale?: boolean;
    busy?: boolean;
    admin?: boolean;
  } | null,
  job: Job | null,
  ui: RescueUiState,
  pending: boolean,
  lang: Lang,
): string {
  const summary: ImagerSummary | null = job?.imager_summary ?? ui.imagerPreview ?? null;
  const stats = summary?.stats ?? summary?.summary ?? null;
  const grid = summary?.domain_grid ?? [];
  const totalBytes = Number((stats as Record<string, unknown> | null)?.total_bytes ?? 0);
  const rescuedBytes = Number(
    (stats as Record<string, unknown> | null)?.rescued_bytes ??
      (stats as Record<string, unknown> | null)?.finished_bytes ??
      0,
  );
  const nonTriedBytes = Number((stats as Record<string, unknown> | null)?.non_tried_bytes ?? 0);
  const badBytes = Number((stats as Record<string, unknown> | null)?.bad_bytes ?? 0);
  const badAreas = Number((stats as Record<string, unknown> | null)?.bad_areas ?? 0);
  const slowSkips = Number((stats as Record<string, unknown> | null)?.slow_skips ?? 0);
  const rescuedPct = Number((stats as Record<string, unknown> | null)?.rescued_percent ?? 0);
  const canStartImg =
    !pending &&
    !state?.busy &&
    state?.source === "live" &&
    !state.stale &&
    !!ui.imagerDestPath.trim() &&
    !!ui.imagerMapfilePath.trim() &&
    canAccessRawDisk(state, d) &&
    !!state.admin;

  const cellClass = (status: string) =>
    status === "finished"
      ? "img-finished"
      : status === "bad"
        ? "img-bad"
        : status === "non_scraped"
          ? "img-scraped"
          : status === "non_trimmed"
            ? "img-trimmed"
            : "img-nontried";

  const destLabel = ui.imagerDestPath || L("Hedef .img dosyası seçilmedi", "No destination .img selected", lang);
  const mapLabel = ui.imagerMapfilePath || L("Harita (.mapfile) dosyası seçilmedi", "No .mapfile selected", lang);

  return `<div class="rec-tab-panel rescue-panel" id="rec-panel-imager" role="tabpanel" aria-labelledby="rec-tab-imager">
    <div class="rescue-section-head">
      <div>
        <h2>${L("Adli Disk İmajlayıcı (GNU ddrescue Uyumlu)", "Forensic Disk Imager (GNU ddrescue Compatible)", lang)}</h2>
        <p>${L(
          "Bozuk veya çok yavaş okunan sektörleri atlayarak önce sağlam veriyi kurtarır. .mapfile dosyası GNU ddrescue ve Linux ssd-sentinel-rescue CLI ile birebir uyumludur.",
          "Skips failing and slow-reading sectors to rescue healthy data first. The .mapfile is 100% interoperable with GNU ddrescue and the Linux ssd-sentinel-rescue CLI.",
          lang,
        )}</p>
      </div>
      <span class="pill ok">${L("Kaynak Salt-Okunur", "Source Read-Only", lang)}</span>
    </div>

    <div class="rescue-controls rescue-controls-stack">
      <div class="rescue-path-grid">
        <div class="rescue-field">
          <label>${L("Hedef İmaj (.img / .dd)", "Destination Image (.img / .dd)", lang)}</label>
          <div class="rescue-path-row">
            <code class="mono rescue-path-value" title="${e(destLabel)}">${e(destLabel)}</code>
            <button type="button" class="button compact quiet" data-action="pick-img-dest" ${pending ? "disabled" : ""}>${icon("folder")}<span>${L("Hedef Seç", "Choose File", lang)}</span></button>
          </div>
        </div>
        <div class="rescue-field">
          <label>${L("İlerleme Haritası (.mapfile)", "Progress Mapfile (.mapfile)", lang)}</label>
          <div class="rescue-path-row">
            <code class="mono rescue-path-value" title="${e(mapLabel)}">${e(mapLabel)}</code>
            <button type="button" class="button compact quiet" data-action="pick-img-map-save" ${pending ? "disabled" : ""}>${icon("folder")}<span>${L("Yeni / Kaydet", "New / Save", lang)}</span></button>
            <button type="button" class="button compact quiet" data-action="pick-img-map-open" ${pending ? "disabled" : ""}>${icon("history")}<span>${L("Devam Et", "Resume", lang)}</span></button>
          </div>
        </div>
      </div>

      <div class="rescue-options-row">
        <label class="rescue-field">
          <span>${L("Küme boyutu", "Cluster size", lang)}</span>
          <select id="img-cluster-kib">
            ${[64, 128, 512, 1024].map((v) => `<option value="${v}" ${ui.imagerClusterKib === v ? "selected" : ""}>${v} KiB</option>`).join("")}
          </select>
        </label>
        <label class="rescue-field">
          <span>${L("Yavaş okuma atlama", "Slow-read skip", lang)}</span>
          <select id="img-slow-ms">
            ${[
              [500, "500 ms"],
              [1500, "1500 ms"],
              [3000, "3000 ms"],
              [0, L("Kapalı", "Off", lang)],
            ]
              .map(([v, lbl]) => `<option value="${v}" ${ui.imagerSlowReadMs === Number(v) ? "selected" : ""}>${lbl}</option>`)
              .join("")}
          </select>
        </label>
        <label class="rescue-field">
          <span>${L("Yeniden deneme", "Max retries", lang)}</span>
          <select id="img-retries">
            ${[0, 1, 2, 3].map((v) => `<option value="${v}" ${ui.imagerMaxRetries === v ? "selected" : ""}>${v}</option>`).join("")}
          </select>
        </label>
        <label class="rescue-checkbox">
          <input type="checkbox" id="img-reverse" ${ui.imagerReverse ? "checked" : ""}>
          <span>${L("Ters yön", "Reverse pass", lang)}</span>
        </label>
        <label class="rescue-checkbox">
          <input type="checkbox" id="img-direct" ${ui.imagerDirectIo ? "checked" : ""}>
          <span>Direct I/O</span>
        </label>
        <label class="rescue-checkbox">
          <input type="checkbox" id="img-scsi-pt" ${ui.imagerScsiPassthrough ? "checked" : ""}>
          <span>${L("SCSI Timeout (READ16)", "SCSI Timeout (READ16)", lang)}</span>
        </label>
        <label class="rescue-field">
          <span>${L("I/O zaman aşımı", "I/O timeout", lang)}</span>
          <select id="img-io-timeout">
            ${[2, 5, 10, 15].map((v) => `<option value="${v}" ${ui.imagerIoTimeoutSecs === v ? "selected" : ""}>${v} s</option>`).join("")}
          </select>
        </label>
        <label class="rescue-checkbox">
          <input type="checkbox" id="img-sct-erc" ${ui.imagerEnableSctErc ? "checked" : ""}>
          <span>${L("SCT ERC (7 sn TLER)", "SCT ERC (7s TLER)", lang)}</span>
        </label>
        <button type="button" class="button primary" data-action="start-disk-image" ${canStartImg ? "" : "disabled"}>${icon("play")}<span>${ui.imagerPreview ? L("İmajı Sürdür", "Resume Image", lang) : L("İmaj Almaya Başla", "Start Imaging", lang)}</span></button>
      </div>
    </div>

    ${
      !state?.admin && state?.source === "live"
        ? `<p class="form-hint">${L("Ham disk imajı almak için uygulamayı Yönetici (root) olarak açın. İmaj hedefi mutlaka farklı bir fiziksel diskte olmalıdır.", "Run as Administrator/root to image a physical drive. The destination image must be on a separate drive.", lang)}</p>`
        : ""
    }

    <div class="imager-map-card">
      <div class="section-title">
        <div>
          <h3>${L("200 Bölgeli Kurtarma Haritası (ddrescueview)", "200-Cell Rescue Domain Map (ddrescueview)", lang)}</h3>
          <p>${
            totalBytes > 0
              ? L(`%${format(rescuedPct, 1, lang)} kurtarıldı · ${bytes(rescuedBytes, lang)} / ${bytes(totalBytes, lang)}`, `${format(rescuedPct, 1, lang)}% rescued · ${bytes(rescuedBytes, lang)} / ${bytes(totalBytes, lang)}`, lang)
              : L("Harita verisi bekleniyor", "Awaiting mapfile data", lang)
          }</p>
        </div>
        ${
          ui.imagerDestPath && (job?.status === "completed" || ui.imagerPreview)
            ? `<button type="button" class="button compact quiet" data-action="open-image-in-partitions">${icon("arrow")}<span>${L("İmajı Bölüm Kurtarmada Aç", "Open Image in Partitions", lang)}</span></button>`
            : ""
        }
      </div>
      <div class="imager-grid" role="img" aria-label="${L("Disk imajı kurtarma haritası", "Disk image rescue domain map", lang)}">
        ${Array.from({ length: 200 }, (_, i) => {
          const cell = grid[i];
          const st = cell?.status ?? "non_tried";
          const sym = st === "finished" ? "+" : st === "bad" ? "-" : st === "non_scraped" ? "/" : st === "non_trimmed" ? "*" : "?";
          return `<span class="imager-cell ${cellClass(st)}" title="#${i + 1}: ${e(st)}">${sym}</span>`;
        }).join("")}
      </div>
      <div class="block-legend">
        <span><i class="img-finished"></i>+ ${L("Kurtarıldı", "Finished", lang)}</span>
        <span><i class="img-nontried"></i>? ${L("Denenmedi", "Non-tried", lang)}</span>
        <span><i class="img-trimmed"></i>* ${L("Daraltılmadı", "Non-trimmed", lang)}</span>
        <span><i class="img-scraped"></i>/ ${L("Kazınmadı", "Non-scraped", lang)}</span>
        <span><i class="img-bad"></i>- ${L("Bozuk sektör", "Bad sector", lang)}</span>
      </div>
      ${
        totalBytes > 0
          ? `<div class="rescue-stats-grid">
              <div><span>${L("Kurtarılan", "Rescued", lang)}</span><strong>${bytes(rescuedBytes, lang)}</strong></div>
              <div><span>${L("Denenmeyen", "Non-tried", lang)}</span><strong>${bytes(nonTriedBytes, lang)}</strong></div>
              <div><span>${L("Bozuk", "Bad bytes", lang)}</span><strong>${bytes(badBytes, lang)} (${badAreas})</strong></div>
              <div><span>${L("Yavaş atlama", "Slow skips", lang)}</span><strong>${slowSkips}</strong></div>
            </div>`
          : ""
      }
    </div>
  </div>`;
}
