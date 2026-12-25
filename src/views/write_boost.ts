import { L, type Lang } from "../i18n.ts";
import { icon } from "../icons.ts";
import type {
  AppState,
  Disk,
  Job,
  WriteBottleneck,
  WriteBoostAnalysis,
  WriteBoostSummary,
} from "../types";
import {
  canMaintain,
  canOptimizeSystem,
  canStart,
  escape as e,
  format as fmt,
} from "../ui.ts";

function severityLabel(severity: string, lang: Lang): string {
  switch (severity) {
    case "critical":
      return L("Kritik", "Critical", lang);
    case "high":
      return L("Yüksek", "High", lang);
    case "medium":
      return L("Orta", "Medium", lang);
    default:
      return L("Düşük", "Low", lang);
  }
}

function severityPillClass(severity: string): string {
  if (severity === "critical") return "critical";
  if (severity === "high" || severity === "medium") return "warning";
  return "";
}

function scoreTone(score: number): "ok" | "warning" | "critical" {
  if (score >= 80) return "ok";
  if (score >= 55) return "warning";
  return "critical";
}

function renderDeltaBars(summary: WriteBoostSummary, lang: Lang): string {
  const maxSeq = Math.max(summary.before_seq_mb_s, summary.after_seq_mb_s, 1);
  const maxRnd = Math.max(summary.before_rnd4k_mb_s, summary.after_rnd4k_mb_s, 0.1);
  const seqDelta = summary.seq_delta_percent;
  const rndDelta = summary.rnd4k_delta_percent;
  const deltaText = (v: number) => `${v >= 0 ? "+" : ""}${fmt(v, 1, lang)}%`;

  return `<div class="wb-results">
    <div class="wb-results-head">
      <strong>${L("Önce / Sonra Yazma Hızı (64 MiB Direct-I/O)", "Before / After Write Throughput (64 MiB Direct-I/O)", lang)}</strong>
      <span class="pill ${seqDelta >= 1 ? "ok" : ""}">${e(deltaText(seqDelta))} ${L("sıralı", "sequential", lang)}</span>
    </div>
    <div class="wb-bar-grid">
      <div class="wb-bar-row">
        <span>${L("Sıralı yazma (Önce)", "Sequential (Before)", lang)}</span>
        <div class="wb-bar-track"><div class="wb-bar-fill wb-before" style="width:${Math.max(4, (summary.before_seq_mb_s / maxSeq) * 100).toFixed(1)}%"></div></div>
        <strong class="mono">${fmt(summary.before_seq_mb_s, 1, lang)} MB/s</strong>
      </div>
      <div class="wb-bar-row">
        <span>${L("Sıralı yazma (Sonra)", "Sequential (After)", lang)}</span>
        <div class="wb-bar-track"><div class="wb-bar-fill wb-after" style="width:${Math.max(4, (summary.after_seq_mb_s / maxSeq) * 100).toFixed(1)}%"></div></div>
        <strong class="mono">${fmt(summary.after_seq_mb_s, 1, lang)} MB/s</strong>
      </div>
      <div class="wb-bar-row">
        <span>${L("Rastgele 4K (Önce)", "Random 4K (Before)", lang)}</span>
        <div class="wb-bar-track"><div class="wb-bar-fill wb-before" style="width:${Math.max(4, (summary.before_rnd4k_mb_s / maxRnd) * 100).toFixed(1)}%"></div></div>
        <strong class="mono">${fmt(summary.before_rnd4k_mb_s, 2, lang)} MB/s</strong>
      </div>
      <div class="wb-bar-row">
        <span>${L("Rastgele 4K (Sonra)", "Random 4K (After)", lang)}</span>
        <div class="wb-bar-track"><div class="wb-bar-fill wb-after" style="width:${Math.max(4, (summary.after_rnd4k_mb_s / maxRnd) * 100).toFixed(1)}%"></div></div>
        <strong class="mono">${fmt(summary.after_rnd4k_mb_s, 2, lang)} MB/s (${e(deltaText(rndDelta))})</strong>
      </div>
    </div>
    ${
      summary.applied_fixes?.length
        ? `<div class="wb-fixes">
            <small>${L("Uygulanan geri alınabilir düzeltmeler:", "Applied reversible fixes:", lang)}</small>
            <ul>${summary.applied_fixes
              .map(
                (f) =>
                  `<li><span class="pill ok">${e(f.action)}</span> <span>${e(f.message ?? f.value)}</span></li>`,
              )
              .join("")}</ul>
          </div>`
        : ""
    }
    ${
      summary.skipped_fixes?.length
        ? `<p class="wb-note">${L(
            `${fmt(summary.skipped_fixes.length, 0, lang)} adım donanım/izin nedeniyle atlandı.`,
            `${fmt(summary.skipped_fixes.length, 0, lang)} step(s) skipped due to hardware or permission limits.`,
            lang,
          )}</p>`
        : ""
    }
    ${summary.note ? `<p class="wb-note">${e(summary.note)}</p>` : ""}
  </div>`;
}

function renderBottleneckItem(
  b: WriteBottleneck,
  sysLive: boolean,
  diskMaint: boolean,
  safetyBlocked: boolean,
  lang: Lang,
): string {
  const canInlineFix =
    b.auto_fixable &&
    !!b.action &&
    !!b.target &&
    !!b.recommended_value &&
    !safetyBlocked &&
    (b.target === "system" ? sysLive : diskMaint);

  const inlineBtn =
    b.auto_fixable && b.action && b.target && b.recommended_value
      ? `<button type="button" class="button compact ${canInlineFix ? "primary" : "quiet"}" data-opt-action="${e(b.action)}" data-opt-target="${e(b.target)}" data-opt-value="${e(b.recommended_value)}" ${canInlineFix ? "" : "disabled"}>${icon("bolt")}<span>${L("Düzelt", "Fix", lang)}</span></button>`
      : "";

  return `<li class="wb-item">
    <div class="wb-item-head">
      <span class="pill ${severityPillClass(b.severity)}">${e(severityLabel(b.severity, lang))}</span>
      <strong>${e(lang === "en" ? b.title_en : b.title_tr)}</strong>
      <div class="wb-item-tags">
        <span class="pill ${b.auto_fixable ? "ok" : ""}">${b.auto_fixable ? L("Otomatik düzeltilebilir", "Auto-fix", lang) : L("Öneri", "Advisory", lang)}</span>
      </div>
    </div>
    <p>${e(lang === "en" ? b.detail_en : b.detail_tr)}</p>
    <div class="wb-item-footer">
      <span class="wb-impact">${e(lang === "en" ? b.estimated_impact_en : b.estimated_impact_tr)}</span>
      ${inlineBtn}
    </div>
  </li>`;
}

export function renderWriteBoostCard(
  d: Disk,
  state: AppState | null,
  analysis: WriteBoostAnalysis | null,
  analyzing: boolean,
  includeHddDefrag: boolean,
  job: Job | null,
  pending: boolean,
  lang: Lang,
): string {
  const isHdd = d.type.includes("HDD");
  const sysLive = canOptimizeSystem(state) && !pending;
  const diskMaint = canMaintain(state, d) && !pending;
  const diskVolOk = diskMaint && canStart(state, d);
  const safetyBlocked = analysis?.safety_blocked === true;
  const canBoost = diskVolOk && !safetyBlocked;
  const score = analysis?.score ?? null;
  const tone = score == null ? "warning" : scoreTone(score);
  const bottlenecks = analysis?.bottlenecks ?? [];
  const summary = job?.write_boost ?? null;

  return `<article class="card wb-card" id="write-boost-card" aria-label="${L("Yavaş yazma analizi ve hızlandırma", "Slow-write analyzer and accelerator", lang)}">
    <div class="wb-head">
      <div class="wb-title">
        ${icon("bolt")}
        <div>
          <span class="wb-eyebrow">${L("YAZMA PERFORMANS TEŞHİSİ", "WRITE PERFORMANCE DIAGNOSTICS", lang)}</span>
          <h2>${L("Yazma Hızlandırma Motoru (50 MB/sn Teşhis &amp; Onarım)", "Write Boost Engine (50 MB/s Diagnosis &amp; Tuning)", lang)}</h2>
          <p>${L(
            "SSD ve HDD'lerde ~50 MB/sn yazma darboğazlarını tespit eder; geri alınabilir politikaları tek tıkla uygular ve öncesi/sonrası hızı ölçer.",
            "Detects ~50 MB/s SSD and HDD write bottlenecks, applies reversible policies in one click, and measures before/after throughput.",
            lang,
          )}</p>
        </div>
      </div>
      <div class="wb-head-actions">
        <button type="button" class="button compact quiet" data-action="analyze-write-boost" ${analyzing || !state ? "disabled" : ""}>${icon("search")}<span>${analyzing ? L("Taranıyor…", "Analyzing…", lang) : L("Darboğazları Tara", "Analyze Bottlenecks", lang)}</span></button>
        <button type="button" class="button compact primary" data-action="start-write-boost" ${canBoost ? "" : "disabled"}>${icon("bolt")}<span>${L("Tek Tık Yazma Hızlandır", "1-Click Write Boost", lang)}</span></button>
      </div>
    </div>

    ${
      score != null
        ? `<div class="wb-meter" role="meter" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(score)}" aria-label="${L("Yazma hazırlık skoru", "Write readiness score", lang)}">
            <span class="wb-meter-label">${L("Yazma hazırlık skoru", "Write readiness score", lang)}</span>
            <div class="wb-meter-track"><div class="wb-meter-fill ${tone}" style="width:${Math.max(4, Math.min(100, Math.round(score)))}%"></div></div>
            <strong class="wb-meter-meta mono">${fmt(score, 0, lang)}/100${analysis?.auto_fixable_count ? ` · ${fmt(analysis.auto_fixable_count, 0, lang)} ${L("düzeltme", "auto-fix", lang)}` : ""}</strong>
          </div>`
        : ""
    }

    ${
      isHdd
        ? `<label class="wb-option-row">
            <input type="checkbox" id="wb-include-defrag" ${includeHddDefrag ? "checked" : ""}>
            <span>${L("HDD birleştirme ve boş alan düzenleme (/O /X) adımını da ekle (daha uzun sürer)", "Also run HDD optimize &amp; free-space consolidation (/O /X) (takes longer)", lang)}</span>
          </label>`
        : ""
    }

    ${
      safetyBlocked
        ? `<div class="wb-safety-alert" role="alert">
            ${icon("alert")}
            <div>
              <strong>${L("Güvenlik kilidi: Arızalı medya tespit edildi", "Safety lock: Failing media detected", lang)}</strong>
              <p>${e(lang === "en" ? analysis?.safety_reason_en ?? "" : analysis?.safety_reason_tr ?? "")}</p>
            </div>
            <button type="button" class="button compact primary" data-action="goto-imager">${icon("recover")}<span>${L("Disk İmajı Al", "Image Drive", lang)}</span></button>
          </div>`
        : ""
    }

    ${
      bottlenecks.length
        ? `<ul class="wb-list">${bottlenecks
            .map((b) => renderBottleneckItem(b, sysLive, diskMaint, safetyBlocked, lang))
            .join("")}</ul>`
        : analysis
          ? `<div class="wb-inline-empty">${icon("check")}${L(
              "Belirgin yazılım veya güç kaynaklı yazma darboğazı görülmedi.",
              "No obvious software or power-management write bottlenecks found.",
              lang,
            )}</div>`
          : `<div class="wb-inline-empty">${icon("bolt")}${L(
              "Ölçüm yapmak için “Darboğazları Tara” düğmesine basın.",
              "Click “Analyze Bottlenecks” to inspect write throughput policies.",
              lang,
            )}</div>`
    }

    ${summary ? renderDeltaBars(summary, lang) : ""}
  </article>`;
}
