import { icon } from "../icons.ts";
import { L, getLang, translateBackendError, translateDiskType } from "../i18n.ts";
import type { AppState, Disk, Job } from "../types";
import { canStart, canWrite, escape as e, evaluateBenchmarkSpeed } from "../ui.ts";
import {
  button,
  chart,
  empty,
  fmt,
  heading,
  jobHistory,
  jobProgress,
  options,
  pill,
  volumeSelectFor,
  writeDisabledReasonFor,
} from "./helpers.ts";

export interface BenchSettings {
  profile: string;
  mode: string;
  size_mib: number;
  repeats: number;
  seconds: number;
  interval: number;
  data: string;
  row: string;
}

export interface PerformanceViewProps {
  disk: Disk;
  state: AppState | null;
  letter: string;
  livePoints: { read: number; write: number }[];
  job: Job | null;
  benchmarkHistory: Job[];
  bench: BenchSettings;
  benchPreset: "quick" | "full" | "custom";
  unit: "mb_s" | "iops" | "latency_us";
  pending: boolean;
}

export function performanceView(props: PerformanceViewProps): string {
  const {
    disk: d,
    state,
    letter,
    livePoints: points,
    job,
    benchmarkHistory,
    bench,
    benchPreset,
    unit,
    pending,
  } = props;
  const lang = getLang();
  const unitLabels = {
    mb_s: L("MB/sn", "MB/s", lang),
    iops: "IOPS",
    latency_us: "μs",
  };
  const p = state?.performance.disks.find((diskPerf) => diskPerf.number === d.os_disk_number);
  const rows = state?.profiles[bench.profile] ?? [];
  const can = canStart(state, d) && canWrite(state) && !!state?.engine.available && !pending;
  const mixed = job?.results.some((r) => r.direction === "mix");
  const directions = mixed ? ["mix"] : ["read", "write"];
  const seqReadResult = job?.results
    .filter((r) => !r.row.random && r.direction === "read")
    .sort((a, b) => (b.best.mb_s ?? 0) - (a.best.mb_s ?? 0))[0];
  const speedEval = evaluateBenchmarkSpeed(
    seqReadResult?.best.mb_s,
    d.type,
    d.interface,
    d.bus_link,
    lang,
  );
  const verdictHtml = speedEval
    ? `<div class="bench-verdict">
        <div class="inline-actions">
          <span class="eyebrow">${L("DİSKİNE GÖRE DEĞERLENDİRME", "DRIVE EVALUATION", lang)}</span>
          ${pill(speedEval.label, speedEval.level)}
          <span class="mono bench-verdict-speed">${fmt(seqReadResult!.best.mb_s, 1)} ${unitLabels.mb_s} · ${e(speedEval.band)}</span>
        </div>
        <p>${e(speedEval.detail)}</p>
      </div>`
    : job?.results.length && !mixed
      ? `<div class="bench-verdict bench-verdict-neutral">
          <div class="inline-actions">
            <span class="eyebrow">${L("DİSKİNE GÖRE DEĞERLENDİRME", "DRIVE EVALUATION", lang)}</span>
            ${pill(L("Rastgele 4K ölçümü", "Random 4K measurement", lang))}
          </div>
          <p>${L(`Bu sonuç yalnızca rastgele 4K testi içerir. Diskinizin sınıfına göre (${e(translateDiskType(d.type, lang))}) tam değerlendirme için Hızlı veya Kapsamlı test çalıştırın.`, `This run only measured Random 4K I/O. Run Quick or Full Benchmark for a sequential evaluation of your ${e(translateDiskType(d.type, lang))} drive.`, lang)}</p>
        </div>`
      : "";

  const history = (key: "read" | "write", label: string, colour: string) => {
    const values = points.map((pt) => pt[key]);
    const rates = values.filter(Number.isFinite);
    if (!rates.length) return chart(values, colour, label);
    const low = fmt(Math.min(...rates) / 1e6, 2);
    const high = fmt(Math.max(...rates) / 1e6, 2);
    const range = `${low === high ? low : `${low}–${high}`} ${unitLabels.mb_s}`;
    return `<div><div class="chart-key">${label} ${range}</div>${chart(values, colour, label, range)}</div>`;
  };

  return `${heading(d, L("HIZ TESTİ", "BENCHMARK", lang), L("Diskiniz ne kadar hızlı?", "How fast is your drive?", lang), L("Anlık okuma/yazma hızı ve kontrollü hız testi.", "Live Windows physical throughput counters and Win32 IOCP unbuffered benchmark.", lang), "", state?.updated_at)}
    <div class="performance-live"><article class="card"><div class="section-title"><div><h2>${L("Anlık disk etkinliği", "Live disk activity", lang)}</h2><p>${state?.source === "replay" ? L("Kayıt modunda canlı sayaçlar kapalı", "Live counters unavailable during snapshot replay", lang) : e(translateBackendError(state?.performance.error, lang)) || L("Windows fiziksel disk sayaçları · 3 sn", "Windows physical disk counters · 3s", lang)}</p></div>${pill(p ? L("CANLI", "LIVE", lang) : L("ÖLÇÜM YOK", "NO SIGNAL", lang), p ? "ok" : "")}</div><div class="io-numbers"><div><span><i></i>${L("Okuma", "Read", lang)}</span><strong>${p ? fmt(p.read_bps / 1e6, 2) : "—"}<small>${unitLabels.mb_s}</small></strong></div><div><span><i class="blue"></i>${L("Yazma", "Write", lang)}</span><strong>${p ? fmt(p.write_bps / 1e6, 2) : "—"}<small>${unitLabels.mb_s}</small></strong></div><div><span>${L("Meşguliyet", "Busy", lang)}</span><strong>${p ? fmt(p.busy_percent, 1) : "—"}<small>%</small></strong></div></div>${
      p
        ? `<div class="two-columns">
            ${history("read", L("Anlık okuma geçmişi", "Live read history", lang), "var(--accent)")}
            ${history("write", L("Anlık yazma geçmişi", "Live write history", lang), "var(--blue)")}
          </div>`
        : empty(
            L("Canlı ölçüm yok", "No live telemetry", lang),
            L("Bu disk için anlık aktarım ve gecikme bilgisi mevcut değil.", "Live transfer and latency telemetry is unavailable for this drive.", lang),
            "activity",
          )
    }<div class="performance-foot"><span>${L("Okuma", "Read", lang)} ${p ? fmt(p.read_iops) : "—"} IOPS</span><span>${L("Yazma", "Write", lang)} ${p ? fmt(p.write_iops) : "—"} IOPS</span><span>${L("Gecikme", "Latency", lang)} ${fmt(p?.read_latency_ms, 3)} / ${fmt(p?.write_latency_ms, 3)} ms</span></div></article></div>
    <article class="card benchmark-card"><div class="section-title"><div><h2>${L("Hız testi", "Speed benchmark", lang)}</h2><p>SEQ / RND · ${e(state?.engine.name ?? L("Direct-I/O motoru", "Direct-I/O engine", lang))} · ${state?.engine.available ? L("Hazır", "Ready", lang) : L("Kullanılamıyor", "Unavailable", lang)}</p></div><div class="segmented" aria-label="${L("Sonuç birimi", "Result unit", lang)}">${(["mb_s", "iops", "latency_us"] as const).map((k) => `<button data-unit="${k}" class="${unit === k ? "selected" : ""}">${unitLabels[k]}</button>`).join("")}</div></div>
    <div class="benchmark-layout"><div class="benchmark-config">${volumeSelectFor(d, letter)}
      <div class="bench-presets" role="group" aria-label="${L("Hız testi modu", "Benchmark mode", lang)}">
        <button type="button" class="bench-preset ${benchPreset === "quick" ? "selected" : ""}" data-bench-preset="quick" aria-pressed="${benchPreset === "quick"}">
          <div><strong>${L("Hızlı Test", "Quick Test", lang)}</strong><span class="preset-time">${L("~20 sn", "~20s", lang)}</span></div>
          <small>${L("256 MiB · Okuma · 1 tur · günlük hızlı kontrol", "256 MiB · Read · 1 pass · fast health check", lang)}</small>
        </button>
        <button type="button" class="bench-preset ${benchPreset === "full" ? "selected" : ""}" data-bench-preset="full" aria-pressed="${benchPreset === "full"}">
          <div><strong>${L("Kapsamlı Test", "Full Benchmark", lang)}</strong><span class="preset-time">${L("~2 dk", "~2m", lang)}</span></div>
          <small>${L("1 GiB · Okuma + yazma · 3 tur · tam performans", "1 GiB · Read + Write · 3 passes · peak + sustained", lang)}</small>
        </button>
      </div>
      <details class="advanced-options" data-details-key="bench-advanced"><summary>${L("Ayrıntılı ayarlar", "Advanced options", lang)} ${icon("chevron")}</summary>${options(
        "bench-profile",
        L("Profil", "Profile", lang),
        [
          ["standard", L("Standart", "Standard", lang)],
          ["nvme", "NVMe SSD"],
          ["real", L("Günlük kullanım", "Real-world mix", lang)],
          ["peak", L("Tepe performans", "Peak throughput", lang)],
          ["sustained", L("SLC Önbellek / Sürekli", "SLC Cache / Sustained", lang)],
        ],
        bench.profile,
      )}<div class="form-row">${options(
        "bench-size_mib",
        L("Test dosyası", "Test file", lang),
        [
          [256, "256 MiB"],
          [1024, "1 GiB"],
          [4096, "4 GiB"],
        ],
        bench.size_mib,
      )}${options(
        "bench-repeats",
        L("Tekrar", "Passes", lang),
        [
          [1, L("1 tur", "1 pass", lang)],
          [3, L("3 tur", "3 passes", lang)],
          [5, L("5 tur", "5 passes", lang)],
        ],
        bench.repeats,
      )}</div><div class="form-row">${options(
        "bench-mode",
        L("İş yükü", "Workload", lang),
        [
          ["read", L("Okuma", "Read", lang)],
          ["write", L("Yazma", "Write", lang)],
          ["both", L("Okuma + yazma", "Read + Write", lang)],
          ["mix", L("Karma · %30 yazma", "Mixed · 30% write", lang)],
        ],
        bench.mode,
      )}${options(
        "bench-seconds",
        L("Süre / test", "Duration / row", lang),
        [
          [5, L("5 saniye", "5 seconds", lang)],
          [10, L("10 saniye", "10 seconds", lang)],
          [30, L("30 saniye", "30 seconds", lang)],
        ],
        bench.seconds,
      )}</div><div class="form-row">${options(
        "bench-data",
        L("Test verisi", "Fill pattern", lang),
        [
          ["random", L("Rastgele", "Random (incompressible)", lang)],
          ["zero", L("Sıfır", "All zeros", lang)],
        ],
        bench.data,
      )}${options(
        "bench-interval",
        L("Testler arası", "Cooldown", lang),
        [
          [0, L("Ara yok", "No pause", lang)],
          [5, L("5 saniye", "5 seconds", lang)],
          [10, L("10 saniye", "10 seconds", lang)],
        ],
        bench.interval,
      )}</div></details>${button("start-benchmark", L("Testi başlat", "Run benchmark", lang), "play", "primary full", !can)}<p class="form-hint">${e(writeDisabledReasonFor(d, state) || (!state?.engine.available ? L("Yerleşik Direct-I/O motoru yalnız Windows'ta çalışır.", "Built-in Direct-I/O engine requires Windows.", lang) : L("Salt okuma testi bile hazırlıkta geçici dosya yazar.", "Even read-only tests create a temporary test file before measuring.", lang)))}</p></div>
    <div class="benchmark-results">${verdictHtml}<div class="benchmark-table"><div class="benchmark-head"><span>TEST</span>${
      mixed
        ? `<span class="benchmark-combined">${L("KARMA (OKUMA + YAZMA)", "MIXED (READ + WRITE)", lang)}</span>`
        : `<span>${L("OKUMA", "READ", lang)}</span><span>${L("YAZMA", "WRITE", lang)}</span>`
    }</div>${rows
      .map(
        (row) =>
          `<div class="benchmark-result-row"><button data-bench-row="${e(row.id)}" ${!can ? "disabled" : ""}><strong>${e(row.name.split(" ")[0])}</strong><small>${e(row.name.split(" ")[1])}</small></button>${directions
            .map((dir) => {
              const m = job?.results.find(
                (r) => r.row.id === row.id && r.direction === dir,
              )?.best;
              const n = m?.[unit];
              return `<div class="score${mixed ? " benchmark-combined" : ""}"><span style="width:${n == null ? 0 : Math.min(100, unit === "mb_s" ? n / 70 : unit === "iops" ? n / 10000 : n / 5)}%"></span><strong>${fmt(n, unit === "iops" ? 0 : 2)}</strong><small>${m ? unitLabels[unit] : L("Ölçülmedi", "Not run", lang)}</small></div>`;
            })
            .join("")}</div>`,
      )
      .join(
        "",
      )}</div>${jobProgress(job)}<div class="info-line">${icon("info")}${L("Yerleşik Direct-I/O (Win32 IOCP · FILE_FLAG_NO_BUFFERING) kullanılır; skorlar ham ölçüm değeridir.", "Built-in Direct-I/O (Win32 IOCP · FILE_FLAG_NO_BUFFERING); scores reflect raw uncached measurements.", lang)}</div></div></div></article>
    ${jobHistory(benchmarkHistory, "benchmark")}`;
}
