import { USE_MOCK_DATA } from "@microlenz/config";
import { truePositiveRate } from "@/domain/stats";
import { escapeHtml, formatPercent } from "@/lib/format";
import {
  formatClock,
  formatDateLong,
  minutesOfDay,
  toIsoDate,
} from "@/lib/time";

export const REPORT_COLORS = {
  tp: "#FF7A45",
  fp: "#3AA8FF",
  tx: "#4F6584",
  gr: "rgba(18,52,102,.22)",
  st: "#0B2447",
};
export function layoutBarChart(t) {
  const g = Math.max(4, ...t.map((Q) => Q.tp + Q.fp));
  const l =
    g <= 8
      ? 2
      : g <= 20
        ? 5
        : g <= 50
          ? 10
          : g <= 100
            ? 20
            : g <= 250
              ? 50
              : 100;
  const h = Math.ceil(g / l) * l;
  const B = t.length || 1;
  const f = 598 / B;
  const d = Math.max(2, Math.min(28, f * 0.68));
  const I = (Q) => 184 - (Q / h) * 174;
  const E = Math.ceil(B / 10);
  const w = [];
  for (let Q = 0; Q <= h; Q += l) {
    w.push({
      v: Q,
      y: I(Q),
    });
  }
  const v = t.map((Q, m) => ({
    x: 34 + f * m + (f - d) / 2,
    bw: d,
    yFp: I(Q.fp),
    hFp: (Q.fp / h) * 174,
    yTp: I(Q.fp + Q.tp),
    hTp: (Q.tp / h) * 174,
    tFp: `${Q.l}: False Positive ${Q.fp}, True Positive ${Q.tp}`,
    tTp: `${Q.l}: True Positive ${Q.tp}, False Positive ${Q.fp}`,
    label: m % E === 0 ? Q.sl : null,
    b: Q,
  }));
  return {
    W: 640,
    H: 210,
    L: 34,
    Rr: 8,
    grid: w,
    bars: v,
  };
}
export function donutGeometry(t, A) {
  const e = t + A;
  const r = 52;
  const n = Math.PI * 2 * r;
  return {
    f: e,
    R: r,
    C: n,
    a: e ? (t / e) * n : 0,
  };
}
export function renderBarChartSvg(t, A) {
  const e = layoutBarChart(t);
  let r = "";
  e.grid.forEach((n) => {
    r += `<line x1="${e.L}" x2="${e.W - e.Rr}" y1="${n.y}" y2="${n.y}" stroke="${A.gr}"/><text x="${e.L - 5}" y="${n.y + 3}" text-anchor="end" font-size="10" fill="${A.tx}">${n.v}</text>`;
  });
  e.bars.forEach((n) => {
    r += `<rect x="${n.x}" y="${n.yFp}" width="${n.bw}" height="${n.hFp}" fill="${A.fp}"><title>${escapeHtml(n.tFp)}</title></rect><rect x="${n.x}" y="${n.yTp}" width="${n.bw}" height="${n.hTp}" fill="${A.tp}"><title>${escapeHtml(n.tTp)}</title></rect>`;
    if (n.label !== null) {
      r += `<text x="${n.x + n.bw / 2}" y="${e.H - 8}" text-anchor="middle" font-size="10" fill="${A.tx}">${escapeHtml(n.label)}</text>`;
    }
  });
  return `<svg viewBox="0 0 ${e.W} ${e.H}" width="100%" role="img" aria-label="Finalized True Positive and False Positive incidents over time" style="max-width:100%;height:auto">${r}</svg>`;
}
export function renderDonutSvg(t, A, e) {
  const r = donutGeometry(t, A);
  return `<svg viewBox="0 0 160 160" width="150" height="150" role="img" aria-label="True Positive versus False Positive share"><circle cx="80" cy="80" r="${r.R}" fill="none" stroke="${r.f ? e.fp : e.gr}" stroke-width="22"/>${r.f && t ? `<circle cx="80" cy="80" r="${r.R}" fill="none" stroke="${e.tp}" stroke-width="22" stroke-dasharray="${r.a} ${r.C - r.a}" transform="rotate(-90 80 80)"/>` : ""}<text x="80" y="78" text-anchor="middle" font-size="22" font-weight="800" fill="${e.st}">${r.f}</text><text x="80" y="95" text-anchor="middle" font-size="10" fill="${e.tx}">finalized</text></svg>`;
}
export const reportDetails = (t, A) => [
  ["Client", t.client],
  ["Start date", toIsoDate(t.s) + " (" + formatDateLong(t.s) + ")"],
  ["End date", toIsoDate(t.en) + " (" + formatDateLong(t.en) + ")"],
  [
    "Generated",
    USE_MOCK_DATA
      ? "10 Nov 2026, " + formatClock(minutesOfDay(9, 30) + A)
      : new Date().toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }),
  ],
];
export function buildStatsCsv(t, A) {
  const e = t.tot;
  const r = (a) => '"' + String(a).replace(/"/g, '""') + '"';
  const n = (a) => {
    const s = truePositiveRate(a);
    return [
      a.c,
      a.t,
      a.pn,
      a.fin,
      a.tp,
      a.fp,
      formatPercent(s, a.fin),
      formatPercent(+(100 - s).toFixed(1), a.fin),
    ];
  };
  const i = [
    ["MicrolenZ Client Statistics Report"],
    ...reportDetails(t, A),
    [],
    ["Summary"],
    ["Total incidents", e.t],
    ["Finalized incidents (True Positive + False Positive)", e.fin],
    ["Pending final classification (not counted as TP or FP)", e.pn],
    ["True Positive", e.tp],
    ["False Positive", e.fp],
    ["True Positive %", formatPercent(t.tpP, e.fin)],
    ["False Positive %", formatPercent(t.fpP, e.fin)],
    ["Average incidents per day", t.avg.toFixed(1)],
    ["Busiest day", e.t ? formatDateLong(t.pk.t) + " (" + t.pk.v + ")" : "n/a"],
    ["Note", "Percentages use finalized incidents only"],
    [],
    ["By client"],
    [
      "Client",
      "Total incidents",
      "Pending",
      "Finalized",
      "True Positive",
      "False Positive",
      "TP %",
      "FP %",
    ],
    ...t.rows.map(n),
    ...(t.rows.length > 1 ? [n(e)] : []),
    [],
    ["Daily breakdown"],
    ["Date", "Total incidents", "Pending", "True Positive", "False Positive"],
    ...t.days.map((a) => [
      toIsoDate(a.t),
      a.tp + a.fp + a.pn,
      a.pn,
      a.tp,
      a.fp,
    ]),
  ];
  return {
    filename:
      "client_statistics_" +
      t.client.toLowerCase().replace(/[^a-z0-9]+/g, "_") +
      "_" +
      toIsoDate(t.s) +
      "_to_" +
      toIsoDate(t.en) +
      ".csv",
    content:
      "﻿" +
      i.map((a) => a.map(r).join(",")).join(`\r
`),
  };
}
export function buildStatsReportHtml(t, A) {
  const e = t.tot;
  const r = REPORT_COLORS;
  const n = (i) => {
    const a = truePositiveRate(i);
    return `<tr><td>${escapeHtml(i.c)}</td><td>${i.t}</td><td>${i.pn}</td><td>${i.fin}</td><td>${i.tp}</td><td>${i.fp}</td><td>${formatPercent(a, i.fin)}</td><td>${formatPercent(+(100 - a).toFixed(1), i.fin)}</td></tr>`;
  };
  return `<!doctype html><html><head><meta charset="utf-8"><title>Client Statistics ${escapeHtml(t.client)} ${toIsoDate(t.s)} to ${toIsoDate(t.en)}</title><style>body{font:13px/1.5 Calibri,Arial,sans-serif;max-width:900px;margin:24px auto;color:#1a2b49}h1{font-size:20px;margin:0 0 4px;color:#0B2447}h2{font-size:15px;color:#0B2447;border-bottom:1px solid rgba(18,52,102,.22);margin-top:22px;padding-bottom:2px}table{border-collapse:collapse;width:100%;break-inside:avoid}td,th{border:1px solid rgba(18,52,102,.22);padding:4px 8px;text-align:left}th{background:#E3EFFB;color:#0B2447}.k{display:flex;gap:10px;flex-wrap:wrap}.k div{border:1px solid rgba(18,52,102,.22);background:#F6FAFF;padding:8px 12px;min-width:120px}.k b{display:block;font-size:20px;color:#0B2447}.n{font-size:11px;color:#4F6584}svg{max-width:100%;height:auto}.lg i{display:inline-block;width:10px;height:10px;margin:0 4px 0 12px}</style></head><body><h1>MicrolenZ · Client Statistics Report</h1><div class="n">Final classifications are True Positive and False Positive only.</div>
  <h2>Report details</h2><table>${reportDetails(t, A)
    .map((i) => `<tr><td><b>${i[0]}</b></td><td>${escapeHtml(i[1])}</td></tr>`)
    .join("")}</table>
  <h2>Summary</h2><div class="k"><div>Total incidents<b>${e.t}</b></div><div>Finalized<b>${e.fin}</b></div><div>Pending classification<b>${e.pn}</b></div><div>True Positive<b>${e.tp}</b>${formatPercent(t.tpP, e.fin)}</div><div>False Positive<b>${e.fp}</b>${formatPercent(t.fpP, e.fin)}</div></div>
  <p class="n">Percentages use finalized incidents only (True Positive + False Positive = ${e.fin}). ${e.pn} pending incident(s) are awaiting a final decision and are not counted as either.</p>
  <p>Average ${t.avg.toFixed(1)} incidents per day over ${t.n} day(s). Busiest day: ${e.t ? formatDateLong(t.pk.t) + " (" + t.pk.v + " incidents)" : "n/a"}. ${e.t ? Math.round((e.fin / e.t) * 100) : 0}% of incidents finalized.</p>
  <h2>Charts</h2><div class="lg">Finalized incidents over time (${t.gran}) <i style="background:${r.tp}"></i>True Positive <i style="background:${r.fp}"></i>False Positive</div>${renderBarChartSvg(t.bk, r)}<div style="text-align:center">${renderDonutSvg(e.tp, e.fp, r)}</div>
  <h2>By client</h2><table><tr><th>Client</th><th>Total incidents</th><th>Pending</th><th>Finalized</th><th>True Positive</th><th>False Positive</th><th>TP %</th><th>FP %</th></tr>${t.rows.map(n).join("")}${t.rows.length > 1 ? n(e) : ""}</table>
  <h2>${t.gran[0].toUpperCase() + t.gran.slice(1)} breakdown</h2><table><tr><th>Period</th><th>Total incidents</th><th>Pending</th><th>True Positive</th><th>False Positive</th></tr>${t.bk.map((i) => `<tr><td>${escapeHtml(i.l)}</td><td>${i.tp + i.fp + i.pn}</td><td>${i.pn}</td><td>${i.tp}</td><td>${i.fp}</td></tr>`).join("")}</table></body></html>`;
}
