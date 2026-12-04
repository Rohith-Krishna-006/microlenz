import { USE_MOCK_DATA } from "@microlenz/config";
import { STATS_SPECIAL_DAYS } from "@/data/mock/stats";
import { CLIENTS, CURRENT_ANALYST } from "@/domain/constants";
import {
  DAY_MS,
  formatDateLong,
  formatDayMonth,
  parseIsoDate,
  toIsoDate,
} from "@/lib/time";

/** A local calendar day as a UTC-midnight key (the date pickers and labels work in UTC days). */
export const dayKey = (ms: number) => {
  const d = new Date(ms);
  return Date.UTC(d.getFullYear(), d.getMonth(), d.getDate());
};
const LIVE = !USE_MOCK_DATA;
export const STATS_MIN_DATE_MS = Date.UTC(2025, 0, 1);
/** Demo mode: the fixed demo day. Live mode: today. */
export const STATS_DEMO_TODAY_MS = LIVE ? dayKey(Date.now()) : Date.UTC(2026, 10, 10);
export const STATS_MIN_DATE = "2025-01-01";
export const STATS_MAX_DATE = LIVE ? toIsoDate(Date.UTC(new Date().getFullYear() + 1, 11, 31)) : "2026-12-31";
export const STATS_RANGE_END_MS = LIVE ? STATS_DEMO_TODAY_MS : Date.UTC(2026, 10, 30);
export const DEFAULT_STATS_FILTER = {
  // Live: month to date (1st of the current month -> today). Custom dates / quick ranges still change it.
  s: LIVE ? toIsoDate(Date.UTC(new Date(STATS_RANGE_END_MS).getUTCFullYear(), new Date(STATS_RANGE_END_MS).getUTCMonth(), 1)) : "2026-11-01",
  e: toIsoDate(STATS_RANGE_END_MS),
  c: "all",
};
/** Clients shown in the statistics: demo list, or the clients of the analyst's incidents (live). */
export function statsClients(incidents: { cl?: string }[]): string[] {
  if (!LIVE) return CLIENTS;
  return Array.from(new Set(incidents.map((x) => x.cl).filter((c): c is string => !!c))).sort();
}
export const statsCache = {};
export function buildDailyStats(t, A, e, r) {
  // Live mode: the analyst's own incidents only (auto-closed ones belong to no analyst).
  if (LIVE) t = t.filter((B) => B.o === CURRENT_ANALYST);
  const n = r && r !== "all" ? [r] : statsClients(t);
  const i = [];
  for (let o = A; o <= e; o += DAY_MS) {
    i.push({
      t: o,
      tp: 0,
      fp: 0,
      pn: 0,
    });
  }
  const a = n.map((o) => {
    let g = 0;
    let l = 0;
    let h = 0;
    i.forEach((B) => {
      if (
        B.t >= STATS_MIN_DATE_MS &&
        B.t <= STATS_RANGE_END_MS &&
        B.t !== STATS_DEMO_TODAY_MS
      ) {
        // No history for this client/day (live mode before data arrives) counts as zero.
        const f = statsCache[o]?.[(B.t - STATS_MIN_DATE_MS) / DAY_MS] ?? [0, 0];
        g += f[0];
        l += f[1];
        B.tp += f[0];
        B.fp += f[1];
      }
    });
    // Demo-only pending incidents on specific past days.
    (USE_MOCK_DATA ? STATS_SPECIAL_DAYS : []).forEach((B) => {
      const f = parseIsoDate(B[1]);
      if (B[0] === o && f >= A && f <= e) {
        h++;
        i[(f - A) / DAY_MS].pn++;
      }
    });
    t.filter((B) => B.cl === o).forEach((B) => {
      // Live: count each incident on the day it was received. Demo: everything sits on the demo day.
      const day = LIVE && typeof B.receivedAt === "number" ? dayKey(B.receivedAt) : STATS_DEMO_TODAY_MS;
      if (day >= A && day <= e) {
        const f = i[(day - A) / DAY_MS];
        if (B.fin === "TP") {
          g++;
          f.tp++;
        } else if (B.fin === "FP") {
          l++;
          f.fp++;
        } else {
          h++;
          f.pn++;
        }
      }
    });
    return {
      c: o,
      tp: g,
      fp: l,
      pn: h,
      fin: g + l,
      t: g + l + h,
    };
  });
  const s = a.reduce(
    (o, g) => ({
      c: "All clients",
      tp: o.tp + g.tp,
      fp: o.fp + g.fp,
      pn: o.pn + g.pn,
      fin: o.fin + g.fin,
      t: o.t + g.t,
    }),
    {
      c: "All clients",
      tp: 0,
      fp: 0,
      pn: 0,
      fin: 0,
      t: 0,
    },
  );
  return {
    rows: a,
    tot: s,
    days: i,
  };
}
export function groupStats(t) {
  const A = t.length;
  const e = [];
  const r = (n, i, a) => ({
    l: i,
    sl: a,
    tp: n.reduce((s, o) => s + o.tp, 0),
    fp: n.reduce((s, o) => s + o.fp, 0),
    pn: n.reduce((s, o) => s + o.pn, 0),
  });
  if (A <= 31) {
    t.forEach((n) => e.push(r([n], formatDateLong(n.t), formatDayMonth(n.t))));
  } else if (A <= 186) {
    for (let n = 0; n < A; n += 7) {
      const i = t.slice(n, n + 7);
      e.push(
        r(
          i,
          formatDateLong(i[0].t) + " to " + formatDateLong(i[i.length - 1].t),
          formatDayMonth(i[0].t),
        ),
      );
    }
  } else {
    const n = {};
    t.forEach((i) => {
      const a = toIsoDate(i.t).slice(0, 7);
      (n[a] = n[a] || []).push(i);
    });
    Object.keys(n)
      .sort()
      .forEach((i) => {
        const a = n[i][0].t;
        e.push(
          r(
            n[i],
            new Date(a).toLocaleDateString("en-GB", {
              month: "long",
              year: "numeric",
              timeZone: "UTC",
            }),
            new Date(a).toLocaleDateString("en-GB", {
              month: "short",
              year: "2-digit",
              timeZone: "UTC",
            }),
          ),
        );
      });
  }
  return e;
}
export function computeClientStats(t, A) {
  const e = parseIsoDate(A.s);
  const r = parseIsoDate(A.e);
  const n = buildDailyStats(t, e, r, A.c);
  const i = n.days.length;
  const a = n.tot;
  const s = a.fin ? +((a.tp / a.fin) * 100).toFixed(1) : 0;
  const o = n.days.reduce(
    (g, l) =>
      l.tp + l.fp + l.pn > g.v
        ? {
            v: l.tp + l.fp + l.pn,
            t: l.t,
          }
        : g,
    {
      v: 0,
      t: e,
    },
  );
  return {
    ...n,
    s: e,
    en: r,
    n: i,
    client: A.c === "all" ? "All clients" : A.c,
    bk: groupStats(n.days),
    gran: i <= 31 ? "daily" : i <= 186 ? "weekly" : "monthly",
    tpP: s,
    fpP: a.fin ? +(100 - s).toFixed(1) : 0,
    avg: i ? a.t / i : 0,
    pk: o,
  };
}
export const presetRange = (t) => ({
  s: toIsoDate(STATS_RANGE_END_MS - (t - 1) * DAY_MS),
  e: toIsoDate(STATS_RANGE_END_MS),
});
export function validateStatsRange(t) {
  const A = parseIsoDate(t.s);
  const e = parseIsoDate(t.e);
  if (Number.isNaN(A) || Number.isNaN(e)) {
    return "Select both a start date and an end date.";
  } else if (A > e) {
    return "The start date must be on or before the end date.";
  } else if (
    A < parseIsoDate(STATS_MIN_DATE) ||
    e > parseIsoDate(STATS_MAX_DATE)
  ) {
    return `Choose dates between 1 Jan 2025 and ${formatDateLong(parseIsoDate(STATS_MAX_DATE))}.`;
  } else {
    return "";
  }
}
export const truePositiveRate = (t) =>
  t.fin ? +((t.tp / t.fin) * 100).toFixed(1) : 0;
export const CHART_COLORS = {
  tp: "#FF7A45",
  fp: "#3AA8FF",
};
