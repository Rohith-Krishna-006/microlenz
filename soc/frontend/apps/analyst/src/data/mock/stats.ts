import { CLIENTS } from "@/domain/constants";
import {
  STATS_MIN_DATE_MS,
  STATS_RANGE_END_MS,
  statsCache,
} from "@/domain/stats";
import { DAY_MS } from "@/lib/time";

export const CLIENT_RATE_PROFILE = {
  "Helios Bank": [2.4, 0.36],
  "Vertex Logistics": [2, 0.41],
  "Meridian Health": [2.2, 0.38],
};
export const seededRandom = (t, A) => {
  let e = (Math.imul(t + 1, 374761393) ^ Math.imul(A + 7, 668265263)) >>> 0;
  e = Math.imul(e ^ (e >>> 13), 1274126177) >>> 0;
  return ((e ^ (e >>> 16)) >>> 0) / 4294967296;
};
export const STATS_SPECIAL_DAYS = [
  ["Helios Bank", "2026-11-07"],
  ["Vertex Logistics", "2026-11-08"],
  ["Meridian Health", "2026-11-09"],
  ["Helios Bank", "2026-11-09"],
];

/** Fills the per-client daily True/False Positive history used by Client Statistics (demo data). */
export function seedStatsHistory(): void {
  CLIENTS.forEach((t, A) => {
    statsCache[t] = [];
    for (let e = STATS_MIN_DATE_MS; e <= STATS_RANGE_END_MS; e += DAY_MS) {
      const r = (e - STATS_MIN_DATE_MS) / DAY_MS;
      const n = new Date(e).getUTCDay();
      const i = CLIENT_RATE_PROFILE[t];
      const a = Math.round(
        i[0] *
          (n === 0 || n === 6 ? 0.5 : 1) *
          (0.45 + seededRandom(A, r) * 1.1),
      );
      const s = Math.max(
        0,
        Math.min(
          a,
          Math.round(a * (i[1] + (seededRandom(A + 11, r) - 0.5) * 0.3)),
        ),
      );
      statsCache[t].push([s, a - s]);
    }
  });
}
