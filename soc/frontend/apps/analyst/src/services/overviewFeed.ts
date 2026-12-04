import { USE_MOCK_DATA } from "@microlenz/config";
import { api, endpoints, isApiConfigured } from "@microlenz/api-client";
import type { OverviewSnapshot } from "@/types/domain";

export const halfHourSlot = (t) => {
  const A = new Date(t);
  A.setMinutes(A.getMinutes() < 30 ? 0 : 30, 0, 0);
  return A.getTime();
};
export const randomBetween = (t, A) =>
  t + Math.floor(Math.random() * (A - t + 1));
export const formatHourMinute = (t) =>
  new Date(t).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  });
/** Whole-SOC 24-hour summary, refreshed every 30 minutes (on the hour and half hour). */
export const overviewFeed: {
  snap: OverviewSnapshot | null;
  /** Last scheduled half-hour slot that produced an update */
  auto?: number;
  init(): void;
  next(manual: boolean): void;
} = {
  snap: null,
  init() {
    if (this.snap) {
      return;
    }
    const t = halfHourSlot(Date.now());
    const A = Math.floor(t / 1800000) % 7;
    this.auto = t;
    this.snap = USE_MOCK_DATA
      ? { at: t, tp: 10 + A, fp: 2 + (A % 3), nw: 1, pend: 12 + (A % 4), v: 0 }
      : { at: t, tp: 0, fp: 0, nw: 0, pend: 0, v: 0 };
  },
  next(t) {
    const A = this.snap;
    if (!USE_MOCK_DATA) {
      // Live mode: keep the latest API numbers; syncOverviewFromApi() fills them in.
      this.snap = {
        ...A,
        at: t ? Date.now() : halfHourSlot(Date.now()),
        v: A.v + 1,
        manual: t,
      };
      void syncOverviewFromApi(t);
      return;
    }
    const e = t ? Date.now() : halfHourSlot(Date.now());
    this.snap = {
      at: e,
      tp: A.tp + randomBetween(3, 12),
      fp: A.fp + randomBetween(0, 2),
      nw: randomBetween(0, 2),
      pend: Math.max(0, A.pend + randomBetween(-2, 3)),
      v: A.v + 1,
      manual: t,
    };
  },
};

const overviewListeners = new Set<() => void>();
export function subscribeOverview(listener: () => void): () => void {
  overviewListeners.add(listener);
  return () => {
    overviewListeners.delete(listener);
  };
}

/** Live mode: loads the whole-SOC 24-hour counts from the backend. */
export async function syncOverviewFromApi(manual = false): Promise<void> {
  if (USE_MOCK_DATA || !isApiConfigured() || !overviewFeed.snap) return;
  try {
    // Counts and sentences come from the backend (LLM-written from counts only); manual refresh recomputes them.
    const res = manual
      ? await api.post<any>(endpoints.overview + "/refresh")
      : await api.get<any>(endpoints.overview);
    overviewFeed.snap = {
      ...overviewFeed.snap,
      tp: res.tp, fp: res.fp, nw: res.nw, pend: res.pend,
      lines: Array.isArray(res.lines) && res.lines.length ? res.lines : undefined,
      at: res.at ? Date.parse(res.at) : overviewFeed.snap.at,
      manual: !!res.manual,
      v: overviewFeed.snap.v + 1,
    };
    overviewListeners.forEach((listener) => listener());
  } catch (error) {
    console.warn("[overview] could not load counts", error);
  }
}
