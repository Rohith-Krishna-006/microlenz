export const DAY_MS = 86400000;
export const minutesOfDay = (t, A) => t * 60 + A;
export const formatClock = (t) =>
  String(Math.trunc(t / 60)).padStart(2, "0") +
  ":" +
  String(t % 60).padStart(2, "0");
/** Raised date/time: the real received time for backend incidents; demo incidents use the demo day. */
export const formatRaised = (t) => {
  const ms = t.raisedAt ?? t.receivedAt;
  if (typeof ms === "number" && Number.isFinite(ms)) {
    const d = new Date(ms);
    return (
      d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }) +
      ", " +
      d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false })
    );
  }
  return "10 Nov 2026, " + formatClock(t.t);
};
export const parseIsoDate = (t) => {
  const A = /^(\d{4})-(\d{2})-(\d{2})$/.exec(t || "");
  if (!A) {
    return NaN;
  }
  const e = Date.UTC(+A[1], +A[2] - 1, +A[3]);
  const r = new Date(e);
  if (r.getUTCMonth() === +A[2] - 1 && r.getUTCDate() === +A[3]) {
    return e;
  } else {
    return NaN;
  }
};
export const toIsoDate = (t) => new Date(t).toISOString().slice(0, 10);
export const formatDateLong = (t) =>
  new Date(t).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "UTC",
  });
export const formatDayMonth = (t) =>
  new Date(t).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    timeZone: "UTC",
  });
