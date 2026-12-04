import { CURRENT_ANALYST } from "@/domain/constants";

export const effectiveVerdict = (t) => t.fin || t.v;
export function queueStatus(t) {
  if (t.st === "Resolved") {
    return "Resolved";
  } else if (
    t.st === "Pending SME Review" ||
    (t.ex && t.ex.ek !== "rc") ||
    (t.sme && t.sme.ek !== "rc")
  ) {
    return "Escalated";
  } else if (t.st === "New") {
    return "Open";
  } else {
    return "In Progress";
  }
}
export const isActiveInMyQueue = (t) =>
  t.o === CURRENT_ANALYST &&
  t.st !== "Resolved" &&
  t.st !== "Pending SME Review";
export const isOwnedByMe = (t) =>
  t.o === CURRENT_ANALYST && t.st !== "Pending SME Review" && !t.auto;
export const matchesScope = (t, A) =>
  t === "mine" ? isOwnedByMe(A) : t === "un" ? !A.o && !A.auto : true;
export const escalationRoute = (t) =>
  t.v === "NR" && !t.fin && !t.sme ? "sme" : "eng";
export const matchesSiem = (t, A, e?) => A === "all" || t.siemId === A;
export function filterIncidents(t, A, e, r, n?) {
  const i = e.q.toLowerCase();
  return t
    .filter((a) => matchesScope(A, a))
    .filter(
      (a) =>
        (!i ||
          (
            a.id +
            " " +
            a.d +
            " " +
            a.cl +
            " " +
            (a.siemName || "") +
            " " +
            (a.siemUrl || "")
          )
            .toLowerCase()
            .includes(i)) &&
        (!e.ver || effectiveVerdict(a) === e.ver) &&
        true &&
        matchesSiem(a, r),
    )
    .sort((a, s) => s.t - a.t);
}
export function autoCloseFalsePositive(t, A, e) {
  const r = A === "sme";
  const n = r
    ? "SME final decision: False Positive"
    : "AI classified the incident as False Positive (True Positive probability " +
      t.c.toFixed(2) +
      ")";
  t.fin = "FP";
  t.st = "Resolved";
  t.auto = true;
  if (!r) {
    t.o = "System";
  }
  t.closure = {
    reason:
      n + ". Closed automatically by the system; no analyst action required.",
    by: "System",
    t: e,
    src: r ? "sme" : "ai",
  };
  t.h.push({
    t: e,
    who: "System",
    text:
      "Auto-closed as FALSE POSITIVE. " +
      n +
      ". Final classification FP, status Resolved (ticket)",
  });
  t.au.push({
    t: e,
    who: "System",
    text:
      "Automatic closure: final classification FP, status Resolved. Trigger: " +
      n +
      " (audit)",
  });
  return t;
}
