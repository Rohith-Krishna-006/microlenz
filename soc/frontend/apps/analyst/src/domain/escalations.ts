import { CURRENT_ANALYST } from "@/domain/constants";

export const reviewerRole = (t, A) =>
  t === "sme" || /SME|Senior/i.test((A && A.to) || "") ? "SME" : "Engineer";
export const escalationStatusLabel = (t, A) =>
  ({
    aw: "Escalated – Awaiting " + A + " Review",
    ur: "Under " + A + " Review",
    ai: "Additional Information Required",
    dp: A + " Decision Provided",
    rt: "Returned to Analyst",
    rc: "Resolved / Closed",
  })[t];
export const isEscalationClosed = (t) => t.ek === "rc";
export function normaliseEngineeringEscalation(t) {
  const e =
    {
      Escalated: "aw",
      Investigating: "ur",
      Contained: "rt",
      Resolved: "rc",
    }[t.st] || "aw";
  return {
    ...t,
    ek: e,
    st: escalationStatusLabel(e, reviewerRole("ex", t)),
    lu:
      e === "aw"
        ? {
            t: t.t,
            by: CURRENT_ANALYST,
            cm: "Escalation submitted for review.",
            act: "",
          }
        : {
            t: t.t,
            by: t.to,
            cm: "Review in progress.",
            act: "",
          },
  };
}
export function normaliseSmeEscalation(t) {
  const e =
    {
      "Pending Review": "aw",
      "In Progress": "ur",
    }[t.st] || "aw";
  return {
    ...t,
    ek: e,
    st: escalationStatusLabel(e, "SME"),
    lu:
      e === "aw"
        ? {
            t: t.t,
            by: CURRENT_ANALYST,
            cm: "Escalation submitted for review.",
            act: "",
          }
        : {
            t: t.t,
            by: t.who,
            cm: "Review in progress.",
            act: "",
          },
  };
}
export function collectEscalations(t) {
  const A = [];
  t.forEach((e) => {
    if (e.ex) {
      A.push({
        a: e,
        kind: "ex",
        o: e.ex,
        to: e.ex.to,
        pri: e.ex.urg,
        reason: e.ex.reason,
        t: e.ex.t,
        st: e.ex.st,
        ek: e.ex.ek,
      });
    }
    if (e.sme) {
      A.push({
        a: e,
        kind: "sme",
        o: e.sme,
        to: e.sme.who,
        pri: e.sme.pri,
        reason: e.sme.notes,
        t: e.sme.t,
        st: e.sme.st,
        ek: e.sme.ek,
      });
    }
  });
  return A.sort((e, r) => r.t - e.t);
}
export const escalationBucket = (t) =>
  t.ek === "rc" || t.a.st === "Resolved"
    ? "Closed"
    : t.ek === "aw"
      ? "Open"
      : "In Progress";
