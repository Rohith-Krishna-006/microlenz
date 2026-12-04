import { autoCloseFalsePositive } from "@/domain/incidents";
import { CURRENT_ANALYST, VERDICT_BADGE } from "@/domain/constants";
import { escalationStatusLabel, reviewerRole } from "@/domain/escalations";
import { isReportSent } from "@/domain/reports";
import {
  commit,
  db,
  getIncident,
  logAnalystAction,
  nextTick,
} from "@/services/workspaceDb";
import { playIncidentSound } from "@/store/appStore";

export const getEscalation = (t, A) => {
  const e = A === "sme" ? t.sme : t.ex;
  if (!e) {
    throw new Error("No " + A + " escalation on " + t.id);
  }
  return e;
};
export function setEscalationStatus(t, A, e, r, n?, i?) {
  const a = getEscalation(t, A);
  const s = a.st;
  const o = a.ek;
  const g = nextTick();
  a.ek = e;
  a.st = escalationStatusLabel(e, reviewerRole(A, a));
  a.lu = {
    t: g,
    by: r,
    cm: n || "",
    act: i || "",
  };
  t.h.push({
    t: g,
    who: r,
    text:
      "Escalation status " +
      s +
      " → " +
      a.st +
      (n ? ". " + n : "") +
      (i ? " Action requested: " + i : "") +
      " (ticket)",
  });
  t.au.push({
    t: g,
    who: r,
    text: "Escalation status changed: " + s + " → " + a.st + " (audit)",
  });
  if (r !== CURRENT_ANALYST) {
    db.notifications.unshift({
      text: t.id + " · " + t.d + ": " + s + " → " + a.st,
      t: g,
      read: false,
      incidentId: t.id,
      kind: e === "rt" && t.fin === "TP" ? "TP" : undefined,
      detail: {
        id: t.id,
        title: t.d,
        from: s,
        fk: o,
        to: a.st,
        k: e,
        by: r,
        t: g,
        cm: n || "",
        act: i || "",
      },
    });
    playIncidentSound();
  }
  return a;
}
export function escalationAction(t, A, e, r) {
  const n = getIncident(t);
  const i = getEscalation(n, A);
  const a = reviewerRole(A, i);
  const s = A === "sme" ? i.who : i.to;
  const o = r.trim();
  if (e === "start") {
    setEscalationStatus(
      n,
      A,
      "ur",
      s,
      "Review started. The evidence is being checked.",
    );
  } else if (e === "info") {
    if (!o) {
      return {
        ok: false,
        error: "Say what additional information is required.",
      };
    }
    setEscalationStatus(
      n,
      A,
      "ai",
      s,
      "The evidence is not yet sufficient to proceed.",
      o,
    );
  } else if (e === "done") {
    setEscalationStatus(
      n,
      A,
      "rt",
      s,
      "Work completed.",
      "Verify the outcome, finish ticket follow-up and close the escalation.",
    );
  } else {
    n.st = "In Progress";
    setEscalationStatus(
      n,
      A,
      "rt",
      s,
      o || "Review complete. The ticket is back with you.",
      n.fin === "TP"
        ? "Incorporate the SME decision, finish the investigation, then generate and finalise the SIR for the client."
        : "No further action is required.",
    );
  }
  commit({
    category: "Escalations",
    action: "Updated escalation",
    target: t,
  });
  return {
    ok: true,
    toast: a + " update recorded: " + i.st + "",
  };
}
export function respondToReviewer(t, A, e) {
  const r = e.trim();
  if (!r) {
    return {
      ok: false,
      error: "A response is required.",
    };
  }
  const n = getIncident(t);
  n.notes.push({
    t: nextTick(),
    by: CURRENT_ANALYST,
    text: "Response to reviewer: " + r,
  });
  setEscalationStatus(n, A, "ur", CURRENT_ANALYST, "Analyst response: " + r);
  commit({
    category: "Escalations",
    action: "Responded to reviewer",
    target: t,
  });
  return {
    ok: true,
    toast: "Response sent. Review resumed",
  };
}
export function reviewSmeDecision(t) {
  const A = getIncident(t);
  if (A.sme) {
    A.sme.rev = true;
  }
  logAnalystAction(
    A,
    "SME decision reviewed by analyst",
    "SME decision reviewed",
  );
  commit({
    category: "Escalations",
    action: "Reviewed SME decision",
    target: t,
  });
}
export function closeEscalation(t, A) {
  const e = getIncident(t);
  if (getEscalation(e, A).ek !== "rt") {
    return {
      ok: false,
      toast: "The ticket has not been returned to you yet",
    };
  }
  if (A === "sme") {
    if (e.fin === "TP" && !isReportSent(db.reports, t)) {
      return {
        ok: false,
        toast: "Finalise and send the SIR before closing this escalation",
      };
    }
    e.st = "Resolved";
  }
  setEscalationStatus(
    e,
    A,
    "rc",
    CURRENT_ANALYST,
    A === "sme"
      ? "Analyst completed the follow-up and closed the escalation."
      : "Analyst verified the outcome and closed the escalation.",
  );
  commit({
    category: "Escalations",
    action: "Closed escalation",
    target: t,
  });
  return {
    ok: true,
    toast: "Escalation closed",
  };
}
export function recordSmeDecision(t, A) {
  const e = getIncident(t);
  const r = e.sme;
  if (!r) {
    throw new Error("No SME review on " + t);
  }
  const n = A.expl.trim();
  if (n.length < 10) {
    return {
      ok: false,
      error:
        "FB-422 · Please explain your decision. Say which evidence decided it.",
    };
  }
  const i = VERDICT_BADGE;
  const a = A.approve ? e.v : A.override;
  r.out = A.approve ? "Approved" : "Overridden";
  r.dec = a;
  r.expl = n;
  r.dt = nextTick();
  e.fin = a;
  e.h.push({
    t: nextTick(),
    who: r.who,
    text: `SME review ${r.out.toLowerCase()}: final classification ${i[a]}. ${n} (original AI verdict ${i[e.v]} ${e.c.toFixed(2)} kept)`,
  });
  e.au.push({
    t: nextTick(),
    who: r.who,
    text: `SME decision ${r.out}: final classification ${i[a]}; AI verdict preserved (audit)`,
  });
  if (a === "FP") {
    autoCloseFalsePositive(e, "sme", nextTick());
    setEscalationStatus(
      e,
      "sme",
      "rc",
      r.who,
      `Final classification: ${i[a]} (${r.out}). ${n} The incident was closed automatically by the system; no analyst action is needed.`,
      "",
    );
  } else {
    e.st = "In Progress";
    setEscalationStatus(
      e,
      "sme",
      "rt",
      r.who,
      `Final classification: ${i[a]} (${r.out}). ${n}`,
      "The incident is now True Positive and back in your queue. Complete the investigation, then generate and finalise the SIR.",
    );
  }
  commit({
    category: "Escalations",
    action: "Recorded SME decision",
    target: t,
  });
  return {
    ok: true,
    toast:
      a === "FP"
        ? "SME decision recorded: False Positive. Incident auto-closed"
        : "SME decision recorded: True Positive. Incident returned to you",
  };
}
export function markIncidentNotificationsRead(t) {
  db.notifications.forEach((A) => {
    if (A.incidentId === t) {
      A.read = true;
    }
  });
}
