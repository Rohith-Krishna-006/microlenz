import { pushIncidentAction } from "@/services/backendSync";
import { SIEM_INTAKE_POOL, createIncident } from "@/data/mock/incidents";
import { autoCloseFalsePositive } from "@/domain/incidents";
import { CURRENT_ANALYST, VERDICT_BADGE } from "@/domain/constants";
import { escalationStatusLabel, reviewerRole } from "@/domain/escalations";
import { createReportDraft, reportIndexFor } from "@/domain/reports";
import {
  commit,
  db,
  getIncident,
  logAnalystAction,
  nextTick,
  pushNotification,
} from "@/services/workspaceDb";
import { playIncidentSound } from "@/store/appStore";

function claimIncidentLocal(t) {
  const A = getIncident(t);
  if (A.auto) {
    return {
      ok: false,
      toast: "Auto-closed incidents are read-only",
    };
  } else {
    if (A.o !== CURRENT_ANALYST) {
      A.assignedAt = Date.now();
    }
    A.o = CURRENT_ANALYST;
    if (A.st === "New") {
      A.st = "In Progress";
    }
    logAnalystAction(A, "Claimed by " + CURRENT_ANALYST);
    commit({
      category: "Incidents",
      action: "Claimed incident",
      target: t,
    });
    return {
      ok: true,
      toast: t + " claimed. Now in Assigned to Me",
    };
  }
}
export function ingestFromSiem(t) {
  const A =
    t === "all"
      ? SIEM_INTAKE_POOL
      : SIEM_INTAKE_POOL.filter((a) => a.siemId === t);
  const e = A.length ? A : SIEM_INTAKE_POOL;
  const r = e[db.ingestCursor % e.length];
  db.ingestCursor += 1;
  const n = "INC-10" + (44 + db.incidents.length - 9);
  const i = createIncident(
    n,
    r.d,
    r.sev || "High",
    r.v,
    r.c,
    "New",
    r.v === "FP" ? null : CURRENT_ANALYST,
    nextTick(),
    {
      cl: r.cl,
      siemId: r.siemId,
      siemName: r.siemName,
      siemUrl: r.url,
      ev: r.ev,
      con: [],
      hyp: "Ingested via live SIEM connector (" + r.siemName + ").",
      why:
        "Automated correlation rule triggered in " +
        r.siemName +
        " and routed to MicrolenZ triage queue.",
      sim: "INC-0890 · 74% similar",
      pb: r.pb,
      steps: r.steps,
    },
  );
  db.incidents.unshift(i);
  if (i.v === "FP") {
    autoCloseFalsePositive(i, "ai", nextTick());
    pushNotification(
      i.id +
        " ingested from " +
        r.siemName +
        " and auto-closed as False Positive. No analyst action required",
      i.id,
    );
    playIncidentSound();
    commit({
      category: "Incidents",
      action: "Requested SIEM intake",
      target: i.id,
    });
    return i.id + " classified False Positive by AI and auto-closed";
  } else {
    pushNotification(
      i.id +
        " ingested from " +
        r.siemName +
        " and assigned to " +
        CURRENT_ANALYST +
        (i.v === "NR" ? " for analyst investigation" : ""),
      i.id,
    );
    playIncidentSound();
    commit({
      category: "Incidents",
      action: "Requested SIEM intake",
      target: i.id,
    });
    return "Incident " + i.id + " ingested from " + r.siemName;
  }
}
function transferIncidentLocal(t, A, e) {
  const r = e.trim();
  if (!r) {
    return {
      ok: false,
      toast: "A handoff note is required",
    };
  }
  const n = getIncident(t);
  if (n.o !== A) {
    n.assignedAt = Date.now();
  }
  n.o = A;
  logAnalystAction(n, "Transferred to " + n.o + ": " + r);
  pushNotification(t + " transferred to " + n.o);
  commit({
    category: "Incidents",
    action: "Transferred incident",
    target: t,
  });
  return {
    ok: true,
  };
}
function escalateIncidentLocal(t, A) {
  const e = A.reason.trim();
  if (!e) {
    return {
      ok: false,
      toast: "A reason is required",
    };
  }
  const r = getIncident(t);
  r.esc = A.to;
  const n = nextTick();
  const i = {
    by: CURRENT_ANALYST,
    to: A.to,
    urg: A.urg,
    reason: e,
    t: n,
    st: "",
    ek: "aw" as const,
    lu: {
      t: n,
      by: CURRENT_ANALYST,
      cm: "Escalation submitted for review.",
      act: "",
    },
  };
  i.st = escalationStatusLabel("aw", reviewerRole("ex", i));
  r.ex = i;
  r.st = "In Progress";
  logAnalystAction(r, `Escalated to ${r.esc} (${A.urg}): ${e}`);
  pushNotification(t + " escalated to " + r.esc);
  commit({
    category: "Incidents",
    action: "Escalated to engineering",
    target: t,
  });
  return {
    ok: true,
  };
}
function resolveIncidentLocal(t, A, e) {
  const r = getIncident(t);
  const n = e.trim();
  if (!A) {
    return {
      ok: false,
      error:
        "FB-422 · Select a final classification (True Positive or False Positive).",
    };
  }
  if (!n) {
    return {
      ok: false,
      error:
        "FB-422 · A note is required. Say what evidence supports your decision.",
    };
  }
  const i = A;
  const a = r.v === "NR" && !r.fin;
  const s = VERDICT_BADGE;
  r.fin = i;
  r.st = "Resolved";
  if (a) {
    logAnalystAction(
      r,
      `Needs Review closed directly by the analyst (no SME): final classification ${s[i]}, status Resolved. Rationale: ${n.replace(/[.\s]+$/, "")}. AI verdict ${s[r.v]} ${r.c.toFixed(2)} preserved`,
      `Direct analyst closure of Needs Review incident: final classification ${s[i]}, status Resolved; AI verdict preserved`,
    );
  } else {
    logAnalystAction(r, `Resolved as ${s[i]}: ${n}`);
  }
  if (i === "FP") {
    r.closure = {
      reason: n,
      by: CURRENT_ANALYST,
      t: nextTick(),
      src: a ? "analyst-nr" : "analyst",
    };
    pushNotification(
      t +
        " closed as False Positive" +
        (a ? " directly by the analyst (no SME review)" : ""),
      t,
    );
    commit({
      category: "Incidents",
      action: "Resolved incident",
      target: t,
    });
    return {
      ok: true,
      toast: "Closed as False Positive",
    };
  } else {
    if (a) {
      pushNotification(
        t + " closed directly as True Positive (no SME review)",
        t,
      );
    }
    if (reportIndexFor(db.reports, t) < 0) {
      db.reports.push(createReportDraft(r));
      r.h.push({
        t: nextTick(),
        who: "System",
        text: "SIR email draft prepared for review (ticket)",
      });
      pushNotification("SIR email draft prepared for " + t);
    }
    commit({
      category: "Incidents",
      action: "Resolved incident",
      target: t,
    });
    return {
      ok: true,
      toast: t + " resolved as True Positive",
    };
  }
}
function submitForSmeReviewLocal(t, A) {
  const e = getIncident(t);
  const r = A.notes.trim();
  if (!r) {
    return {
      ok: false,
      error: "FB-422 · A note is required. Say why expert review is needed.",
    };
  }
  if (e.st === "Pending SME Review") {
    return {
      ok: true,
    };
  }
  e.st = "Pending SME Review";
  const n = nextTick();
  e.sme = {
    by: CURRENT_ANALYST,
    who: A.who,
    pri: A.pri,
    st: escalationStatusLabel("aw", "SME"),
    ek: "aw",
    notes: r,
    dec: null,
    expl: "",
    t: n,
    lu: {
      t: n,
      by: CURRENT_ANALYST,
      cm: "Escalation submitted for review.",
      act: "",
    },
  };
  logAnalystAction(
    e,
    `Escalated to SME (${e.sme.who}, ${e.sme.pri} priority). AI verdict ${VERDICT_BADGE[e.v]} ${e.c.toFixed(2)} recorded. Notes: ${r}`,
    `Escalated to SME ${e.sme.who}`,
  );
  pushNotification(t + " escalated to SME for review", t);
  commit({
    category: "Incidents",
    action: "Requested SME review",
    target: t,
  });
  return {
    ok: true,
    toast: "Submitted. SLA 24 h",
  };
}
function addAnalystNoteLocal(t, A) {
  const e = getIncident(t);
  const r = A.trim();
  if (e.auto) {
    return {
      ok: false,
      toast: "Auto-closed incidents are read-only",
    };
  } else if (e.o !== CURRENT_ANALYST) {
    return {
      ok: false,
      toast: "Claim this incident to add notes",
    };
  } else if (r) {
    e.notes.push({
      t: nextTick(),
      by: CURRENT_ANALYST,
      text: r,
    });
    logAnalystAction(e, "Analyst note added", "Analyst note added");
    commit({
      category: "Incidents",
      action: "Added analyst note",
      target: t,
    });
    return {
      ok: true,
      toast: "Note saved",
    };
  } else {
    return {
      ok: false,
      toast: "Write a note first",
    };
  }
}
export function toggleUnmask(t) {
  const A = getIncident(t);
  A.um = !A.um;
  if (A.um) {
    A.au.push({
      t: nextTick(),
      who: CURRENT_ANALYST,
      text: "Unmasked data viewed (audit)",
    });
  }
  commit({
    category: "Incidents",
    action: "Toggled protected fields",
    target: t,
  });
}

/* Live mode: every analyst action is applied locally (instant UI) and sent to the backend (/v1). */
const sent = <R extends { ok?: boolean }>(res: R, path: string, body?: unknown): R => {
  if (res?.ok !== false) void pushIncidentAction(path, body);
  return res;
};
export const claimIncident = (t) => sent(claimIncidentLocal(t), `/incidents/${t}/claim`);
export const transferIncident = (t, A, e) =>
  sent(transferIncidentLocal(t, A, e), `/incidents/${t}/transfer`, { to_name: String(A).trim(), note: String(e).trim() });
export const escalateIncident = (t, A) =>
  sent(escalateIncidentLocal(t, A), `/incidents/${t}/escalate`, {
    to_role: A.role || "SME", to_email: A.email, to_name: A.name, urgency: A.urg || "High", reason: String(A.reason).trim(),
  });
/** SME / Lead review request: routed to the chosen person (by e-mail) on the backend. */
export const submitForSmeReview = (t, A) =>
  sent(submitForSmeReviewLocal(t, A), `/incidents/${t}/escalate`, {
    to_role: A.role || "SME", to_email: A.email, to_name: A.name, urgency: A.pri || "High", reason: String(A.notes).trim(),
  });
export const resolveIncident = (t, A, e) =>
  sent(resolveIncidentLocal(t, A, e), `/incidents/${t}/resolve`, { verdict: A, notes: String(e).trim() });
export const addAnalystNote = (t, A) =>
  sent(addAnalystNoteLocal(t, A), `/incidents/${t}/notes`, { text: String(A).trim() });

/** Override an auto-closed False Positive: back to work, recorded as model feedback on the backend. */
function reopenIncidentLocal(t, A) {
  const r = String(A || "").trim();
  if (r.length < 5) {
    return { ok: false, toast: "Say why the auto-close looks wrong" };
  }
  const e = getIncident(t);
  if (!e.auto) {
    return { ok: false, toast: "Only auto-closed incidents can be reopened" };
  }
  e.auto = null;
  e.fin = null;
  e.closure = null;
  e.st = "In Progress";
  e.o = e.o || CURRENT_ANALYST;
  logAnalystAction(e, `Auto-close overridden: reopened for investigation. Reason: ${r}`, "Reopened auto-closed incident");
  commit({ category: "Incidents", action: "Reopened auto-closed incident", target: t });
  return { ok: true, toast: t + " reopened and back in your queue" };
}
export const reopenIncident = (t, A) =>
  sent(reopenIncidentLocal(t, A), `/incidents/${t}/reopen`, { reason: String(A || "").trim() });
