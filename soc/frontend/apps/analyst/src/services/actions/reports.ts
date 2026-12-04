import { CURRENT_ANALYST } from "@/domain/constants";
import { buildInvestigation } from "@/domain/investigation";
import { createReportDraft, reportIndexFor } from "@/domain/reports";
import { markIncidentNotificationsRead } from "@/services/actions/escalations";
import {
  commit,
  db,
  getIncident,
  logAnalystAction,
  nextTick,
  pushNotification,
} from "@/services/workspaceDb";

export function applyEmailDraft(t, A) {
  const e = db.reports[t];
  e.to = A.to.trim();
  e.subject = A.subject.trim();
  e.body = A.body;
}
export function saveEmailDraft(t, A) {
  applyEmailDraft(t, A);
  commit({
    category: "Incident reports",
    action: "Saved email draft",
    target: db.reports[t].aid,
  });
}
export function sendReport(t, A, e) {
  const r = db.reports[t];
  const n = getIncident(r.aid);
  if (n.st !== "Resolved") {
    return {
      ok: false,
      error: {
        title: "Incident resolution required",
        msg: "Resolve the incident before sharing the SIR with the client.",
      },
    };
  } else {
    applyEmailDraft(t, A);
    if (/^[^\s@;]+@[^\s@;]+\.[^\s@;]+$/.test(r.to)) {
      if (r.subject) {
        if (e) {
          n.au.push({
            t: nextTick(),
            who: CURRENT_ANALYST,
            text: "SIR delivery failed MAIL-550 (audit)",
          });
          commit({
            category: "Incident reports",
            action: "SIR delivery failed",
            target: r.aid,
            outcome: "Failed",
          });
          return {
            ok: false,
            error: {
              title: "MAIL-550 · Not delivered",
              msg: "Recipient address rejected. Your edits are kept in the draft and nothing was lost. Untick the failure option and press Send to retry, or edit the recipient.",
            },
          };
        } else {
          r.sent = true;
          r.st = "Delivered";
          r.at = nextTick();
          logAnalystAction(n, "SIR emailed to client", `SIR sent to ${r.to}`);
          pushNotification("SIR for " + n.id + " delivered to " + r.cl);
          commit({
            category: "Incident reports",
            action: "Sent SIR email",
            target: r.aid,
          });
          return {
            ok: true,
          };
        }
      } else {
        commit({
          category: "Incident reports",
          action: "Email subject validation failed",
          target: r.aid,
          outcome: "Failed",
        });
        return {
          ok: false,
          error: {
            title: "MAIL-422 · Subject required",
            msg: "Add a subject before sending.",
          },
        };
      }
    } else {
      commit({
        category: "Incident reports",
        action: "Email recipient validation failed",
        target: r.aid,
        outcome: "Failed",
      });
      return {
        ok: false,
        error: {
          title: "MAIL-422 · Check the recipient",
          msg: "Enter a valid client email address.",
        },
      };
    }
  }
}
export function openReportDraft(t) {
  const A = getIncident(t);
  let e = reportIndexFor(db.reports, t);
  if (e < 0) {
    db.reports.push(createReportDraft(A));
    e = db.reports.length - 1;
    A.h.push({
      t: nextTick(),
      who: "System",
      text: "SIR email draft prepared for review after SME verdict (ticket)",
    });
    A.au.push({
      t: nextTick(),
      who: CURRENT_ANALYST,
      text: "SIR draft prepared after SME verdict (audit)",
    });
  }
  markIncidentNotificationsRead(t);
  commit({
    category: "Incident reports",
    action: "Opened SIR email draft",
    target: t,
  });
  return e;
}
export function generateSir(t) {
  const A = getIncident(t);
  const e = buildInvestigation(A, db.incidents, true);
  const r = (db.shots[t] || []).map((n) => ({
    ...n,
  }));
  db.sirs[t] = {
    info: e.info.map((n) => [n[0], n[1]]),
    secs: e.secs.map((n) => ({
      ...n,
    })),
    shots: r,
    final: false,
    t: null,
  };
  logAnalystAction(
    A,
    "SIR draft generated (screenshots attached: " + r.length + ")",
    "SIR draft generated",
  );
  commit({
    category: "Incident reports",
    action: "Generated SIR draft",
    target: t,
  });
}
export function saveSir(t, A) {
  const e = db.sirs[t];
  if (e) {
    A.info.forEach((r, n) => {
      e.info[n][1] = r;
    });
    Object.keys(A.secs).forEach((r) => {
      e.secs[+r].txt = A.secs[+r];
    });
    commit({
      category: "Incident reports",
      action: "Saved SIR draft",
      target: t,
    });
  }
}
export function finaliseSir(t, A, e) {
  const r = db.sirs[t];
  if (e) {
    saveSir(t, A);
    r.final = true;
    r.t = nextTick();
    logAnalystAction(
      getIncident(t),
      "SIR finalised after analyst review",
      "SIR finalised",
    );
    commit({
      category: "Incident reports",
      action: "Finalised SIR",
      target: t,
    });
    return {
      ok: true,
    };
  } else {
    saveSir(t, A);
    return {
      ok: false,
      error: {
        title: "SIR-422 · Review required",
        msg: "Confirm you reviewed the SIR before finalising.",
      },
    };
  }
}
export function reopenSir(t) {
  const A = db.sirs[t];
  if (A) {
    A.final = false;
  }
  commit({
    category: "Incident reports",
    action: "Reopened SIR",
    target: t,
  });
}
export async function addSirAttachments(t, A) {
  const e = A.filter((n) => /^image\//.test(n.type) && n.size <= 8000000);
  const r = await Promise.all(
    e.map(
      (n) =>
        new Promise((i) => {
          const a = new FileReader();
          a.onload = () =>
            i({
              name: n.name,
              data: String(a.result),
              cap: "",
            });
          a.onerror = () => i(null);
          a.readAsDataURL(n);
        }),
    ),
  );
  (db.shots[t] = db.shots[t] || []).push(...r.filter((n) => n !== null));
  commit({
    category: "Incident reports",
    action: "Updated SIR attachments",
    target: t,
  });
  return A.length - e.length;
}
export function removeSirAttachment(t, A) {
  db.shots[t].splice(A, 1);
  commit({
    category: "Incident reports",
    action: "Removed SIR attachment",
    target: t,
  });
}
export function updateAttachmentCaption(t, A, e) {
  db.shots[t][A].cap = e;
  commit({
    category: "Incident reports",
    action: "Updated attachment caption",
    target: t,
  });
}
