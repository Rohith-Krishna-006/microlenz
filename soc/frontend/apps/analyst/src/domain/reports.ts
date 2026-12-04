import { AFFECTED_SUMMARY } from "@/data/mock/incidents";
import { CLIENT_CONTACTS } from "@/data/mock/clients";
import { VERDICT_LABEL } from "@/domain/constants";
import { revealIps } from "@/domain/investigation";
import { escapeHtml, lowerFirst } from "@/lib/format";
import { formatRaised } from "@/lib/time";

export const reportIndexFor = (t, A) => t.findIndex((e) => e.aid === A);
export const isReportSent = (t, A) => {
  const e = reportIndexFor(t, A);
  return e >= 0 && t[e].sent;
};
export function createReportDraft(t) {
  const A = formatRaised({
    t: t.t,
  });
  const e = (d) => revealIps(t, d);
  const r = VERDICT_LABEL[t.fin ?? t.v];
  const n = t.ev.filter((d) => d[0] !== "?").map(e);
  const i = (AFFECTED_SUMMARY[t.id] || []).map(e);
  const a = t.ex;
  const s = !!a && ["Contained", "Resolved"].includes(a.st);
  const o = [];
  const g = (d) => d.map((I, E) => E + 1 + ". " + I);
  const l = e(t.d);
  o.push(
    "Dear " + t.cl + " Security Team,",
    "",
    "Our Security Operations team has investigated the security incident described below. This message summarises the investigation, its current status and our recommendations.",
    "",
    "INCIDENT OVERVIEW",
    "Incident ID: " + t.id,
    "Incident Title: " + l,
    "Client: " + t.cl,
    "Severity: " + t.sev,
    "Detection Date and Time: " + A,
    "Final Validated Verdict: " + r,
    "",
    "EXECUTIVE SUMMARY",
    "On " +
      A +
      ', our monitoring detected activity described as "' +
      lowerFirst(l) +
      '". After review by a SOC analyst' +
      (t.sme && t.sme.dec ? " and a senior analyst" : "") +
      ", the activity was validated as a genuine security incident." +
      (n[0] ? " The key confirmed indicator was: " + n[0] + "." : ""),
    "",
  );
  if (n.length) {
    o.push("KEY FINDINGS", ...g(n), "");
  }
  if (i.length) {
    o.push("AFFECTED ASSETS", ...i.map((d) => "- " + d), "");
  }
  const h = [
    "Incident triaged and investigated by the SOC analyst.",
    "Verdict validated as " + r + " by the SOC analyst.",
  ];
  if (t.sme && t.sme.dec) {
    h.push("Independent review completed by a senior analyst.");
  }
  if (s && a) {
    h.push(t.esc + " has recorded the incident as " + a.st + ".");
  }
  o.push("ACTIONS TAKEN", "Completed:", ...h.map((d) => "- " + d));
  if (t.esc) {
    o.push(
      "Handed over to another team:",
      "- Escalated to " +
        t.esc +
        " for containment and remediation (current status: " +
        (a ? a.st : "Escalated") +
        ").",
    );
  }
  const B = [];
  if (t.esc && !s) {
    B.push(
      "Containment and remediation by " +
        t.esc +
        " are not yet confirmed as complete.",
    );
  }
  if (!t.esc) {
    B.push(
      "No containment or remediation action has been recorded at the time of this report.",
    );
  }
  if (B.length) {
    o.push("Pending:", ...B.map((d) => "- " + d));
  }
  o.push(
    "",
    "INCIDENT OUTCOME AND RECOMMENDATIONS",
    "Final incident status: Resolved (ticket closed by the SOC team as " +
      r +
      ").",
    "Containment and remediation: " +
      (s && a
        ? "confirmed by " + t.esc + " (status: " + a.st + ")."
        : t.esc
          ? "in progress with " +
            t.esc +
            " (status: " +
            (a ? a.st : "") +
            "); not yet confirmed complete."
          : "not yet confirmed."),
  );
  if (!s) {
    o.push(
      "Remaining risk: until containment is confirmed, the affected assets and accounts may remain exposed.",
    );
  }
  const f = (t.steps || [])
    .filter((d) => !t.esc || !/^escalate/i.test(d))
    .map(e);
  if (f.length) {
    o.push(
      "",
      "Recommendations (these have not been completed unless stated above):",
      ...g(f),
    );
  }
  o.push("", "Regards,", "Security Operations Team", "MicrolenZ");
  return {
    aid: t.id,
    title: l,
    sev: t.sev,
    cl: t.cl,
    to: CLIENT_CONTACTS[t.cl] || "",
    subject: "Security Incident Report – " + t.id + " – " + l,
    body: o.join(`
`),
    sent: false,
    st: "Draft",
    at: null,
  };
}
export const textToHtml = (t) => {
  let A = "";
  let e = false;
  String(t)
    .split(
      `
`,
    )
    .forEach((r) => {
      const n = /^(- |\d+\. )(.*)/.exec(r);
      if (n) {
        if (!e) {
          A += "<ul>";
          e = true;
        }
        A += "<li>" + escapeHtml(n[2]) + "</li>";
      } else {
        if (e) {
          A += "</ul>";
          e = false;
        }
        if (r.trim()) {
          A += "<p>" + escapeHtml(r) + "</p>";
        }
      }
    });
  return A + (e ? "</ul>" : "");
};
export function buildSirHtml(t, A) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>SIR ${A}</title><style>body{font:14px/1.55 Calibri,Arial,sans-serif;max-width:860px;margin:30px auto;color:#1a2b49}h1{font-size:20px;color:#0B2447}h2{font-size:15px;color:#0B2447;border-bottom:1px solid rgba(18,52,102,.22);margin-top:22px}table{border-collapse:collapse}td{border:1px solid rgba(18,52,102,.22);padding:4px 8px}img{max-width:100%}.n{border:1px dashed #E8672E;background:#F6FAFF;padding:6px;font-size:12px}figure{margin:10px 0}</style></head><body><h1>SOC INCIDENT: ${escapeHtml(t.info[0][1])}</h1><div class="n">Advisory analysis; validate against source evidence. ${t.final ? "Finalised after analyst review." : "DRAFT: not yet reviewed."}</div><h2>Incident Information</h2><table>${t.info.map((e) => `<tr><td><b>${escapeHtml(e[0])}</b></td><td>${escapeHtml(e[1])}</td></tr>`).join("")}</table>${t.secs.map((e) => `<h2>${e.t}</h2>${e.k === "J" ? (t.shots.length ? t.shots.map((r) => `<figure><img src="${r.data}" alt="${escapeHtml(r.name)}"><figcaption>${escapeHtml(r.cap || r.name)}</figcaption></figure>`).join("") : "<p>No screenshots were attached.</p>") : textToHtml(e.txt) + (e.refs.length ? `<p style="font-size:12px;color:#4F6584">Evidence references: ${e.refs.join(", ")}</p>` : "")}`).join("")}</body></html>`;
}
