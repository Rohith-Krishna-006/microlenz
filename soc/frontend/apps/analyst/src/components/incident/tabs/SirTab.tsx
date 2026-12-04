import { getCurrentUser } from "@microlenz/auth";
import * as React from "react";
import { SiemSourceLink } from "@/components/incident/SiemSourceLink";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { downloadFile, printHtml } from "@/lib/download";
import { formatRaised } from "@/lib/time";
import { saveEmailDraft } from "@/services/actions/reports";
import { recordAudit } from "@/services/auditLog";
import { useAppStore } from "@/store/appStore";
export const EDITOR_COMMANDS = [
  ["undo", "Undo", "↶"],
  ["redo", "Redo", "↷"],
  ["bold", "Bold", "B"],
  ["italic", "Italic", "I"],
  ["underline", "Underline", "U"],
  ["insertUnorderedList", "Bulleted list", "•"],
  ["insertOrderedList", "Numbered list", "1."],
];
export const ALLOWED_EDITOR_TAGS = new Set([
  "A",
  "B",
  "BR",
  "DIV",
  "EM",
  "H4",
  "I",
  "LI",
  "OL",
  "P",
  "SPAN",
  "STRONG",
  "U",
  "UL",
]);
export function sanitizeEditorHtml(t) {
  const A = t.cloneNode(true) as HTMLElement;
  for (const e of A.querySelectorAll("*")) {
    if (!ALLOWED_EDITOR_TAGS.has(e.tagName)) {
      e.replaceWith(document.createTextNode(e.textContent ?? ""));
      continue;
    }
    for (const r of Array.from(e.attributes)) {
      e.removeAttribute(r.name);
    }
  }
  return (
    '<!doctype html><html><head><meta charset="utf-8"><title>Security incident report</title><style>body{font:14px/1.6 Arial,sans-serif;color:#202124;margin:24px} li{margin-bottom:4px}</style></head><body>' +
    A.innerHTML +
    "</body></html>"
  );
}
export function SirTab({ a: t, detail, report, reportIndex, hasStructured }) {
  const { openModal, showToast } = useAppStore();
  const s = React.useRef(null);
  const [o, g] = React.useState(0);
  const [l, h] = React.useState(false);
  const B = Object.fromEntries(detail.info);
  const f = !t.auto && !report?.sent;
  const d = !!report && (!!report.sent || t.st === "Resolved");
  const I = () => {
    if (!!report && !!d) {
      if (!report.sent && l && s.current) {
        saveEmailDraft(reportIndex, {
          to: report.to,
          subject: report.subject,
          body: s.current.innerText,
        });
      }
      openModal({
        kind: report.sent ? "sirSent" : "sirEmail",
        index: reportIndex,
      });
    }
  };
  return (
    <section className={incidentStyles.report}>
      <div className={incidentStyles.reportBar}>
        <div>
          <b>Security incident report</b>
          <div className="mu">
            {t.id}, {t.cl}
          </div>
        </div>
        <div className={incidentStyles.reportActions}>
          <button
            type="button"
            className="btn g s"
            onClick={async () => {
              if (s.current) {
                try {
                  await navigator.clipboard.writeText(s.current.innerText);
                  showToast("Report copied");
                } catch {
                  showToast("Clipboard unavailable");
                }
              }
            }}
          >
            Copy
          </button>
          <button
            type="button"
            className="btn g s"
            onClick={() => {
              if (s.current) {
                printHtml(sanitizeEditorHtml(s.current));
                recordAudit({
                  category: "Exports",
                  action: "Opened SIR print dialog",
                  target: t.id,
                });
              }
            }}
          >
            Download PDF
          </button>
          <button
            type="button"
            className="btn g s"
            onClick={() => {
              if (s.current) {
                downloadFile(
                  "SIR_" + t.id + ".doc",
                  sanitizeEditorHtml(s.current),
                  "application/msword",
                );
                recordAudit({
                  category: "Exports",
                  action: "Exported SIR Word document",
                  target: t.id,
                });
              }
            }}
          >
            Download Word
          </button>
          <button
            type="button"
            className="btn s"
            disabled={!d}
            title={
              d
                ? undefined
                : "Resolve the incident as True Positive to enable sharing."
            }
            onClick={I}
          >
            {report?.sent ? "Shared" : "Share with client"}
          </button>
        </div>
      </div>
      {report?.sent && (
        <p className={incidentStyles.decisionLine}>
          Report shared with {t.cl}
          {report.at
            ? " at " +
              formatRaised({
                t: report.at,
              })
            : ""}
          .
        </p>
      )}
      <div className={incidentStyles.reportSheet}>
        <div
          className={incidentStyles.format}
          role="group"
          aria-label="Formatting"
        >
          {EDITOR_COMMANDS.map(([E, w, v]) => (
            <button
              type="button"
              aria-label={w}
              title={w}
              disabled={!f}
              onMouseDown={(Q) => Q.preventDefault()}
              onClick={() => {
                s.current?.focus();
                document.execCommand(E);
                h(true);
              }}
              key={E}
            >
              {v}
            </button>
          ))}
          <button
            className={incidentStyles.resetReport}
            type="button"
            disabled={!f}
            onClick={() => {
              g(o + 1);
              h(false);
            }}
          >
            Restore from analysis
          </button>
        </div>
        <div
          className={incidentStyles.reportBody}
          ref={s}
          contentEditable={f}
          suppressContentEditableWarning={true}
          role="textbox"
          aria-multiline="true"
          aria-readonly={!f}
          aria-label="Incident report"
          onInput={() => h(true)}
          onPaste={(E) => {
            E.preventDefault();
            document.execCommand(
              "insertText",
              false,
              E.clipboardData.getData("text/plain"),
            );
            h(true);
          }}
          onDrop={(E) => E.preventDefault()}
          key={o}
        >
          <p>
            <strong>SOC INCIDENT : {t.d}</strong>
          </p>
          <p>
            <strong>Title of Incident:</strong> {t.d}
          </p>
          <h4>REFERENCE:</h4>
          <p>
            <strong>Client Name:</strong> {t.cl}
          </p>
          <p>
            <strong>Date and Time of Incident Received:</strong>{" "}
            {formatRaised({
              t: t.t,
            })}
          </p>
          <p>
            <strong>Severity:</strong> {t.sev}
          </p>
          <p>
            <strong>Case ID:</strong> {t.id}
          </p>
          <p>
            <strong>User:</strong>{" "}
            {B.User || B["User Account"] || "Not recorded"}
          </p>
          <p>
            <strong>IP Address:</strong>{" "}
            {B["IP Address"] || B["Source IP"] || "Not recorded"}
          </p>
          <p>
            <strong>SIEM source:</strong> <SiemSourceLink a={t} />
          </p>
          <h4>SYNOPSIS :</h4>
          <p>{t.why || t.d}</p>
          <h4>Incidents involved:</h4>
          <ul>
            <li>
              {t.id} · {t.d}
            </li>
          </ul>
          {detail.secs
            .filter((E) => E.k !== "J" && E.k !== "K")
            .map((E) => (
              <div key={E.k}>
                <h4>{E.t}:</h4>
                <p>{E.txt}</p>
              </div>
            ))}
          <h4>Screenshots:</h4>
          <p>See the attachments in the structured SIR.</p>
          <h4>RECOMMENDATIONS:</h4>
          <ul>
            {t.steps.map((E, w) => (
              <li key={w}>{E}</li>
            ))}
          </ul>
          <p>
            Regards,
            <br />
            {getCurrentUser().name}
            <br />
            SOC Analyst
          </p>
        </div>
      </div>
      {(hasStructured || report) && (
        <div className={incidentStyles.reportActions}>
          {hasStructured && (
            <button
              type="button"
              className="btn g s"
              onClick={() =>
                openModal({
                  kind: "sirReport",
                  id: t.id,
                })
              }
            >
              Open structured SIR
            </button>
          )}
          {report && !report.sent && (
            <button
              type="button"
              className="btn g s"
              onClick={() =>
                openModal({
                  kind: "sirShots",
                  id: t.id,
                })
              }
            >
              Screenshots
            </button>
          )}
        </div>
      )}
    </section>
  );
}
