import * as React from "react";
import { ErrorMessage } from "@/components/common/Modal";
import { buildSirHtml } from "@/domain/reports";
import { useWorkspace } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { downloadFile, printHtml } from "@/lib/download";
import { formatRaised } from "@/lib/time";
import {
  addSirAttachments,
  finaliseSir,
  generateSir,
  removeSirAttachment,
  reopenSir,
  saveEmailDraft,
  saveSir,
  sendReport,
  updateAttachmentCaption,
} from "@/services/actions/reports";
import { recordAudit } from "@/services/auditLog";
import { useAppStore } from "@/store/appStore";
export const reportHeadingStyle = css("margin-top:0");
export const TelemetryChip = ({ s }) => (
  <span
    className={
      "chip " + (s === "Recorded" ? "g" : s === "No telemetry" ? "w" : "")
    }
  >
    {s}
  </span>
);
export function SirEmailModal({ index }) {
  const { reports } = useWorkspace();
  const e = reports[index];
  const { closeModal, openModal, showToast } = useAppStore();
  const [a, s] = React.useState(e.to);
  const [o, g] = React.useState(e.subject);
  const [l, h] = React.useState(e.body);
  const [B, f] = React.useState(false);
  const [d, I] = React.useState(null);
  const E = {
    to: a,
    subject: o,
    body: l,
  };
  const w = () => {
    const v = sendReport(index, E, B);
    if (!v.ok) {
      return I(v.error);
    }
    openModal({
      kind: "delivered",
      index: index,
    });
  };
  return (
    <>
      <h3 style={reportHeadingStyle}>
        Security Incident Report email · {e.aid}{" "}
        <span className="demo">Draft</span>
      </h3>
      <p className="mu" style={css("font-size:12px;margin:0")}>
        Review and edit before sending. Nothing is sent until you press Send.
        Internal AI analysis, confidence scores and analyst notes are not
        included.
      </p>
      <label>To (client recipient)</label>
      <input id="m1" value={a} onChange={(v) => s(v.target.value)} />
      <label>Subject</label>
      <input id="m3" value={o} onChange={(v) => g(v.target.value)} />
      <label>Message</label>
      <textarea
        id="rt"
        style={css("min-height:300px;font-size:12px")}
        value={l}
        onChange={(v) => h(v.target.value)}
      />
      <label className="row">
        <input
          type="checkbox"
          id="m2"
          checked={B}
          onChange={(v) => f(v.target.checked)}
        />{" "}
        Test delivery failure (MAIL-550)
      </label>
      <div id="er">
        {d ? <ErrorMessage title={d.title} msg={d.msg} /> : null}
      </div>
      <div className="row" style={css("margin-top:12px")}>
        <button className="btn" onClick={w}>
          Send
        </button>
        <button
          className="btn g"
          onClick={() => {
            saveEmailDraft(index, E);
            closeModal();
            showToast("Draft saved. It has not been sent");
          }}
        >
          Save without sending
        </button>
        <button className="btn g" onClick={closeModal}>
          Close
        </button>
        <button
          className="btn g"
          onClick={() => {
            saveEmailDraft(index, E);
            openModal({
              kind: "sirShots",
              id: e.aid,
            });
          }}
        >
          Structured SIR report…
        </button>
      </div>
    </>
  );
}
export function SirDeliveredModal({ index }) {
  const { reports, incidents } = useWorkspace();
  const r = useAppStore((a) => a.closeModal);
  const n = reports[index];
  const i = incidents.find((a) => a.id === n.aid);
  return (
    <>
      <h3 style={reportHeadingStyle}>Delivered</h3>
      <div className="ok">
        The SIR was delivered to {n.to}. It now appears in Incident Reports.
        Ticket history updated and audit event recorded.
      </div>
      <p>
        {i && i.esc
          ? "Containment has been escalated to " + i.esc + "."
          : "If containment is needed, escalate this incident to the Security/Network Engineer."}
      </p>
      <button className="btn" onClick={r}>
        Done
      </button>
    </>
  );
}
export function SirSentModal({ index }) {
  const { reports } = useWorkspace();
  const e = useAppStore((n) => n.closeModal);
  const r = reports[index];
  return (
    <>
      <h3 style={reportHeadingStyle}>{r.aid} · Sent SIR</h3>
      <div className="g2">
        <div className="card">
          Delivery status
          <br />
          <span className="bd FP">{r.st}</span>
        </div>
        <div className="card">
          Sent
          <br />
          <b>
            {formatRaised({
              t: r.at ?? 0,
            })}
          </b>
        </div>
      </div>
      <label>To</label>
      <div>{r.to}</div>
      <label>Subject</label>
      <div>{r.subject}</div>
      <label>Message</label>
      <div className="card" style={css("white-space:pre-wrap;font-size:12px")}>
        {r.body}
      </div>
      <div className="row" style={css("margin-top:12px")}>
        <button className="btn g" onClick={e}>
          Close
        </button>
      </div>
    </>
  );
}
export function SirGenerateModal({ id: t }) {
  const { shots, incidents } = useWorkspace();
  const { closeModal, openModal, showToast } = useAppStore();
  const a = incidents.find((o) => o.id === t);
  const s = shots[t] || [];
  return (
    <>
      <h3 style={reportHeadingStyle}>
        Generate Security Incident Report · {a ? a.id : t}
      </h3>
      <p className="mu" style={css("font-size:12px;margin:0")}>
        Screenshots are optional. The SIR is generated whether or not any are
        attached, and nothing is created for you.
      </p>
      <label>Attach screenshots (optional, multiple allowed)</label>
      <input
        type="file"
        id="shf"
        accept="image/*"
        multiple={true}
        onChange={(o) => {
          const g = o.currentTarget;
          const l = Array.from(g.files ?? []);
          g.value = "";
          addSirAttachments(t, l).then((h) => {
            if (h) {
              showToast("Only image files up to 8 MB are accepted");
            }
          });
        }}
      />
      <div className="shg">
        {s.map((o, g) => (
          <div className="sh" key={g}>
            <img alt={o.name} src={o.data} />
            <div className="xm">{o.name}</div>
            <input
              placeholder="Short caption (optional)"
              value={o.cap}
              onChange={(l) => updateAttachmentCaption(t, g, l.target.value)}
              style={css("margin-top:4px")}
            />
            <button
              className="btn g s"
              style={css("margin-top:6px")}
              onClick={() => removeSirAttachment(t, g)}
            >
              Remove
            </button>
          </div>
        ))}
      </div>
      {s.length ? null : (
        <div className="mu" style={css("font-size:12px;margin-top:6px")}>
          No screenshots attached.
        </div>
      )}
      <div className="row" style={css("margin-top:14px")}>
        <button
          className="btn"
          onClick={() => {
            generateSir(t);
            openModal({
              kind: "sirReport",
              id: t,
            });
          }}
        >
          Generate SIR
        </button>
        <button className="btn g" onClick={closeModal}>
          Cancel
        </button>
      </div>
    </>
  );
}
export function SirEditorModal({ id: t }) {
  const { sirs } = useWorkspace();
  const { closeModal, openModal, showToast } = useAppStore();
  const i = sirs[t];
  const [a, s] = React.useState(i.info.map((w) => w[1]));
  const [o, g] = React.useState(() =>
    Object.fromEntries(i.secs.map((w, v) => [v, w.txt])),
  );
  const [l, h] = React.useState(false);
  const [B, f] = React.useState(null);
  const d = i.final;
  const I = {
    info: a,
    secs: o,
  };
  const E = () => ({
    ...i,
    info: i.info.map((w, v) => [w[0], a[v]]),
    secs: i.secs.map((w, v) => ({
      ...w,
      txt: o[v] ?? w.txt,
    })),
  });
  return (
    <>
      <h3 style={reportHeadingStyle}>
        SOC INCIDENT: {a[0]}{" "}
        <TelemetryChip s={i.final ? "Recorded" : "Draft"} />
      </h3>
      <p className="mu" style={css("font-size:12px;margin:0")}>
        Generated from this ticket's analysis. Items marked with EV-IDs trace to
        the evidence tiers. Review and edit before finalising.
      </p>
      <div className="sirs">
        <h4>A. Incident Information</h4>
        <div className="g2">
          {i.info.map((w, v) => (
            <div key={w[0]}>
              <label>{w[0]}</label>
              <input
                disabled={d}
                value={a[v]}
                onChange={(Q) =>
                  s((m) => m.map((p, G) => (G === v ? Q.target.value : p)))
                }
              />
            </div>
          ))}
        </div>
      </div>
      {i.secs.map((w, v) =>
        w.k === "J" ? (
          <div className="sirs" key={w.k}>
            <h4>J. Screenshots</h4>
            {i.shots.length ? (
              <div className="shg">
                {i.shots.map((Q, m) => (
                  <div className="sh" key={m}>
                    <img alt={Q.name} src={Q.data} />
                    <div className="xm">{Q.cap || Q.name}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="mu" style={css("font-size:12px")}>
                No screenshots were attached.
              </div>
            )}
          </div>
        ) : (
          <div className="sirs" key={w.k}>
            <h4>
              {w.k}. {w.t} <TelemetryChip s={w.st} />
            </h4>
            <textarea
              disabled={d}
              value={o[v] ?? ""}
              onChange={(Q) =>
                g((m) => ({
                  ...m,
                  [v]: Q.target.value,
                }))
              }
            />
            {w.refs.length ? (
              <div className="xm">
                <b>Evidence references:</b> {w.refs.join(", ")}
              </div>
            ) : null}
          </div>
        ),
      )}
      <label className="row">
        <input
          type="checkbox"
          id="rv"
          checked={i.final || l}
          disabled={i.final}
          onChange={(w) => h(w.target.checked)}
        />{" "}
        I have reviewed this SIR against the evidence and it is ready to
        finalise
      </label>
      <div id="er">
        {B ? <ErrorMessage title={B.title} msg={B.msg} /> : null}
      </div>
      <div className="row" style={css("margin-top:12px")}>
        <button
          className="btn"
          disabled={d}
          onClick={() => {
            const w = finaliseSir(t, I, l);
            if (!w.ok) {
              return f(w.error);
            }
            f(null);
            showToast("SIR finalised");
          }}
        >
          Finalise SIR
        </button>
        <button
          className="btn g"
          disabled={d}
          onClick={() => {
            saveSir(t, I);
            showToast("Draft saved");
          }}
        >
          Save draft
        </button>
        <button
          className="btn g"
          onClick={() => {
            saveSir(t, I);
            downloadFile(
              "SIR_" + t + ".html",
              buildSirHtml(E(), t),
              "text/html",
            );
            recordAudit({
              category: "Exports",
              action: "Exported SIR HTML",
              target: t,
            });
          }}
        >
          Download (.html)
        </button>
        <button
          className="btn g"
          onClick={() => {
            saveSir(t, I);
            printHtml(buildSirHtml(E(), t));
            recordAudit({
              category: "Exports",
              action: "Opened SIR print dialog",
              target: t,
            });
          }}
        >
          Print / Save as PDF
        </button>
        {i.final ? (
          <button
            className="btn g"
            onClick={() => {
              reopenSir(t);
              h(false);
            }}
          >
            Reopen for edit
          </button>
        ) : (
          <button
            className="btn g"
            onClick={() => {
              saveSir(t, I);
              openModal({
                kind: "sirShots",
                id: t,
              });
            }}
          >
            Screenshots…
          </button>
        )}
        <button className="btn g" onClick={closeModal}>
          Close
        </button>
      </div>
    </>
  );
}
