import * as React from "react";
import { VerdictBadge } from "@/components/common/Badges";
import { ErrorMessage } from "@/components/common/Modal";
import { VERDICT_BADGE } from "@/domain/constants";
import { reviewerRole } from "@/domain/escalations";
import { useIncidents } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { formatClock, formatRaised } from "@/lib/time";
import {
  escalationAction,
  recordSmeDecision,
  respondToReviewer,
} from "@/services/actions/escalations";
import { useAppStore } from "@/store/appStore";
export const escalationHeadingStyle = css("margin-top:0");
export function findIncidentForEscalation(t) {
  const A = useIncidents().find((e) => e.id === t);
  if (!A) {
    throw new Error("Unknown incident " + t);
  }
  return A;
}
export const escalationFor = (t, A) => (A === "sme" ? t.sme : t.ex);
export function SmeDecisionModal({ id: t, decide }) {
  const e = findIncidentForEscalation(t);
  const r = e.sme;
  const { closeModal, showToast } = useAppStore();
  const [a, s] = React.useState(e.v === "NR" ? "O" : "A");
  const [o, g] = React.useState("TP");
  const [l, h] = React.useState("");
  const [B, f] = React.useState("");
  const d = () => {
    const E = recordSmeDecision(t, {
      approve: a === "A",
      override: o,
      expl: l,
    });
    if (!E.ok) {
      return f(E.error);
    }
    closeModal();
    showToast(E.toast);
  };
  const I = (
    <div className="row" style={css("margin-top:12px")}>
      <button className="btn g" onClick={closeModal}>
        Close
      </button>
    </div>
  );
  return (
    <>
      <h3 style={escalationHeadingStyle}>SME review · {t}</h3>
      <div className="g2">
        <div className="card">
          Original AI verdict
          <br />
          <VerdictBadge v={e.v} /> {e.c.toFixed(2)}
        </div>
        <div className="card">
          Submitted by
          <br />
          <b>{r.by}</b>
          <div className="mu" style={css("font-size:12px")}>
            {formatRaised(r)} · {r.pri} priority
          </div>
        </div>
      </div>
      <p>
        <b>{e.d}</b>
      </p>
      <h4 style={css("color:var(--dark2);margin:8px 0")}>Analyst notes</h4>
      <div className="ev u">{r.notes}</div>
      {e.notes.map((E, w) => (
        <div className="ev u" key={w}>
          <span className="mu">
            {formatClock(E.t)} · {E.by}
          </span>
          <br />
          <span style={css("white-space:pre-wrap")}>{E.text}</span>
        </div>
      ))}
      <h4 style={css("color:var(--dark2);margin:12px 0 6px")}>Evidence</h4>
      {e.ev.map((E, w) =>
        E[0] === "?" ? (
          <div className="ev u" key={w}>
            Unverified: {E.slice(1)}
          </div>
        ) : (
          <div className="ev" key={w}>
            Confirmed: {E}
          </div>
        ),
      )}
      {e.con.map((E, w) => (
        <div className="ev c" key={"c" + w}>
          Contradicting: {E}
        </div>
      ))}
      {r.dec ? (
        <>
          <div className="ok">
            <b>{r.out}</b> by {r.who}: final verdict <VerdictBadge v={r.dec} />
            <br />
            {r.expl}
            <br />
            <span className="mu">
              Original AI verdict kept: {VERDICT_BADGE[e.v]} {e.c.toFixed(2)}
            </span>
          </div>
          {I}
        </>
      ) : decide ? (
        <>
          <p className="mu" style={css("font-size:12px;margin:0 0 4px")}>
            A False Positive decision closes the incident automatically. A True
            Positive decision updates the incident and returns it to the
            analyst.
          </p>
          <label>Decision</label>
          <select value={a} onChange={(E) => s(E.target.value)}>
            <option value="A" disabled={e.v === "NR"}>
              Approve AI verdict
              {e.v === "NR" ? " (unavailable: AI verdict is Needs Review)" : ""}
            </option>
            <option value="O">Override with a different verdict</option>
          </select>
          <label>Final verdict (used when overriding)</label>
          <select value={o} onChange={(E) => g(E.target.value)}>
            <option value="TP">True Positive</option>
            <option value="FP">False Positive</option>
          </select>
          <label>Explanation (required)</label>
          <textarea
            value={l}
            onChange={(E) => h(E.target.value)}
            placeholder="Say which evidence decided it"
          />
          <div id="er">{B ? <ErrorMessage msg={B} /> : null}</div>
          <div className="row" style={css("margin-top:12px")}>
            <button className="btn" onClick={d}>
              Submit decision
            </button>
            <button className="btn g" onClick={closeModal}>
              Cancel
            </button>
          </div>
        </>
      ) : (
        <>
          <div className="err">
            AUTH-403 · Approving or overriding is limited to SMEs. You can read
            this case but not decide it.
          </div>
          {I}
        </>
      )}
    </>
  );
}
export function EscalationUpdateModal({ id: t, esc }) {
  const e = findIncidentForEscalation(t);
  const r = escalationFor(e, esc);
  const n = r.ek;
  const i = reviewerRole(esc, r);
  const a = esc === "sme" ? r.who : r.to;
  const { closeModal, openModal, showToast } = useAppStore();
  const [l, h] = React.useState("");
  const [B, f] = React.useState("");
  const d = (w) => {
    const v = escalationAction(t, esc, w, l);
    if (!v.ok) {
      return f(v.error);
    }
    closeModal();
    showToast(v.toast);
  };
  const I = (
    <button className="btn g" onClick={closeModal}>
      Cancel
    </button>
  );
  let E;
  if (n === "aw") {
    E = (
      <>
        <p>{a} picks up the ticket and begins the review.</p>
        <div className="row">
          <button className="btn" onClick={() => d("start")}>
            Start review
          </button>
          {I}
        </div>
      </>
    );
  } else if (n === "ur") {
    E = (
      <>
        <label>
          Additional information required (needed only to request more
          information)
        </label>
        <textarea
          value={l}
          onChange={(w) => h(w.target.value)}
          placeholder="e.g. Provide proxy logs for the destination IP and confirm the data owner"
        />
        <div id="er">{B ? <ErrorMessage msg={B} /> : null}</div>
        <div className="row" style={css("margin-top:12px")}>
          <button className="btn" onClick={() => d("info")}>
            Request additional information
          </button>
          {esc === "sme" ? (
            <button
              className="btn g"
              onClick={() =>
                openModal({
                  kind: "smeReview",
                  id: t,
                  decide: true,
                })
              }
            >
              Provide decision…
            </button>
          ) : (
            <button className="btn g" onClick={() => d("done")}>
              {i === "SME"
                ? "Complete review and return to analyst"
                : "Complete work and return to analyst"}
            </button>
          )}
          {I}
        </div>
      </>
    );
  } else if (n === "dp") {
    E = (
      <>
        <p>
          The SME has recorded a decision (
          {e.fin ? <VerdictBadge v={e.fin} /> : null}). Next, the SME returns
          the ticket to the analyst for follow-up.
        </p>
        <label>Note to the analyst (optional)</label>
        <textarea value={l} onChange={(w) => h(w.target.value)} />
        <div className="row" style={css("margin-top:12px")}>
          <button className="btn" onClick={() => d("ret")}>
            Return ticket to analyst
          </button>
          {I}
        </div>
      </>
    );
  } else {
    E = (
      <>
        <p className="mu">
          The next step on this ticket belongs to you, not to the {i}.
        </p>
        <div className="row">
          <button className="btn g" onClick={closeModal}>
            Close
          </button>
        </div>
      </>
    );
  }
  return (
    <>
      <h3 style={escalationHeadingStyle}>
        Record {i} update · {t}
      </h3>
      <div className="err" style={css("margin:0 0 10px")}>
        <b>Workflow update.</b> Record the latest update received from {a}. The
        ticket status and audit trail are updated when you continue.
      </div>
      <p className="mu" style={css("font-size:12px")}>
        Current status: <span className={"es " + r.ek}>{r.st}</span>
      </p>
      {E}
    </>
  );
}
export function EscalationRespondModal({ id: t, esc }) {
  const e = findIncidentForEscalation(t);
  const r = escalationFor(e, esc);
  const n = reviewerRole(esc, r);
  const { closeModal, showToast } = useAppStore();
  const [s, o] = React.useState("");
  const [g, l] = React.useState("");
  const h = () => {
    const B = respondToReviewer(t, esc, s);
    if (!B.ok) {
      return l(B.error);
    }
    closeModal();
    showToast(B.toast);
  };
  return (
    <>
      <h3 style={escalationHeadingStyle}>
        Respond to {n} · {t}
      </h3>
      <div className="ev u">
        <b>Information requested</b>
        <div className="xm">{r.lu.act}</div>
      </div>
      <label>Your response and findings (required)</label>
      <textarea value={s} onChange={(B) => o(B.target.value)} />
      <div id="er">{g ? <ErrorMessage msg={g} /> : null}</div>
      <div className="row" style={css("margin-top:12px")}>
        <button className="btn" onClick={h}>
          Send response
        </button>
        <button className="btn g" onClick={closeModal}>
          Cancel
        </button>
      </div>
    </>
  );
}
