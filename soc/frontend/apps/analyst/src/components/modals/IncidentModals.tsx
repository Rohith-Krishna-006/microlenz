import * as React from "react";
import { ErrorMessage } from "@/components/common/Modal";
import { VERDICT_LABEL } from "@/domain/constants";
import { useIncidents } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import {
  escalateIncident,
  resolveIncident,
  submitForSmeReview,
  transferIncident,
} from "@/services/actions/incidents";
import { useAppStore } from "@/store/appStore";
import {
  ESCALATION_ROLES,
  peopleFor,
  personLabel,
  useDirectory,
  type EscalationRole,
  type Person,
} from "@/services/directory";

/** Escalation target: role (SME or Lead), then the named person (routed by e-mail to their SME/Lead page). */
function useEscalationTarget() {
  const dir = useDirectory();
  const [role, setRole] = React.useState<EscalationRole>("SME");
  const [email, setEmail] = React.useState("");
  const people = peopleFor(dir, role);
  const person: Person | undefined = people.find((p) => p.email === email) ?? people[0];
  const picker = (
    <>
      <label>Escalate to</label>
      <select
        value={role}
        onChange={(l) => {
          setRole(l.target.value as EscalationRole);
          setEmail("");
        }}
      >
        {ESCALATION_ROLES.map((l) => (
          <option key={l} value={l}>
            {l === "SME" ? "SME / Senior Analyst" : "SOC Lead"}
          </option>
        ))}
      </select>
      <label>Person</label>
      <select value={person?.email ?? ""} onChange={(l) => setEmail(l.target.value)} disabled={!people.length}>
        {people.length ? (
          people.map((p) => (
            <option key={p.email} value={p.email}>
              {personLabel(p)}
            </option>
          ))
        ) : (
          <option value="">No {role === "SME" ? "SME" : "lead"} available</option>
        )}
      </select>
    </>
  );
  return { role, person, picker };
}
export const TRANSFER_ANALYSTS = ["Priya N.", "Arjun K."];
export const ESCALATION_TARGETS = ["SME / Senior Analyst"];
export const ESCALATION_URGENCIES = ["Critical", "High", "Normal"];
export const SME_REVIEWERS = ["Dr. R. Iyer (SME)", "Tier 3 review team"];
export const SME_PRIORITIES = ["High", "Medium", "Low"];
export const modalHeadingStyle = css("margin-top:0");
export function findIncidentForModal(t) {
  const A = useIncidents().find((e) => e.id === t);
  if (!A) {
    throw new Error("Unknown incident " + t);
  }
  return A;
}
export function TransferModal({ id }) {
  const analysts = useDirectory().analysts.map((p) => p.name);
  const options = analysts.length ? analysts : TRANSFER_ANALYSTS;
  const [A, e] = React.useState(options[0]);
  const [r, n] = React.useState("");
  const { closeModal, closeIncident, showToast } = useAppStore();
  const o = () => {
    const g = transferIncident(id, A, r);
    if (!g.ok) {
      return showToast(g.toast ?? "");
    }
    closeModal();
    closeIncident(id);
  };
  return (
    <>
      <h3 style={modalHeadingStyle}>Transfer {id}</h3>
      <label>New owner</label>
      <select value={A} onChange={(g) => e(g.target.value)}>
        {options.map((g) => (
          <option key={g}>{g}</option>
        ))}
      </select>
      <label>Work done so far (required)</label>
      <textarea value={r} onChange={(g) => n(g.target.value)} />
      <div className="row" style={css("margin-top:12px")}>
        <button className="btn" onClick={o}>
          Transfer
        </button>
        <button className="btn g" onClick={closeModal}>
          Cancel
        </button>
      </div>
    </>
  );
}
export function EscalateModal({ id }) {
  const { role, person, picker } = useEscalationTarget();
  const [r, n] = React.useState(ESCALATION_URGENCIES[0]);
  const [i, a] = React.useState("");
  const { closeModal, showToast } = useAppStore();
  const g = () => {
    if (!person) {
      return showToast("Choose a person to escalate to");
    }
    const l = escalateIncident(id, {
      to: `${person.name} (${role})`,
      role,
      email: person.email,
      name: person.name,
      urg: r,
      reason: i,
    });
    if (!l.ok) {
      return showToast(l.toast ?? "");
    }
    closeModal();
  };
  return (
    <>
      <h3 style={modalHeadingStyle}>Escalate {id}</h3>
      {picker}
      <label>Urgency</label>
      <select value={r} onChange={(l) => n(l.target.value)}>
        {ESCALATION_URGENCIES.map((l) => (
          <option key={l}>{l}</option>
        ))}
      </select>
      <label>Reason (required)</label>
      <textarea value={i} onChange={(l) => a(l.target.value)} />
      <p className="mu">
        Escalation hands containment to the engineer. It does not resolve the
        ticket.
      </p>
      <div className="row">
        <button className="btn" onClick={g}>
          Escalate
        </button>
        <button className="btn g" onClick={closeModal}>
          Cancel
        </button>
      </div>
    </>
  );
}
export function ResolveModal({ id: t }) {
  const A = findIncidentForModal(t);
  const [e, r] = React.useState(A.fin ? A.fin : A.v === "NR" ? "" : A.v);
  const [n, i] = React.useState("");
  const [a, s] = React.useState("");
  const { closeModal, showToast } = useAppStore();
  const l = A.v === "NR" && !A.fin;
  const h = l
    ? "Decision rationale (required)"
    : "Investigation notes (required)";
  const B = () => {
    const f = resolveIncident(t, e, n);
    if (!f.ok) {
      return s(f.error);
    }
    closeModal();
    showToast(f.toast);
  };
  return (
    <>
      <h3 style={modalHeadingStyle}>Resolve {t}</h3>
      <label>Final verdict</label>
      <select value={e} onChange={(f) => r(f.target.value)}>
        {A.fin ? (
          <option value={A.fin}>
            {VERDICT_LABEL[A.fin]}: final classification recorded by the SME
          </option>
        ) : (
          <>
            {A.v === "NR" ? (
              <option value="" disabled={true}>
                Select final classification…
              </option>
            ) : null}
            <option value="TP">True Positive: genuine threat</option>
            <option value="FP">False Positive: harmless</option>
          </>
        )}
      </select>
      <div id="vx">
        {e ? (
          <>
            <label>{h}</label>
            <textarea
              id="f2"
              value={n}
              onChange={(f) => i(f.target.value)}
              placeholder={
                e === "FP"
                  ? "Which evidence supports False Positive?"
                  : undefined
              }
            />
            <p className="mu" style={css("font-size:12px")}>
              {e === "FP"
                ? "Closing as False Positive resolves the incident immediately. The decision, final classification, closure and timestamp are written to the ticket history and audit trail."
                : "Resolving as True Positive closes the ticket and enables sharing from the SIR tab. Technical containment stays with the engineer."}
            </p>
          </>
        ) : (
          <p className="mu" style={css("font-size:12px")}>
            Choose the final classification to continue. You can close this
            incident yourself; SME involvement is optional (use Escalate to SME
            if you are still uncertain).
          </p>
        )}
      </div>
      <div id="er">{a ? <ErrorMessage msg={a} /> : null}</div>
      <div className="row" style={css("margin-top:12px")}>
        <button className="btn" id="cb" disabled={!e} onClick={B}>
          {l ? "Close incident" : "Confirm"}
        </button>
        <button className="btn g" onClick={closeModal}>
          Cancel
        </button>
      </div>
    </>
  );
}
export function SmeReviewModal({ id: t }) {
  const [A, e] = React.useState("");
  const { role, person, picker } = useEscalationTarget();
  const [i, a] = React.useState(SME_PRIORITIES[0]);
  const [s, o] = React.useState("");
  const { closeModal, showToast } = useAppStore();
  const h = () => {
    if (!person) {
      return o("Choose a person to escalate to");
    }
    const B = submitForSmeReview(t, {
      notes: A,
      who: `${person.name} (${role})`,
      role,
      email: person.email,
      name: person.name,
      pri: i,
    });
    if (!B.ok) {
      return o(B.error);
    }
    closeModal();
    if (B.toast) {
      showToast(B.toast);
    }
  };
  return (
    <>
      <h3 style={modalHeadingStyle}>Escalate to SME / Lead · {t}</h3>
      <p className="mu" style={css("font-size:12px;margin:0")}>
        Optional. Use this only if you are still uncertain after reviewing the
        evidence; otherwise close the incident yourself with Resolve. The SME or lead
        sees the incident, its evidence and your notes, and records the final
        decision.
      </p>
      <label>Notes for the reviewer: why expert review is required (required)</label>
      <textarea value={A} onChange={(B) => e(B.target.value)} />
      {picker}
      <label>Priority</label>
      <select value={i} onChange={(B) => a(B.target.value)}>
        {SME_PRIORITIES.map((B) => (
          <option key={B}>{B}</option>
        ))}
      </select>
      <div id="er">{s ? <ErrorMessage msg={s} /> : null}</div>
      <div className="row" style={css("margin-top:12px")}>
        <button className="btn" onClick={h}>
          Submit for review
        </button>
        <button className="btn g" onClick={closeModal}>
          Cancel
        </button>
      </div>
    </>
  );
}
