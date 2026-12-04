import { VerdictBadge } from "@/components/common/Badges";
import { Icon } from "@/components/common/Icon";
import { CURRENT_ANALYST, VERDICT_BADGE } from "@/domain/constants";
import { reviewerRole } from "@/domain/escalations";
import { isReportSent, reportIndexFor } from "@/domain/reports";
import { useWorkspace } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { formatRaised } from "@/lib/time";
import {
  closeEscalation,
  reviewSmeDecision,
} from "@/services/actions/escalations";
import { openReportDraft } from "@/services/actions/reports";
import { useAppStore } from "@/store/appStore";
export const EscalationStatusChip = ({ o }) => (
  <span className={"es " + o.ek}>{o.st}</span>
);
export function SmallButton({
  label,
  onClick: A,
  disabled: e,
  title: r,
}: {
  label: string;
  onClick: () => void;
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button
      className="btn g s"
      disabled={e}
      title={r}
      style={css("margin:6px 6px 0 0")}
      onClick={(n) => {
        n.stopPropagation();
        A();
      }}
    >
      {label}
    </button>
  );
}
export const CheckMark = ({ on }) =>
  on ? (
    <span
      style={css("color:var(--green);display:inline-flex;vertical-align:-3px")}
    >
      <Icon name="check" size={16} sw={2.4} />
    </span>
  ) : (
    <span className="cbx" />
  );
export function useEscalationActions(t, A) {
  const { reports } = useWorkspace();
  const r = useAppStore((E) => E.openModal);
  const n = useAppStore((E) => E.showToast);
  const i = A === "sme" ? t.sme : t.ex;
  const a = i.ek;
  const s = t.id;
  const o = reviewerRole(A, i);
  const g = i.lu;
  const l = A === "sme";
  const h = t.fin === "TP";
  const B = isReportSent(reports, s);
  const f = reportIndexFor(reports, s);
  const d = (
    <SmallButton
      label={"Record " + o + " update"}
      onClick={() =>
        r({
          kind: "escSim",
          id: s,
          esc: A,
        })
      }
    />
  );
  const I = () => n(closeEscalation(s, A).toast);
  if (a === "aw") {
    return {
      t: `Waiting for the ${o} to start the review. Nothing needed from you yet.`,
      b: d,
    };
  } else if (a === "ur") {
    return {
      t: `${o} review in progress. Stay available in case more information is requested.`,
      b: d,
    };
  } else if (a === "ai") {
    return {
      t: `Action required: ${g.act || g.cm}`,
      b: (
        <SmallButton
          label={"Respond to " + o}
          onClick={() =>
            r({
              kind: "escResp",
              id: s,
              esc: A,
            })
          }
        />
      ),
    };
  } else if (a === "dp") {
    return {
      t: `Review the SME decision (${t.fin ? VERDICT_BADGE[t.fin] : ""}). Waiting for the SME to return the ticket to you.`,
      b: (
        <>
          {i.rev ? null : (
            <SmallButton
              label="Mark decision reviewed"
              onClick={() => reviewSmeDecision(s)}
            />
          )}
          {d}
        </>
      ),
    };
  } else if (a === "rt") {
    if (l) {
      if (h) {
        return {
          t: B
            ? "SIR sent to the client. Close the escalation to finish."
            : "Action required: incorporate the SME decision, finish the investigation, then generate and finalise the SIR.",
          b: (
            <>
              <SmallButton
                label={f < 0 ? "Generate SIR" : "Open SIR draft"}
                disabled={B}
                onClick={() =>
                  r({
                    kind: "sirEmail",
                    index: openReportDraft(s),
                  })
                }
              />
              <SmallButton
                label="Close escalation"
                disabled={!B}
                title="Available once the SIR has been sent"
                onClick={I}
              />
            </>
          ),
        };
      } else {
        return {
          t: "None. The False Positive was closed automatically.",
          b: null,
        };
      }
    } else {
      return {
        t: "Action required: verify the work done, finish ticket follow-up, then close the escalation.",
        b: <SmallButton label="Close escalation" onClick={I} />,
      };
    }
  } else {
    return {
      t: "None. Escalation closed.",
      b: null,
    };
  }
}
export function EscalationPanel({ a: t, kind }) {
  const { reports } = useWorkspace();
  const r = kind === "sme" ? t.sme : t.ex;
  const n = r.ek;
  const i = kind === "sme";
  const a = t.fin === "TP";
  const s = useEscalationActions(t, kind);
  const o = isReportSent(reports, t.id);
  const g = reportIndexFor(reports, t.id);
  return (
    <div
      style={css(
        "margin-top:10px;border-top:1px solid var(--line);padding-top:8px",
      )}
    >
      <b>Pending action</b>
      <div style={css("font-size:12px;margin-top:2px")}>{s.t}</div>
      {i && a && ["dp", "rt", "rc"].includes(n) ? (
        <div className="xm" style={css("margin-top:6px")}>
          <b>Your follow-up (you remain responsible until this is closed)</b>
          <br />
          <CheckMark on={!!r.rev || n !== "dp"} /> Review the SME decision
          <br />
          <CheckMark on={g >= 0} /> SIR generated · <CheckMark on={o} /> SIR
          finalised and sent to the client
          <br />
          <CheckMark on={n === "rc"} /> Escalation closed
        </div>
      ) : null}
      <div>{s.b}</div>
    </div>
  );
}
export function SmeReviewSummary({ a: t }) {
  const A = t.sme;
  const e = A.lu;
  return (
    <div className="ok">
      <b>
        SME review · <EscalationStatusChip o={A} />
      </b>
      <br />
      Escalated by {A.by} · {formatRaised(A)} · Assigned to {A.who} · {A.pri}{" "}
      priority
      <br />
      Original AI verdict: <VerdictBadge v={t.v} /> {t.c.toFixed(2)}
      <br />
      Analyst notes: {A.notes}
      <br />
      Last update: {formatRaised(e)} · {e.by}
      {e.cm ? (
        <>
          <br />
          {e.by === CURRENT_ANALYST ? "Your note" : "SME comment"}: {e.cm}
        </>
      ) : null}
      {e.act ? (
        <>
          <br />
          <b>Action requested:</b> {e.act}
        </>
      ) : null}
      {A.dec ? (
        <>
          <br />
          Final classification: <VerdictBadge v={A.dec} /> ({A.out}) · {A.expl}
        </>
      ) : (
        <>
          <br />
          <span className="mu">
            Submitted for expert review. This is not ticket resolution.
          </span>
        </>
      )}
      <EscalationPanel a={t} kind="sme" />
    </div>
  );
}
export function EngineeringEscalationSummary({ a: t }) {
  const A = t.ex;
  const e = A.lu;
  return (
    <div className="ok">
      <b>
        Escalated to {t.esc} · <EscalationStatusChip o={A} />
      </b>
      <br />
      Escalated by {A.by} · {formatRaised(A)} · {A.urg} urgency
      <br />
      Last update: {formatRaised(e)} · {e.by}
      {e.cm ? (
        <>
          <br />
          {e.by === CURRENT_ANALYST ? "Your note" : "Comment"}: {e.cm}
        </>
      ) : null}
      {e.act ? (
        <>
          <br />
          <b>Action requested:</b> {e.act}
        </>
      ) : null}
      <br />
      <span className="mu">
        Ticket resolution is separate from technical containment, which the
        engineer performs.
      </span>
      <EscalationPanel a={t} kind="ex" />
    </div>
  );
}
