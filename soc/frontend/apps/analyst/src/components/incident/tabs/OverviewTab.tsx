import * as React from "react";
import { CURRENT_ANALYST } from "@/domain/constants";
import { reopenIncident } from "@/services/actions/incidents";
import { useAppStore } from "@/store/appStore";
import { SeverityBadge, VerdictBadge } from "@/components/common/Badges";
import { AffectedEntities } from "@/components/incident/AffectedEntities";
import {
  EngineeringEscalationSummary,
  SmeReviewSummary,
} from "@/components/incident/EscalationPanel";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { MetadataGrid, Section } from "@/components/incident/parts";
import { AFFECTED_SUMMARY } from "@/data/mock/incidents";
import { unmaskText } from "@/domain/investigation";
import { css } from "@/lib/css";
import { formatRaised } from "@/lib/time";
export function OverviewTab({ a: t, detail }) {
  const e = (AFFECTED_SUMMARY[t.id] ?? []).map((i) =>
    t.um ? unmaskText(t, i) : i,
  );
  const r = Math.max(0, Math.floor((Date.now() - t.receivedAt) / 60000));
  const n =
    r < 60 ? r + " min since intake" : Math.floor(r / 60) + " h since intake";
  return (
    <>
      <MetadataGrid
        items={[
          ["Client", t.cl],
          [
            "Type",
            t.sme ? "SME review" : t.ex ? (t.ex.to_role === "Lead" || /\(Lead\)/.test(t.esc ?? "") ? "SOC Lead escalation" : /\(SME\)|SME/.test(t.esc ?? "") ? "SME escalation" : "Engineering escalation") : "Incident",
          ],
          ["Analyst", t.o || "Unassigned"],
          [
            "Raised",
            formatRaised(t),
          ],
          ["Clock", n],
          ["Attack technique", detail.as.tech],
        ]}
      />
      <div className={incidentStyles.sections + " mz-ov"}>
        <Section title="Summary">
          <p>{t.um ? unmaskText(t, t.why || t.d) : t.why || t.d}</p>
        </Section>
        <Section title="Severity assessment">
          <SeverityBadge s={t.sev} />
          <p>{detail.as.verdict}</p>
        </Section>
        {(t.ex?.reason || t.sme?.notes) && (
          <section className={incidentStyles.section + " mz-full"}>
            <h4>Reason for escalation</h4>
            <p className={incidentStyles.quote}>
              {t.ex?.reason || t.sme?.notes}
            </p>
            <small>Analyst note at escalation</small>
          </section>
        )}
        <section className={incidentStyles.section + " mz-full"}>
          <h4>Affected</h4>
          <AffectedEntities a={t} tags={e} />
        </section>
        <section className={incidentStyles.section + " mz-full"}>
          <h4>Business impact</h4>
          <p>{detail.as.comp}</p>
        </section>
        {(t.esc || t.sme) && (
          <details className={incidentStyles.extra}>
            <summary>Escalation history</summary>
            {t.esc && t.ex && <EngineeringEscalationSummary a={t} />}
            {t.sme && <SmeReviewSummary a={t} />}
          </details>
        )}
      </div>
    </>
  );
}
export function AutoClosureNote({ a }) {
  const A = a.closure;
  const [why, setWhy] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const showToast = useAppStore((s) => s.showToast);
  const mine = a.o === CURRENT_ANALYST;
  const reopen = () => {
    const r = reopenIncident(a.id, why);
    showToast(r.toast);
    if (r.ok) setOpen(false);
  };
  if (A) {
    return (
      <div className="ok" style={css("margin-top:10px")}>
        <b>Auto-closed as False Positive</b> · {formatRaised(A)}
        <br />
        {A.reason}
        <br />
        Final classification <VerdictBadge v="FP" /> · Status <b>Resolved</b> ·
        Closed by <b>{A.by}</b>
        <br />
        <span className="mu" style={css("font-size:12px")}>
          Kept as a record. It stays in the ticket history, Client Statistics
          and reports. If the evidence says this is a real attack, reopen it.
        </span>
        {mine && !open && (
          <div style={css("margin-top:8px")}>
            <button className="btn g s" onClick={() => setOpen(true)}>
              Not a False Positive? Reopen
            </button>
          </div>
        )}
        {mine && open && (
          <div style={css("margin-top:8px")}>
            <label>Why the auto-close looks wrong (required)</label>
            <textarea value={why} onChange={(e) => setWhy(e.target.value)} />
            <div className="row" style={css("margin-top:8px")}>
              <button className="btn s" onClick={reopen}>
                Reopen for investigation
              </button>
              <button className="btn g s" onClick={() => setOpen(false)}>
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>
    );
  } else {
    return null;
  }
}
