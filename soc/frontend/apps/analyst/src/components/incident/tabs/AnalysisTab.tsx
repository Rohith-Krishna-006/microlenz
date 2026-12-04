import { AnalystNotes, AskAiPanel } from "@/components/incident/AnalystTools";
import { DetailedInvestigation } from "@/components/incident/DetailedInvestigation";
import { ExplainableAnalysis } from "@/components/incident/ExplainableAnalysis";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { formatClock } from "@/lib/time";
export function AnalysisTab({ a: t, detail: A, unavailable }) {
  const r = [
    ["Why this is suspicious", A.as.susp],
    ["Alternative explanation", A.as.legit],
    ["Attack technique", A.as.tech],
    ["Account or asset compromise", A.as.comp],
    ["Lateral movement", A.as.lat],
    ["Privilege escalation", A.as.priv],
    ["Data exfiltration", A.as.exf],
    ["Control effectiveness", A.as.ctl],
  ];
  return (
    <div className={incidentStyles.sections + " mz-one"}>
      {unavailable ? (
        <div className="err">
          AI analysis is unavailable. Review the evidence manually.
        </div>
      ) : (
        <ExplainableAnalysis a={t} detail={A} />
      )}
      {!unavailable && (
        <details className={incidentStyles.extra}>
          <summary>Detailed investigation</summary>
          <DetailedInvestigation a={t} />
        </details>
      )}
      <details className={incidentStyles.extra}>
        <summary>Analyst tools</summary>
        <AskAiPanel a={t} />
        <AnalystNotes a={t} />
      </details>
      <details className={incidentStyles.extra}>
        <summary>Audit trail</summary>
        <ul className={incidentStyles.timeline}>
          {t.au.map((n, i) => (
            <li key={i}>
              <b>{n.text}</b>
              <small>
                {formatClock(n.t)} · {n.who}
              </small>
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}
