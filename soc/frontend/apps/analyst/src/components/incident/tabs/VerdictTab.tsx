import { ConfidenceBar } from "@/components/common/Badges";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { FindingsList } from "@/components/incident/parts";
import { VERDICT_BADGE } from "@/domain/constants";
import { unmaskText } from "@/domain/investigation";
export function VerdictTab({ a, detail, unavailable }) {
  if (unavailable) {
    return (
      <div className="err">
        AI analysis is unavailable. Review the evidence manually.
      </div>
    );
  } else {
    return (
      <section className={incidentStyles.verdict}>
        <div className={incidentStyles.verdictTitle}>
          <b>AI verdict: {VERDICT_BADGE[a.v]}</b>
          <span>
            TP probability <ConfidenceBar c={a.c} />
          </span>
        </div>
        <p>{a.um ? unmaskText(a, a.why) : a.why}</p>
        <div className={incidentStyles.decisionLine}>{detail.as.verdict}</div>
        <h5>What supports this verdict</h5>
        <FindingsList items={detail.ev.conf.map((r) => r.obs)} kind="good" />
        <h5>What weakens it or is still open</h5>
        <FindingsList
          items={[...a.con, ...detail.ev.unv.map((r) => r.obs)]}
          kind="warn"
        />
        <h5>Next most likely explanation</h5>
        <p>{detail.as.legit}</p>
        <h5>What would change this verdict</h5>
        <p>{detail.as.next[0] || "Additional corroborating evidence."}</p>
      </section>
    );
  }
}
