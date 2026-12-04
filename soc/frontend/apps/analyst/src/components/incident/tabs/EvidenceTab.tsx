import { ProtectedFields } from "@/components/incident/AnalystTools";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { FindingsList, Section } from "@/components/incident/parts";
export function EvidenceTab({ a: t, detail }) {
  const e = [
    ...detail.ev.conf.map((n) => ({
      item: n,
      strength: "Confirmed",
    })),
    ...detail.ev.sus.map((n) => ({
      item: n,
      strength: "Suspicious",
    })),
    ...detail.ev.neg.map((n) => ({
      item: n,
      strength: "Negative finding",
    })),
    ...detail.ev.unv.map((n) => ({
      item: n,
      strength: "Unverified",
    })),
  ];
  const r = [
    ...new Set(
      detail.ev.conf.map((n) => n.ent).filter((n) => n && n !== "Not recorded"),
    ),
  ];
  return (
    <div className={incidentStyles.sections + " mz-one"}>
      <Section title="Key findings">
        <FindingsList items={detail.ev.conf.map((n) => n.obs)} kind="good" />
      </Section>
      <Section title="Evidence in detail">
        <div className={incidentStyles.evidenceRows}>
          {e.map(({ item, strength }) => (
            <article className={incidentStyles.evidenceRow} key={item.id}>
              <div>
                <small>{item.src}</small>
                <span className={incidentStyles.tag}>{strength}</span>
              </div>
              <b>{item.obs}</b>
              <p>{item.concl}</p>
            </article>
          ))}
          {!e.length && <p className="mu">No evidence recorded.</p>}
        </div>
      </Section>
      <div>
        <ProtectedFields a={t} buttonStyle="evidence" />
      </div>
    </div>
  );
}
