import { Icon } from "@/components/common/Icon";
import { incidentStyles } from "@/components/incident/incidentStyles";
export function Section({ title, children }) {
  return (
    <section className={incidentStyles.section}>
      <h4>{title}</h4>
      {children}
    </section>
  );
}
export function FindingsList({ items, kind = "info" }) {
  if (items.length) {
    return (
      <ul className={incidentStyles.findings} data-kind={kind}>
        {items.map((e, r) => (
          <li key={r}>
            <Icon
              name={
                kind === "good" ? "check" : kind === "warn" ? "incident" : "arrow"
              }
              size={16}
            />
            <span>{e}</span>
          </li>
        ))}
      </ul>
    );
  } else {
    return <p className="mu">None recorded.</p>;
  }
}
export function MetadataGrid({ items }) {
  return (
    <dl className={incidentStyles.metadata}>
      {items.map(([A, e]) => (
        <div key={A}>
          <dt>{A}</dt>
          <dd>{e || "Not recorded"}</dd>
        </div>
      ))}
    </dl>
  );
}
