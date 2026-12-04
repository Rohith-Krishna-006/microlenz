import { VERDICT_BADGE } from "@/domain/constants";
export function VerdictBadge({ v }) {
  return <span className={"bd " + v}>{VERDICT_BADGE[v]}</span>;
}
export function SeverityBadge({ s }) {
  return <span className={"sv " + s}>{s}</span>;
}
export function ConfidenceBar({ c }) {
  return (
    <>
      <span className="bar">
        <i
          style={{
            width: c * 100 + "%",
          }}
        />
      </span>
      {c.toFixed(2)}
    </>
  );
}
