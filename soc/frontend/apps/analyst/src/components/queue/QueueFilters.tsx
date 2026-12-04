import { VERDICT_BADGE } from "@/domain/constants";
import { css } from "@/lib/css";
import { useAppStore } from "@/store/appStore";
export const VERDICT_FILTERS = ["TP", "FP", "NR"];
export const STATUS_FILTERS = [
  "New",
  "In Progress",
  "Pending SME Review",
  "Resolved",
];
export function QueueFilters({
  inHeader = false,
  queueOnly = false,
  extraFilters,
}) {
  const r = useAppStore((l) => l.q);
  const n = useAppStore((l) => l.ver);
  const i = useAppStore((l) => l.st);
  const a = useAppStore((l) => l.setQuery);
  const s = useAppStore((l) => l.setVerdictFilter);
  const o = useAppStore((l) => l.setStatusFilter);
  const g = queueOnly && n === "FP" ? "" : n;
  return (
    <div
      className="row tb"
      style={inHeader ? undefined : css("margin-bottom:10px")}
    >
      <input
        className="mzq-search"
        placeholder="Search ID, client, incident ID or title"
        title="Search by incident ID, client, SIEM ID or title"
        value={r}
        onChange={(l) => a(l.target.value)}
        aria-label="Search"
      />
      <select
        value={g}
        onChange={(l) => s(l.target.value)}
        aria-label="Verdict"
      >
        <option value="" disabled={queueOnly} hidden={queueOnly}>
          Verdict: all
        </option>
        {VERDICT_FILTERS.filter((l) => !queueOnly || l !== "FP").map((l) => (
          <option value={l} key={l}>
            {VERDICT_BADGE[l]}
          </option>
        ))}
      </select>
      {queueOnly && g && (
        <button type="button" className="btn g s" onClick={() => s("")}>
          Clear verdict
        </button>
      )}
      {extraFilters}
      {!queueOnly && (
        <select
          value={i}
          onChange={(l) => o(l.target.value)}
          aria-label="Status"
        >
          <option value="">Status: all</option>
          {STATUS_FILTERS.map((l) => (
            <option key={l}>{l}</option>
          ))}
        </select>
      )}
    </div>
  );
}
