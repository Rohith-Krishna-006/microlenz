import * as React from "react";
import { EmptyMessage, Page } from "@/components/common/Page";
import {
  AUDIT_CATEGORIES,
  getAuditLog,
  subscribeAudit,
} from "@/services/auditLog";

export const auditDateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});
export function AuditTrailPage() {
  const t = React.useSyncExternalStore(subscribeAudit, getAuditLog);
  const [A, e] = React.useState("");
  const [r, n] = React.useState("");
  const [i, a] = React.useState("");
  const s = A.trim().toLowerCase();
  const o = t.filter(
    (l) =>
      (!r || l.category === r) &&
      (!i || l.outcome === i) &&
      [l.actor, l.action, l.target].some((h) => h.toLowerCase().includes(s)),
  );
  const g = (
    <div className="tb analyst-audit-tools">
      <input
        type="search"
        placeholder="Search audit trail"
        aria-label="Search audit trail"
        value={A}
        onChange={(l) => e(l.target.value)}
      />
      <select
        aria-label="Filter by category"
        value={r}
        onChange={(l) => n(l.target.value)}
      >
        <option value="">All categories</option>
        {AUDIT_CATEGORIES.map((l) => (
          <option key={l}>{l}</option>
        ))}
      </select>
      <select
        aria-label="Filter by outcome"
        value={i}
        onChange={(l) => a(l.target.value)}
      >
        <option value="">All outcomes</option>
        <option>Completed</option>
        <option>Failed</option>
      </select>
      <span className="bd" aria-live="polite">
        {o.length} {o.length === 1 ? "event" : "events"}
      </span>
    </div>
  );
  return (
    <Page title="Audit Trail" actions={g}>
      <div className="card tw analyst-audit-table">
        {o.length ? (
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Category</th>
                <th>Action</th>
                <th>Target</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {o.map((l) => (
                <tr key={l.id}>
                  <td>
                    <time dateTime={new Date(l.at).toISOString()}>
                      {auditDateFormat.format(l.at)}
                    </time>
                  </td>
                  <td>{l.actor}</td>
                  <td>{l.category}</td>
                  <td>{l.action}</td>
                  <td>{l.target}</td>
                  <td>
                    <span
                      className={
                        "bd " + (l.outcome === "Failed" ? "st-open" : "st-done")
                      }
                    >
                      {l.outcome}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <EmptyMessage title="No audit events match these filters" />
        )}
      </div>
    </Page>
  );
}
