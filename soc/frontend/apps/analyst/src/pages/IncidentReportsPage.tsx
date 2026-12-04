import { SeverityBadge, VerdictBadge } from "@/components/common/Badges";
import { EmptyMessage, Page } from "@/components/common/Page";
import { useWorkspace } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { formatRaised } from "@/lib/time";
import { useAppStore } from "@/store/appStore";
export function IncidentReportsList() {
  const { reports } = useWorkspace();
  const A = useAppStore((r) => r.openModal);
  const e = reports
    .map((r, n) => ({
      r,
      i: n,
    }))
    .filter((r) => !r.r.sent);
  return (
    <>
      {reports.some((r) => r.sent) ? (
        <div className="card tw">
          <table>
            <tbody>
              <tr>
                <th>Incident ID</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Client / Recipient</th>
                <th>Sent</th>
                <th>Delivery status</th>
                <th />
              </tr>
              {reports.map((r, n) =>
                r.sent ? (
                  <tr key={r.aid}>
                    <td className="id">{r.aid}</td>
                    <td>{r.title}</td>
                    <td>
                      <SeverityBadge s={r.sev} />
                    </td>
                    <td>
                      {r.cl}
                      <div className="mu" style={css("font-size:11px")}>
                        {r.to}
                      </div>
                    </td>
                    <td className="mu">
                      {formatRaised({
                        t: r.at ?? 0,
                      })}
                    </td>
                    <td>
                      <span className="bd FP">{r.st}</span>
                    </td>
                    <td>
                      <button
                        className="btn g s"
                        onClick={() =>
                          A({
                            kind: "sirSent",
                            index: n,
                          })
                        }
                      >
                        View report
                      </button>
                    </td>
                  </tr>
                ) : null,
              )}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyMessage card={true} title="No sent incident reports yet">
          A report appears here once its SIR email has been sent to the client.
        </EmptyMessage>
      )}
      {e.length ? (
        <>
          <h3>Drafts not yet sent</h3>
          <div className="card">
            {e.map(({ r, i }) => (
              <div className="row" style={css("padding:6px 0")} key={r.aid}>
                <span className="id">{r.aid}</span>
                <span>{r.subject}</span>
                <span className="sp" />
                <button
                  className="btn g s"
                  onClick={() =>
                    A({
                      kind: "sirEmail",
                      index: i,
                    })
                  }
                >
                  Open draft
                </button>
              </div>
            ))}
          </div>
        </>
      ) : null}
    </>
  );
}
export function ClosedFalsePositives() {
  const { incidents } = useWorkspace();
  const A = useAppStore((r) => r.openIncident);
  const e = incidents
    .filter((r) => r.closure)
    .sort((r, n) => (n.closure?.t ?? 0) - (r.closure?.t ?? 0));
  return (
    <>
      <h3>Closed False Positives</h3>
      {e.length ? (
        <div className="card tw">
          <table>
            <tbody>
              <tr>
                <th>Incident</th>
                <th>Client</th>
                <th>Closure basis</th>
                <th>Closed by</th>
                <th>Closed at</th>
                <th>Final classification · status</th>
              </tr>
              {e.map((r) =>
                r.closure ? (
                  <tr className="r" onClick={() => A(r.id)} key={r.id}>
                    <td className="id">{r.id}</td>
                    <td>{r.cl}</td>
                    <td>{r.closure.reason}</td>
                    <td>
                      {r.closure.by}
                      {r.auto ? (
                        <div className="mu" style={css("font-size:11px")}>
                          Auto-closed
                        </div>
                      ) : null}
                    </td>
                    <td className="mu">{formatRaised(r.closure)}</td>
                    <td>
                      <VerdictBadge v="FP" /> · Resolved
                    </td>
                  </tr>
                ) : null,
              )}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyMessage card={true} title="No closed False Positives yet">
          False Positives closed automatically by the system, or directly by an
          analyst, appear here as read-only records.
        </EmptyMessage>
      )}
    </>
  );
}
export function IncidentReportsPage() {
  return (
    <Page title="Incident Reports">
      <IncidentReportsList />
      <ClosedFalsePositives />
    </Page>
  );
}
