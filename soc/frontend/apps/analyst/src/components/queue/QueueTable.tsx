import { VerdictBadge } from "@/components/common/Badges";
import { EmptyMessage } from "@/components/common/Page";
import { queueStatus } from "@/domain/incidents";
import { VERDICT_BADGE } from "@/domain/constants";
import { useIncidentActions } from "@/hooks/useIncidentActions";
import { css } from "@/lib/css";
import { formatClock } from "@/lib/time";
import { useAppStore } from "@/store/appStore";
export function QueueTable({ incidents, total, onDashboard, onClearFilters }) {
  const { claim, openIncident } = useIncidentActions();
  const a = useAppStore((g) => g.siem);
  const s = useAppStore((g) => g.clearFilters);
  if (!total) {
    return <EmptyMessage title="No incidents available" />;
  }
  if (!incidents.length && onDashboard && a !== "all") {
    return <EmptyMessage title="No incidents found for this SIEM source." />;
  }
  if (!incidents.length) {
    return (
      <EmptyMessage title="No incidents match these filters">
        Try a different search or{" "}
        <button className="btn g s" onClick={onClearFilters ?? s}>
          clear filters
        </button>
      </EmptyMessage>
    );
  }
  const o = incidents.some((g) => !g.o && !g.auto);
  return (
    <div className="tw">
      <table
        className={
          onDashboard
            ? "incident-queue-table my-queue-table"
            : "incident-queue-table"
        }
      >
        <tbody>
          <tr>
            <th>Incident</th>
            <th>Description</th>
            <th>Client Name</th>
            <th>AI Verdict</th>
            <th>Status</th>
            {!onDashboard && <th>Assigned To</th>}
            <th>Received</th>
            {o && <th scope="col" aria-label="Actions" />}
          </tr>
          {incidents.map((g) => (
            <tr
              className="r"
              tabIndex={0}
              onClick={() => openIncident(g.id)}
              onKeyDown={(l) => l.key === "Enter" && openIncident(g.id)}
              key={g.id}
            >
              <td className="id">{g.id}</td>
              <td>{g.d}</td>
              <td>{g.cl}</td>
              <td>
                {g.pipelineStatus === "pending" ? <span>Pending AI analysis</span>
                  : g.pipelineStatus === "analysing" ? <span>AI analysing</span>
                  : g.pipelineStatus === "failed" ? <span>Analysis failed — review</span>
                  : g.pipelineStatus === "review" ? <span>Manual review</span>
                  : <><VerdictBadge v={g.v} />{g.pipelineStatus === "ml_only" && <div className="mu">LLM unavailable / blocked</div>}</>}
                {g.fin && g.fin !== g.v ? (
                  <div className="mu" style={css("font-size:11px")}>
                    Final: {VERDICT_BADGE[g.fin]}
                  </div>
                ) : null}
              </td>
              {onDashboard ? (
                <td>
                  <span className="queue-status" data-status={queueStatus(g)}>
                    {queueStatus(g)}
                  </span>
                </td>
              ) : (
                <>
                  <td>
                    {g.st}
                    {g.esc ? (
                      <div className="mu" style={css("font-size:11px")}>
                        Escalated
                      </div>
                    ) : null}
                    {g.auto ? (
                      <div className="mu" style={css("font-size:11px")}>
                        Auto-closed by system
                      </div>
                    ) : null}
                  </td>
                  <td>{g.o ? g.o : <span className="mu">Unassigned</span>}</td>
                </>
              )}
              <td className="mu">{formatClock(g.t)}</td>
              {o && (
                <td>
                  {g.o || g.auto ? null : (
                    <button
                      className="btn s"
                      onClick={(l) => {
                        l.stopPropagation();
                        claim(g.id);
                      }}
                    >
                      Claim
                    </button>
                  )}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
