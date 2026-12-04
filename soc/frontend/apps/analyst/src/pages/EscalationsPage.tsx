import { SeverityBadge } from "@/components/common/Badges";
import { Icon } from "@/components/common/Icon";
import { InfoHint } from "@/components/common/InfoTip";
import { EmptyMessage, Page } from "@/components/common/Page";
import { CURRENT_ANALYST } from "@/domain/constants";
import { collectEscalations, escalationBucket } from "@/domain/escalations";
import { useIncidents } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { formatRaised } from "@/lib/time";
import { useAppStore } from "@/store/appStore";

export const ESCALATION_STATUS_CLASS = {
  Open: "st-open",
  "In Progress": "st-progress",
  Closed: "st-done",
};
export function EscalationsList() {
  const t = useIncidents();
  const A = useAppStore((i) => i.openIncident);
  const e = collectEscalations(t).filter((i) => i.o.by === CURRENT_ANALYST);
  const r = (i) => e.filter((a) => escalationBucket(a) === i).length;
  const n = [
    ["Open", r("Open"), "Awaiting review or further action", "flame"],
    [
      "In Progress",
      r("In Progress"),
      "Currently being reviewed or worked on",
      "clock",
    ],
    ["Closed", r("Closed"), "Escalation process completed", "check"],
  ];
  return (
    <>
      <div className="kp k3 escalated-kpis" style={css("margin-bottom:20px")}>
        {n.map((i) => (
          <div
            className="card"
            data-status={ESCALATION_STATUS_CLASS[i[0]]}
            style={css("cursor:default")}
            key={i[0]}
          >
            <small>
              <Icon name={i[3]} size={16} /> {i[0]}
              <InfoHint label={i[0]} text={i[2]} />
            </small>
            <div className="n">{i[1]}</div>
          </div>
        ))}
      </div>
      <div className="card tw">
        {e.length ? (
          <table>
            <tbody>
              <tr>
                <th>Ticket ID</th>
                <th>Incident Title</th>
                <th>Client Name</th>
                <th>Severity</th>
                <th>Date Escalated</th>
                <th>Current Status</th>
              </tr>
              {e.map((i) => {
                const a = escalationBucket(i);
                return (
                  <tr
                    className="r"
                    tabIndex={0}
                    onClick={() => A(i.a.id)}
                    onKeyDown={(s) => s.key === "Enter" && A(i.a.id)}
                    key={i.a.id + i.kind}
                  >
                    <td className="id">{i.a.id}</td>
                    <td>{i.a.d}</td>
                    <td>{i.a.cl}</td>
                    <td>
                      <SeverityBadge s={i.a.sev} />
                    </td>
                    <td className="mu">{formatRaised(i)}</td>
                    <td>
                      <span className={"bd " + ESCALATION_STATUS_CLASS[a]}>
                        {a}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : (
          <EmptyMessage title="No escalated incidents">
            Incidents you escalate will appear here with their current status.
          </EmptyMessage>
        )}
      </div>
    </>
  );
}
export function EscalationsPage() {
  return (
    <Page title="Escalations">
      <EscalationsList />
    </Page>
  );
}
