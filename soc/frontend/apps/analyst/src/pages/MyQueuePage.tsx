import * as React from "react";
import { Page } from "@/components/common/Page";
import { QueueFilters } from "@/components/queue/QueueFilters";
import { QueueTable } from "@/components/queue/QueueTable";
import { filterIncidents, queueStatus } from "@/domain/incidents";
import { INCIDENT_STATUSES, CURRENT_ANALYST } from "@/domain/constants";
import { useIncidents } from "@/hooks/useWorkspace";
import { css } from "@/lib/css";
import { commit } from "@/services/workspaceDb";
import { useAppStore } from "@/store/appStore";
const AUTO_CLOSED = "auto-closed";
export function MyQueuePage() {
  const t = useIncidents();
  const [A, e] = React.useState("");
  const { q, ver, siem, setSiem, showToast, clearFilters } = useAppStore();
  // "Auto-closed" lists the False Positives the system closed for me (kept for review, can be reopened).
  const g = t.filter((B) => B.o === CURRENT_ANALYST && (A === AUTO_CLOSED ? !!B.auto : !B.auto));
  const l = filterIncidents(
    g,
    "all",
    {
      q: q,
      ver: ver === "FP" ? "" : ver,
    },
    siem,
  )
    .filter((B) => !A || A === AUTO_CLOSED || queueStatus(B) === A)
    .sort((B, f) => +(B.st === "Resolved") - +(f.st === "Resolved"));
  const h = () => {
    clearFilters();
    e("");
  };
  return (
    <Page
      title="My Queue"
      actions={
        <div className="row">
          <select
            id="siem-src"
            aria-label="Select SIEM source"
            value={siem}
            onChange={(B) => setSiem(B.target.value)}
            style={css(
              "background:var(--input-bg);border:1px solid var(--border);border-radius:8px;padding:5px 10px;font-size:12px;color:var(--heading)",
            )}
          >
            <option value="all">All SIEM sources</option>
            <option value="rapid7">Rapid7 InsightIDR</option>
            <option value="sentinel">Microsoft Sentinel</option>
          </select>
          <button
            className="btn g s"
            title="Refresh queue"
            onClick={() => {
              commit();
              showToast("Queue refreshed");
            }}
            style={css("display:inline-flex;align-items:center;gap:6px")}
          >
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M20 4v5h-5M20 9a8 8 0 1 0 .1 5" />
            </svg>
            Refresh
          </button>
        </div>
      }
    >
      <div className="q" id="q">
        <QueueFilters
          queueOnly={true}
          extraFilters={
            <select
              aria-label="Status"
              value={A}
              onChange={(B) => e(B.target.value)}
            >
              <option value="">Status: all</option>
              {INCIDENT_STATUSES.map((B) => (
                <option key={B}>{B}</option>
              ))}
              <option value={AUTO_CLOSED}>Auto-closed (review)</option>
            </select>
          }
        />
        <div id="tbl">
          <QueueTable
            incidents={l}
            total={g.length}
            onDashboard={true}
            onClearFilters={h}
          />
        </div>
      </div>
    </Page>
  );
}
