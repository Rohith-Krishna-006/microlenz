import * as React from "react";
import { SeverityBadge, VerdictBadge } from "@/components/common/Badges";
import { Icon } from "@/components/common/Icon";
import { SiemSourceLink } from "@/components/incident/SiemSourceLink";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { AnalysisTab } from "@/components/incident/tabs/AnalysisTab";
import { EvidenceTab } from "@/components/incident/tabs/EvidenceTab";
import {
  AutoClosureNote,
  OverviewTab,
} from "@/components/incident/tabs/OverviewTab";
import { SirTab } from "@/components/incident/tabs/SirTab";
import { VerdictTab } from "@/components/incident/tabs/VerdictTab";
import { effectiveVerdict, escalationRoute } from "@/domain/incidents";
import { CURRENT_ANALYST } from "@/domain/constants";
import { buildInvestigation } from "@/domain/investigation";
import { useIncidentActions } from "@/hooks/useIncidentActions";
import { useWorkspace } from "@/hooks/useWorkspace";
import { useAppStore } from "@/store/appStore";
export const INCIDENT_TABS = [
  "Overview",
  "AI verdict",
  "Evidence",
  "Analysis",
  "SIR",
];
export function IncidentWindowContent({ a: t, mode, setMode }) {
  const [r, n] = React.useState("Overview");
  const i = React.useId();
  const { incidents, sirs, reports } = useWorkspace();
  const g = React.useMemo(
    () => buildInvestigation(t, incidents, false),
    [t, incidents],
  );
  const l = sirs[t.id];
  const h = reports.findIndex((m) => m.aid === t.id);
  const B = useAppStore((m) => m.aiOutage);
  const f = useAppStore((m) => m.openModal);
  const d = useAppStore((m) => m.closeIncident);
  const { claim } = useIncidentActions();
  const E = t.o === CURRENT_ANALYST && !t.auto;
  const w = t.st === "Resolved";
  const v = E && !w && t.st !== "Pending SME Review";
  const Q = escalationRoute(t) === "sme";
  return (
    <>
      <div className={incidentStyles.titlebar}>
        <div className={incidentStyles.title}>
          <span className={incidentStyles.severityDot} data-severity={t.sev} />
          <span className={incidentStyles.id}>{t.id}</span>
          <h2 title={t.d}>{t.d}</h2>
        </div>
        <button
          type="button"
          aria-label={mode === "min" ? "Restore" : "Minimise"}
          onClick={() => setMode(mode === "min" ? "normal" : "min")}
        >
          {mode === "min" ? (
            <Icon name="windowMax" size={15} />
          ) : (
            <Icon name="windowMin" size={18} />
          )}
        </button>
        <button
          type="button"
          aria-label={mode === "max" ? "Exit full view" : "Maximise"}
          onClick={() => setMode(mode === "max" ? "normal" : "max")}
        >
          {mode === "max" ? (
            <Icon name="windowRestore" size={15} />
          ) : (
            <Icon name="windowMax" size={15} />
          )}
        </button>
        <button
          type="button"
          aria-label="Close incident"
          onClick={() => d(t.id)}
        >
          <Icon name="x" size={18} />
        </button>
      </div>
      {mode !== "min" && (
        <>
          <div className={incidentStyles.status}>
            <SeverityBadge s={t.sev} />
            {t.st !== "New" && (
              <span className={incidentStyles.tag}>{t.st}</span>
            )}
            <span className={incidentStyles.tag}>{t.cl}</span>
            {!t.fin && t.pipelineStatus === "pending" ? <span>Pending AI analysis</span>
              : !t.fin && t.pipelineStatus === "analysing" ? <span>AI analysing</span>
              : !t.fin && t.pipelineStatus === "failed" ? <span>Analysis failed — review</span>
              : !t.fin && t.pipelineStatus === "review" ? <span>Manual review</span>
              : <VerdictBadge v={effectiveVerdict(t)} /> }
            <div className={incidentStyles.source}>
              <SiemSourceLink a={t} compact={true} />
            </div>
          </div>
          <div
            className={incidentStyles.tabs}
            role="tablist"
            aria-label="Incident detail"
          >
            {INCIDENT_TABS.map((m, p) => (
              <button
                id={i + "-" + p}
                type="button"
                role="tab"
                aria-selected={r === m}
                tabIndex={r === m ? 0 : -1}
                aria-controls={i + "-panel"}
                onClick={() => n(m)}
                onKeyDown={(G) => {
                  const S =
                    G.key === "ArrowLeft"
                      ? (p - 1 + INCIDENT_TABS.length) % INCIDENT_TABS.length
                      : G.key === "ArrowRight"
                        ? (p + 1) % INCIDENT_TABS.length
                        : G.key === "Home"
                          ? 0
                          : G.key === "End"
                            ? INCIDENT_TABS.length - 1
                            : null;
                  if (S !== null) {
                    G.preventDefault();
                    n(INCIDENT_TABS[S]);
                    document.getElementById(i + "-" + S)?.focus();
                  }
                }}
                key={m}
              >
                {m}
              </button>
            ))}
          </div>
          {r !== "SIR" && (
            <div
              id={i + "-panel"}
              role="tabpanel"
              tabIndex={0}
              aria-labelledby={i + "-" + INCIDENT_TABS.indexOf(r)}
              className={incidentStyles.body}
              key={r}
            >
              {r === "Overview" && (
                <>
                  <OverviewTab a={t} detail={g} />
                  {t.auto && <AutoClosureNote a={t} />}
                </>
              )}
              {r === "AI verdict" && (
                <VerdictTab a={t} detail={g} unavailable={B} />
              )}
              {r === "Evidence" && <EvidenceTab a={t} detail={g} />}
              {r === "Analysis" && (
                <AnalysisTab a={t} detail={g} unavailable={B} />
              )}
            </div>
          )}
          <div
            id={r === "SIR" ? i + "-panel" : undefined}
            role="tabpanel"
            tabIndex={0}
            aria-labelledby={i + "-4"}
            className={incidentStyles.body}
            hidden={r !== "SIR"}
          >
            <SirTab
              a={t}
              detail={g}
              report={reports[h]}
              reportIndex={h}
              hasStructured={!!l}
            />
          </div>
          {r !== "SIR" && (
            <div className={incidentStyles.footer}>
              {!t.o && !t.auto && !w && (
                <button
                  type="button"
                  className="btn"
                  onClick={() => claim(t.id)}
                >
                  Claim
                </button>
              )}
              {!t.auto && !w && (
                <>
                  <button
                    type="button"
                    className="btn"
                    disabled={!v}
                    title={
                      Q
                        ? "Optional: ask an SME for a final decision"
                        : undefined
                    }
                    onClick={() =>
                      f(
                        Q
                          ? {
                              kind: "escSme",
                              id: t.id,
                            }
                          : {
                              kind: "escalate",
                              id: t.id,
                            },
                      )
                    }
                  >
                    {Q ? "Escalate to SME / Lead" : "Escalate"}
                  </button>
                  <button
                    type="button"
                    className="btn g"
                    disabled={!v}
                    onClick={() =>
                      f({
                        kind: "transfer",
                        id: t.id,
                      })
                    }
                  >
                    Transfer
                  </button>
                  <button
                    type="button"
                    className="btn g"
                    disabled={!v}
                    onClick={() =>
                      f({
                        kind: "resolve",
                        id: t.id,
                      })
                    }
                  >
                    Resolve
                  </button>
                </>
              )}
              <span className={incidentStyles.spacer} />
              <button type="button" className="btn g" onClick={() => n("SIR")}>
                {l || h >= 0 ? "Open the SIR" : "View SIR"}
              </button>
            </div>
          )}
        </>
      )}
    </>
  );
}
