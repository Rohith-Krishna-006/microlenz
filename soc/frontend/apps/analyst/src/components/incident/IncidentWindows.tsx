import * as React from "react";
import { IncidentWindowContent } from "@/components/incident/IncidentWindowContent";
import { incidentStyles } from "@/components/incident/incidentStyles";
import { useIncidents } from "@/hooks/useWorkspace";
import { useAppStore } from "@/store/appStore";
export function IncidentWindows() {
  const t = useIncidents();
  const A = useAppStore((n) => n.openIncidentIds);
  const e = useAppStore((n) => n.sessionExpired);
  const r = A.map((n) => t.find((i) => i.id === n)).filter(
    (n) => n !== undefined,
  );
  return (
    <div className={incidentStyles.windows} data-comparing={r.length === 2}>
      {r.map((n) => (
        <IncidentWindow
          incident={n}
          expired={e}
          comparing={r.length === 2}
          key={n.id}
        />
      ))}
    </div>
  );
}
export function IncidentWindow({ incident, expired, comparing }) {
  const [r, n] = React.useState("normal");
  React.useLayoutEffect(() => {
    if (comparing) {
      n("normal");
    }
  }, [comparing]);
  return (
    <div
      role="dialog"
      aria-label={"Incident investigation " + incident.id}
      inert={expired}
      className={"incident-drawer " + incidentStyles.window}
      data-mode={r}
    >
      <IncidentWindowContent a={incident} mode={r} setMode={n} />
    </div>
  );
}
