import { Page } from "@/components/common/Page";
import { SIEM_SOURCES } from "@/domain/constants";
import { css } from "@/lib/css";
import { useAppStore } from "@/store/appStore";

export function SettingsPage() {
  const t = useAppStore((r) => r.aiOutage);
  const A = useAppStore((r) => r.setAiOutage);
  const e = useAppStore((r) => r.setSessionExpired);
  return (
    <Page title="Settings">
      <div className="card" style={css("margin-bottom:14px")}>
        <b>SIEM Integrations</b>
        <div style={css("margin-top:10px")}>
          {SIEM_SOURCES.map((r) => (
            <div
              className="row"
              style={css("padding:8px 0;border-top:1px solid var(--ln)")}
              key={r.id}
            >
              <b style={css("color:var(--text-strong)")}>{r.name}</b>
              <span className="mu" style={css("font-size:12px")}>
                {r.client}
              </span>
            </div>
          ))}
        </div>
      </div>
      <div className="card">
        <b>Analyst preferences</b>
        <p className="mu">
          Administrative configuration (roles, retention, connector credentials)
          is restricted to SOC Administrators.
        </p>
        <b>Workspace resilience states</b>
        <div className="row" style={css("margin-top:8px")}>
          <button className="btn g" onClick={() => A(!t)}>
            {t ? "Restore AI" : "Trigger AI outage (AI-503)"}
          </button>
          <button className="btn g" onClick={() => e(true)}>
            Trigger session expiry
          </button>
        </div>
      </div>
    </Page>
  );
}
