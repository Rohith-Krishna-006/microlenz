import * as React from "react";
import { useLocation, Outlet } from "react-router";
import microlenzLogo from "@/assets/microlenz-logo.png";
import { SvgSprite } from "@/components/common/SvgSprite";
import { Toast } from "@/components/common/Toast";
import { IncidentWindows } from "@/components/incident/IncidentWindows";
import { AppHeader } from "@/components/layout/AppHeader";
import { Sidebar } from "@/components/layout/Sidebar";
import { ModalHost } from "@/components/modals/ModalHost";
import { useApplySettings } from "@/hooks/useApplySettings";
import { primeAudio } from "@/lib/audio";
import { recordAudit } from "@/services/auditLog";
import { useAppStore } from "@/store/appStore";
export const PAGE_TITLES = {
  "/": "Dashboard",
  "/incidents": "My Queue",
  "/escalated": "Escalations",
  "/incident-reports": "Incident Reports",
  "/audit-trail": "Audit Trail",
  "/notifications": "Notifications",
  "/settings": "Settings",
};
export function AppShell() {
  const t = useAppStore((h) => h.sessionSignedOut);
  const A = useAppStore((h) => h.setSessionExpired);
  const e = useAppStore((h) => h.aiOutage);
  const r = useAppStore((h) => h.setAiOutage);
  const n = useAppStore((h) => h.sessionExpired);
  const i = useAppStore((h) => h.closeModal);
  const a = useAppStore((h) => h.closeIncident);
  useApplySettings();
  const { pathname } = useLocation();
  const o = React.useRef(null);
  React.useLayoutEffect(() => {
    if (o.current) {
      o.current.scrollTop = 0;
    }
  }, [pathname]);
  const g = React.useRef(null);
  React.useEffect(() => {
    const h = PAGE_TITLES[pathname];
    if (!n && !!h && g.current !== pathname) {
      g.current = pathname;
      recordAudit({
        category: "Workspace",
        action: "Opened page",
        target: h,
      });
    }
  }, [pathname, n]);
  React.useEffect(() => {
    primeAudio();
  }, []);
  React.useEffect(() => {
    const h = (B) => {
      if (B.key === "Escape" && !n) {
        i();
        a();
      }
    };
    document.addEventListener("keydown", h);
    return () => document.removeEventListener("keydown", h);
  }, [n, i, a]);
  const l = () => {
    i();
    a();
    A(false);
  };
  if (t) {
    return (
      <main className="workspace-signed-out" aria-labelledby="signed-out-title">
        <img src={microlenzLogo} alt="MicrolenZ" width="180" />
        <h1 id="signed-out-title">Signed out</h1>
        <button type="button" autoFocus={true} onClick={l}>
          Return to workspace
        </button>
      </main>
    );
  } else {
    return (
      <>
        <SvgSprite />
        <div className="analyst-shell" inert={n}>
          <AppHeader />
          <Sidebar />
          <div className="col" ref={o}>
            <div id="bn">
              {e ? (
                <div className="ban">
                  AI-503 · AI analysis is temporarily unavailable. Incidents are
                  preserved for manual review and ticket actions still work.{" "}
                  <button className="btn g s" onClick={() => r(false)}>
                    Retry
                  </button>
                </div>
              ) : null}
            </div>
            <main id="mn">
              <Outlet />
            </main>
          </div>
        </div>
        <IncidentWindows />
        <ModalHost />
        <Toast />
      </>
    );
  }
}
