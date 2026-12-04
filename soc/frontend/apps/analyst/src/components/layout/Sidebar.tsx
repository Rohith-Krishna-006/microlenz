import { getCurrentUser, signOut } from "@microlenz/auth";
import * as React from "react";
import { useNavigate, useLocation } from "react-router";
import { Icon } from "@/components/common/Icon";
import { isActiveInMyQueue } from "@/domain/incidents";
import { collectEscalations, isEscalationClosed } from "@/domain/escalations";
import { useIncidents } from "@/hooks/useWorkspace";
import { useAppStore } from "@/store/appStore";
const currentUser = getCurrentUser();
export const NAV_SECTIONS = [
  {
    label: "Monitor",
    items: [
      {
        id: "dash",
        icon: "grid",
        label: "Dashboard",
        path: "/",
      },
    ],
  },
  {
    label: "Incidents",
    items: [
      {
        id: "mine",
        icon: "ulist",
        label: "My Queue",
        path: "/incidents",
      },
      {
        id: "sme",
        icon: "flame",
        label: "Escalations",
        path: "/escalated",
      },
    ],
  },
  {
    label: "Governance",
    items: [
      {
        id: "rep",
        icon: "incidentReport",
        label: "Incident Reports",
        path: "/incident-reports",
      },
      {
        id: "audit",
        icon: "auditTrail",
        label: "Audit Trail",
        path: "/audit-trail",
      },
    ],
  },
];
export const NAV_ITEMS = NAV_SECTIONS.flatMap((t) => t.items);
export const navIdForPath = (t) =>
  NAV_ITEMS.find((A) => A.path === t)?.id ?? null;
export function Sidebar() {
  const t = useIncidents();
  const A = useAppStore((g) => g.sidebarCollapsed);
  const e = useAppStore((g) => g.toggleSidebar);
  const n = A ? "Expand menu" : "Collapse menu";
  const i = useNavigate();
  const { pathname } = useLocation();
  const s = navIdForPath(pathname);
  const o = {
    mine: t.filter(isActiveInMyQueue).length,
    sme: collectEscalations(t).filter((g) => !isEscalationClosed(g)).length,
  };
  return (
    <aside id="sd" className={A ? "c" : ""}>
      <div className="sdh">
        <button
          className="tg"
          type="button"
          onClick={e}
          aria-label={n}
          aria-expanded={!A}
          aria-controls="analyst-nav"
        >
          <svg
            viewBox="0 0 24 24"
            width="18"
            height="18"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            aria-hidden="true"
          >
            <rect x="3" y="4" width="18" height="16" rx="2" />
            <path d="M9 4v16M5.5 8h1M5.5 11h1" />
          </svg>
          <span className="analyst-rail-tip" aria-hidden="true">
            {n}
          </span>
        </button>
      </div>
      <nav
        id="analyst-nav"
        className="sd-nav"
        aria-label="Workspace navigation"
      >
        {NAV_SECTIONS.map((g) => (
          <React.Fragment key={g.label}>
            <div className="analyst-nav-heading">{g.label}</div>
            {g.items.map((l) => (
              <button
                className={"nv " + (s === l.id ? "on" : "")}
                onClick={() => i(l.path)}
                aria-label={o[l.id] ? l.label + " (" + o[l.id] + ")" : l.label}
                aria-current={s === l.id ? "page" : undefined}
                key={l.id}
              >
                <b>
                  <Icon name={l.icon} size={19} />
                </b>
                <span className="lb">{l.label}</span>
                {o[l.id] ? (
                  <i className="analyst-nav-count" aria-hidden="true">
                    {o[l.id]}
                  </i>
                ) : null}
                {A ? (
                  <span className="analyst-rail-tip" aria-hidden="true">
                    {l.label}
                    {o[l.id] ? " (" + o[l.id] + ")" : ""}
                  </span>
                ) : null}
              </button>
            ))}
          </React.Fragment>
        ))}
      </nav>
      <div className="workspace-signout-row">
        <div className="sd-user">
          <div
            className="av"
            title={`${currentUser.name} · ${currentUser.role}`}
          >
            {currentUser.initials}
          </div>
          <div className="sd-user-txt">
            <b>{currentUser.name}</b>
            <span>{currentUser.role}</span>
          </div>
        </div>
        <button
          className="workspace-signout"
          type="button"
          aria-label="Sign out"
          title="Sign out"
          onClick={signOut}
        >
          <svg
            width="17"
            height="17"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M9 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h4m6-12 4 4-4 4m-5-4h9" />
          </svg>
          <span>Sign out</span>
        </button>
      </div>
    </aside>
  );
}
