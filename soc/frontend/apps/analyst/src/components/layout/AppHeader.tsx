import * as React from "react";
import { useLocation, useNavigate, Link } from "react-router";
import microlenzLogo from "@/assets/microlenz-logo.png";
import { Icon } from "@/components/common/Icon";
import { SettingsPanel } from "@/components/layout/SettingsPanel";
import { NotificationsDropdown } from "@/components/notifications/NotificationsDropdown";
import { notificationStore, useNotifications } from "@/services/notifications";
import { useAppStore } from "@/store/appStore";
export function useNotificationsSummary() {
  const t = useNotifications();
  return {
    notifications: t,
    unread: t.filter((A) => !A.read).length,
  };
}
export function AppHeader() {
  const [MZp, MZs] = React.useState(false);
  const MZr = React.useRef(null);
  const MZc = React.useCallback(() => MZs(false), []);
  const MZl = useLocation();
  const MZg = useNavigate();
  const MZpg = MZl.pathname === "/notifications";
  const MZqv = useAppStore((s) => s.q);
  const { unread } = useNotificationsSummary();
  const A = useAppStore((s) => s.setQuery);
  const e = useNavigate();
  const [r, n] = React.useState(false);
  const i = React.useRef(null);
  const a = React.useCallback(() => n(false), []);
  return (
    <header className="analyst-header">
      <Link to="/" className="analyst-brand" aria-label="MicrolenZ home">
        <img
          className="workspace-brand-image"
          src={microlenzLogo}
          width="2167"
          height="725"
          alt="MicrolenZ"
        />
      </Link>
      <div className="search">
        <Icon name="search" size={18} className="si" />
        <input
          className="sr"
          id="gs"
          value={MZqv}
          onKeyDown={(s) => {
            if (s.key === "Escape") {
              A("");
              s.currentTarget.blur();
            }
          }}
          placeholder="Search by incident ID, client, SIEM ID or title…"
          aria-label="Search by incident ID, client, SIEM ID or title"
          onChange={(s) => {
            const v = s.target.value;
            A(v);
            if (
              v &&
              MZl.pathname !== "/incidents" &&
              MZl.pathname !== "/escalated"
            ) {
              MZg("/incidents");
            }
          }}
        />
      </div>
      <div className="analyst-header-actions">
        <button
          className="ib"
          id="settingsBtn"
          type="button"
          aria-label="Settings"
          aria-haspopup="dialog"
          aria-expanded={r}
          ref={i}
          onClick={(s) => {
            s.stopPropagation();
            n((o) => !o);
          }}
        >
          <Icon name="gear" size={23} />
          <span className="analyst-header-tip" aria-hidden="true">
            Settings
          </span>
        </button>
        <button
          className={"ib" + (MZp ? " on" : "") + (MZpg ? " here" : "")}
          ref={MZr}
          onClick={() => {
            if (MZpg) {
              MZs(false);
              notificationStore.emit();
              window.scrollTo({
                top: 0,
                behavior: "smooth",
              });
              document.querySelector(".analyst-page-head")?.scrollIntoView({
                behavior: "smooth",
                block: "start",
              });
            } else {
              MZs((x) => !x);
            }
          }}
          aria-label={MZpg ? "Notifications (viewing all)" : "Notifications"}
          aria-haspopup={MZpg ? undefined : "dialog"}
          aria-expanded={MZpg ? undefined : MZp}
          aria-current={MZpg ? "page" : undefined}
          id="bellBtn"
        >
          <Icon name="bell" size={25} />
          <span
            className="dot"
            id="nd"
            style={{
              display: unread ? "grid" : "none",
            }}
          >
            {unread || ""}
          </span>
          <span className="analyst-header-tip" aria-hidden="true">
            {MZpg ? "You're viewing all notifications" : "Notifications"}
          </span>
        </button>
      </div>
      <SettingsPanel open={r} onClose={a} buttonRef={i} />
      <NotificationsDropdown open={MZp} onClose={MZc} bellRef={MZr} />
    </header>
  );
}
