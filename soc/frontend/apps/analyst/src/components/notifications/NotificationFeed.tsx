import * as React from "react";
import { css } from "@/lib/css";
import {
  markAllNotificationsRead,
  setNotificationRead,
  useNotifications,
} from "@/services/notifications";
import { useAppStore } from "@/store/appStore";
export const formatNotificationTime = (t) => {
  const A = new Date(t);
  const e = new Date();
  return (
    (A.toDateString() === e.toDateString()
      ? "Today "
      : A.toLocaleDateString(undefined, {
          day: "numeric",
          month: "short",
        }) + " ") +
    A.toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
    })
  );
};
export const NOTIFICATION_ICONS = {
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  teams:
    '<path d="M4 6h10v10H4z"/><path d="M7 9h4M9 9v5"/><circle cx="18" cy="7" r="2"/><path d="M15 11h6v4a3 3 0 0 1-6 0z"/>',
};
export function NotificationRow({ m, open, onToggle, onOpen }) {
  const r = useAppStore((i) => i.openIncident);
  const n = m.src === "mail";
  return (
    <div
      className={
        "mzn-row" + (m.read ? "" : " unread-row") + (open ? " open" : "")
      }
    >
      <button
        type="button"
        className="mzn-head"
        onClick={onToggle}
        aria-expanded={open}
      >
        <span
          className={"mzn-src " + m.src}
          title={n ? "Outlook mail" : "Microsoft Teams"}
        >
          <svg
            width={18}
            height={18}
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
            dangerouslySetInnerHTML={{
              __html: NOTIFICATION_ICONS[m.src],
            }}
          />
        </span>
        <span className="mzn-main">
          <span className="mzn-l1">
            {m.read ? null : <i className="unread" aria-label="Unread" />}
            <b>{m.from}</b>
            <span className={"mzn-tag " + m.src}>{n ? "Mail" : "Teams"}</span>
            <span className="mzn-meta">
              {n ? m.addr : m.role + " Â· " + m.ch}
            </span>
          </span>
          {n ? <span className="mzn-subj">{m.subj}</span> : null}
          <span className="mzn-prev">{String(m.body ?? "").replace(/\s+/g, " ")}</span>
        </span>
        <span className="mzn-time">{formatNotificationTime(m.t)}</span>
      </button>
      {open ? (
        <div className="mzn-body">
          <div className="mzn-text">{m.body}</div>
          <div className="mzn-acts">
            {m.incidentId ? (
              <button
                type="button"
                className="btn s"
                onClick={() => {
                  r(m.incidentId);
                  if (onOpen) {
                    onOpen();
                  }
                }}
              >
                Open {m.incidentId}
              </button>
            ) : null}
            <button
              type="button"
              className="btn g s"
              onClick={() => setNotificationRead(m.id, false)}
            >
              Mark as unread
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
export function NotificationFeed({
  onOpen: o,
}: {
  onOpen?: () => void;
} = {}) {
  const t = useNotifications();
  const [A, e] = React.useState("all");
  const [r, n] = React.useState(null);
  const i = t.filter((s) => A === "all" || s.src === A);
  const a = (s) =>
    t.filter((g) => (s === "all" || g.src === s) && !g.read).length;
  return (
    <>
      <div className="mzn-bar">
        <div className="seg" role="group" aria-label="Notification source">
          {[
            ["all", "All"],
            ["mail", "Mail"],
            ["teams", "Teams"],
          ].map(([s, g]) => (
            <button
              type="button"
              className={A === s ? "on" : ""}
              aria-pressed={A === s}
              onClick={() => e(s)}
              key={s}
            >
              {g}
              {a(s) ? <span className="mzn-cnt">{a(s)}</span> : null}
            </button>
          ))}
        </div>
        <button className="btn g s" onClick={markAllNotificationsRead}>
          Mark all read
        </button>
      </div>
      <div className="card mzn-list">
        {i.length ? (
          i.map((s) => (
            <NotificationRow
              m={s}
              open={r === s.id}
              onOpen={o}
              onToggle={() => {
                n(r === s.id ? null : s.id);
                if (r !== s.id && !s.read) {
                  setNotificationRead(s.id, true);
                }
              }}
              key={s.id}
            />
          ))
        ) : (
          <div className="mu" style={css("padding:18px 16px")}>
            No messages.
          </div>
        )}
      </div>
    </>
  );
}
