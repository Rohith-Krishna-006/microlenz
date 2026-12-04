import * as React from "react";
import * as ReactDOM from "react-dom";
import { useNavigate } from "react-router";
import { NotificationFeed } from "@/components/notifications/NotificationFeed";
import { notificationStore } from "@/services/notifications";
export function NotificationsDropdown({ open, onClose, bellRef }) {
  const r = React.useRef(null);
  const N = useNavigate();
  React.useEffect(() => {
    if (!open) {
      return;
    }
    const n = (a) => {
      if (a.key === "Escape") {
        onClose();
      }
    };
    const i = (a) => {
      if (
        r.current &&
        !r.current.contains(a.target) &&
        (!bellRef.current || !bellRef.current.contains(a.target)) &&
        !a.target.closest(".incident-drawer,#md,#ts")
      ) {
        onClose();
      }
    };
    document.addEventListener("keydown", n);
    document.addEventListener("mousedown", i);
    return () => {
      document.removeEventListener("keydown", n);
      document.removeEventListener("mousedown", i);
    };
  }, [open, onClose, bellRef]);
  if (open) {
    return ReactDOM.createPortal(
      <aside
        ref={r}
        className="mzn-panel"
        role="dialog"
        aria-label="Notifications"
      >
        <div className="mzn-ph">
          <h2>Notifications</h2>
          <span className="mzn-sub">
            {(notificationStore.items.filter((n) => !n.read).length || "No") +
              " unread"}
          </span>
        </div>
        <div className="mzn-pb">
          <NotificationFeed onOpen={onClose} />
        </div>
        <button
          type="button"
          className="mzn-all"
          onClick={() => {
            N("/notifications");
            onClose();
          }}
        >
          View all notifications
        </button>
      </aside>,
      document.body,
    );
  } else {
    return null;
  }
}
