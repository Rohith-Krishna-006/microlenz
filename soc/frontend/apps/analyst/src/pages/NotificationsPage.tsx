import * as React from "react";
import { useNavigate } from "react-router";
import { Icon } from "@/components/common/Icon";
import { Page } from "@/components/common/Page";
import { NotificationFeed } from "@/components/notifications/NotificationFeed";

export function NotificationsPage() {
  const t = useNavigate();
  const A = () => {
    if (
      window.history.length > 1 &&
      window.history.state &&
      window.history.state.idx > 0
    ) {
      t(-1);
    } else {
      t("/");
    }
  };
  React.useEffect(() => {
    const e = (r) => {
      if (
        r.key === "Escape" &&
        !document.querySelector(".incident-drawer,.mzn-panel")
      ) {
        A();
      }
    };
    document.addEventListener("keydown", e);
    return () => document.removeEventListener("keydown", e);
  }, []);
  return (
    <Page
      title="Notifications"
      actions={
        <button
          type="button"
          className="mzn-close"
          onClick={A}
          aria-label="Close notifications"
          title="Close"
        >
          <Icon name="x" size={20} />
        </button>
      }
    >
      <NotificationFeed />
    </Page>
  );
}
