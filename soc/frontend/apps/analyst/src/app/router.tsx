import { createHashRouter } from "react-router";
import { AppShell } from "@/components/layout/AppShell";
import { AuditTrailPage } from "@/pages/AuditTrailPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { EscalationsPage } from "@/pages/EscalationsPage";
import { IncidentReportsPage } from "@/pages/IncidentReportsPage";
import { MyQueuePage } from "@/pages/MyQueuePage";
import { NotificationsPage } from "@/pages/NotificationsPage";
import { SettingsPage } from "@/pages/SettingsPage";

async function requireAnalyst() {
  const signinUrl = "http://127.0.0.1:5174/signin";

  try {
    const session = JSON.parse(
      sessionStorage.getItem("microlenz_session") || "null"
    );

    if (!session?.access_token) {
      throw new Error("No active session");
    }

    const response = await fetch(
      (import.meta.env.DEV ? "http://127.0.0.1:8101/v1/auth/me" : "/v1/auth/me"),
      {
        headers: {
          Authorization: `Bearer ${session.access_token}`,
        },
      }
    );

    if (!response.ok) {
      throw new Error("Invalid session");
    }

    const user = await response.json();

    if (!user.roles?.includes("Analyst")) {
      window.location.replace(
        "http://127.0.0.1:5174/app"
      );
      return null;
    }

    sessionStorage.setItem(
      "microlenz_session",
      JSON.stringify({
        access_token: session.access_token,
        user,
      })
    );

    return user;
  } catch {
    sessionStorage.removeItem("microlenz_session");
    window.location.replace(signinUrl);
    return null;
  }
}

export const router = createHashRouter([
  {
    path: "/",
    loader: requireAnalyst,
    element: <AppShell />,
    children: [
      {
        index: true,
        element: <DashboardPage />,
      },
      {
        path: "incidents",
        element: <MyQueuePage />,
      },
      {
        path: "escalated",
        element: <EscalationsPage />,
      },
      {
        path: "incident-reports",
        element: <IncidentReportsPage />,
      },
      {
        path: "audit-trail",
        element: <AuditTrailPage />,
      },
      {
        path: "notifications",
        element: <NotificationsPage />,
      },
      {
        path: "settings",
        element: <SettingsPage />,
      },
    ],
  },
]);