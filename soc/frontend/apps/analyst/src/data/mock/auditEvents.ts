export const SEED_AUDIT_EVENTS: Array<{
  at: string;
  category: string;
  action: string;
  target: string;
  outcome?: "Completed" | "Failed";
}> = [
  {
    at: "2026-11-10T09:26:00+05:30",
    category: "Incident reports",
    action: "Saved SIR draft",
    target: "INC-1041",
  },
  {
    at: "2026-11-10T09:22:00+05:30",
    category: "Escalations",
    action: "Escalated to engineering",
    target: "INC-1041",
  },
  {
    at: "2026-11-10T09:18:00+05:30",
    category: "Incidents",
    action: "Added analyst note",
    target: "INC-1040",
  },
  {
    at: "2026-11-10T09:15:00+05:30",
    category: "Incidents",
    action: "Opened incident",
    target: "INC-1040",
  },
  {
    at: "2026-11-10T09:12:00+05:30",
    category: "Exports",
    action: "Exported CSV",
    target: "Client Statistics",
  },
  {
    at: "2026-11-10T09:09:00+05:30",
    category: "Notifications",
    action: "Marked notifications as read",
    target: "Notifications",
  },
  {
    at: "2026-11-10T08:42:00+05:30",
    category: "Incidents",
    action: "Opened incident",
    target: "INC-1041",
  },
  {
    at: "2026-11-10T08:40:00+05:30",
    category: "Workspace",
    action: "Opened page",
    target: "My Queue",
  },
];
