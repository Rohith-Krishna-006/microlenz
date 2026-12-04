import { USE_MOCK_DATA } from "@microlenz/config";
import type { Incident, AuditInput, WorkspaceNotification } from "@/types/domain";
import { seedIncidents, seedNotifications } from "@/data/mock/incidents";
import { autoCloseFalsePositive, effectiveVerdict } from "@/domain/incidents";
import { CURRENT_ANALYST } from "@/domain/constants";
import { minutesOfDay } from "@/lib/time";
import { recordAudit } from "@/services/auditLog";

/** In-browser workspace store: the single source the UI reads through workspaceApi. */
export interface WorkspaceDatabase {
  incidents: Incident[];
  notifications: WorkspaceNotification[];
  /** Incident report (SIR email) drafts */
  reports: any[];
  /** Structured SIR documents keyed by incident id */
  sirs: Record<string, any>;
  /** SIR screenshot attachments keyed by incident id */
  shots: Record<string, any[]>;
  /** Logical clock for history entries */
  tick: number;
  ingestCursor: number;
}

export function createWorkspaceDatabase(): WorkspaceDatabase {
  // Demo mode starts with sample incidents; live mode starts empty and is filled by the API.
  const t = USE_MOCK_DATA ? seedIncidents() : [];
  const A = USE_MOCK_DATA ? seedNotifications() : [];
  t.forEach((e) => {
    if (e.v === "FP" && !e.fin) {
      autoCloseFalsePositive(e, "ai", e.t);
      A.push({
        text:
          e.id +
          " auto-closed as False Positive by the system. No analyst action required.",
        t: e.t,
        read: true,
        incidentId: e.id,
      });
    }
  });
  const database: WorkspaceDatabase = {
    incidents: t,
    notifications: A,
    reports: [],
    sirs: {},
    shots: {},
    tick: 0,
    ingestCursor: 0,
  };
  return database;
}
export const db = createWorkspaceDatabase();
export const nextTick = () => minutesOfDay(9, 30) + ++db.tick;
export const getIncident = (t: string): Incident => {
  const A = db.incidents.find((e) => e.id === t);
  if (!A) {
    throw new Error("Unknown incident " + t);
  }
  return A;
};
export const logAnalystAction = (t: Incident, A: string, e?: string) => {
  t.h.push({
    t: nextTick(),
    who: CURRENT_ANALYST,
    text: A,
    handledAt: Date.now(),
    verdictAtAction: effectiveVerdict(t),
  });
  t.au.push({
    t: nextTick(),
    who: CURRENT_ANALYST,
    text: (e || A) + " (audit)",
  });
};
export const pushNotification = (t: string, A?: string) => {
  db.notifications.unshift(
    A
      ? {
          text: t,
          t: nextTick(),
          read: false,
          incidentId: A,
        }
      : {
          text: t,
          t: nextTick(),
          read: false,
        },
  );
};
export const cloneList = (t) =>
  t.map((A) => ({
    ...A,
  }));
export function snapshotWorkspace() {
  const t = {};
  Object.keys(db.sirs).forEach((e) => {
    const r = db.sirs[e];
    t[e] = {
      info: r.info.map((n) => [n[0], n[1]]),
      secs: r.secs.map((n) => ({
        ...n,
        refs: [...n.refs],
      })),
      shots: cloneList(r.shots),
      final: r.final,
      t: r.t,
    };
  });
  const A = {};
  Object.keys(db.shots).forEach((e) => {
    A[e] = cloneList(db.shots[e]);
  });
  return {
    incidents: structuredClone(db.incidents),
    notifications: structuredClone(db.notifications),
    reports: structuredClone(db.reports),
    sirs: t,
    shots: A,
    clock: db.tick,
  };
}
export const workspaceListeners = new Set<() => void>();
export function subscribeWorkspace(t: () => void) {
  workspaceListeners.add(t);
  return () => {
    workspaceListeners.delete(t);
  };
}
export function commit(t?: AuditInput) {
  if (t) {
    recordAudit(t);
  }
  workspaceListeners.forEach((A) => A());
}

/** Live mode: replaces the in-browser workspace with data returned by the backend. */
export function hydrateWorkspace(data: Partial<WorkspaceDatabase>): void {
  if (data.incidents) db.incidents = data.incidents;
  if (data.notifications) db.notifications = data.notifications;
  if (data.reports) db.reports = data.reports;
  if (data.sirs) db.sirs = data.sirs;
  if (data.shots) db.shots = data.shots;
  commit();
}
