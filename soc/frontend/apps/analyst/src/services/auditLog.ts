import { getCurrentUser } from "@microlenz/auth";
import { USE_MOCK_DATA } from "@microlenz/config";
import type { AuditEvent, AuditInput } from "@/types/domain";
import { SEED_AUDIT_EVENTS } from "@/data/mock/auditEvents";
export const AUDIT_CATEGORIES = [
  "Workspace",
  "Incidents",
  "Escalations",
  "Incident reports",
  "Notifications",
  "Settings",
  "Exports",
];
// Demo and live audit trails are stored separately so demo entries never mix with real ones.
export const AUDIT_STORAGE_KEY = USE_MOCK_DATA
  ? "mlz-analyst-audit-v1"
  : "mlz-analyst-audit-live-v1";
export function loadAuditLog(): AuditEvent[] {
  try {
    const t = JSON.parse(localStorage.getItem(AUDIT_STORAGE_KEY) ?? "null");
    if (
      Array.isArray(t) &&
      t.every(
        (A) =>
          A &&
          typeof A.id == "string" &&
          Number.isFinite(A.at) &&
          typeof A.actor == "string" &&
          AUDIT_CATEGORIES.includes(A.category) &&
          typeof A.action == "string" &&
          typeof A.target == "string" &&
          ["Completed", "Failed"].includes(A.outcome),
      )
    ) {
      return t.map((A) => ({
        ...A,
        target: A.target.replace(/\bALT-(?=\d+\b)/g, "INC-"),
      }));
    }
  } catch {}
  if (!USE_MOCK_DATA) return [];
  return SEED_AUDIT_EVENTS.map(({ at, ...A }, e) => ({
    ...A,
    id: "initial-" + e,
    at: Date.parse(at),
    actor: getCurrentUser().name,
    outcome: A.outcome ?? "Completed",
  }));
}
export let auditLog = loadAuditLog();
export const auditListeners = new Set<() => void>();
export const getAuditLog = () => auditLog;
export function subscribeAudit(t: () => void) {
  auditListeners.add(t);
  return () => {
    auditListeners.delete(t);
  };
}
export function recordAudit(t: AuditInput): void {
  auditLog = [
    {
      ...t,
      id:
        globalThis.crypto?.randomUUID?.() ??
        String(Date.now()) + "-" + auditLog.length,
      at: Date.now(),
      actor: getCurrentUser().name,
      outcome: t.outcome ?? "Completed",
    },
    ...auditLog,
  ];
  try {
    localStorage.setItem(AUDIT_STORAGE_KEY, JSON.stringify(auditLog));
  } catch {}
  auditListeners.forEach((A) => A());
}
