/**
 * Domain model of the analyst workspace.
 *
 * Field names are kept short because they match the payloads the workspace
 * already works with; each one is documented here so the backend API can
 * return the same shape.
 */

export type Verdict = "TP" | "FP" | "NR"; // True Positive, False Positive, Needs Review
export type Severity = "Critical" | "High" | "Medium" | "Low";
export type IncidentStatus =
  | "New"
  | "In Progress"
  | "Pending SME Review"
  | "Escalated"
  | "Resolved"
  | string;

/** Minutes since midnight (e.g. 9:02 → 542). */
export type ClockMinutes = number;

/** One line of ticket history or the audit trail. */
export interface HistoryEntry {
  t: ClockMinutes;
  who: string;
  text: string;
  handledAt?: number;
  verdictAtAction?: Verdict;
}

export interface AnalystNote {
  t: ClockMinutes;
  by: string;
  text: string;
  [key: string]: any;
}

/** Escalation status key: aw awaiting · ur under review · ai info required · dp decision provided · rt returned · rc closed */
export type EscalationKey = "aw" | "ur" | "ai" | "dp" | "rt" | "rc";

export interface EscalationUpdate {
  t: ClockMinutes;
  by: string;
  /** comment */
  cm: string;
  /** action requested */
  act: string;
}

/** Engineering escalation (incident.ex) or SME review (incident.sme). */
export interface Escalation {
  ek: EscalationKey;
  /** Human-readable status label */
  st: string;
  /** Last update */
  lu: EscalationUpdate;
  t: ClockMinutes;
  by?: string;
  /** Engineering: team escalated to */
  to?: string;
  /** Engineering: urgency */
  urg?: string;
  reason?: string;
  /** SME: reviewer */
  who?: string;
  pri?: string;
  notes?: string;
  dec?: Verdict | null;
  expl?: string;
  /** SME decision reviewed by the analyst */
  rev?: boolean;
  [key: string]: any;
}

export interface IncidentClosure {
  t: ClockMinutes;
  by: string;
  [key: string]: any;
}

export interface Incident {
  id: string;
  /** Title / description */
  d: string;
  /** Client name */
  cl: string;
  sev: Severity | string;
  /** AI verdict */
  v: Verdict;
  /** MITRE ATT&CK technique ids reported by the detection, e.g. "T1566.002" */
  mitre?: string;
  /** Epoch ms when the source raised it (backend incidents) */
  raisedAt?: number;
  /** Model probability that the incident is a True Positive, 0–1 (TP >= 0.70, FP <= 0.30, otherwise Needs Review) */
  c: number;
  st: IncidentStatus;
  /** Owner (analyst name) or null when unassigned */
  o: string | null;
  /** Raised at (minutes of day) */
  t: ClockMinutes;
  receivedAt: number;
  assignedAt?: number;
  /** Final analyst/SME classification */
  fin: Verdict | null;
  siemId: string | null;
  siemName: string | null;
  siemUrl: string | null;
  /** Ticket history */
  h: HistoryEntry[];
  /** Audit entries */
  au: HistoryEntry[];
  chat: unknown[];
  sme: Escalation | null;
  /** Team the incident was escalated to */
  esc: string | null;
  /** Engineering escalation */
  ex: Escalation | null;
  /** Evidence lines; a leading "?" marks unverified evidence */
  ev: string[];
  /** Conflicting indicators */
  con: string[];
  /** Hypothesis */
  hyp: string;
  /** Why the AI reached its verdict */
  why: string;
  /** Similar past incident */
  sim: string;
  /** Playbook id */
  pb: string;
  steps: string[];
  notes: AnalystNote[];
  /** Protected fields currently unmasked */
  um: boolean;
  /** Auto-closed by the system */
  auto: boolean;
  closure: IncidentClosure | null;
  [key: string]: any;
}

/** Legacy in-app status notification (kept for the audit/escalation flows). */
export interface WorkspaceNotification {
  text: string;
  t: ClockMinutes;
  read: boolean;
  incidentId?: string;
  kind?: string;
  detail?: Record<string, unknown>;
}

export interface AuditEvent {
  id: string;
  /** Epoch milliseconds */
  at: number;
  actor: string;
  category: string;
  action: string;
  target: string;
  outcome: "Completed" | "Failed";
}

/** What callers pass to recordAudit(); id/at/actor are filled in. */
export interface AuditInput {
  category: string;
  action: string;
  target: string;
  outcome?: "Completed" | "Failed";
}

/** Mail / Teams message shown under the bell. */
export interface InboxMessage {
  id: string;
  src: "mail" | "teams";
  from: string;
  /** Mail: sender address */
  addr?: string;
  /** Mail: subject */
  subj?: string;
  /** Teams: sender role */
  role?: string;
  /** Teams: channel or chat */
  ch?: string;
  body: string;
  /** Epoch milliseconds */
  t: number;
  read: boolean;
  /** Incident the message is about */
  incidentId?: string;
}

/** Whole-SOC 24-hour snapshot shown in the Incident activity overview. */
export interface OverviewSnapshot {
  /** Update time (epoch ms) */
  at: number;
  /** True Positives */
  tp: number;
  /** False Positives */
  fp: number;
  /** New incidents awaiting first assessment */
  nw: number;
  /** Pending further assessment */
  pend: number;
  /** Increments on every update (restarts the typewriter) */
  v: number;
  /** Sentences written by the backend (LLM, from counts only); used when present */
  lines?: string[];
  /** Refreshed manually rather than by the 30-minute schedule */
  manual?: boolean;
}
