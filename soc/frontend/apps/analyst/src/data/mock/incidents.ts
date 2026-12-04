import type { Incident, Verdict, WorkspaceNotification } from "@/types/domain";
import { CLIENTS, CURRENT_ANALYST } from "@/domain/constants";
import {
  normaliseEngineeringEscalation,
  normaliseSmeEscalation,
} from "@/domain/escalations";
import { minutesOfDay } from "@/lib/time";

export function createIncident(
  t: string,
  A: string,
  e: string,
  r: Verdict,
  n: number,
  i: string,
  a: string | null,
  s: number,
  o: Record<string, any>,
): Incident {
  const g = (l) =>
    l.map(([h, B, f]) => ({
      t: h,
      who: B,
      text: f,
    }));
  return {
    id: t,
    d: A,
    cl: o.cl ?? CLIENTS[+t.slice(4) % 3],
    sev: e,
    v: r,
    c: n,
    st: i,
    o: a,
    t: s,
    receivedAt: Date.now(),
    fin: null,
    siemId: o.siemId ?? null,
    siemName: o.siemName ?? null,
    siemUrl: o.siemUrl ?? null,
    h: g(
      o.h ?? [
        [s, "System", "Incident ingested from live SIEM and classified (ticket)"],
      ],
    ),
    au: [
      {
        t: s,
        who: "System",
        text: "AI verdict " + r + " recorded (audit)",
      },
    ],
    chat: [],
    sme: o.sme ? normaliseSmeEscalation(o.sme) : null,
    esc: o.esc ?? null,
    ex: o.ex ? normaliseEngineeringEscalation(o.ex) : null,
    ev: o.ev,
    con: o.con,
    hyp: o.hyp,
    why: o.why,
    sim: o.sim,
    pb: o.pb,
    steps: o.steps,
    notes: [],
    um: false,
    auto: false,
    closure: null,
  };
}
export const makeIncident = createIncident;
export const seedIncidents = (t = Date.now()) =>
  [
    makeIncident(
      "INC-1042",
      "Multiple failed logins followed by a successful login",
      "High",
      "TP",
      0.91,
      "New",
      CURRENT_ANALYST,
      minutesOfDay(9, 2),
      {
        siemId: "sentinel",
        siemName: "Microsoft Sentinel",
        siemUrl:
          "https://portal.azure.com/#view/Microsoft_Azure_Security_Insights/IncidentDetailsBlade/incidentId/INC-88412",
        ev: [
          "27 failed logins within 4 minutes",
          "Successful login immediately afterwards",
          "Login from unfamiliar IP 185.220.x.x",
          "Unusual access time (02:10 local)",
          "?MFA bypass not yet confirmed",
        ],
        con: ["User has travelled before (VPN logs show prior foreign logins)"],
        hyp: "Likely password spray followed by credential reuse.",
        why: "Burst of failures then success from an IP on the threat feed matches playbook PB-07 (credential attack).",
        sim: "INC-0871 · 89% similar (same IP hit 2 VPN accounts in August)",
        pb: "PB-07 Credential attack",
        steps: [
          "Verify the source IP address",
          "Check whether the login matches the employee’s normal behaviour",
          "Review related authentication events",
          "Lock account and reset password if confirmed malicious",
        ],
      },
    ),
    makeIncident(
      "INC-1041",
      "Unusual outbound network traffic to flagged IP",
      "Critical",
      "TP",
      0.87,
      "In Progress",
      CURRENT_ANALYST,
      minutesOfDay(8, 40),
      {
        siemId: "rapid7",
        siemName: "Rapid7 InsightIDR",
        siemUrl:
          "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/INV-774910",
        esc: "Security/Network Engineer",
        ex: {
          by: CURRENT_ANALYST,
          to: "Security/Network Engineer",
          urg: "Critical",
          reason:
            "Confirmed beaconing to flagged IP; isolate host and block IP.",
          t: minutesOfDay(8, 50),
          st: "Investigating",
        },
        h: [
          [
            minutesOfDay(8, 40),
            "System",
            "Incident ingested from Rapid7 InsightIDR and classified (ticket)",
          ],
          [
            minutesOfDay(8, 50),
            CURRENT_ANALYST,
            "Escalated to Security/Network Engineer (Critical): Confirmed beaconing to flagged IP; isolate host and block IP.",
          ],
        ],
        ev: [
          "Beaconing every 60s to 185.220.x.x:443",
          "Destination on threat feed",
          "New service created on host 02:14",
        ],
        con: [],
        hyp: "Possible command-and-control channel.",
        why: "Periodic outbound connections to a flagged destination from a payment server.",
        sim: "INC-0933 · 81% similar",
        pb: "PB-12 C2 beaconing",
        steps: [
          "Confirm host owner",
          "Capture memory",
          "Escalate to Security Engineer for isolation and IP block",
        ],
      },
    ),
    makeIncident(
      "INC-1040",
      "Suspicious PowerShell execution (encoded command)",
      "Medium",
      "NR",
      0.55,
      "In Progress",
      CURRENT_ANALYST,
      minutesOfDay(8, 15),
      {
        siemId: "rapid7",
        siemName: "Rapid7 InsightIDR",
        siemUrl:
          "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/INV-774933",
        ev: [
          "Encoded PowerShell command observed",
          "?Parent process unknown",
          "?No matching playbook",
        ],
        con: ["Could be an admin maintenance script"],
        hyp: "Possibly living-off-the-land activity; insufficient to confirm.",
        why: "Confidence 0.55 sits in the 0.30–0.70 review band, so a human decision is required.",
        sim: "INC-0612 · 54% similar",
        pb: "None matched",
        steps: [
          "Identify parent process",
          "Ask the admin team about scheduled scripts",
          "Submit to SME if still unclear",
        ],
      },
    ),
    makeIncident(
      "INC-1037",
      "Port scan from approved vulnerability scanner",
      "Low",
      "FP",
      0.18,
      "New",
      null,
      minutesOfDay(7, 50),
      {
        siemId: "rapid7",
        siemName: "Rapid7 InsightIDR",
        siemUrl:
          "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/INV-774902",
        ev: [
          "Source is the approved vulnerability scanner",
          "Inside scheduled maintenance window",
          "Change ticket CHG-2231 found",
        ],
        con: [],
        hyp: "Routine authorised scan.",
        why: "Source, timing and change ticket all match an approved scan.",
        sim: "INC-0812 · 93% similar (FP)",
        pb: "PB-02 Scanner traffic",
        steps: ["No action required: closed automatically as False Positive"],
      },
    ),
    makeIncident(
      "INC-1036",
      "Unusual data download (14 GB overnight)",
      "High",
      "NR",
      0.48,
      "Pending SME Review",
      CURRENT_ANALYST,
      minutesOfDay(7, 20),
      {
        siemId: "sentinel",
        siemName: "Microsoft Sentinel",
        siemUrl:
          "https://portal.azure.com/#view/Microsoft_Azure_Security_Insights/IncidentDetailsBlade/incidentId/INC-88390",
        ev: [
          "14 GB downloaded overnight",
          "Restricted folders accessed",
          "?Destination unknown",
        ],
        con: [],
        hyp: "Possible data staging.",
        why: "Volume is abnormal but destination could not be established.",
        sim: "INC-0745 · 66% similar",
        pb: "PB-11 Data exfiltration",
        steps: ["Await SME decision"],
        sme: {
          by: CURRENT_ANALYST,
          who: "Dr. R. Iyer",
          pri: "High",
          st: "Pending Review",
          notes: "Need a second opinion on destination.",
          dec: null,
          expl: "",
          t: minutesOfDay(7, 30),
        },
        h: [
          [
            minutesOfDay(7, 20),
            "System",
            "Incident ingested from Microsoft Sentinel and classified (ticket)",
          ],
          [
            minutesOfDay(7, 30),
            CURRENT_ANALYST,
            "Submitted for SME review (ticket)",
          ],
        ],
      },
    ),
    makeIncident(
      "INC-1039",
      "Admin account activity after hours",
      "Medium",
      "NR",
      0.48,
      "New",
      CURRENT_ANALYST,
      minutesOfDay(6, 55),
      {
        siemId: "sentinel",
        siemName: "Microsoft Sentinel",
        siemUrl: null,
        ev: ["Added to Domain Admins at 02:10", "?No change ticket found"],
        con: [],
        hyp: "Possible privilege escalation.",
        why: "Sensitive change with missing approval record, but actor may be on call.",
        sim: "INC-0701 · 60% similar",
        pb: "PB-05 Privilege change",
        steps: ["Check with IT first", "Review actor’s new device"],
      },
    ),
    makeIncident(
      "INC-1038",
      "Potential phishing: credential-harvesting link clicked",
      "Medium",
      "TP",
      0.76,
      "New",
      "Priya N.",
      minutesOfDay(6, 30),
      {
        siemId: "rapid7",
        siemName: "Rapid7 InsightIDR",
        siemUrl:
          "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/INV-774802",
        ev: [
          "URL registered 2 days ago",
          "Lookalike of corporate SSO page",
          "User submitted credentials",
        ],
        con: [],
        hyp: "Credentials may be compromised.",
        why: "Lookalike domain and credential submission.",
        sim: "INC-0890 · 78% similar",
        pb: "PB-03 Phishing",
        steps: [
          "Reset user password",
          "Block URL",
          "Search mailbox for same message",
        ],
      },
    ),
    makeIncident(
      "INC-1035",
      "Activity from IP flagged by threat intel (CDN node)",
      "Low",
      "FP",
      0.12,
      "New",
      null,
      minutesOfDay(6, 5),
      {
        siemId: "rapid7",
        siemName: "Rapid7 InsightIDR",
        siemUrl:
          "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/INV-774755",
        h: [
          [
            minutesOfDay(6, 5),
            "System",
            "Incident ingested from Rapid7 InsightIDR and classified (ticket)",
          ],
        ],
        ev: ["IP belongs to a known CDN", "No payload anomalies"],
        con: [],
        hyp: "Shared CDN address flagged in error.",
        why: "Benign CDN range.",
        sim: "INC-0555 · 90% similar",
        pb: "PB-02",
        steps: ["No action required: closed automatically as False Positive"],
      },
    ),
    makeIncident(
      "INC-1033",
      "Activity from IP address flagged by threat intelligence",
      "Medium",
      "TP",
      0.82,
      "New",
      CURRENT_ANALYST,
      minutesOfDay(5, 40),
      {
        siemId: "sentinel",
        siemName: "Microsoft Sentinel",
        siemUrl:
          "https://portal.azure.com/#view/Microsoft_Azure_Security_Insights/IncidentDetailsBlade/incidentId/INC-88371",
        ev: [
          "Inbound sessions from flagged IP",
          "Three blocked firewall hits",
          "Targeted VPN gateway",
        ],
        con: [],
        hyp: "Reconnaissance before a login attempt.",
        why: "Threat feed match plus repeated gateway targeting.",
        sim: "INC-0871 · 72% similar",
        pb: "PB-07",
        steps: ["Block IP at firewall", "Monitor VPN logins"],
      },
    ),
  ].map((A) => ({
    ...A,
    receivedAt: t - (minutesOfDay(9, 30) - A.t) * 60000,
  }));
export const PROTECTED_FIELDS = {
  "INC-1042": [
    ["User account", "j.m***", "j.mathews"],
    ["Workstation", "WS-FIN-***", "WS-FIN-014"],
    ["Source IP", "185.220.x.x", "185.220.101.34"],
  ],
  "INC-1041": [
    ["Destination IP", "185.220.x.x", "185.220.101.34"],
    ["Initiating process", "b*****.exe", "beacon.exe"],
  ],
  "INC-1038": [
    ["User account", "(masked)", "r.sharma"],
    [
      "Phishing URL",
      "hxxps://sso-***",
      "https://sso-login-verify.example/auth",
    ],
  ],
  "INC-1033": [["Source IP", "185.220.x.x", "185.220.102.18"]],
};
export const AFFECTED_SUMMARY = {
  "INC-1042": [
    "User account: j.m*** (masked)",
    "Source IP address: 185.220.x.x",
    "Workstation: WS-FIN-*** (masked)",
  ],
  "INC-1041": [
    "Server: SRV-APP-07 (Payments service)",
    "Destination IP address: 185.220.x.x (port 443)",
  ],
  "INC-1038": [
    "User account that submitted credentials (masked)",
    "Lookalike corporate sign-in URL",
  ],
  "INC-1033": [
    "VPN gateway",
    "Source IP address: flagged external address (masked)",
  ],
};
export const SIEM_INTAKE_POOL: Array<Record<string, any>> = [
  {
    siemId: "rapid7",
    siemName: "Rapid7 InsightIDR",
    cl: "Meridian Health",
    d: "Unusual service account interactive logon outside change window",
    v: "NR",
    c: 0.52,
    url: "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/INV-774991",
    ev: [
      "Interactive logon by svc-backup",
      "?No active maintenance ticket linked",
    ],
    pb: "PB-05",
    steps: ["Confirm with infrastructure owner", "Submit to SME if unverified"],
  },
  {
    siemId: "sentinel",
    siemName: "Microsoft Sentinel",
    cl: "Helios Bank",
    d: "Impossible travel sign-in detected for corporate finance account",
    v: "TP",
    c: 0.84,
    url: "https://portal.azure.com/#view/Microsoft_Azure_Security_Insights/IncidentDetailsBlade/incidentId/INC-88459",
    ev: [
      "Sign-in from two distant geolocations within 18 minutes",
      "Unfamiliar ASN observed",
    ],
    pb: "PB-07",
    steps: ["Verify with user", "Revoke active session tokens"],
  },
  {
    siemId: "rapid7",
    siemName: "Rapid7 InsightIDR",
    cl: "Meridian Health",
    sev: "Low",
    d: "Scheduled authenticated vulnerability scan from approved scanner",
    v: "FP",
    c: 0.14,
    url: "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/INV-775012",
    ev: [
      "Source is the approved vulnerability scanner",
      "Inside scheduled maintenance window",
    ],
    pb: "PB-02",
    steps: ["No action required: closed automatically as False Positive"],
  },
];
export const seedNotifications = (): WorkspaceNotification[] => [
  {
    text: "Incident INC-1042 ingested from Microsoft Sentinel: failed logins then success",
    t: minutesOfDay(9, 2),
    read: false,
  },
  {
    text: "INC-1040 assigned to you",
    t: minutesOfDay(8, 15),
    read: false,
  },
  {
    text: "INC-1041 escalated incident updated by Security Engineer",
    t: minutesOfDay(8, 50),
    read: true,
  },
];
