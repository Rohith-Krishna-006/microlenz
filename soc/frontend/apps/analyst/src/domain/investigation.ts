import { PROTECTED_FIELDS } from "@/data/mock/incidents";
import { EVENT_TIMESTAMPS } from "@/data/mock/investigation";
import { VERDICT_LABEL } from "@/domain/constants";
import { formatRaised } from "@/lib/time";

export const EVIDENCE_SIGNIFICANCE: [RegExp, string, string][] = [
  [
    /failed log/i,
    "A burst of failures is consistent with password guessing or spraying.",
    "A credential attack on the account is plausible; failures alone do not show whether a guess succeeded.",
  ],
  [
    /success/i,
    "A success right after a failure burst is what separates a failed attack from a possible account compromise.",
    "Treat as possible compromise until the login is verified with the user.",
  ],
  [
    /unfamiliar ip|flagged|threat/i,
    "The source is outside the account’s known pattern and is tied to a threat indicator.",
    "Raises suspicion; a reputation listing is not proof of malicious intent.",
  ],
  [
    /unusual.*time|after.?hours|overnight/i,
    "Off-hours activity raises suspicion but is also normal for travel or shift work.",
    "Supports suspicion only together with other indicators.",
  ],
  [
    /powershell|encoded/i,
    "Encoded commands can hide intent but are also used by admin tooling.",
    "Needs the decoded command and parent process before any conclusion.",
  ],
  [
    /download|exfil/i,
    "A large transfer could indicate staging or exfiltration, or a legitimate bulk job.",
    "Needs destination and user intent confirmed.",
  ],
  [
    /beacon|outbound|traffic/i,
    "Regular outbound traffic to a flagged address fits command-and-control behaviour.",
    "Plausible C2; confirm with host and process telemetry.",
  ],
  [
    /phish|credential-harvest|lookalike/i,
    "A lookalike sign-in page can capture credentials.",
    "Check whether credentials were submitted and reused.",
  ],
  [
    /admin|privilege|permission/i,
    "Privileged activity at unusual times can signal misuse of valid accounts.",
    "Verify with the account owner and change records.",
  ],
];
const MITRE_NAMES: Record<string, string> = {
  T1110: "Brute Force", T1078: "Valid Accounts", T1566: "Phishing", T1598: "Phishing for Information",
  T1071: "Application Layer Protocol (C2)", T1059: "Command and Scripting Interpreter", T1021: "Remote Services",
  T1190: "Exploit Public-Facing Application", T1189: "Drive-by Compromise", T1204: "User Execution",
  T1486: "Data Encrypted for Impact", T1567: "Exfiltration Over Web Service", T1041: "Exfiltration Over C2 Channel",
  T1048: "Exfiltration Over Alternative Protocol", T1114: "Email Collection", T1098: "Account Manipulation",
  T1550: "Use Alternate Authentication Material", T1558: "Steal or Forge Kerberos Tickets", T1003: "OS Credential Dumping",
  T1562: "Impair Defenses", T1070: "Indicator Removal", T1595: "Active Scanning", T1046: "Network Service Discovery",
  T1133: "External Remote Services", T1539: "Steal Web Session Cookie", T1621: "MFA Request Generation",
  T1105: "Ingress Tool Transfer", T0839: "Module Firmware (ICS)",
};
export function mitreTechniques(mitre?: string): string[] {
  const ids = Array.from(new Set((mitre || "").toUpperCase().match(/T\d{4}(?:\.\d{3})?/g) || []));
  return ids.map((id) => `${MITRE_NAMES[id.slice(0, 5)] ?? "MITRE technique"} (${id})`);
}
export const TECHNIQUE_RULES: [RegExp, string][] = [
  [
    /failed log|password spray|brute.?force|credential attack/i,
    "Brute Force / Password Spraying (T1110)",
  ],
  [/successful login|valid account/i, "Valid Accounts (T1078)"],
  [
    /beacon|outbound|command-and-control/i,
    "Application Layer Protocol, C2 (T1071)",
  ],
  [/phish|credential-harvest/i, "Phishing (T1566)"],
  [/powershell|encoded/i, "PowerShell (T1059.001)"],
  [/download|exfil/i, "Exfiltration (TA0010)"],
  [/admin|privilege/i, "Valid Accounts / privilege use (T1078)"],
];
export const STAGE_RULES: [RegExp, string][] = [
  [
    /failed log|password|credential attack|phish|credential-harvest/i,
    "Initial access / credential attack",
  ],
  [/powershell|encoded/i, "Execution"],
  [/beacon|outbound|command-and-control/i, "Command and control"],
  [/download|exfil/i, "Collection / exfiltration"],
  [/admin|privilege/i, "Privilege use / persistence"],
];
export const unmaskText = (t, A) =>
  (PROTECTED_FIELDS[t.id] || []).reduce(
    (e, r) => (r[1] === r[2] ? e : String(e).split(r[1]).join(r[2])),
    A,
  );
export function revealIps(t, A) {
  let e = String(A);
  (PROTECTED_FIELDS[t.id] || [])
    .filter(
      (n) => /\bIP\b/i.test(n[0]) && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(n[2]),
    )
    .forEach((n) => {
      if (n[1] && n[1] !== n[2]) {
        e = e.split(n[1]).join(n[2]);
      }
      if (e.includes("flagged external address (masked)")) {
        e = e.split("flagged external address (masked)").join(n[2]);
      }
    });
  return e;
}
export const ipIndicators = (t) =>
  (PROTECTED_FIELDS[t.id] || [])
    .filter((A) => /\bIP\b/i.test(A[0]) && /^\d{1,3}(\.\d{1,3}){3}$/.test(A[2]))
    .map((A) => ({
      m: A[1],
      r: A[2],
      role: /dest/i.test(A[0]) ? "destination" : "source",
    }));
export const ipPrefix = (t) => t.split(".").slice(0, 2).join(".");
export function findRelatedIncidents(t, A) {
  const e = ipIndicators(t);
  const r = [];
  A.filter((n) => n.id !== t.id).forEach((n) => {
    const i = ipIndicators(n);
    const a = i.find((o) => e.some((g) => g.r === o.r));
    if (a) {
      r.push({
        a: n,
        kind: "exact",
        ip: a.r,
        role: a.role,
      });
      return;
    }
    const s = i.find((o) => e.some((g) => ipPrefix(g.r) === ipPrefix(o.r)));
    if (s) {
      r.push({
        a: n,
        kind: "range",
        ip: s.r,
        role: s.role,
      });
    }
  });
  return r;
}
export const siemReference = (t) =>
  (/(INC|INV)-\d+/.exec(t.siemUrl || "") || [])[0] || "";
export const AUTH_PATTERN = /login|sign.?in|authent|credential|vpn|password/i;
export const evidenceSignificance = (t) => {
  const A = EVIDENCE_SIGNIFICANCE.find((e) => e[0].test(t));
  if (A) {
    return [A[0], A[1], A[2]];
  } else {
    return [
      0,
      "Significance has not been assessed in the available data.",
      "No conclusion beyond the recorded observation.",
    ];
  }
};
export const attackStage = (t) =>
  (STAGE_RULES.find((A) => A[0].test(t.d + " " + t.ev.join(" "))) || [
    0,
    "Stage not determined",
  ])[1];
export function buildInvestigation(t, A, e) {
  const r = (X) => (e ? revealIps(t, X) : t.um ? unmaskText(t, X) : X);
  const n = (X) => (e || t.um ? X.r : X.m);
  const i = t.id.slice(4);
  const a = ipIndicators(t);
  const s = findRelatedIncidents(t, A);
  const o = EVENT_TIMESTAMPS[t.id];
  const g = siemReference(t);
  const l = PROTECTED_FIELDS[t.id] || [];
  const h = l.find((X) => /User account/i.test(X[0]));
  const B = l.find((X) => /Workstation/i.test(X[0]));
  const f = h
    ? h[1] === "(masked)"
      ? "Masked account (see ticket)"
      : h[1]
    : "Not recorded";
  const d = B ? B[1] : "";
  const I = a.map(n);
  const E =
    [f !== "Not recorded" ? f : "", d, ...I].filter(Boolean).join(", ") ||
    "Not recorded";
  const w = (t.siemName || "SIEM") + (g ? " · " + g : "");
  const v = (X) =>
    (o && o.ts(X)) ||
    formatRaised(t) + " (incident ingestion time; event time not recorded)";
  const Q = (X, lA) =>
    lA.map((ZA, ne) => ({
      id: `EV-${i}-${X}${ne + 1}`,
      ...ZA,
    }));
  const m = (X) =>
    n({
      r: X.ip,
      m: ipIndicators(X.a).find((lA) => lA.r === X.ip)?.m ?? X.ip,
    });
  const p = Q(
    "C",
    t.ev
      .filter((X) => X[0] !== "?")
      .map((X) => {
        const lA = evidenceSignificance(X);
        return {
          obs: r(X),
          src: w,
          ts: v(X),
          ent: E,
          sig: lA[1],
          concl: lA[2],
        };
      }),
  );
  const G = [];
  if (t.hyp) {
    G.push({
      obs: "Hypothesis: " + r(t.hyp),
      src:
        "Rule-based analysis of incident evidence (" +
        (t.pb || "no playbook") +
        ")",
      ts: formatRaised(t),
      ent: E,
      sig: r(t.why || ""),
      concl: "A hypothesis, not a finding. Analyst validation is required.",
    });
  }
  s.forEach((X) =>
    G.push(
      X.kind === "exact"
        ? {
            obs: `The same IP ${m(X)} appears in ${X.a.id} (${X.a.d}) as the ${X.role}`,
            src: "Ticket record " + X.a.id,
            ts: formatRaised(X.a),
            ent: X.ip ? m(X) : "",
            sig: "A shared indicator may tie the incidents to one actor or infrastructure; shared IPs can also be unrelated.",
            concl:
              "Correlation, not proof of a common actor or a single attack chain.",
          }
        : {
            obs: `${X.a.id} involves an IP in the same ${ipPrefix(X.ip)}.x.x range`,
            src: "Ticket record " + X.a.id,
            ts: formatRaised(X.a),
            ent: "",
            sig: "Weak association: address ranges are shared by many unrelated parties.",
            concl: "Do not treat as linked without further evidence.",
          },
    ),
  );
  const S = t.sim && !/^none/i.test(t.sim) ? /INC-\d+/.exec(t.sim) : null;
  if (S) {
    G.push({
      obs: "Similar past incident noted: " + r(t.sim),
      src: "Similarity note on the ticket",
      ts: "Past record",
      ent: E,
      sig: "Past activity from the same indicator raises suspicion.",
      concl: "Similarity is not proof about the current incident.",
    });
  }
  const x = t.ev
    .filter((X) => X[0] === "?")
    .map((X) => ({
      obs: r(X.slice(1)),
      src: w,
      ts: formatRaised(t),
      ent: E,
      sig: "Not yet confirmed.",
      concl: "Cannot be used as a finding until verified.",
    }));
  (t.con || []).forEach((X) =>
    x.push({
      obs: "Conflicting indicator: " + r(X),
      src: "Ticket record",
      ts: "Not recorded",
      ent: E,
      sig: "Weighs against the malicious reading.",
      concl: "Must be weighed; it does not clear the incident on its own.",
    }),
  );
  ((o && o.unk) || []).forEach((X) =>
    x.push({
      obs: X,
      src: "Gap in available data",
      ts: "n/a",
      ent: E,
      sig: "Limits the conclusions that can be drawn.",
      concl: "Obtain this data before finalising conclusions.",
    }),
  );
  if (a.length) {
    x.push({
      obs: "IP geolocation, per-target attempt counts and threat-intel reputation scores were not retrieved",
      src: "Gap in available data",
      ts: "n/a",
      ent: I.join(", "),
      sig: "Limits the IP assessment.",
      concl: "Run the IP lookups before relying on reputation.",
    });
  }
  const b = {
    conf: p,
    sus: Q("S", G),
    neg: Q(
      "N",
      ((o && o.neg) || []).map((X) => ({
        ent: E,
        ...X,
      })),
    ),
    unv: Q("U", x),
  };
  const k = (X) =>
    [...b.conf, ...b.sus, ...b.neg, ...b.unv]
      .filter((lA) => X.test(lA.obs))
      .map((lA) => lA.id);
  const z = [];
  ((o && o.pre) || []).forEach((X) =>
    z.push({
      t: X[0],
      s: X[1],
      x: X[2],
      r: `EV-${i}-${X[3]}`,
    }),
  );
  t.h.forEach((X) =>
    z.push({
      t: X.t,
      s: X.who,
      x: X.text,
      r: "Ticket history " + t.id,
    }),
  );
  s.filter((X) => X.kind === "exact").forEach((X) =>
    X.a.h.forEach((lA) =>
      z.push({
        t: lA.t,
        s: lA.who,
        x: `[${X.a.id}] ${lA.text}`,
        r: "Related ticket " + X.a.id,
      }),
    ),
  );
  z.sort((X, lA) => X.t - lA.t);
  const J = z.map((X, lA) => ({
    ...X,
    ph:
      lA === 0
        ? "Initial detection"
        : lA === z.length - 1
          ? "Latest activity"
          : /escalat|resolv|contain|block|submitted/i.test(X.x)
            ? "Response / remediation"
            : "Progression",
    x: r(X.x),
  }));
  const L = [];
  const T = (X) =>
    (/(January|February|March|April|May|June|July|August|September|October|November|December)/.exec(
      X || "",
    ) || [])[1];
  if (S) {
    const X = A.find((lA) => lA.id === S[0]);
    L.push({
      id: S[0],
      title: X ? X.d : "Not recorded in the available records",
      date: X
        ? formatRaised(X)
        : T(t.sim)
          ? T(t.sim) + " (from the similarity note; year not recorded)"
          : "Not recorded",
      sim: r(t.sim),
      ind: "Only what the similarity note states",
      cls: X && X.fin ? VERDICT_LABEL[X.fin] : "Not recorded",
      steps: X ? X.h.map((lA) => lA.text).join("; ") : "Not recorded",
      find: X && X.closure ? X.closure.reason : "Not recorded",
      act: X && X.esc ? "Escalated to " + X.esc : "Not recorded",
      rel: "Reported overlap with the current indicator. The similarity score is an estimate and is not proof the incidents are related.",
      diff: X
        ? "Compare the full records."
        : "The full record is not in the available records, so differences cannot be assessed.",
    });
  }
  s.filter(
    (X) =>
      X.a.fin && X.a.st === "Resolved" && !L.some((lA) => lA.id === X.a.id),
  ).forEach((X) =>
    L.push({
      id: X.a.id,
      title: X.a.d,
      date: formatRaised(X.a),
      sim:
        X.kind === "exact"
          ? "Shares the IP " + X.ip
          : "Same address range only",
      ind: "IP overlap",
      cls: X.a.fin ? VERDICT_LABEL[X.a.fin] : "Not recorded",
      steps: X.a.h.map((lA) => lA.text).join("; "),
      find: X.a.closure ? X.a.closure.reason : "Not recorded",
      act: X.a.esc ? "Escalated to " + X.a.esc : "Not recorded",
      rel: "Overlapping indicator in a closed ticket.",
      diff: "Different incident type and scenario; similarity is not proof.",
    }),
  );
  const P = p.some((X) => /success/i.test(X.obs));
  const j = AUTH_PATTERN.test(t.d + " " + t.ev.join(" "));
  // Techniques reported by the detection (Rapid7 MITRE ids) come first; keyword rules only fill in when none are recorded.
  const reported = mitreTechniques(t.mitre);
  const F = reported.length
    ? reported
    : TECHNIQUE_RULES.filter((X) =>
        X[0].test(t.d + " " + t.ev.join(" ") + " " + (t.hyp || "")),
      ).map((X) => X[1]);
  const Z = s.find(
    (X) => X.kind === "exact" && X.a.ex && /confirm/i.test(X.a.ex.reason),
  );
  const W =
    "No evidence in the available data. Absence in logs is not proof it did not occur.";
  const rA = {
    susp: `${r(t.why || "No rationale recorded.")} (${p.length} confirmed observation(s), ${x.length} unverified or conflicting item(s))`,
    legit: (t.con || []).length
      ? t.con.map(r).join("; ") +
        ". These weigh toward a legitimate explanation and have not been ruled out."
      : "No contradicting indicators are recorded, but that does not rule out a legitimate explanation.",
    tech: F.length
      ? F.join("; ") +
        (reported.length
          ? " (reported by the detection; not yet confirmed by the analyst)"
          : " (hypotheses only, not confirmed techniques)")
      : "No technique mapping is possible from the recorded evidence.",
    comp: P
      ? "Possible, not confirmed: a successful authentication followed suspicious activity, but what the session did afterwards is not in the data."
      : "Not established by the available evidence.",
    lat:
      W +
      (Z
        ? ` ${Z.a.id} shows the same IP in outbound traffic from another asset; a link between the two assets is not established.`
        : ""),
    priv: W,
    exf: p.some((X) => /download|exfil/i.test(X.obs))
      ? "Possible (hypothesis): large transfer recorded; destination and intent are unverified."
      : W,
    ctl: x.some((X) => /MFA/i.test(X.obs))
      ? "Unknown: whether MFA or Conditional Access stopped the activity is not confirmed."
      : "Control effectiveness is not recorded for this incident.",
    verdict: `AI verdict ${VERDICT_LABEL[t.v]} (True Positive probability ${t.c.toFixed(2)}) is advisory. ${t.sev} severity or a high score is not proof of a True Positive; analyst validation of the evidence is required.`,
    next: (t.steps || []).map(r),
  };
  const gA = [
    ["Title of Incident", r(t.d)],
    ["Reference", g ? w : t.siemName || "Not recorded"],
    ["Client Name", t.cl],
    ["Date and Time of Incident Received", formatRaised(t)],
    ["Severity", t.sev],
    ["Case ID", t.id],
    ["User", f],
    ["IP Address", I.join(", ") || "Not recorded"],
    ["Defender Link", t.siemUrl || "Not linked"],
  ];
  const fA = p.filter((X) => AUTH_PATTERN.test(X.obs));
  const wA = (t.ev.map((X) => /^(\d+) failed/.exec(X)).find(Boolean) || [])[1];
  const R = [];
  R.push({
    k: "B",
    t: "Synopsis",
    st: "Recorded",
    refs: p.map((X) => X.id),
    txt: `SOC identified "${r(t.d)}" (${t.id}, ${t.sev} severity), received ${formatRaised(t)}${t.siemName ? " from " + t.siemName : ""}. Affected entities: ${E}.

Suspicious activity recorded: ${p.length ? p.map((X) => X.obs).join("; ") + "." : "none recorded."}

${s.length ? "Contributing incidents: " + s.map((X) => `${X.a.id} (${X.kind === "exact" ? "shared IP" : "same address range, weak"})`).join(", ") + "." : "No other contributing incidents were identified in the available records."}

Current security assessment: ${rA.verdict} ${t.fin ? "Final ticket verdict: " + VERDICT_LABEL[t.fin] + "." : "The ticket has no final verdict yet."} ${x.length ? "Open unknowns are listed under unverified information and must be resolved before conclusions are final." : ""}`,
  });
  R.push({
    k: "C",
    t: "Incidents Involved",
    st: "Recorded",
    refs: [],
    txt: `- ${t.id}: ${r(t.d)}. Probable stage (hypothesis): ${attackStage(t)}.
${
  s.length
    ? s.map(
        (X) =>
          `- ${X.a.id}: ${X.a.d}. ${X.kind === "exact" ? `Linked because the same IP ${X.ip} appears as its ${X.role}.` : "Only the address range matches (weak)."} Probable stage (hypothesis): ${attackStage(X.a)}. This is a correlation, not proof of one attack chain.`,
      ).join(`
`)
    : "- No other related incidents were found in the available records."
}`,
  });
  R.push({
    k: "D",
    t: "Sign-in Analysis",
    st: fA.length ? "Partial" : "No telemetry",
    refs: fA.map((X) => X.id),
    txt: fA.length
      ? `Review of the authentication activity recorded for ${f}: ${fA.map((X) => X.obs).join("; ")}.${wA ? ` ${wA} failed attempts were followed by a successful sign-in, so blocked and successful activity are both present.` : ""}

Interpretation: the pattern fits a credential attack followed by possible account access, but sign-in alone does not confirm compromise.

Not recorded in the available data and not assumed: geolocation, application, device and OS, browser, authentication method, Conditional Access results.`
      : "This incident is not authentication-based and no sign-in telemetry was attached. Sign-in activity for the entities involved was not reviewed; this is not evidence that none exists.",
  });
  const nA = a.length
    ? a.map((X) => {
        const lA = n(X);
        const ZA = s.filter((ue) => ue.ip === X.r && ue.kind === "exact");
        const ne =
          [
            t.why ? r(t.why).replace(/\.$/, "") : "",
            wA ? wA + " failed attempts then a success" : "",
            ZA.length
              ? "also seen in " + ZA.map((ue) => ue.a.id).join(", ")
              : "",
          ]
            .filter(Boolean)
            .join("; ") || "none recorded";
        return `IP ${lA} (${X.role}):
- Malicious: ${Z && ZA.some((ue) => ue.a === Z.a) ? `${Z.a.id} escalation records confirmed beaconing to this IP (analyst-recorded; not independently verified here).` : "Not confirmed as malicious by the available evidence."}
- Suspicious: ${ne}.
- Unverified: geolocation, per-target attempt counts, threat-intel reputation, Conditional Access outcome.`;
      }).join(`

`)
    : "No source or destination IP addresses are recorded for this incident.";
  R.push({
    k: "E",
    t: "IP-Based Authentications",
    st: a.length ? "Partial" : "No telemetry",
    refs: k(/IP|login/i),
    txt: nA,
  });
  const MA = (X) => b.neg.filter((lA) => lA.k === X);
  const YA = p.filter((X) => /admin|privilege|permission|account/i.test(X.obs));
  R.push({
    k: "F",
    t: "Audit Activity",
    st: YA.length || MA("audit").length ? "Partial" : "No telemetry",
    refs: [...YA, ...MA("audit")].map((X) => X.id),
    txt:
      (YA.length
        ? `${"Recorded: " + YA.map((X) => X.obs).join("; ")}.

`
        : "") +
      (MA("audit").length
        ? MA("audit").map((X) => `${X.obs}. ${X.concl}`).join(`
`)
        : "No audit telemetry (password resets, MFA changes, Conditional Access changes, account modifications, privilege changes) was available. Telemetry shows no evidence of such activity, but absence in logs is not proof it did not occur."),
  });
  const DA = p.filter((X) =>
    /mailbox|forward|email|sharepoint|onedrive|download|file/i.test(X.obs),
  );
  R.push({
    k: "G",
    t: "Office Activity",
    st: DA.length || MA("office").length ? "Partial" : "No telemetry",
    refs: [...DA, ...MA("office")].map((X) => X.id),
    txt:
      (DA.length
        ? `${"Recorded: " + DA.map((X) => X.obs).join("; ")}.

`
        : "") +
      (MA("office").length
        ? MA("office").map((X) => `${X.obs}. ${X.concl}`).join(`
`)
        : "No Microsoft 365 activity (mailbox rules, forwarding, file downloads or sync, exfiltration indicators) was available. This is not evidence that none occurred."),
  });
  R.push({
    k: "H",
    t: "Risk Events",
    st: "No telemetry",
    refs: [],
    txt: "No identity risk detections (type, risk level, IP, time, status) are present in the available data, so their relationship to the sign-in activity cannot be assessed. The status of any detection is unknown, not assumed dismissed or remediated.",
  });
  const dA = (t.con || []).filter((X) => /travel/i.test(X));
  R.push({
    k: "I",
    t: "Travel Update",
    st: dA.length ? "Partial" : "No telemetry",
    refs: k(/travel/i),
    txt: dA.length
      ? `Recorded: ${dA.map(r).join("; ")}. Past foreign logins show travel is plausible for this user. It does not confirm that this login was legitimate, and no approved travel exception list was available to check against the login time and location. Unauthorised access is not assumed.`
      : "No approved travel or exception list was available to correlate with sign-in locations and times. Impossible travel and unfamiliar locations could not be assessed, and unauthorised access is not assumed.",
  });
  R.push({
    k: "J",
    t: "Screenshots",
    st: "Optional",
    refs: [],
    txt: "",
  });
  const yA = [];
  (t.steps || [])
    .filter((X) => !t.esc || !/^escalate/i.test(X))
    .forEach((X) => yA.push(r(X)));
  if (t.v === "FP") {
    yA.push(
      "No containment is recommended on current evidence. Keep the closure reason and notes documented.",
    );
  } else {
    if (j && P) {
      yA.push(
        "Revoke active sessions and tokens for " +
          f +
          " if the user cannot confirm the login.",
      );
    }
    if (Z && a.length && Z.a.ex) {
      yA.push(
        `Block ${n(a.find((X) => X.r === Z.ip) || a[0])} at the perimeter, coordinated with ${Z.a.ex.to}; justified by ${Z.a.id} (analyst-recorded confirmed beaconing).`,
      );
    }
    if (d) {
      yA.push(
        `Investigate endpoint ${d} for activity after the login (process, network and file telemetry).`,
      );
    }
    if (x.length) {
      yA.push(
        "Run deeper log analysis to resolve the unverified items listed above (post-login activity, IP reputation, geolocation).",
      );
    }
    if (dA.length) {
      yA.push(
        "Ask the user whether they were travelling at the time and check the approved travel list.",
      );
    }
  }
  R.push({
    k: "K",
    t: "Recommendations",
    st: "Recorded",
    refs: [],
    txt: yA.map((X, lA) => `${lA + 1}. ${X}`).join(`
`),
  });
  return {
    info: gA,
    secs: R,
    tl: J,
    ev: b,
    hist: L,
    as: rA,
    rel: s,
  };
}
