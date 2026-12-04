import { minutesOfDay } from "@/lib/time";

export const EVENT_TIMESTAMPS = {
  "INC-1042": {
    ts: (t) =>
      /^Successful login|02:10/.test(t)
        ? "10 Nov 2026, 02:10 local"
        : /^27 failed/.test(t)
          ? '10 Nov 2026, about 02:06 to 02:10 local (derived from "within 4 minutes")'
          : null,
    pre: [
      [
        minutesOfDay(2, 6),
        "Incident evidence",
        "Burst of failed logins begins: 27 failures within 4 minutes (start time derived from the incident evidence)",
        "C1",
      ],
      [
        minutesOfDay(2, 10),
        "Incident evidence",
        "Successful login immediately afterwards, outside normal hours (02:10 local)",
        "C2",
      ],
    ],
    neg: [
      {
        obs: "No password reset, MFA registration or method change, or Conditional Access policy change returned for the account (14-day look-back)",
        src: "Audit-log query",
        ts: "14 days up to incident time",
        sig: "Argues against persistence or account tampering through the identity provider.",
        concl:
          "None found in this query. Absence in logs does not prove it never happened.",
        k: "audit",
      },
      {
        obs: "No mailbox-rule creation, forwarding change, bulk download or sync activity returned for the account",
        src: "Microsoft 365 activity query",
        ts: "14 days up to incident time",
        sig: "Argues against mailbox abuse or data theft by this account.",
        concl:
          "None found in this query. Absence in logs does not prove it never happened.",
        k: "office",
      },
    ],
    unk: [
      "Post-login activity of the successful session (apps accessed, data touched) is not in the available data",
      "The 02:10 local event time has not been reconciled with the incident ingestion time (time zone offset unknown)",
    ],
  },
};
