import type { InboxMessage } from "@/types/domain";

/** Timestamp for today at hh:mm (local time). */
export const todayAt = (h: number, m: number): number => {
  const d = new Date();
  d.setHours(h, m, 0, 0);
  return d.getTime();
};

/** Demo Outlook / Teams messages shown under the bell. */
export const SEED_INBOX_MESSAGES: InboxMessage[] = [
  {
    id: "m1",
    src: "mail",
    from: "Helios Bank SecOps",
    addr: "secops@helios-bank.example",
    subj: "RE: INC-1042 failed logins followed by a successful sign-in",
    body: "Hi Anika,\n\nThanks for flagging this. We have reset the password for the affected account on our side. Can you confirm whether the successful sign-in at 02:10 actually reached any internal applications? Our compliance team needs this before noon.\n\nRegards,\nHelios Bank Security Operations",
    t: todayAt(9, 24),
    read: false,
    incidentId: "INC-1042",
  },
  {
    id: "t1",
    src: "teams",
    from: "Priya Nair",
    role: "SOC Lead",
    ch: "SOC L1 · Triage",
    body: "@Anika can you prioritise INC-1040 before 11:00? The client has a call with us at 11:30 and wants a first verdict.",
    t: todayAt(9, 18),
    read: false,
    incidentId: "INC-1040",
  },
  {
    id: "t2",
    src: "teams",
    from: "Dr. R. Iyer",
    role: "SME",
    ch: "Direct message",
    body: "Had a look at the destination on INC-1041. It matches known command-and-control infrastructure. I have left notes on the ticket; ping me if you need a second review.",
    t: todayAt(8, 55),
    read: false,
    incidentId: "INC-1041",
  },
  {
    id: "t3",
    src: "teams",
    from: "Karthik S",
    role: "Security/Network Engineer",
    ch: "SOC · Escalations",
    body: "Host isolated for INC-1041 and the flagged IP is blocked at the perimeter firewall. Moving the escalation to Investigating.",
    t: todayAt(8, 50),
    read: true,
    incidentId: "INC-1041",
  },
  {
    id: "m2",
    src: "mail",
    from: "Vertex Logistics Security",
    addr: "security@vertex-logistics.example",
    subj: "Planned maintenance tonight 22:00 to 23:30",
    body: "Hello SOC team,\n\nScheduled patching will run on the warehouse management servers tonight between 22:00 and 23:30. Expect reboot and service restart incidents during this window.\n\nThanks,\nVertex Logistics IT Security",
    t: todayAt(8, 31),
    read: true,
  },
  {
    id: "m3",
    src: "mail",
    from: "Meridian Health IT Security",
    addr: "it-security@meridian-health.example",
    subj: "Request: weekly incident summary",
    body: "Hi,\n\nCould you include the false positive breakdown in this week's incident summary? Our leadership review is on Friday.\n\nThank you,\nMeridian Health IT Security",
    t: todayAt(7, 50),
    read: true,
  },
];

/** Demo messages that "arrive" 45 s and 2.5 min after the page opens. */
export const INCOMING_DEMO_MESSAGES: Omit<InboxMessage, "t">[] = [
  {
    id: "m4",
    src: "mail",
    from: "Helios Bank SecOps",
    addr: "secops@helios-bank.example",
    subj: "Follow-up: INC-1042 user confirmation",
    body: "Hi Anika,\n\nThe account owner confirms they did not sign in at 02:10. Please treat this as unauthorised access and advise on next steps.\n\nRegards,\nHelios Bank Security Operations",
    read: false,
    incidentId: "INC-1042",
  },
  {
    id: "t4",
    src: "teams",
    from: "Priya Nair",
    role: "SOC Lead",
    ch: "SOC L1 · Triage",
    body: "Thanks for the update. Please send the SIR draft for INC-1041 to me for review once it is ready.",
    read: false,
    incidentId: "INC-1041",
  },
];
