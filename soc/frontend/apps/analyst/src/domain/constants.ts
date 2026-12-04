import { getCurrentUser } from "@microlenz/auth";

/** Name of the signed-in analyst (from @microlenz/auth). */
export const CURRENT_ANALYST = getCurrentUser().name;
export const INCIDENT_STATUSES = ["Open", "In Progress", "Resolved", "Escalated"];
export const CLIENTS = ["Helios Bank", "Vertex Logistics", "Meridian Health"];
export const SIEM_SOURCES = [
  {
    id: "rapid7",
    name: "Rapid7 InsightIDR",
    shortName: "Rapid7",
    client: "Meridian Health",
    live: true,
    baseUrl: "https://us.idr.insight.rapid7.com/op/A1B2C3D4E5#/investigations/",
  },
  {
    id: "sentinel",
    name: "Microsoft Sentinel",
    shortName: "Sentinel",
    client: "Helios Bank · Vertex Logistics",
    live: true,
    baseUrl:
      "https://portal.azure.com/#view/Microsoft_Azure_Security_Insights/IncidentDetailsBlade/incidentId/",
  },
];
export const VERDICT_BADGE = {
  TP: "TRUE POSITIVE",
  FP: "FALSE POSITIVE",
  NR: "NEEDS REVIEW",
};
export const VERDICT_LABEL = {
  TP: "True Positive",
  FP: "False Positive",
  NR: "Needs Review",
};
