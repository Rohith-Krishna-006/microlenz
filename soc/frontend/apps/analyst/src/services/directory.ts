import { useQuery } from "@tanstack/react-query";
import { api } from "@microlenz/api-client";
import { isLive } from "@/services/backendSync";

/** A person you can transfer or escalate to. E-mail is the routing key: the escalation lands on that person's SME/Lead page. */
export interface Person {
  name: string;
  email: string;
  oid?: string;
  shift?: string;
}
export interface Directory {
  analysts: Person[];
  sme: Person[];
  lead: Person[];
}
export type EscalationRole = "SME" | "Lead";
export const ESCALATION_ROLES: EscalationRole[] = ["SME", "Lead"];

/** Demo directory (live mode reads config/analysts.yml through GET /v1/directory). */
const DEMO_DIRECTORY: Directory = {
  analysts: [
    { name: "Priya N.", email: "priya.n@microlenz.example", shift: "Morning" },
    { name: "Arjun K.", email: "arjun.k@microlenz.example", shift: "Night" },
  ],
  sme: [
    { name: "Dr. R. Iyer", email: "r.iyer@microlenz.example", shift: "Morning" },
    { name: "Kavya Menon", email: "kavya.menon@microlenz.example", shift: "Night" },
  ],
  lead: [{ name: "Vikram Rao", email: "vikram.rao@microlenz.example", shift: "All" }],
};

export function useDirectory(): Directory {
  const { data } = useQuery({
    queryKey: ["directory"],
    queryFn: async () => (isLive() ? api.get<Directory>("/directory") : DEMO_DIRECTORY),
    initialData: isLive() ? undefined : DEMO_DIRECTORY,
    staleTime: 60000,
  });
  return data ?? { analysts: [], sme: [], lead: [] };
}

export const peopleFor = (d: Directory, role: EscalationRole) => (role === "Lead" ? d.lead : d.sme);
export const personLabel = (p: Person) => `${p.name} · ${p.email}${p.shift ? " · " + p.shift : ""}`;
