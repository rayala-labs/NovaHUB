/** Shared Monitoring status pills (Status, Components, How it works, Health rules). */
export const LABEL: Record<string, string> = { operational: "Operational", degraded_performance: "Degraded", partial_outage: "Partial outage", major_outage: "Major outage",
  under_maintenance: "Maintenance", unknown: "Unknown", not_applicable: "Not applicable" };
export const CLS: Record<string, string> = { operational: "spill-ok", degraded_performance: "spill-warn", partial_outage: "spill-bad", major_outage: "spill-bad",
  under_maintenance: "spill-warn", unknown: "spill-none", not_applicable: "spill-none" };
export const Pill = ({ s, title }: { s?: string | null; title?: string }) => <span className={`spill ${CLS[s ?? ""] ?? "spill-none"}`} title={title}><i />{s ? LABEL[s] ?? s : "No data"}</span>;
export type Site = { name: string; role: "primary" | "secondary"; default: "primary" | "secondary"; overridden: boolean; restricted: boolean };
export const RolePill = ({ role }: { role: string }) => <span className={`spill ${role === "primary" ? "spill-ok" : "spill-none"}`}><i />{role === "primary" ? "Primary" : "Secondary"}</span>;
