/** The top-bar health strip (Infra / Env / Monitoring). Each chip is red when a critical alarm is open in its area, amber for a
 * warning, green otherwise; already ENV / POD scoped by the caller. Monitoring follows the last Monitoring status of each component tile. */
import type { AlarmRow } from "../api/reachTypes";

export type AreaId = "infra" | "env" | "monitoring";
export type AreaLevel = "down" | "warn" | "ok" | "unknown";
export type AreaChip = { id: AreaId; label: string; title: string; level: AreaLevel; down: number; warn: number; top: string[]; href: string };

/** Alarm object kinds per area (the Hub alarm sources). */
export const AREA_KINDS: Record<"infra" | "env", string[]> = {
  infra: ["virtual-center", "vcenter", "vcenter-probe", "cluster", "esxi-host", "esxi", "datastore", "prism-central", "nutanix-cluster", "ahv-host", "nutanix-storage", "nutanix-alert", "connection-server", "cs", "gateway", "uag",
    "cert-tls", "ad-domain", "saml", "true-sso", "events-db"],
  env: ["pod", "license", "poller", "pool", "farm", "rds-host", "machine", "ge"]
};
export const AREA_LABEL: Record<AreaId, [string, string]> = { infra: ["Infra", "Infrastructure"], env: ["Env", "Environment"], monitoring: ["Monitoring", "Monitoring status"] };
const TOP = 5;

export function inArea(area: "infra" | "env", a: Pick<AlarmRow, "objectKind">): boolean {
  return AREA_KINDS[area].includes((a.objectKind || "").toLowerCase());
}

function chip(id: AreaId, down: number, warn: number, top: string[], href: string, known = true): AreaChip {
  const [label, name] = AREA_LABEL[id];
  const level: AreaLevel = !known ? "unknown" : down ? "down" : warn ? "warn" : "ok";
  const word = !known ? "no data" : down || warn ? `${down} critical, ${warn} warning` : "healthy";
  return { id, label, title: [`${name}: ${word}`, ...top].join("\n"), level, down, warn, top, href };
}

/** One chip per alarm area from the open alarms in scope; the tooltip lists the top components with issues (critical first). */
export function alarmChip(area: "infra" | "env", open: AlarmRow[] | null | undefined): AreaChip {
  const hits = (open ?? []).filter((a) => a.state === "open" && inArea(area, a) && (a.level === "down" || a.level === "warn"));
  const seen = new Set<string>();
  const top: string[] = [];
  for (const a of [...hits].sort((x, y) => (x.level === y.level ? 0 : x.level === "down" ? -1 : 1))) {
    const k = `${a.category}|${a.objectName}`;
    if (seen.has(k) || top.length >= TOP) continue;
    seen.add(k);
    top.push(`${a.level === "down" ? "Critical" : "Warning"}: ${a.objectName} (${a.category})`);
  }
  return chip(area, hits.filter((a) => a.level === "down").length, hits.filter((a) => a.level === "warn").length, top, `#/alarms/active/${area}`, open != null);
}

/** Monitoring: major/partial outage is critical, degraded is a warning, operational / maintenance is healthy. */
export function monitoringChip(tiles: { name: string; status: string | null }[] | null | undefined): AreaChip {
  const t = tiles ?? [];
  const lv = (s: string | null) => (s === "major_outage" || s === "partial_outage" ? "down" : s === "degraded_performance" ? "warn" : "ok");
  const bad = t.filter((x) => lv(x.status) !== "ok").sort((a, b) => (lv(a.status) === lv(b.status) ? 0 : lv(a.status) === "down" ? -1 : 1));
  const top = bad.slice(0, TOP).map((x) => `${lv(x.status) === "down" ? "Critical" : "Warning"}: ${x.name} (${(x.status || "").replace(/_/g, " ")})`);
  return chip("monitoring", bad.filter((x) => lv(x.status) === "down").length, bad.filter((x) => lv(x.status) === "warn").length, top, "#/monitoring/status", tiles != null);
}
