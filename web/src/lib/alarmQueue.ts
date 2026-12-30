import type { AlarmRow } from "../api/reachTypes";

/** Work queues for the Alarms page. Config is posture (a pool left disabled). Act now is broken. Today is the rest. */
export type AlarmQueue = "now" | "today" | "config";
/** Active Alarms scope — Infra hosts vs pool/machine noise. */
export type AlarmScope = "infra" | "pools" | "other";

const CONFIG = new Set(["disabled", "provisioning-disabled", "snapshot-drift", "host-snapshot-drift"]);
/** These repeat a disabled pool. They stay on the pool page and move to Config while that pool is disabled. */
const QUIET_WHEN_OFF = new Set(["low-capacity", "lowfree", "problem-machines", "image-pending", "provisioning-disabled", "snapshot-drift", "host-snapshot-drift"]);
const NOW = new Set(["hardware", "ome", "unreachable", "state", "provisioning-error", "image-push-failed", "status", "connection"]);
const POOLS = new Set(["pool", "farm", "machine", "rds-host", "rds"]);
/** Keep in sync with AREA_KINDS.infra in areaHealth.ts. */
const INFRA = new Set([
  "virtual-center", "vcenter", "vcenter-probe", "cluster", "esxi-host", "esxi", "datastore",
  "prism-central", "nutanix-cluster", "ahv-host", "nutanix-storage", "nutanix-alert",
  "connection-server", "cs", "gateway", "uag", "cert-tls", "ad-domain", "saml", "true-sso", "events-db",
]);

export const QUEUE_LABEL: Record<AlarmQueue, string> = { now: "Act now", today: "Today", config: "Config" };
export const SCOPE_LABEL: Record<AlarmScope | "all", string> = { infra: "Infra", pools: "Pools", other: "Other", all: "All" };

function tail(code: string): string {
  const c = code.toLowerCase();
  return c.split(".").pop() || c;
}

function hit(code: string, set: Set<string>): boolean {
  const c = code.toLowerCase();
  return set.has(c) || set.has(tail(c)) || (set === NOW && c.includes("unreachable"));
}

/** Object ids that have an open "disabled" alarm. Keyed lower-case. */
export function disabledObjects(rows: AlarmRow[]): Set<string> {
  const ids = new Set<string>();
  for (const a of rows) {
    if (a.state === "open" && hit(a.code, new Set(["disabled"]))) ids.add((a.objectId || "").toLowerCase());
  }
  return ids;
}

export function alarmQueue(a: AlarmRow, off: Set<string>): AlarmQueue {
  if (hit(a.code, CONFIG)) return "config";
  if (off.has((a.objectId || "").toLowerCase()) && hit(a.code, QUIET_WHEN_OFF)) return "config";
  if (a.level === "down" || hit(a.code, NOW)) return "now";
  return "today";
}

/** Pools and machines vs infrastructure hosts (ESXi, vCenter, CS, UAG, …). */
export function alarmScope(a: Pick<AlarmRow, "objectKind">): AlarmScope {
  const k = (a.objectKind || "").toLowerCase();
  if (POOLS.has(k)) return "pools";
  if (INFRA.has(k)) return "infra";
  return "other";
}
