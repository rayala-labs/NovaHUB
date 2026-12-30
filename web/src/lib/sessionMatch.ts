/** Which session rows a detail page's Sessions tab lists, and the counts its stat strip shows. Pure functions. Horizon's per-pod
 * session list carries the desktop pool, farm and RDS host, never a Global Entitlement id. A GE's sessions are therefore the
 * sessions of its local pools on every pod (desktop GE), or of its application pools on each pod (application GE). */
import type { SessionRow } from "../types";

export type SessionScope = {
  kind: string;
  sessionField?: string | null;
  sessionValues: string[];
  sessionPools?: string[];
  sessionApps?: { podId?: string | null; podName?: string | null; names: string[] }[];
};

const low = (v: unknown) => String(v ?? "").trim().toLowerCase();

/** Host, FQDN, or the same appliance with a padded trailing number (lab-uag1 and lab-uag01). */
function sameHost(a: string, b: string) {
  if (a === b || a.startsWith(b + ".") || b.startsWith(a + ".")) return true;
  const [s, l] = a.length <= b.length ? [a, b] : [b, a];
  if (s.length >= 8 && l.startsWith(s) && /^\d/.test(l.slice(s.length))) return true;
  // NetBIOS-style short form ends mid-number: …SG1 vs …SG01 share the letter prefix and the integer suffix.
  const parts = (x: string) => {
    const m = x.match(/^(.+?)(\d+)$/);
    return m && m[1].length >= 8 ? { p: m[1], n: Number(m[2]) } : null;
  };
  const pa = parts(a), pb = parts(b);
  return !!(pa && pb && pa.p === pb.p && pa.n === pb.n);
}

function fieldMatch(s: SessionRow, field: string, values: string[]) {
  // A session's podId can be the broker's pod id rather than ours; the pod name is the same everywhere, so a pod also matches by name.
  if (field === "podId" && s.podName && values.some((x) => low(x) === low(s.podName))) return true;
  // Horizon: host_name/name, address/IP, or domain_name (often the only place the UAG name appears).
  const keys = field === "gatewayHost" ? ["gatewayHost", "gatewayAddress", "gatewayDomain"] : [field];
  return keys.some((key) => {
    const v = low((s as Record<string, unknown>)[key]);
    if (!v) return false;
    return values.some((x) => {
      const w = low(x);
      return field === "gatewayHost" ? sameHost(v, w) : v === w;
    });
  });
}

/** An application session's names: Horizon's application_names arrive joined as desktopName. */
export const appNames = (s: SessionRow) => String(s.desktopName ?? "").split(",").map(low).filter(Boolean);

export function sessionMatches(s: SessionRow, d: SessionScope): boolean {
  if (d.kind === "ge") {
    if (fieldMatch(s, "globalEntitlement", d.sessionValues)) return true;
    const pools = new Set((d.sessionPools ?? []).map(low));
    if (s.desktopPoolId && pools.has(low(s.desktopPoolId))) return true;
    const apps = d.sessionApps ?? [];
    if (apps.length && (s.sessionType ?? "").toUpperCase() !== "DESKTOP") {
      const names = appNames(s);
      return names.length > 0 && apps.some((a) => (low(a.podId) === low(s.podId) || (!!a.podName && low(a.podName) === low(s.podName))) && names.some((n) => a.names.map(low).includes(n)));
    }
    return false;
  }
  return !!d.sessionField && fieldMatch(s, d.sessionField, d.sessionValues);
}

export function sessionsFor(rows: SessionRow[], d: SessionScope): SessionRow[] {
  return d.kind === "pod" ? rows : rows.filter((s) => sessionMatches(s, d));
}

/** Same rule as the Details counts: Connected = CONNECTED (or ACTIVE), Disconnected = DISCONNECTED; anything else is neither. */
export function sessionCounts(rows: SessionRow[]) {
  const st = (s: SessionRow) => (s.sessionState ?? "").toUpperCase();
  return { sessions: rows.length, connected: rows.filter((s) => st(s) === "CONNECTED" || st(s) === "ACTIVE").length, disconnected: rows.filter((s) => st(s) === "DISCONNECTED").length };
}

/** The number a Details "Sessions" stat shows ("1,234", "12 of 40"), else null. */
export function detailSessions(overview: { label: string; value: unknown }[], label = "Sessions"): number | null {
  const o = overview.find((x) => x.label === label);
  const m = o ? String(o.value).replace(/,/g, "").match(/^\s*(\d+)/) : null;
  return m ? Number(m[1]) : null;
}
