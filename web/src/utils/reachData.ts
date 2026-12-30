import { useCallback, useEffect, useMemo, useState } from "react";
import { fetchReachCapacity, fetchReachClients, fetchReachGlobalSessions, fetchReachInfrastructure, fetchReachUag, peek } from "../api/client";
import type {
  AlarmListResponse, ReachCapacityResponse, ReachClientsResponse, ReachDatastoreRow, ReachFarmRow, ReachGeRow, ReachGlobalSessionsResponse, ReachInfraResponse,
  ReachLevel, ReachPod, ReachPoolRow, ReachProblemMachine, ReachRdsHostRow, ReachRow, ReachUagResponse, ReachUagRow
} from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { envMatch, envOfPod, inScope, useScope, type Scope } from "../scope";
import { poll, same } from "./poll";

export const REFRESH_MS = 60_000;

/** Recalculate open-alarm counts from rows in the shell's Env/Pod scope. The compare view deliberately uses the unfiltered response. */
export function scopeAlarms(data: AlarmListResponse | undefined, scope: Scope): AlarmListResponse | undefined {
  if (!data || (scope.env === "all" && scope.pod === "all")) return data;
  const alarms = data.alarms.filter((a) => inScope(scope, a.podId, envOfPod(a.podName)));
  return {
    ...data,
    alarms,
    counts: {
      open: alarms.length,
      down: alarms.filter((a) => a.level === "down").length,
      warn: alarms.filter((a) => a.level === "warn").length,
      unacknowledged: alarms.filter((a) => !a.ackBy).length,
      clearedLast24h: 0
    }
  };
}

/** One shared read of the monitoring data (each call is served from the server cache; unchanged = 304). */
export type ReachData = {
  infra?: ReachInfraResponse; capacity?: ReachCapacityResponse; uag?: ReachUagResponse; clients?: ReachClientsResponse; global?: ReachGlobalSessionsResponse;
  loadedAt: number; loading: boolean; errors: string[];
};

export function useReachData(want: { infra?: boolean; capacity?: boolean; uag?: boolean; clients?: boolean; global?: boolean } = { infra: true, capacity: true }) {
  const can = useCan();
  const w = {
    infra: !!want.infra && can("infrastructure.read"), capacity: !!want.capacity && can("capacity.read"),
    uag: !!want.uag && can("insights.read"), clients: !!want.clients && can("insights.read"), global: !!want.global && can("insights.read")
  };
  const key = JSON.stringify(w);
  const [d, setD] = useState<ReachData>(() => ({
    infra: w.infra ? peek(fetchReachInfrastructure) : undefined, capacity: w.capacity ? peek(fetchReachCapacity) : undefined,
    uag: w.uag ? peek(fetchReachUag) : undefined, clients: w.clients ? peek(fetchReachClients) : undefined,
    global: w.global ? peek(fetchReachGlobalSessions) : undefined, loadedAt: Date.now(), loading: true, errors: []
  }));
  const load = useCallback(async () => {
    setD((p) => ({ ...p, loading: true }));
    const calls: [keyof typeof w, () => Promise<unknown>][] = [
      ["infra", fetchReachInfrastructure], ["capacity", fetchReachCapacity], ["uag", fetchReachUag], ["clients", fetchReachClients], ["global", fetchReachGlobalSessions]
    ];
    const res = await Promise.allSettled(calls.map(([k, f]) => (w[k] ? f() : Promise.resolve(undefined))));
    setD((p) => {
      const n: ReachData = { ...p, loading: false, loadedAt: Date.now(), errors: [] };
      res.forEach((r, i) => {
        const k = calls[i][0];
        if (r.status === "fulfilled") (n as any)[k] = same((p as any)[k], r.value);
        else n.errors.push(r.reason instanceof Error ? r.reason.message : String(r.reason));
      });
      return n;
    });
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    void load();
    const again = () => void load();  // An Ignore / Restore re-reads the lists
    window.addEventListener("hd-reach-reload", again);
    const stop = poll(again, REFRESH_MS);
    return () => { window.removeEventListener("hd-reach-reload", again); stop?.(); };
  }, [load]);
  return { data: d, reload: load };
}

// ---- flattened entities (one row per object, with its pod) ----
export type Pod = { id: string; name: string; siteKey?: string | null; siteName?: string | null; restricted: boolean; env: string; level: ReachLevel; sessions?: number | null; score?: number | null; broker?: string | null;
  health?: ReachPod["health"] };
export type WithPod<T> = T & { podId: string; podName: string; restricted: boolean; env: string };

/** The stored Env of a pod (server side), never a guess from its name once the pod is known. */
function podEnvOf(name: string, own?: string | null) { return envOfPod(name, own); }

export function useEntities(d: ReachData) {
  const scope = useScope();
  return useMemo(() => entities(d, scope), [d.infra, d.capacity, d.uag, d.global, d.clients, scope]); // eslint-disable-line react-hooks/exhaustive-deps
}

/** Two pods can share a vCenter: its hosts and datastores are listed under each pod, but totals count each one once (worst state wins). */
function once<T extends { level?: string | null }>(rows: T[], key: (r: T) => string): T[] {
  const seen = new Map<string, T>();
  const rank = (r: T) => ({ down: 3, warn: 2, unknown: 1 } as Record<string, number>)[r.level ?? "unknown"] ?? 0;
  for (const r of rows) {
    const k = key(r).toLowerCase(), had = seen.get(k);
    if (!had || rank(r) > rank(had)) seen.set(k, r);
  }
  return [...seen.values()];
}
export const vcLabel = (name?: string | null) => { const n = (name ?? "").trim().toLowerCase(); return /^[\d.]+$/.test(n) ? n : n.split(".")[0]; };

export type SiteRow = { id: string; name: string; restricted: boolean; env: string; pods: Pod[]; sessions: number; level: ReachLevel; score: number | null;
  csUp: number; csTotal: number; machines: number | null; available: number | null; inUse: number | null; usedPercent: number | null };
/** Application pool (an app published from a farm) as the capacity poll reads it. */
export type AppPoolRow = { id: string; name: string; enabled?: boolean | null; farmId?: string | null; farm?: string | null; desktopPoolId?: string | null; globalEntitlementId?: string | null;
  hosts?: number | null; availableHosts?: number | null; sessions?: number | null; maxSessions?: number | null };
export type GeEntity = ReachGeRow & { fed: string; restricted: boolean; env: string; envs: string[] };

/** Desktops configured, available, in use and % used over a set of desktop pools (same rules as the server's GE totals). */
export function desktopTotals(pools: { machines?: number | null; sessions?: number | null; availableMachines?: number | null; assignment?: string | null; problemMachines?: number | null; connected?: number | null; disconnected?: number | null }[]) {
  let machines: number | null = null, available: number | null = null, inUse: number | null = null, mU = 0, uU = 0;
  for (const p of pools) {
    const m = p.machines ?? null;
    const u = p.connected != null && p.disconnected != null ? p.connected + p.disconnected : p.sessions ?? null;
    const asg = (p.assignment ?? "").toUpperCase();
    const a = p.availableMachines ?? (m != null && u != null && (asg === "" || asg === "FLOATING") ? Math.max(0, m - u - (p.problemMachines ?? 0)) : null);
    if (m != null) machines = (machines ?? 0) + m;
    if (a != null) available = (available ?? 0) + a;
    if (u != null) inUse = (inUse ?? 0) + u;
    if (m && u != null) { mU += m; uU += u; }
  }
  return { machines, available, inUse, usedPercent: mU ? Math.round((uU / mU) * 1000) / 10 : null };
}

function siteRows(sites: SiteRow[], cs: { podId: string; level?: string | null; up?: boolean }[], pools: (ReachPoolRow & { podId: string; podName: string })[]): SiteRow[] {
  return sites.map((s) => {
    const ids = new Set(s.pods.map((p) => p.id)), names = new Set(s.pods.map((p) => p.name));
    const c = cs.filter((x) => ids.has(x.podId));
    const envs = [...new Set(s.pods.map((p) => p.env))];
    const t = desktopTotals(pools.filter((p) => ids.has(p.podId) || names.has(p.podName)) as any);
    return { ...s, env: envs.join(" / "), restricted: envs.every((x) => x === "Restricted"), csTotal: c.length,
      csUp: c.filter((x) => (typeof x.up === "boolean" ? x.up : x.level === "ok")).length, ...t };
  });
}

export function entities(d: ReachData, scope: Scope) {
  const envP = (p: { podName: string; env?: string | null }) => podEnvOf(p.podName, p.env);
  const pods: Pod[] = (d.infra?.pods ?? []).filter((p) => inScope(scope, p.podId ?? p.podName, envP(p))).map((p) => ({
    id: p.podId ?? p.podName, name: p.podName, siteKey: p.siteKey, siteName: p.siteName ?? null, restricted: envP(p) === "Restricted", env: envP(p), level: p.level, sessions: p.sessions, score: p.healthScore, broker: p.broker, health: p.health ?? null
  }));
  const keep = new Set(pods.map((p) => p.id));
  const rows = (kind: string): WithPod<ReachRow>[] =>
    (d.infra?.pods ?? []).filter((p) => keep.has(p.podId ?? p.podName)).flatMap((p) =>
      p.sections.filter((s) => s.kind === kind).flatMap((s) => s.rows.map((r) => ({ ...r, ignoreType: kind, podId: p.podId ?? p.podName, podName: p.podName, restricted: envP(p) === "Restricted", env: envP(p) }))));
  const capPods = (d.capacity?.pods ?? []).filter((p) => inScope(scope, p.podId ?? p.podName, envP(p)));
  const cap = <T,>(k: "pools" | "farms" | "rdsHosts" | "datastores" | "problemMachines"): WithPod<T>[] =>
    capPods.flatMap((p) => ((p[k]?.items ?? []) as unknown as T[]).map((x) => ({ ...x, podId: p.podId, podName: p.podName, restricted: envP(p) === "Restricted", env: envP(p) })));
  const esxi = rows("esxi-host");
  const clusterMap = new Map<string, { id: string; name: string; podId: string; podName: string; restricted: boolean; env: string; hosts: number; down: number; warn: number; level: ReachLevel }>();
  for (const h of esxi) {
    const name = h.group ?? "Hosts";
    const k = `${h.podId}|${name}`;
    const c = clusterMap.get(k) ?? { id: k, name, podId: h.podId, podName: h.podName, restricted: h.restricted, env: h.env, hosts: 0, down: 0, warn: 0, level: "ok" as ReachLevel };
    c.hosts++;
    if (h.level === "down") c.down++;
    else if (h.level === "warn") c.warn++;
    c.level = c.down ? (c.down >= 3 ? "down" : "warn") : c.warn ? "warn" : "ok";
    clusterMap.set(k, c);
  }
  const sites = new Map<string, SiteRow>();
  for (const p of pods) {
    const site = p.siteName ?? p.siteKey ?? p.name;
    const s = sites.get(site) ?? { id: site, name: site, restricted: false, env: p.env, pods: [], sessions: 0, level: "ok" as ReachLevel, score: null, csUp: 0, csTotal: 0, machines: null, available: null, inUse: null, usedPercent: null };
    s.pods.push(p);
    s.sessions += p.sessions ?? 0;
    s.level = worstLevel([s.level, p.level]);
    if (p.score != null) s.score = s.score == null ? p.score : Math.min(s.score, p.score);
    sites.set(site, s);
  }
  const uags: (ReachUagRow & { restricted: boolean; envName: string })[] = (d.uag?.appliances ?? [])
    .map((u) => { const e = u.pod ? envOfPod(u.pod, u.env) : (u.env || envOfPod(u.name)); return { ...u, restricted: e === "Restricted", envName: e }; })
    // A UAG with a known pod follows the POD filter too (one without a pod stays listed under its env).
    .filter((u) => (scope.pod !== "all" && u.pod ? inScope(scope, u.pod, u.envName) : envMatch(scope.env, u.envName)));
  const fedEnv = (f: { env?: string | null; restricted: boolean }) => f.env || (f.restricted ? "Restricted" : "Standard");
  // Each Global Entitlement carries the Env of its own Pods (server side, from each Pod's stored Env); a GE whose pods span
  // environments shows under each of them. Federation = the member Pods' names, never an env label.
  const ge: GeEntity[] = (d.global?.federations ?? []).flatMap((f) => f.entitlements.map((e) => {
    const envs = e.envs?.length ? e.envs : [fedEnv(f)];
    const names = e.podNames?.length ? e.podNames : (f.pods ?? []).map((p) => p.podName);
    return { ...e, fed: names.join(", ") || f.label, envs, env: envs.join(" / "), restricted: envs.every((x) => x === "Restricted") };
  })).filter((g) => (scope.env === "all" || g.envs.some((x) => envMatch(scope.env, x)))
    // Under one pod, a Global Entitlement shows when that pod is one of its member pods (or members are unknown).
    && (scope.pod === "all" || !g.podNames?.length || g.podNames.some((n) => inScope(scope, n, envOfPod(n)))));
  const gateways = rows("gateway"), vcenters = rows("virtual-center"), datastores = cap<ReachDatastoreRow>("datastores");
  return {
    totals: {
      vcenters: once(vcenters, (r) => vcLabel(r.name)), esxi: once(esxi, (r) => `${vcLabel(r.vCenter) || r.podId}|${r.name}`),
      datastores: once(datastores, (r) => `${vcLabel(r.vCenter) || r.podId}|${r.id}`)
    },
    pods, sites: siteRows([...sites.values()], rows("connection-server"), cap<ReachPoolRow>("pools")), gatewaysAll: mergeGateways(gateways, uags),
    cs: rows("connection-server"), gateways, vcenters, esxi, clusters: [...clusterMap.values()],
    services: [...rows("ad-domain"), ...rows("saml"), ...rows("true-sso"), ...rows("events-db")],
    svc: (["ad-domain", "saml", "true-sso", "events-db"] as const).flatMap((k) => rows(k).map((r) => ({ ...r, svcKind: k }))),
    appPools: capPods.flatMap((p) => (((p as unknown as { appPools?: { items?: AppPoolRow[] } }).appPools?.items) ?? []).map((x) => ({ ...x, podId: p.podId, podName: p.podName, restricted: envP(p) === "Restricted", env: envP(p) }))),
    pools: cap<ReachPoolRow>("pools"), farms: cap<ReachFarmRow>("farms"), rds: cap<ReachRdsHostRow>("rdsHosts"),
    datastores, problems: cap<ReachProblemMachine>("problemMachines"),
    uags, ge, licenses: (d.infra?.pods ?? []).filter((p) => keep.has(p.podId ?? p.podName)).map((p) => ({ podId: p.podId ?? p.podName, podName: p.podName, license: p.license }))
  };
}
export type Entities = ReturnType<typeof entities>;

/** A list page never shows an empty table without saying why. One line per in-scope
 *  pod whose section of this list was not read (no permission, not on this Horizon version, error, not connected) or came back empty. */
export type ReadNote = { podId: string; podName: string; level: "warn" | "info"; text: string };
const CAP_SECTION: Record<string, { key: "pools" | "farms" | "rdsHosts" | "datastores" | "problemMachines" | "appPools"; label: string; none: string }> = {
  pools: { key: "pools", label: "Desktop pools", none: "no desktop pools" },
  farms: { key: "farms", label: "Farms", none: "no farms" },
  "rds-hosts": { key: "rdsHosts", label: "RDS hosts", none: "no RDS hosts" },
  datastores: { key: "datastores", label: "Datastores", none: "no datastores" },
  applications: { key: "appPools", label: "Applications", none: "no application pools" }
};
export function readNotes(type: string, d: ReachData, scope: Scope): ReadNote[] {
  const sec = CAP_SECTION[type];
  if (!sec) return [];
  const envP = (p: { podName: string; env?: string | null }) => podEnvOf(p.podName, p.env);
  const out: ReadNote[] = [];
  for (const p of (d.capacity?.pods ?? []).filter((x) => inScope(scope, x.podId ?? x.podName, envP(x)))) {
    const b = (p as unknown as Record<string, { availability?: string; note?: string | null; items?: unknown[] } | undefined>)[sec.key];
    const n = b?.items?.length ?? 0;
    const av = b?.availability ?? (b ? "ok" : (p as { availability?: string }).availability === "not-connected" ? "not-connected" : "missing");
    if (av === "ok" || (!b?.availability && b)) {
      if (!n) out.push({ podId: p.podId, podName: p.podName, level: "info", text: `${p.podName}: Horizon reports ${sec.none}.` });
      continue;
    }
    const why = av === "not-permitted" ? "the service account's Horizon role can't read them"
      : av === "not-available" ? "this Horizon version has no API for them"
      : av === "not-connected" ? "the pod isn't connected"
      : av === "missing" ? "this pod's read didn't include them"
      : (b?.note || "Horizon returned an error");
    out.push({ podId: p.podId, podName: p.podName, level: "warn", text: `${p.podName}: ${sec.label} not read — ${why}.` });
  }
  return out;
}

/** Same machine? Exact match, or a short name against an FQDN (two FQDNs must match exactly). Mirrors backend same_host. */
export function sameHost(a?: string | null, b?: string | null): boolean {
  const x = (a ?? "").trim().toLowerCase().replace(/\.$/, ""), y = (b ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!x || !y) return false;
  if (x === y) return true;
  if (x.includes(".") && y.includes(".")) return false;
  return x.split(".")[0] === y.split(".")[0];
}

/** Gateway type from the Connection Server's monitor/gateways row ("AP" = UAG, "SG" = Security Server...). */
export function gatewayType(detail?: string | null): string {
  const t = (detail ?? "").split(" · ")[0].trim();
  if (!t || /^v\d|sessions$/.test(t)) return "Gateway";
  if (/^AP$|UAG|UNIFIED/i.test(t)) return "UAG";
  if (/COHOST|INTERNAL/i.test(t)) return "Internal gateway";
  if (/^SG|SECURITY/i.test(t)) return "Security Server";
  if (/F5/i.test(t)) return "F5 load balancer";
  return t.charAt(0) + t.slice(1).toLowerCase();
}

/**
 * One row per gateway. Horizon's monitor/gateways (what each Connection Server sees: UAGs, Security Servers,
 * internal gateways) merged with the UAG admin API (Settings > Monitored components > UAGs), matched by host name.
 */
export type GatewayRow = {
  id: string; name: string; host: string | null; type: string; podId: string | null; podName: string | null; site: string | null; restricted: boolean; env: string;
  level: ReachLevel; csState: string | null; adminState: string | null; sessions: number | null; connections: number | null; authenticated: number | null;
  version: string | null; services: ReachUagRow["services"]; adminMonitored: boolean; reportedBy: string[]; certExpiresCt: string | null; certDaysLeft?: number | null;
  blast: number | null; pcoip: number | null; tunnel: number | null; adminUrl: string | null;
};
export function mergeGateways(gw: WithPod<ReachRow>[], uags: (ReachUagRow & { restricted: boolean; envName?: string })[]): GatewayRow[] {
  const used = new Set<WithPod<ReachRow>>();
  const ver = (d?: string | null) => /\bv(\d+(?:\.\d+)*)/.exec(d ?? "")?.[1] ?? null;
  // The same gateway seen by several Connection Servers: take the highest count rather than double-counting.
  const top = (hs: WithPod<ReachRow>[], k: "blast" | "pcoip" | "tunnel") => { const v = hs.map((h) => h[k]).filter((x): x is number => x != null); return v.length ? Math.max(...v) : null; };
  const proto = (u: ReachUagRow | null, key: string) => u?.protocols?.find((p) => p.key.toLowerCase().includes(key))?.count ?? null;
  const out: GatewayRow[] = uags.map((u) => {
    const hits = gw.filter((g) => sameHost(g.name, u.host) || sameHost(g.name, u.name));
    hits.forEach((g) => used.add(g));
    const g = hits[0];
    const pod = g ?? null;
    return {
      id: u.host ?? u.name, name: u.name, host: u.host ?? null, type: "UAG", podId: pod?.podId ?? null, podName: u.pod ?? pod?.podName ?? null, site: u.site ?? null, restricted: u.restricted, env: u.envName ?? (u.restricted ? "Restricted" : "Standard"),
      level: worstLevel([u.level, ...hits.map((h) => h.level)]), csState: g?.status ?? null, adminState: u.status ?? null,
      sessions: u.sessions ?? g?.sessions ?? null, connections: hits.length ? hits.reduce((n, h) => n + (h.sessions ?? 0), 0) : null,
      authenticated: u.authenticatedSessions ?? null, version: g?.version ?? ver(g?.detail), services: u.services ?? null, adminMonitored: true,
      blast: proto(u, "blast") ?? top(hits, "blast"), pcoip: proto(u, "pcoip") ?? top(hits, "pcoip"), tunnel: proto(u, "tunnel") ?? top(hits, "tunnel"), adminUrl: u.adminUrl ?? null,
      reportedBy: [...new Set(hits.map((h) => h.podName))], certExpiresCt: g?.certExpiresCt ?? null, certDaysLeft: g?.certDaysLeft ?? null
    };
  });
  const rest = new Map<string, WithPod<ReachRow>[]>();
  for (const g of gw) if (!used.has(g)) rest.set(g.name.toLowerCase(), [...(rest.get(g.name.toLowerCase()) ?? []), g]);
  for (const hits of rest.values()) {
    const g = hits[0];
    out.push({
      id: g.name, name: g.name, host: null, type: gatewayType(g.detail), podId: g.podId, podName: g.podName, site: null, restricted: g.restricted, env: g.env,
      level: worstLevel(hits.map((h) => h.level)), csState: g.status ?? null, adminState: null, sessions: g.sessions ?? null,
      connections: hits.reduce((n, h) => n + (h.sessions ?? 0), 0), authenticated: null, version: g.version ?? ver(g.detail), services: null, adminMonitored: false,
      blast: top(hits, "blast"), pcoip: top(hits, "pcoip"), tunnel: top(hits, "tunnel"), adminUrl: null,
      reportedBy: [...new Set(hits.map((h) => h.podName))], certExpiresCt: g.certExpiresCt ?? null, certDaysLeft: g.certDaysLeft ?? null
    });
  }
  return out;
}

export function worstLevel(ls: (string | null | undefined)[]): ReachLevel {
  return ls.includes("down") ? "down" : ls.includes("warn") ? "warn" : ls.includes("ok") ? "ok" : "unknown";
}
export const levelCount = (xs: { level: ReachLevel | string }[]) => ({
  down: xs.filter((x) => x.level === "down").length, warn: xs.filter((x) => x.level === "warn").length, ok: xs.filter((x) => x.level === "ok").length
});
