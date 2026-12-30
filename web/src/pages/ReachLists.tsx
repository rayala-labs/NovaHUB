import { ShowIgnoredToggle, useShowIgnored, withIgnoreCols } from "../components/Ignore";
import { dropEmptyCols } from "../components/dropEmptyCols";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Bars, HBars, type Bar } from "../charts/Bars";
import { Donut, type Slice } from "../charts/Donut";
import { CapBar } from "../charts/Gauge";
import { STATUS_COLOR } from "../charts/palette";
import { consoleUrl, ListHead, ListTable, StatusIcon, type ActionLink, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { clusterHref, detailHref, hashQuery, type DetailKind } from "../nav";
import { desktopTotals, readNotes, useEntities, useReachData, type Entities } from "../utils/reachData";
import { api } from "../api/client";

type CredRow = { id: string; name: string; account: string | null; targets: string[]; pods: string[]; state: "OK" | "FAILED" | "UNKNOWN"; errorClass: string | null; level: string; detail: string; accountKind?: "domain" | "local" | "apikey" };

const KIND_LABEL: Record<string, string> = { "ad-domain": "AD domain", saml: "SAML", "true-sso": "True SSO", "events-db": "Events DB", "svc-account": "Service account" };
const LVL_RANK: Record<string, number> = { down: 0, warn: 1, unknown: 2, ok: 3 };

/** One row per Name+Type across pods (same domain × 4 pods → 1 row). */
function groupServiceRows(rows: any[]): any[] {
  const map = new Map<string, any>();
  for (const r of rows) {
    const key = `${r.kind}|${String(r.name || "").toLowerCase()}`;
    const hit = map.get(key);
    if (!hit) {
      const pods = r.podId || r.podName ? [{ podId: r.podId, podName: r.podName }] : [];
      map.set(key, { ...r, _pods: pods, podName: r.podName || "—", podId: r.podId || "" });
      continue;
    }
    if ((r.podId || r.podName) && !hit._pods.some((p: any) => p.podId === r.podId && p.podName === r.podName)) {
      hit._pods.push({ podId: r.podId, podName: r.podName });
    }
    const a = LVL_RANK[hit.level ?? ""] ?? 9, b = LVL_RANK[r.level ?? ""] ?? 9;
    if (b < a) { hit.level = r.level; hit.status = r.status; hit.detail = r.detail; }
    else if (b === a && r.detail && hit.detail !== r.detail) hit.detail = [hit.detail, r.detail].filter(Boolean).join(" · ");
  }
  return [...map.values()].map((r) => {
    const names = [...new Set((r._pods as { podName?: string }[]).map((p) => p.podName).filter(Boolean))] as string[];
    names.sort((a, b) => a.localeCompare(b));
    return { ...r, podName: names.length ? names.join(", ") : r.podName, podCount: names.length || 1, _pods: undefined };
  });
}
import { envLabel, envMatch, knownPods, useScope, type Scope } from "../scope";
import { HealthOverview, type HealthType } from "./HealthOverview";
import { PodCards, podCols, usePodExtras } from "./PodCards";
import { multiPodSites, siteOf } from "../utils/sites";

const HEALTH: ListType[] = ["connection-servers", "uags", "vcenters", "hosts"];

/** The scope picked in the header has no pods on this server. Null when the scope has data. */
export function unconfiguredScope(scope: Scope, allPods: number, scopedPods: number): string | null {
  if (!allPods || scopedPods || (scope.env === "all" && scope.pod === "all")) return null;
  const label = scope.pod !== "all" ? knownPods().find((p) => p.id === scope.pod)?.short ?? scope.pod : envLabel(scope.env);
  return `${label} not configured on this server`;
}

/** Overview lists: title + Actions, at most two charts, then a filterable, sortable, paged table. */
export type ListType =
  | "sites" | "pods" | "connection-servers" | "uags" | "vcenters" | "clusters" | "hosts" | "datastores"
  | "pools" | "farms" | "rds-hosts" | "global-desktops" | "global-apps" | "services";

export const LIST_TITLES: Record<ListType, string> = {
  sites: "Sites", pods: "Pods", "connection-servers": "Connection Servers", uags: "Unified Access Gateways",
  vcenters: "vCenters", clusters: "Clusters", hosts: "ESXi Hosts", datastores: "Datastores", pools: "Pools", farms: "Farms",
  "rds-hosts": "RDS Hosts", "global-desktops": "Global Desktops", "global-apps": "Global Apps",
  services: "Directory & Services"
};

const link = (kind: DetailKind, id: string | null | undefined, text: ReactNode) =>
  id ? <a className="rl-link" href={detailHref(kind, id)}>{text}</a> : <>{text}</>;
const podLink = (r: { podId: string; podName: string }) => link("pod", r.podId, r.podName);
const st = <T extends { level?: string | null }>(): Col<T> => ({ key: "status", label: "", value: (r) => ({ down: 0, warn: 1, ok: 2 } as Record<string, number>)[r.level ?? ""] ?? 3, render: (r) => <StatusIcon level={r.level} />, width: 36 });
const envText = (r: { restricted?: boolean; env?: string | null }) => r.env || "";
const envCol = <T extends { restricted?: boolean; env?: string | null }>(): Col<T> => ({ key: "env", label: "Env", value: (r) => envText(r) || "—", secondary: true });

function statusSlices(xs: { level?: string | null }[]): Slice[] {
  const n = (l: string) => xs.filter((x) => (x.level ?? "unknown") === l).length;
  return [
    { key: "ok", label: "Healthy", count: n("ok"), color: STATUS_COLOR.ok }, { key: "warn", label: "Warning", count: n("warn"), color: STATUS_COLOR.warn },
    { key: "down", label: "Down", count: n("down"), color: STATUS_COLOR.down }, { key: "unknown", label: "Unknown", count: n("unknown"), color: STATUS_COLOR.unknown }
  ];
}
function versionOf(r: { detail?: string | null }) {
  const m = /v(\d+(?:\.\d+)+)/.exec(r.detail ?? "");
  return m ? m[1] : null;
}

type Cfg<T> = { rows: T[]; cols: Col<T>[]; key: (r: T) => string; charts?: ReactNode[]; totals?: (rows: T[]) => { label: string; value: ReactNode }[]; chips?: { label: string; values: { key: string; count: number }[] }[]; sort?: { key: string; desc?: boolean } };

const n0 = (v: number | null | undefined) => (v == null ? "–" : v.toLocaleString());
const pct = (v: number | null | undefined) => (v == null ? "–" : `${Math.round(v * 10) / 10}%`);
const USE_SEGS = [{ label: "In use", value: 0, color: "#5B9BD5" }, { label: "Available", value: 0, color: "#8CC152" }];
const deskTotals = (t: { machines: number | null; available: number | null; inUse: number | null; usedPercent: number | null }) => [
  { label: "Desktops configured", value: n0(t.machines) }, { label: "Available", value: n0(t.available) }, { label: "In use", value: n0(t.inUse) }, { label: "% used", value: pct(t.usedPercent) }];

function cfgFor(type: ListType, e: Entities, setLevel: (l: string | null) => void, alarms: Record<string, number | null> = {}, groupsByGe?: Record<string, number> | null): Cfg<any> {
  const statusDonut = (xs: { level?: string | null }[], title = "Status") => <Donut key={`status-${title}`} title={title} slices={statusSlices(xs)} onSlice={(k) => setLevel(k)} size={170} pie />;
  switch (type) {
    case "sites": {
      // One row per site with its Env, Pods, Connection Servers up / total, sessions, desktops, alarms and health.
      const al = (r: { pods: { id: string }[] }) => { const v = r.pods.map((p) => alarms[p.id]).filter((x): x is number => x != null); return v.length ? v.reduce((a, b) => a + b, 0) : null; };
      return {
        rows: e.sites, key: (r) => r.id, sort: { key: "name" },
        totals: (rows) => [{ label: "Sites", value: rows.length }, { label: "Sessions", value: n0(rows.reduce((a, r) => a + (r.sessions ?? 0), 0)) },
          ...deskTotals(desktopTotals(e.pools))],
        charts: [<HBars key="b" title="Sessions by site" bars={e.sites.map((s) => ({ key: s.id, label: `${s.name} (${s.env})`, segs: [{ label: "Sessions", value: s.sessions }], href: s.pods[0] ? detailHref("pod", s.pods[0].id) : undefined }))} />,
          <HBars key="d" title="Desktops by site" segLegend={USE_SEGS} bars={e.sites.filter((s) => s.machines).map((s) => ({ key: s.id, label: `${s.name} (${s.env})`, sort: s.machines ?? 0,
            segs: [{ ...USE_SEGS[0], value: s.inUse ?? 0 }, { ...USE_SEGS[1], value: s.available ?? 0 }], text: `${n0(s.inUse)} / ${n0(s.machines)}` }))} />],
        cols: [st(), { key: "name", label: "Site", value: (r) => r.name }, { key: "env", label: "Env", value: (r) => r.env },
          { key: "pods", label: "Pods", filter: "text", value: (r) => r.pods.length, items: (r) => r.pods.map((p: any) => p.name), render: (r) => <>{r.pods.map((p: any, i: number) => <span key={p.id}>{i ? ", " : ""}{link("pod", p.id, p.name)}</span>)}</> },
          { key: "cs", label: "CS up", value: (r) => r.csUp, num: true, render: (r) => `${r.csUp}/${r.csTotal}` },
          { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
          { key: "machines", label: "Desktops", value: (r) => r.machines, num: true },
          { key: "available", label: "Available", value: (r) => r.available, num: true },
          { key: "used", label: "% used", value: (r) => r.usedPercent, num: true, render: (r) => (r.usedPercent == null ? "–" : <CapBar pct={r.usedPercent} />) },
          { key: "alarms", label: "Alarms", value: al, num: true },
          { key: "score", label: "Health", value: (r) => r.score, num: true }]
      };
    }
    case "pods":
      return {
        rows: e.pods, key: (r) => r.id, sort: { key: "name" },
        // Totals over the listed pods (desktops from the capacity poll)
        totals: (rows) => {
          const ids = new Set(rows.map((r) => r.id));
          const nl = (l: string) => rows.filter((r) => r.level === l).length;
          return [{ label: "Pods", value: rows.length }, { label: "Healthy", value: nl("ok") }, { label: "Warning", value: nl("warn") }, { label: "Critical", value: nl("down") },
            { label: "Sessions", value: n0(rows.reduce((a, r) => a + (r.sessions ?? 0), 0)) },
            ...deskTotals(desktopTotals(e.pools.filter((p) => ids.has(p.podId))))];
        },
        charts: [<Bars key="b" title="Session count" bars={e.pods.map((p) => ({ key: p.id, label: p.name, value: p.sessions ?? 0, href: detailHref("pod", p.id) }))} />, statusDonut(e.pods)],
        cols: [st(), { key: "name", label: "Pod", value: (r) => r.name, render: (r) => link("pod", r.id, r.name) }, { key: "env", label: "Env", value: (r) => envText(r) },
          { key: "broker", label: "Broker", value: (r) => r.broker, secondary: true }, { key: "score", label: "Health score", value: (r) => r.score, num: true },
          { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
          { key: "cs", label: "Connection Servers", value: (r) => e.cs.filter((c) => c.podId === r.id).length, num: true },
          { key: "uags", label: "UAGs", value: (r) => e.gatewaysAll.filter((g) => g.podId === r.id || g.podName === r.name).length, num: true, secondary: true }]
      };
    case "connection-servers":
    case "vcenters": {
      const rows = type === "connection-servers" ? e.cs : e.vcenters;
      const kind: DetailKind = type === "connection-servers" ? "cs" : "vcenter";
      const versions = new Map<string, number>();
      rows.forEach((r) => { const v = versionOf(r) ?? "–"; versions.set(v, (versions.get(v) ?? 0) + 1); });
      const bars: Bar[] = type === "vcenters"
        ? e.vcenters.map((v) => ({ key: v.podId + v.name, label: v.name, value: e.esxi.filter((h) => h.podId === v.podId).length, href: v.id ? detailHref("vcenter", v.id) : undefined }))
        : rows.map((r) => ({ key: r.podId + r.name, label: r.name, value: r.sessions ?? 0, href: type === "connection-servers" && r.id ? detailHref(kind, r.id) : undefined }));
      return {
        rows, key: (r) => r.podId + "|" + r.name, sort: { key: "name" },
        charts: [<Bars key="b" title={type === "vcenters" ? "ESXi hosts" : "Sessions"} bars={bars} />, statusDonut(rows)],
        chips: [{ label: "Versions", values: [...versions.entries()].map(([k, n]) => ({ key: k, count: n })) }],
        cols: [st(), { key: "name", label: "Name", value: (r) => r.name, render: (r) => link(kind, r.id, r.name) },
          { key: "pod", label: "Pod", value: (r) => r.podName, render: podLink }, { key: "status", label: "State", value: (r) => r.status },
          { key: "version", label: "Version", value: versionOf }, { key: "sessions", label: type === "vcenters" ? "Sessions" : "Connections", value: (r) => r.sessions, num: true },
          { key: "cert", label: "Certificate expires", value: (r) => r.certExpiresCt, secondary: type !== "connection-servers" },
          { key: "detail", label: "Detail", value: (r) => r.detail, secondary: true }, envCol()]
      };
    }
    case "uags": {
      // One list for every gateway: Connection Server view (monitor/gateways) + UAG admin API, matched by host.
      const rows = e.gatewaysAll;
      const types = new Map<string, number>();
      rows.forEach((r) => types.set(r.type, (types.get(r.type) ?? 0) + 1));
      return {
        rows, key: (r) => r.id, sort: { key: "name" },
        charts: [<Bars key="b" title="Sessions" bars={rows.map((u) => ({ key: u.id, label: u.name, value: u.sessions ?? u.connections ?? 0, href: detailHref("uag", u.id) }))} />, statusDonut(rows)],
        chips: [{ label: "Type", values: [...types.entries()].map(([k, n]) => ({ key: k, count: n })) }],
        cols: [st(), { key: "name", label: "Name", value: (r) => r.name, render: (r) => link("uag", r.id, r.name) }, { key: "type", label: "Type", value: (r) => r.type },
          { key: "host", label: "Host", value: (r) => r.host, secondary: true },
          { key: "pod", label: "Pod", value: (r) => r.podName, render: (r) => (r.podId ? link("pod", r.podId, r.podName) : <>{r.podName ?? "–"}</>) },
          { key: "site", label: "Site", value: (r) => r.site, secondary: true },
          { key: "cs", label: "Connection Server state", value: (r) => r.csState ?? "Not reported" },
          { key: "admin", label: "UAG admin state", value: (r) => (r.adminMonitored ? r.adminState ?? "–" : "Not monitored") },
          { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true }, { key: "conn", label: "Connections (CS)", value: (r) => r.connections, num: true, secondary: true },
          { key: "auth", label: "Authenticated", value: (r) => r.authenticated, num: true, secondary: true }, { key: "version", label: "Version", value: (r) => r.version },
          { key: "services", label: "Edge services", value: (r) => (r.services ?? []).map((s: any) => `${s.label} ${s.statusLabel}`).join(", "), secondary: true },
          { key: "cert", label: "Certificate expires", value: (r) => r.certExpiresCt, secondary: true },
          { key: "seen", label: "Reported by", value: (r) => r.reportedBy.join(", "), secondary: true }, envCol()]
      };
    }
    case "clusters":
      return {
        rows: e.clusters, key: (r) => r.podId + "|" + r.name, sort: { key: "name" },
        charts: [<Bars key="b" title="ESXi hosts" bars={e.clusters.map((c) => ({ key: c.podId + c.name, label: c.name, value: c.hosts, href: clusterHref(c.podId, c.name) }))} />, statusDonut(e.clusters)],
        cols: [st(), { key: "name", label: "Cluster", value: (r) => r.name, render: (r) => <a className="rl-link" href={clusterHref(r.podId, r.name)}>{r.name}</a> }, { key: "pod", label: "Pod", value: (r) => r.podName, render: podLink },
          { key: "hosts", label: "Hosts", value: (r) => r.hosts, num: true }, { key: "down", label: "Not responding", value: (r) => r.down, num: true }, { key: "warn", label: "Maintenance / warning", value: (r) => r.warn, num: true }, envCol()]
      };
    case "hosts": {
      const m = (r: any) => r.metrics ?? {};
      return {
        rows: e.esxi, key: (r) => r.podId + "|" + r.name, sort: { key: "status" },
        charts: [statusDonut(e.esxi, "State"),
          <Bars key="c" title="CPU %" unit="%" bars={e.esxi.filter((h) => h.metrics?.cpuPercent != null).map((h) => ({ key: h.podId + h.name, label: h.name, value: h.metrics!.cpuPercent!, href: h.id ? detailHref("esxi", h.id) : undefined }))} empty="CPU not reported" />],
        cols: [st(), { key: "name", label: "Host", value: (r) => r.name, render: (r) => link("esxi", r.id, r.name) },
          { key: "cluster", label: "Cluster", value: (r) => r.group, render: (r) => r.group ? <a className="rl-link" href={clusterHref(r.podId, r.group)}>{r.group}</a> : "–" },
          { key: "state", label: "State", value: (r) => (m(r).maintenance ? "Maintenance" : r.status) },
          { key: "cpu", label: "CPU", value: (r) => m(r).cpuPercent, num: true, render: (r) => (m(r).cpuPercent == null ? "–" : <CapBar pct={m(r).cpuPercent} />) },
          { key: "mem", label: "Memory", value: (r) => m(r).memoryPercent, num: true, render: (r) => (m(r).memoryPercent == null ? "–" : <CapBar pct={m(r).memoryPercent} />) },
          { key: "vms", label: "VMs", value: (r) => m(r).vmCount, num: true },
          { key: "pod", label: "Pod", value: (r) => r.podName, render: podLink }, { key: "version", label: "Version", value: versionOf, secondary: true },
          { key: "cores", label: "Cores", value: (r) => m(r).cpuCores, num: true, secondary: true }, { key: "ram", label: "RAM (GB)", value: (r) => m(r).memoryGb, num: true, secondary: true }, envCol()]
      };
    }
    case "datastores":
      return {
        rows: e.datastores, key: (r) => r.podId + "|" + r.id, sort: { key: "used", desc: true },
        charts: [<Bars key="b" title="Used %" unit="%" bars={e.datastores.map((d) => ({ key: d.podId + d.id, label: e.datastores.filter((o) => o.name === d.name).length > 1 ? `${d.name} · ${(d.podName ?? "").split("-")[0]}` : d.name, value: d.freePercent == null ? 0 : 100 - d.freePercent, href: detailHref("datastore", d.id) }))} />],
        cols: [st(), { key: "name", label: "Datastore", value: (r) => r.name, render: (r) => link("datastore", r.id, r.name) }, { key: "vc", label: "vCenter", value: (r) => r.vCenter },
          { key: "used", label: "Used", value: (r) => (r.freePercent == null ? null : 100 - r.freePercent), num: true, render: (r) => <CapBar pct={r.freePercent == null ? null : 100 - r.freePercent} /> },
          { key: "cap", label: "Capacity (GB)", value: (r) => r.capacityGb, num: true }, { key: "free", label: "Free (GB)", value: (r) => r.freeGb, num: true, secondary: true },
          { key: "type", label: "Type", value: (r) => r.type, secondary: true }, { key: "pod", label: "Pod", value: (r) => r.podName, render: podLink }, { key: "usedBy", label: "Used by", value: (r) => r.usedBy.join(", "), secondary: true }]
      };
    case "pools":
      return {
        rows: e.pools, key: (r) => r.podId + "|" + r.id, sort: { key: "sessions", desc: true },
        totals: (rows) => [{ label: "Pools", value: rows.length }, ...deskTotals(desktopTotals(rows))],
        charts: [<Bars key="b" title="Sessions" bars={e.pools.map((p) => ({ key: p.podId + p.id, label: p.name, value: p.sessions ?? 0, href: detailHref("pool", p.id) }))} />,
          <Bars key="u" title="Pool usage %" unit="%" bars={e.pools.filter((p) => p.freePercent != null).map((p) => ({ key: p.podId + p.id, label: p.name, value: 100 - (p.freePercent ?? 0), href: detailHref("pool", p.id) }))} />],
        cols: [st(), { key: "name", label: "Pool", value: (r) => r.name, render: (r) => link("pool", r.id, r.name) },
          { key: "used", label: "Used capacity", value: (r) => (r.freePercent == null ? null : 100 - r.freePercent), num: true, render: (r) => <CapBar pct={r.freePercent == null ? null : 100 - r.freePercent} /> },
          { key: "pod", label: "Pod", value: (r) => r.podName, render: podLink }, { key: "type", label: "Type", value: (r) => r.type },
          { key: "enabled", label: "Enabled", value: (r) => (r.enabled == null ? null : r.enabled ? "Yes" : "No") },
          { key: "machines", label: "Machines", value: (r) => r.machines, num: true }, { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
          { key: "problems", label: "Problem machines", value: (r) => r.problemMachines, num: true, secondary: true },
          { key: "image", label: "Image", value: (r) => r.image?.snapshot ?? r.image?.parentVm, secondary: true }, { key: "vc", label: "vCenter", value: (r) => r.vCenter, secondary: true }, envCol()]
      };
    case "farms":
      return {
        rows: e.farms, key: (r) => r.podId + "|" + r.id, sort: { key: "sessions", desc: true },
        charts: [<Bars key="b" title="Sessions" bars={e.farms.map((f) => ({ key: f.podId + f.id, label: f.name, value: f.sessions ?? 0, href: detailHref("farm", f.id) }))} />,
          <Bars key="h" title="RDS hosts" bars={e.farms.map((f) => ({ key: f.podId + f.id, label: f.name, value: f.hosts, href: detailHref("farm", f.id, "machines") }))} />],
        cols: [st(), { key: "name", label: "Farm", value: (r) => r.name, render: (r) => link("farm", r.id, r.name) }, { key: "pod", label: "Pod", value: (r) => r.podName, render: podLink },
          { key: "enabled", label: "Enabled", value: (r) => (r.enabled == null ? null : r.enabled ? "Yes" : "No") }, { key: "hosts", label: "RDS hosts", value: (r) => r.hosts, num: true },
          { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true }, { key: "type", label: "Type", value: (r) => r.type, secondary: true },
          { key: "image", label: "Image", value: (r) => r.image?.snapshot ?? r.image?.parentVm, secondary: true }, { ...envCol(), secondary: false }]
      };
    case "rds-hosts":
      return {
        rows: e.rds, key: (r) => r.podId + "|" + r.id, sort: { key: "load", desc: true },
        charts: [<Bars key="b" title="Load %" unit="%" bars={e.rds.filter((h) => h.loadPercent != null).map((h) => ({ key: h.podId + h.id, label: h.name, value: h.loadPercent ?? 0, href: detailHref("rds", h.id) }))} />, statusDonut(e.rds)],
        cols: [st(), { key: "name", label: "Host", value: (r) => r.name, render: (r) => link("rds", r.id, r.name) }, { key: "farm", label: "Farm", value: (r) => r.farm, render: (r) => link("farm", r.farmId, r.farm ?? "–") },
          { key: "load", label: "Load", value: (r) => r.loadPercent, num: true, render: (r) => <CapBar pct={r.loadPercent} /> },
          { key: "cpu", label: "CPU %", value: (r) => r.cpuPercent, num: true }, { key: "mem", label: "Memory %", value: (r) => r.memoryPercent, num: true },
          { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true }, { key: "state", label: "State", value: (r) => r.state, secondary: true },
          { key: "agent", label: "Agent", value: (r) => r.agentVersion, secondary: true }, { key: "pod", label: "Pod", value: (r) => r.podName, render: podLink }]
      };
    case "global-desktops":
    case "global-apps": {
      // Environment (per Pod), Federation = Pod names, local pools / farms, sessions and (desktops) machines in use / available.
      const apps = type === "global-apps";
      const rows = e.ge.filter((g) => (apps ? /app/i.test(g.kind) : !/app/i.test(g.kind)));
      const cap = (r: any) => r.capacity ?? {};
      const charts: ReactNode[] = [];
      if (rows.some((g) => (g.sessions ?? 0) > 0))
        charts.push(<HBars key="b" title={apps ? "Sessions by Global Application" : "Sessions by Global Desktop"}
          bars={rows.map((g) => ({ key: g.fed + g.id, label: g.name, segs: [{ label: "Sessions", value: g.sessions ?? 0 }], href: detailHref("ge", g.id) }))} />);
      if (!apps && rows.some((g) => cap(g).machines))
        charts.push(<HBars key="u" title="Desktops in use and available" segLegend={USE_SEGS}
          bars={rows.filter((g) => cap(g).machines).map((g) => ({ key: g.fed + g.id, label: g.name, sort: g.sessions ?? 0, href: detailHref("ge", g.id),
            segs: [{ ...USE_SEGS[0], value: cap(g).inUse ?? 0 }, { ...USE_SEGS[1], value: cap(g).available ?? 0 }], text: `${n0(cap(g).inUse)} / ${n0(cap(g).machines)}` }))} />);
      const sum = (k: string) => { const v = rows.map((r) => cap(r)[k]).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) : null; };
      if (apps) {
        // Global Apps: tiles, two donuts and one row per global application (names open the GE page, never the Help Desk)
        const ents = groupsByGe ?? {};
        const local = (r: any) => cap(r).pools ?? null;
        const farms = (r: any) => new Set(e.appPools.filter((p) => (p.globalEntitlementId ?? "").toLowerCase() === r.id.toLowerCase() && p.farmId).map((p) => p.podId + "|" + p.farmId)).size;
        const health = (r: any) => (r.enabled === false ? "Disabled" : !local(r) ? "No local apps" : "OK");
        const hl = (r: any) => (r.enabled === false ? "unknown" : !local(r) ? "warn" : "ok");
        const envs = new Map<string, number>();
        rows.forEach((g) => g.envs.forEach((x) => envs.set(x, (envs.get(x) ?? 0) + 1)));
        return {
          rows, key: (r) => r.fed + "|" + r.id, sort: { key: "sessions", desc: true },
          totals: (rs) => [{ label: "Global apps", value: rs.length }, { label: "Local apps", value: n0(rs.reduce((a, r) => a + (local(r) ?? 0), 0)) },
            { label: "Active sessions", value: n0(rs.reduce((a, r) => a + (r.sessions ?? 0), 0)) }, { label: "Unique users", value: n0(rs.reduce((a, r: any) => a + (r.uniqueUsers ?? 0), 0)) },
            { label: "Enabled", value: `${rs.filter((r: any) => r.enabled !== false).length} / ${rs.length}` }],
          charts: [<Donut key="s" title="Sessions" slices={rows.filter((g) => g.sessions).sort((a, b) => (b.sessions ?? 0) - (a.sessions ?? 0)).map((g) => ({ key: g.fed + g.id, label: g.name, count: g.sessions ?? 0 }))} size={170} />,
            <Donut key="e" title="Environment" slices={[...envs.entries()].map(([k, n]) => ({ key: k, label: k, count: n }))} size={170} />],
          cols: [st<any>(), { key: "name", label: "Name", value: (r) => r.name, render: (r) => link("ge", r.id, r.name) },
            { key: "env", label: "Env", value: (r) => r.env },
            { key: "pods", label: "Pods", value: (r) => (r.podNames ?? []).join(", "), render: (r) => <span className="rl-chips">{(r.podNames ?? []).map((p: string) => <span key={p} className="pill">{p}</span>)}</span> },
            { key: "local", label: "Local apps", value: local, num: true },
            { key: "farms", label: "Farms", value: farms, num: true },
            { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
            { key: "users", label: "Unique users", value: (r: any) => r.uniqueUsers ?? null, num: true },
            { key: "groups", label: "Entitled groups", value: (r) => (groupsByGe ? ents[r.id.toLowerCase()] ?? 0 : null), num: true },
            { key: "enabled", label: "Enabled", value: (r: any) => (r.enabled == null ? "–" : r.enabled ? "Yes" : "No") },
            { key: "health", label: "Health", value: health, render: (r) => <><StatusIcon level={hl(r)} /> {health(r)}</> }]
        };
      }
      return {
        rows, key: (r) => r.fed + "|" + r.id, sort: { key: "sessions", desc: true }, charts,
        totals: apps ? undefined : () => { const m = sum("machines"), u = sum("inUse"); return [{ label: "Global Desktops", value: rows.length }, { label: "Sessions", value: n0(rows.reduce((a, r) => a + (r.sessions ?? 0), 0)) },
          ...deskTotals({ machines: m, available: sum("available"), inUse: u, usedPercent: m && u != null ? (u / m) * 100 : null })]; },
        cols: [{ key: "name", label: "Name", value: (r) => r.name, render: (r) => link("ge", r.id, r.name) },
          { key: "env", label: "Environment", value: (r) => r.env },
          { key: "fed", label: "Federation", value: (r) => r.fed },
          { key: "local", label: apps ? "Farms" : "Local pools", value: (r) => cap(r).pools ?? null, num: true },
          { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
          ...(apps ? [] : [
            { key: "machines", label: "Configured", value: (r: any) => cap(r).machines ?? null, num: true },
            { key: "available", label: "Available", value: (r: any) => cap(r).available ?? null, num: true },
            { key: "used", label: "% used", value: (r: any) => cap(r).usedPercent ?? null, num: true, render: (r: any) => (cap(r).usedPercent == null ? "–" : <CapBar pct={cap(r).usedPercent} />) }]),
          { key: "conn", label: "Connected", value: (r) => r.connected, num: true, secondary: true },
          { key: "disc", label: "Disconnected", value: (r) => r.disconnected, num: true, secondary: true }]
      };
    }
    case "services":
      return {
        rows: e.services, key: (r) => `${r.kind}|${String(r.name || "").toLowerCase()}`, sort: { key: "status" },
        cols: [st(), { key: "name", label: "Name", value: (r) => r.name },
          { key: "kind", label: "Type", value: (r) => KIND_LABEL[r.kind] ?? r.kind },
          { key: "pod", label: "Pods", value: (r) => r.podName, render: (r) => {
            if (r.kind === "svc-account") return <>{r.podName || "—"}</>;
            const n = r.podCount ?? 1;
            return n > 1 ? <span title={r.podName}>{n} pods</span> : podLink(r);
          }},
          { key: "state", label: "State", value: (r) => r.status }, { key: "detail", label: "Detail", value: (r) => r.detail }]
      };
  }
}

/** Portal links for the Actions menu: each listed server's console, or each pod's Horizon Console. Capped so the menu stays usable. */
export function linksFor(type: ListType, e: Entities): ActionLink[] {
  const uniq = (xs: ActionLink[]) => xs.filter((l, i) => xs.findIndex((x) => x.url === l.url) === i).slice(0, 40);
  const podConsoles = (): ActionLink[] => e.pods.filter((p) => p.broker).map((p) => ({ label: `${p.name} – Horizon Console`, url: consoleUrl.cs(p.broker!), group: "Horizon Console" }));
  switch (type) {
    case "connection-servers": return uniq(e.cs.map((r) => ({ label: r.name, url: consoleUrl.cs(r.name), group: "Horizon Console" })));
    case "vcenters": return uniq(e.vcenters.map((r) => ({ label: r.name, url: consoleUrl.vcenter(r.name), group: "vSphere Client" })));
    case "hosts": case "clusters": return uniq([...e.vcenters.map((r) => ({ label: r.name, url: consoleUrl.vcenter(r.name), group: "vSphere Client" })),
      ...(type === "hosts" ? e.esxi.map((r) => ({ label: r.name, url: consoleUrl.esxi(r.name), group: "ESXi Host Client" })) : [])]);
    case "uags": return uniq(e.uags.map((u) => ({ label: u.name, url: consoleUrl.uag(u.host || u.name, u.adminUrl), group: "UAG admin (9443)" })));
    case "datastores": return uniq(e.vcenters.map((r) => ({ label: r.name, url: consoleUrl.vcenter(r.name), group: "vSphere Client" })));
    case "global-desktops": case "global-apps": case "sites": case "pods": case "pools": case "farms": case "rds-hosts": case "services": return uniq(podConsoles());
  }
  return [];
}

const NEEDS: Partial<Record<ListType, { uag?: boolean; global?: boolean; capacity?: boolean }>> = {
  uags: { uag: true }, "global-desktops": { global: true }, "global-apps": { global: true },
  pods: { capacity: true, uag: true }, datastores: { capacity: true }, pools: { capacity: true }, farms: { capacity: true }, "rds-hosts": { capacity: true }
};

export function ReachListPage({ type }: { type: ListType }) {
  const need = NEEDS[type] ?? {};
  const { data, reload } = useReachData({ infra: true, capacity: !!need.capacity, uag: !!need.uag, global: !!need.global });
  const e = useEntities(data);
  const [level, setLevel] = useState<string | null>(() => hashQuery().get("level"));
  // Dashboard environment chips open the list filtered to one environment (?env=<name>).
  const [envQ, setEnvQ] = useState<string | null>(() => hashQuery().get("env"));
  // /environment/sites opens Pods filtered to one site (?site=)
  const [siteQ, setSiteQ] = useState<string | null>(() => hashQuery().get("site"));
  useEffect(() => {
    const on = () => { setLevel(hashQuery().get("level")); setEnvQ(hashQuery().get("env")); setSiteQ(hashQuery().get("site")); };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const exportRef = useRef<(() => void) | null>(null);
  const px = usePodExtras(type === "pods" || type === "sites", data.infra);
  const groupsByGe = useGroupsByGe(type === "global-apps" || type === "global-desktops");
  const cfg = useMemo(() => cfgFor(type, e, setLevel, px.alarms, groupsByGe), [type, e, px.alarms, groupsByGe]);
  const links = useMemo(() => linksFor(type, e), [type, e]);
  // Domain service-account credentials only on Services (no API keys / local appliance accounts).
  const [creds, setCreds] = useState<CredRow[]>([]);
  useEffect(() => {
    if (type !== "services") return;
    let live = true;
    api<{ rows: CredRow[] }>("/api/reach/credentials/status").then((r) => live && setCreds(r.rows ?? [])).catch(() => live && setCreds([]));
    return () => { live = false; };
  }, [type, data.infra]);
  const all = type === "services"
    ? groupServiceRows([
      ...cfg.rows,
      ...creds.filter((c) => (c.accountKind ?? "domain") === "domain" && c.account).map((c) => ({
        podId: c.pods[0] ?? "", podName: c.pods.join(", ") || "—", kind: "svc-account",
        name: `${c.account} (${c.name})`,
        status: c.state === "FAILED" && c.errorClass ? `FAILED (${c.errorClass})` : c.state,
        detail: c.detail, level: c.level,
      })),
    ])
    : cfg.rows;
  const [showIgnored] = useShowIgnored();
  const ignoredCount = all.filter((r: any) => r.ignored).length;
  const rows = all.filter((r: any) => (showIgnored || !r.ignored) && (!level || (r.level ?? "unknown") === level) && (type !== "pods" || !siteQ || siteOf(r).toLowerCase() === siteQ.toLowerCase()) && (!envQ || (r.env === undefined && r.restricted === undefined) || (r.envs ?? (r.env ?? "").split(" / ")).some((x: string) => envMatch(envQ === "restricted" ? "Restricted" : envQ === "standard" ? "Standard" : decodeURIComponent(envQ), x))));
  const lastPollCt = data.infra?.generatedAtCt ?? null;
  const ready = need.capacity ? data.capacity : need.uag ? data.uag : need.global ? data.global : data.infra;
  const scope = useScope();
  const missing = data.infra ? unconfiguredScope(scope, data.infra.pods.length, e.pods.length) : null;
  const notes = useMemo(() => readNotes(type, data, scope), [type, data, scope]);
  return (
    <div className="rl">
      <ListHead title={LIST_TITLES[type]} onRefresh={() => void reload()} onExport={() => exportRef.current?.()} links={links} />
      {!ready ? <Skeleton variant="page" /> : missing ? <p className="rl-empty muted">{missing}</p> : HEALTH.includes(type) ? (
        <HealthOverview type={type as HealthType} e={e} lastPoll={data.infra?.generatedAtCt ?? null} exportRef={exportRef} level={level} setLevel={setLevel} />
      ) : (
        <>
          {notes.length ? <ul className="rl-readnotes" role="note">{notes.map((n) => <li key={n.podId + n.text} className={`rl-readnote rl-readnote--${n.level}`}>{n.text}</li>)}</ul> : null}
          {cfg.totals ? <dl className="rl-totals">{cfg.totals(rows as any).map((t) => <div key={t.label}><dt>{t.label}</dt><dd>{t.value}</dd></div>)}</dl> : null}
          {type === "pods" ? <PodCards pods={rows as any} e={e} x={px} lastPoll={lastPollCt} /> : cfg.charts?.length ? <div className={`rl-charts${cfg.charts.length === 1 ? " rl-charts--1" : ""}`}>{cfg.charts.slice(0, 2)}</div> : null}
          <ListTable id={`list.${type}`} rows={rows} cols={type === "pods" ? (podCols(e, px, lastPollCt) as any) : withIgnoreCols(dropEmptyCols(cfg.cols, rows), rows, reload)} rowKey={cfg.key} initialSort={cfg.sort} csvName={type} exportRef={exportRef}
            rowClass={(r: any) => (r.ignored ? "ig-row--ignored" : undefined)}
            tools={<>
              <ShowIgnoredToggle count={ignoredCount} />
              {type === "pods" ? <SiteChips e={e} site={siteQ} setSite={setSiteQ} /> : null}
              {level ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setLevel(null)}>Status: {level} ✕</button> : null}
            </>} />
        </>
      )}
    </div>
  );
}


/** Site chips on Pods, only when some site has more than one pod (one pod per site needs no grouping). */
export function SiteChips({ e, site, setSite }: { e: Entities; site: string | null; setSite: (s: string | null) => void }) {
  if (!multiPodSites(e.pods).length) return site ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setSite(null)}>Site: {site} ✕</button> : null;
  const sites = [...new Set(e.pods.map(siteOf))].sort((a, b) => a.localeCompare(b));
  return (
    <div className="hd-seg" role="group" aria-label="Site">
      <button type="button" className={site ? "" : "is-active"} aria-pressed={!site} onClick={() => setSite(null)}>All sites</button>
      {sites.map((x) => <button key={x} type="button" className={site?.toLowerCase() === x.toLowerCase() ? "is-active" : ""} aria-pressed={site?.toLowerCase() === x.toLowerCase()} onClick={() => setSite(x)}>{x}</button>)}
    </div>
  );
}

/** Entitled AD groups per global entitlement id (from Entitled Groups); null without the permission or before the first read. */
function useGroupsByGe(on: boolean): Record<string, number> | null {
  const [m, setM] = useState<Record<string, number> | null>(null);
  useEffect(() => {
    if (!on) return;
    let live = true;
    api<{ rows: { geIds?: string[] }[] }>("/api/reach/ad/groups").then((r) => {
      const o: Record<string, number> = {};
      for (const g of r.rows ?? []) for (const id of g.geIds ?? []) o[id] = (o[id] ?? 0) + 1;
      if (live) setM(o);
    }).catch(() => undefined);
    return () => { live = false; };
  }, [on]);
  return m;
}
