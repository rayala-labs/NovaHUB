import { ShowIgnoredToggle, useShowIgnored, withIgnoreCols } from "../components/Ignore";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { fetchExpiry, fetchHistory } from "../api/client";
import type { ExpiryItem, HistorySeries } from "../api/reachTypes";
import { Donut, type Slice } from "../charts/Donut";
import { CapBar } from "../charts/Gauge";
import { LineChart, type Series } from "../charts/LineChart";
import { color, STATUS_COLOR } from "../charts/palette";
import { dropEmptyCols } from "../components/dropEmptyCols";
import { consoleUrl, ListTable, StatusIcon, type Col } from "../components/ListTable";
import { StatStrip, type Stat } from "../components/StatStrip";
import { detailHref, type DetailKind } from "../nav";
import type { Entities, GatewayRow } from "../utils/reachData";
import { poll } from "../utils/poll";
import { REFRESH_MS, vcLabel } from "../utils/reachData";
import { safeExternalUrl } from "../utils/externalUrl";

/**
 * Component list pages as a health overview (Connection Servers, UAGs, vCenters, ESXi hosts):
 * summary tiles, Status and Sessions-by-server donuts, every server in one table, then 4h activity per server.
 * Everything comes from the last poll and stored history; opening the page never calls Horizon.
 */
export type HealthType = "connection-servers" | "uags" | "vcenters" | "hosts";
type Row = Record<string, any> & { name: string; level?: string | null };

const n = (xs: Row[], l: string) => xs.filter((x) => (x.level ?? "unknown") === l).length;
const minOf = (xs: (number | null | undefined)[]) => { const v = xs.filter((x): x is number => x != null); return v.length ? Math.min(...v) : null; };
const sumOf = (xs: (number | null | undefined)[]) => { const v = xs.filter((x): x is number => x != null); return v.length ? v.reduce((a, b) => a + b, 0) : null; };
const ratio = (ok: number | null, total: number | null) => (total ? `${ok ?? 0}/${total}` : "–");
const versionOf = (r: Row): string | null => r.version ?? /v(\d+(?:\.\d+)+)/.exec(r.detail ?? "")?.[1] ?? null;
const link = (kind: DetailKind, id: string | null | undefined, text: ReactNode) => (id ? <a className="rl-link" href={detailHref(kind, id)}>{text}</a> : <>{text}</>);
const external = (raw: unknown, text: ReactNode) => {
  const href = safeExternalUrl(raw);
  return href ? <a className="rl-link" href={href} target="_blank" rel="noopener noreferrer">{text}</a> : <>—</>;
};
/** Certificate bands: red at 7 days or less or expired, amber at 30 or less, else healthy. */
const CERT_RED_DAYS = 7, CERT_AMBER_DAYS = 30;
const certLv = (d: number): "down" | "warn" | "ok" => (d <= CERT_RED_DAYS ? "down" : d <= CERT_AMBER_DAYS ? "warn" : "ok");
const certCell = (d: number | null | undefined) =>
  d == null ? "–" : <span className={certLv(d) === "down" ? "pill pill--error" : certLv(d) === "warn" ? "pill pill--warn" : "pill pill--ok"}>{d < 0 ? "Expired" : `${d} d`}</span>;
const pctCell = (v: number | null | undefined, why?: string | null) => (v == null ? <span className="muted" title={why ?? "Not reported"}>—</span> : <CapBar pct={v} />);

function statusSlices(xs: Row[]): Slice[] {
  return [
    { key: "ok", label: "Healthy", count: n(xs, "ok"), color: STATUS_COLOR.ok }, { key: "warn", label: "Warning", count: n(xs, "warn"), color: STATUS_COLOR.warn },
    { key: "down", label: "Critical", count: n(xs, "down"), color: STATUS_COLOR.down }, { key: "unknown", label: "Unknown", count: n(xs, "unknown"), color: STATUS_COLOR.unknown }
  ];
}
function svcOk(g: GatewayRow) { const s = g.services ?? []; return { ok: s.filter((x) => x.level === "ok").length, total: s.length }; }

type Cfg = {
  rows: Row[]; counted?: Row[]; kind: DetailKind; tiles: Stat[]; second: { title: string; slices: Slice[] }; cols: Col<Row>[]; key: (r: Row) => string;
  activity: { prefix: string; metric: string; title: string; unit?: string; names: string[] }; note?: string | null; rowHref?: (r: Row) => string | null;
};

function cfgFor(type: HealthType, e: Entities, lastPoll: string | null): Cfg {
  const counts = (rows: Row[]): Stat[] => [
    { label: "Healthy", value: n(rows, "ok"), level: "ok" }, { label: "Warning", value: n(rows, "warn"), level: n(rows, "warn") ? "warn" : undefined },
    { label: "Critical", value: n(rows, "down"), level: n(rows, "down") ? "down" : undefined }
  ];
  const certTile = (rows: Row[]): Stat => { const m = minOf(rows.map((r) => r.certDaysLeft)); return { label: "Min cert days left", value: m ?? "–", level: m == null ? undefined : certLv(m) }; };
  const seen: Col<Row> = { key: "seen", label: "Last poll", value: () => lastPoll, secondary: false,
    render: () => <span title={lastPoll ?? undefined}>{lastPoll ? lastPoll.replace(/^\d{4}-\d{2}-\d{2}[ T]/, "") : "–"}</span> };
  const st: Col<Row> = { key: "status", label: "", value: (r) => ({ down: 0, warn: 1, ok: 2 } as Record<string, number>)[r.level ?? ""] ?? 3, render: (r) => <StatusIcon level={r.level} />, width: 36 };
  const pod: Col<Row> = { key: "pod", label: "Pod", value: (r) => r.podName, render: (r) => (r.podId ? link("pod", r.podId, r.podName) : <>{r.podName ?? "–"}</>) };
  const bySessions = (rows: Row[], f: (r: Row) => number | null | undefined): Slice[] =>
    rows.map((r, i) => ({ key: `${r.podId ?? ""}|${r.id ?? r.name}`, label: rows.filter((x) => x.name === r.name).length > 1 ? `${disp(r.name)} (${r.podName ?? "–"})` : disp(r.name), count: f(r) ?? 0, color: color(i) })).filter((s) => s.count > 0).sort((a, b) => b.count - a.count);
  switch (type) {
    case "connection-servers": {
      const rows = e.cs as Row[];
      const rOk = sumOf(rows.map((r) => r.replOk)), rT = sumOf(rows.map((r) => r.replTotal));
      const sOk = sumOf(rows.map((r) => r.servicesOk)), sT = sumOf(rows.map((r) => r.servicesTotal));
      const note = rows.length > 0 && rows.every((r) => r.metrics?.cpuPercent == null && r.metrics?.memoryPercent == null);
      return {
        rows, kind: "cs", key: (r) => r.podId + "|" + r.name, note: null, // CPU / memory need the hosting vCenter
        tiles: [...counts(rows), { label: "Total sessions", value: sumOf(rows.map((r) => r.sessions))?.toLocaleString() ?? "–" }, certTile(rows),
          { label: "Replication", value: ratio(rOk, rT), level: rT ? (rOk === rT ? "ok" : "warn") : undefined, sub: rT ? "links OK" : "not reported" },
          { label: "Services OK", value: ratio(sOk, sT), level: sT ? (sOk === sT ? "ok" : "warn") : undefined }],
        second: { title: "Sessions by server", slices: bySessions(rows, (r) => r.sessions) },
        cols: [st, { key: "name", label: "Name", value: (r) => r.name, render: (r) => link("cs", r.id ?? r.name, <b>{r.name}</b>) }, pod,
          { key: "state", label: "State", value: (r) => (r.status ?? "–").replace(/_/g, " ") }, { key: "version", label: "Version", value: versionOf },
          { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
          { key: "tunnel", label: "Tunnel", value: (r) => r.tunnelSessions ?? null, num: true },
          ...(note ? [] : [{ key: "cpu", label: "CPU %", value: (r: Row) => r.metrics?.cpuPercent, num: true, render: (r: Row) => pctCell(r.metrics?.cpuPercent, r.metricsNote) },
          { key: "mem", label: "Mem %", value: (r: Row) => r.metrics?.memoryPercent, num: true, render: (r: Row) => pctCell(r.metrics?.memoryPercent, r.metricsNote) }] as Col<Row>[]),
          { key: "svc", label: "Services", value: (r) => (r.servicesTotal ? r.servicesOk / r.servicesTotal : null), render: (r) => ratio(r.servicesOk, r.servicesTotal) },
          { key: "repl", label: "Replication", value: (r) => (r.replTotal ? r.replOk / r.replTotal : null), render: (r) => ratio(r.replOk, r.replTotal) },
          { key: "cert", label: "Cert days", value: (r) => r.certDaysLeft, num: true, render: (r) => certCell(r.certDaysLeft) }, seen],
        activity: { prefix: "cs:", metric: "sessions", title: "Activity (sessions per server)", names: rows.map((r) => r.name) }
      };
    }
    case "uags": {
      // Overall health + one row per UAG. Horizon's monitor/gateways (read-only) fills it when no UAG admin credential is set.
      const rows = e.gatewaysAll as unknown as Row[];
      const svc = (e.gatewaysAll as GatewayRow[]).map(svcOk);
      const sOk = svc.reduce((a, s) => a + s.ok, 0), sT = svc.reduce((a, s) => a + s.total, 0);
      const ses = (r: Row) => r.sessions ?? r.connections;
      const split = (r: Row) => [["Blast", r.blast], ["PCoIP", r.pcoip], ["Tunnel", r.tunnel]].filter(([, v]) => v != null).map(([k, v]) => `${k} ${v}`).join(" · ");
      const admin = (r: Row) => consoleUrl.uag(r.host ?? r.name, r.adminUrl);
      return {
        rows, kind: "uag", key: (r) => r.id,
        tiles: [...counts(rows), { label: "Total sessions", value: sumOf(rows.map(ses))?.toLocaleString() ?? "–" },
          { label: "Blast / PCoIP / Tunnel", value: [sumOf(rows.map((r) => r.blast)), sumOf(rows.map((r) => r.pcoip)), sumOf(rows.map((r) => r.tunnel))].map((v) => v ?? "–").join(" / ") },
          certTile(rows),
          { label: "Edge services OK", value: sT ? `${sOk}/${sT}` : "–", level: sT ? (sOk === sT ? "ok" : "warn") : undefined, sub: sT ? undefined : "From Horizon gateway health" }],
        second: { title: "Sessions by gateway", slices: bySessions(rows, ses) },
        cols: [st, { key: "name", label: "Name", value: (r) => disp(r.name), render: (r) => link("uag", r.id, <b title={r.host ?? r.name}>{disp(r.name)}</b>) },
          { key: "host", label: "Host", value: (r) => r.host ?? r.name, secondary: true }, pod,
          { key: "state", label: "Status", value: (r) => { const v = (r.adminState ?? r.csState ?? "–").replace(/_/g, " "); return v.toUpperCase() === "RUNNING" ? "OK" : v; } }, // UAG admin "RUNNING" and Horizon "OK" read the same
          { key: "sessions", label: "Sessions", value: ses, num: true,
            render: (r) => (ses(r) == null ? "–" : <span title={split(r) || undefined}>{ses(r)!.toLocaleString()}</span>) },
          { key: "version", label: "Version", value: (r) => r.version },
          { key: "cert", label: "Cert expires", value: (r) => r.certDaysLeft, num: true,
            // A gateway whose edge cert the TLS read couldn't return links to the trust screen instead of showing a bare dash.
            render: (r) => (r.certDaysLeft == null
              ? <a className="rl-link" href="#/settings/general" title={r.certNote ?? "No certificate returned"}>Not trusted</a>
              : <span title={r.certExpiresCt ?? undefined}>{certCell(r.certDaysLeft)}</span>) },
          { ...seen, label: "Last polled" },
          { key: "actions", label: "Actions", value: () => null, render: (r) => external(admin(r), "Admin ↗") }],
        rowHref: (r) => (r.id ? detailHref("uag", r.id) : null),
        activity: { prefix: "uag:", metric: "sessions", title: "Activity (sessions per gateway)", names: rows.map((r) => (r.host ?? r.name).toLowerCase()) }
      };
    }
    case "vcenters": {
      const rows = e.vcenters as Row[], counted = e.totals.vcenters as Row[], hosts = e.totals.esxi as Row[];
      const hostsOf = (r: Row) => hosts.filter((h) => (h.vCenter ? vcLabel(h.vCenter) === vcLabel(r.name) : h.podId === r.podId)).length;
      const appOf = (r: Row) => (r.appliance?.state === "ok" ? r.appliance : null);
      const sOk = counted.reduce((a, r) => a + (appOf(r)?.servicesOk ?? 0), 0);
      const sTot = counted.reduce((a, r) => a + (appOf(r)?.servicesTotal ?? 0), 0);
      const stMax = rows.map((r) => appOf(r)?.storageMaxPercent).filter((x): x is number => x != null);
      const worstSt = stMax.length ? Math.max(...stMax) : null;
      return {
        rows, counted, kind: "vcenter", key: (r) => r.podId + "|" + r.name,
        tiles: [...counts(counted), { label: "ESXi hosts", value: hosts.length },
          { label: "Hosts not responding", value: n(hosts, "down"), level: n(hosts, "down") ? "down" : "ok" },
          { label: "Appliance services OK", value: sTot ? `${sOk}/${sTot}` : "–", level: sTot ? (sOk === sTot ? "ok" : "down") : undefined },
          { label: "Storage max", value: worstSt != null ? `${worstSt}%` : "–", level: worstSt != null ? (worstSt >= 90 ? "down" : worstSt >= 80 ? "warn" : "ok") : undefined },
          certTile(rows)],
        second: { title: "ESXi hosts by vCenter", slices: bySessions(counted, hostsOf) },
        cols: [st, { key: "name", label: "Name", value: (r) => r.name, render: (r) => link("vcenter", r.id ?? r.name, <b>{r.name}</b>) }, pod,
          { key: "state", label: "State", value: (r) => (r.status ?? "–").replace(/_/g, " ") }, { key: "version", label: "Version", value: versionOf },
          { key: "appliance", label: "Appliance", value: (r) => appOf(r)?.overall ?? null,
            render: (r) => { const a = appOf(r); return a?.overall ? <span className={`ho-pct ho-pct--${a.level ?? "unknown"}`}>{a.overall[0].toUpperCase() + a.overall.slice(1)}</span> : "–"; } },
          { key: "services", label: "Services", value: (r) => appOf(r)?.servicesOk ?? null, num: true,
            render: (r) => { const a = appOf(r); return a?.servicesTotal ? <span title={a.servicesDown?.length ? `Down: ${a.servicesDown.join(", ")}` : undefined}>{a.servicesOk}/{a.servicesTotal}</span> : "–"; } },
          { key: "storage", label: "Storage %", value: (r) => appOf(r)?.storageMaxPercent ?? null, num: true,
            render: (r) => { const a = appOf(r); return a?.storageMaxPercent != null ? <span title={a.storageMaxPartition ?? undefined}>{pctCell(a.storageMaxPercent)}</span> : "–"; } },
          { key: "uptime", label: "Uptime", value: (r) => appOf(r)?.uptimeDays ?? null, num: true,
            render: (r) => { const a = appOf(r); return a?.uptimeDays != null ? `${a.uptimeDays} d` : "–"; } },
          { key: "hosts", label: "ESXi hosts", value: hostsOf, num: true },
          { key: "cert", label: "Cert days", value: (r) => r.certDaysLeft, num: true, render: (r) => certCell(r.certDaysLeft) }, seen,
          { key: "actions", label: "Actions", value: () => null,
            render: (r) => <>{external(`https://${r.name}/ui/`, "vSphere ↗")}{" · "}{external(`https://${r.name}:5480/`, "VAMI ↗")}</> }],
        activity: { prefix: "vcenter:", metric: "cpu", title: "Activity (average host CPU % per vCenter)", unit: "%", names: rows.map((r) => r.name) }
      };
    }
    case "hosts": {
      const rows = e.esxi as Row[], counted = e.totals.esxi as Row[];
      const cpu = counted.map((r) => r.metrics?.cpuPercent).filter((x): x is number => x != null);
      const mem = counted.map((r) => r.metrics?.memoryPercent).filter((x): x is number => x != null);
      const avg = (xs: number[]) => (xs.length ? Math.round(xs.reduce((a, b) => a + b, 0) / xs.length) : null);
      const maint = counted.filter((r) => r.metrics?.maintenance).length;
      return {
        rows, counted, kind: "esxi", key: (r) => r.podId + "|" + r.name,
        tiles: [...counts(counted), { label: "VMs", value: sumOf(counted.map((r) => r.metrics?.vmCount))?.toLocaleString() ?? "–" },
          { label: "Avg CPU", value: avg(cpu) == null ? "–" : `${avg(cpu)}%` }, { label: "Avg memory", value: avg(mem) == null ? "–" : `${avg(mem)}%` },
          { label: "Maintenance", value: maint, level: maint ? "warn" : undefined }],
        second: { title: "VMs by host", slices: bySessions(counted, (r) => r.metrics?.vmCount) },
        cols: [st, { key: "name", label: "Name", value: (r) => r.name, render: (r) => link("esxi", r.id ?? r.name, <b>{r.name}</b>) }, pod,
          { key: "cluster", label: "Cluster", value: (r) => r.group },
          { key: "state", label: "State", value: (r) => (r.metrics?.maintenance ? "Maintenance" : (r.status ?? "–").replace(/_/g, " ")) }, { key: "version", label: "Version", value: versionOf },
          { key: "vms", label: "VMs", value: (r) => r.metrics?.vmCount, num: true },
          { key: "cpu", label: "CPU %", value: (r) => r.metrics?.cpuPercent, num: true, render: (r) => pctCell(r.metrics?.cpuPercent) },
          { key: "mem", label: "Mem %", value: (r) => r.metrics?.memoryPercent, num: true, render: (r) => pctCell(r.metrics?.memoryPercent) }, seen],
        activity: { prefix: "vcenter:", metric: "cpu", title: "Activity (average host CPU % per vCenter)", unit: "%", names: e.vcenters.map((r) => r.name) }
      };
    }
  }
}

/** One line per server from stored history ("<kind>:<name>:<metric>"), 1h/4h/24h/7d. */
function ServerActivity({ prefix, metric, title, unit, names }: Cfg["activity"]) {
  const [hours, setHours] = useState(4);
  const [raw, setRaw] = useState<HistorySeries[] | null>(null);
  useEffect(() => {
    let live = true;
    const load = () => fetchHistory({ prefix, hours }).then((r) => live && setRaw(r.series)).catch(() => live && setRaw((p) => p ?? []));
    void load();
    const stop = poll(() => void load(), REFRESH_MS);
    return () => { live = false; stop(); };
  }, [prefix, hours]);
  const want = useMemo(() => new Set(names.map((x) => x.toLowerCase())), [names]);
  const series: Series[] = useMemo(() => (raw ?? [])
    .filter((s) => s.name.endsWith(":" + metric) && want.has(s.name.slice(prefix.length, -(metric.length + 1)).toLowerCase()))
    .map((s, i) => ({ key: s.name, label: s.name.slice(prefix.length, -(metric.length + 1)), color: color(i), points: s.points })), [raw, metric, prefix, want]);
  return <LineChart title={title} series={series} hours={hours} onHours={setHours} height={220} unit={unit} />;
}

export function HealthOverview({ type, e, lastPoll, exportRef, level, setLevel }: {
  type: HealthType; e: Entities; lastPoll: string | null; exportRef: React.MutableRefObject<(() => void) | null>; level: string | null; setLevel: (l: string | null) => void;
}) {
  // Horizon's gateway monitor has no cert dates; fill UAG cert days from the Certificates report's TLS probe.
  const [probe, setProbe] = useState<ExpiryItem[] | null>(null);
  useEffect(() => {
    if (type !== "uags") return;
    let live = true;
    fetchExpiry().then((r) => live && setProbe(r.items.filter((i) => i.kind === "uag" && i.daysLeft != null))).catch(() => undefined);
    return () => { live = false; };
  }, [type]);
  const ent = useMemo(() => (type === "uags" && probe?.length ? withUagCerts(e, probe) : e), [type, e, probe]);
  const cfg = useMemo(() => cfgFor(type, ent, lastPoll), [type, ent, lastPoll]);
  const [showIgnored] = useShowIgnored();
  const ignoredCount = cfg.rows.filter((r: any) => r.ignored).length;
  const rows = cfg.rows.filter((r: any) => (showIgnored || !r.ignored) && (!level || (r.level ?? "unknown") === level));
  const reload = () => window.dispatchEvent(new Event("hd-reach-reload"));
  return (
    <>
      <StatStrip stats={cfg.tiles} />
      <div className="rl-charts">
        <Donut title="Status" slices={statusSlices(cfg.counted ?? cfg.rows)} onSlice={(k) => setLevel(k)} size={170} />
        <Donut title={cfg.second.title} slices={cfg.second.slices} size={170} empty="Not reported" max={8}
          onSlice={(k) => { const r = cfg.rows.find((x) => `${x.podId ?? ""}|${x.id ?? x.name}` === k); if (r) window.location.hash = detailHref(cfg.kind, r.id ?? r.name).replace(/^#/, ""); }} />
      </div>
      <ListTable id={`list.${type}`} rows={rows} cols={withIgnoreCols(dropEmptyCols(cfg.cols, rows), rows, reload)} rowKey={cfg.key} initialSort={{ key: "status" }} csvName={type} exportRef={exportRef} rowHref={cfg.rowHref}
        rowClass={(r: any) => (r.ignored ? "ig-row--ignored" : undefined)}
        tools={<><ShowIgnoredToggle count={ignoredCount} />{level ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setLevel(null)}>Status: {level} ✕</button> : null}</>} />
      {cfg.note ? <p className="muted small rl-note">{cfg.note}</p> : null}
      <ServerActivity {...cfg.activity} />
    </>
  );
}

const short = (h: string | null | undefined) => {
  const v = (h ?? "").toLowerCase().replace(/^https?:\/\//, "");
  return /^\d{1,3}(\.\d{1,3}){3}/.test(v) ? v.split(/[:/]/)[0] : v.split(/[.:/]/)[0]; // An IP keeps all four octets so two gateways can't collide on "10"
};
function withUagCerts(e: Entities, probe: ExpiryItem[]): Entities {
  const by = new Map<string, ExpiryItem>();
  for (const i of probe) if (i.kind === "uag") { if (i.host) by.set(short(i.host), i); by.set(short(i.name), i); }
  const gatewaysAll = (e.gatewaysAll as unknown as Row[]).map((r) => {
    if (r.certDaysLeft != null) return r;
    const hit = by.get(short(r.host)) ?? by.get(short(r.name));
    return hit ? { ...r, certDaysLeft: hit.daysLeft, certExpiresCt: hit.expiresCt, certNote: hit.note } : r;
  });
  return { ...e, gatewaysAll } as unknown as Entities;
}

/** One naming style per list: a FQDN-named row (e.g. a UAG known by its admin URL) shows its short host in upper case like its
 * Horizon-named peers. */
function disp(name: string | null | undefined): string {
  const n = name ?? "–";
  return /^[a-z0-9-]+\.[a-z0-9.-]+$/i.test(n) && !/^\d+\./.test(n) ? n.split(".")[0].toUpperCase() : n;
}
