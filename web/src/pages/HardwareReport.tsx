import { useMemo, useState } from "react";
import { useCan } from "../appAuthContext";
import { Donut, type Slice } from "../charts/Donut";
import { STATUS_COLOR } from "../charts/palette";
import { ListTable, type Col as ListCol } from "../components/ListTable";
import { clusterHref, detailHref, type DetailKind } from "../nav";
import { useEntities, useReachData } from "../utils/reachData";

type Kind = "esxi" | "vcenter" | "cs" | "uag" | "cluster" | "datastore" | "rds";
type Col = { id: string; label: string; on: boolean; get: (r: any) => unknown };

const KINDS: { id: Kind; label: string; name: string; cap?: boolean }[] = [
  { id: "esxi", label: "ESXi hosts", name: "Host" },
  { id: "vcenter", label: "vCenters", name: "vCenter" },
  { id: "cs", label: "Connection Servers", name: "Connection Server" },
  { id: "uag", label: "UAGs", name: "UAG" },
  { id: "cluster", label: "Clusters", name: "Cluster" },
  { id: "datastore", label: "Datastores", name: "Datastore", cap: true },
  { id: "rds", label: "RDS hosts", name: "RDS host", cap: true },
];
const LINK: Partial<Record<Kind, DetailKind>> = { esxi: "esxi", vcenter: "vcenter", cs: "cs", uag: "uag", cluster: "cluster", datastore: "datastore", rds: "rds" };

const txt = (v: unknown) => (v == null || v === "" ? "" : typeof v === "boolean" ? (v ? "Yes" : "No") : typeof v === "number" ? String(Math.round(v * 10) / 10) : String(v));
const yn = (v: unknown) => (v == null ? null : v ? "Yes" : "No");
const m = (r: any) => r.metrics ?? {};
const hw = (r: any) => r.hardware ?? {};
const ome = (r: any) => r.ome ?? {};
const omeWord = (r: any) => {
  const o = r.ome;
  if (!o || o.state === "off") return null;
  if (o.state === "unmatched") return "No match";
  if (o.state === "unread") return "Not read";
  return o.status ?? null;
};
const sensors = (r: any) => {
  const s = hw(r).sensors as { level?: string }[] | undefined;
  if (!s?.length) return null;
  return `${s.filter((x) => x.level === "ok").length}/${s.length}`;
};
const firmware = (r: any) => ((ome(r).firmware ?? []) as { name?: string; version?: string }[])
  .map((x) => [x.name, x.version].filter(Boolean).join(" ")).filter(Boolean).join("; ") || null;
const esxiVersion = (r: any) => hw(r).version ?? r.version;
const LEVEL: Record<string, string> = { ok: "Healthy", warn: "Warning", down: "Down", unknown: "Unknown" };
const levelWord = (r: any) => (r.level == null ? null : LEVEL[r.level] ?? r.level);
const statusWord = (r: any) => (m(r).maintenance ? "Maintenance" : r.status ?? levelWord(r));
const usedBand = (r: any) => {
  if (r.freePercent == null) return null;
  const u = 100 - r.freePercent;
  return u >= 95 ? "95% +" : u >= 85 ? "85–94%" : u >= 70 ? "70–84%" : "Under 70%";
};

const NOT_READ = "Not read";
type Chart = { id: string; title: string; get: (r: any) => unknown };
/** Donuts per component; a slice click filters the table. Two or four per component (2-column grid). */
const CHARTS: Record<Kind, Chart[]> = {
  esxi: [
    { id: "version", title: "ESXi version", get: esxiVersion },
    { id: "model", title: "Hardware model", get: (r) => hw(r).model || ome(r).model },
    { id: "status", title: "Status", get: statusWord },
    { id: "cluster", title: "Cluster", get: (r) => r.group },
  ],
  vcenter: [{ id: "version", title: "Version", get: (r) => r.version }, { id: "status", title: "Status", get: statusWord }],
  cs: [{ id: "version", title: "Version", get: (r) => r.version }, { id: "status", title: "Status", get: statusWord }],
  uag: [{ id: "version", title: "Version", get: (r) => r.version }, { id: "type", title: "Type", get: (r) => r.type }],
  cluster: [{ id: "status", title: "Status", get: levelWord }, { id: "pod", title: "Pod", get: (r) => r.podName }],
  datastore: [{ id: "used", title: "Used %", get: usedBand }, { id: "type", title: "Type", get: (r) => r.type }],
  rds: [{ id: "agent", title: "Agent version", get: (r) => r.agentVersion }, { id: "state", title: "State", get: (r) => r.state }],
};
const BAND_COLOR: Record<string, string> = { "Under 70%": STATUS_COLOR.ok, "70–84%": "#3b82c4", "85–94%": STATUS_COLOR.warn, "95% +": STATUS_COLOR.down };
const sliceKey = (c: Chart, r: any) => txt(c.get(r)) || NOT_READ;
function slicesFor(c: Chart, rows: any[]): Slice[] {
  const n = new Map<string, number>();
  rows.forEach((r) => { const k = sliceKey(c, r); n.set(k, (n.get(k) ?? 0) + 1); });
  return [...n.entries()].map(([k, count]) => ({ key: k, label: k, count, color: k === NOT_READ ? STATUS_COLOR.unknown : BAND_COLOR[k] }));
}

function colsFor(kind: Kind): Col[] {
  const pod = { id: "pod", label: "Pod", on: true, get: (r: any) => r.podName };
  const env = { id: "env", label: "Env", on: true, get: (r: any) => r.env };
  const status = { id: "status", label: "Status", on: true, get: statusWord };
  if (kind === "esxi") return [
    pod, env, { id: "cluster", label: "Cluster", on: true, get: (r) => r.group }, { id: "vc", label: "vCenter", on: true, get: (r) => r.vCenter }, status,
    { id: "cpu", label: "CPU %", on: true, get: (r) => m(r).cpuPercent }, { id: "mem", label: "Memory %", on: true, get: (r) => m(r).memoryPercent },
    { id: "vms", label: "VMs", on: true, get: (r) => m(r).vmCount }, { id: "cores", label: "Cores", on: false, get: (r) => m(r).cpuCores },
    { id: "ram", label: "RAM GB", on: false, get: (r) => m(r).memoryGb }, { id: "mhz", label: "CPU MHz", on: false, get: (r) => m(r).cpuMhz },
    { id: "maint", label: "Maintenance", on: false, get: (r) => yn(m(r).maintenance) },
    { id: "version", label: "ESXi", on: true, get: esxiVersion }, { id: "build", label: "Build", on: false, get: (r) => hw(r).build },
    { id: "vendor", label: "Vendor", on: false, get: (r) => hw(r).vendor }, { id: "model", label: "Model", on: true, get: (r) => hw(r).model || ome(r).model },
    { id: "tag", label: "Service tag", on: true, get: (r) => hw(r).serial || ome(r).serviceTag },
    { id: "ip", label: "Management IP", on: false, get: (r) => hw(r).managementIp },
    { id: "conn", label: "Connection", on: false, get: (r) => hw(r).connection }, { id: "power", label: "Power", on: false, get: (r) => hw(r).power || ome(r).power },
    { id: "uptime", label: "Uptime days", on: false, get: (r) => hw(r).uptimeDays },
    { id: "ha", label: "Cluster HA", on: false, get: (r) => yn(hw(r).clusterHa) }, { id: "drs", label: "Cluster DRS", on: false, get: (r) => yn(hw(r).clusterDrs) },
    { id: "sensors", label: "Sensors OK", on: false, get: sensors },
    { id: "ome", label: "Dell OME", on: true, get: omeWord }, { id: "idrac", label: "iDRAC", on: true, get: (r) => ome(r).idracAddress },
    { id: "fw", label: "Firmware", on: false, get: firmware },
  ];
  if (kind === "vcenter") return [
    pod, env, status, { id: "version", label: "Version", on: true, get: (r) => r.version }, { id: "build", label: "Build", on: false, get: (r) => r.build },
    { id: "hosts", label: "ESXi hosts", on: true, get: (r) => r.hostCount }, { id: "ds", label: "Datastores", on: true, get: (r) => r.datastoreCount },
    { id: "machines", label: "Machines", on: false, get: (r) => r.machines }, { id: "desktops", label: "Desktops", on: false, get: (r) => r.desktops },
    { id: "pools", label: "Pools and farms", on: false, get: (r) => r.poolsAndFarms },
    { id: "cert", label: "Certificate days", on: true, get: (r) => r.certDaysLeft },
  ];
  if (kind === "cs") return [
    pod, env, status, { id: "version", label: "Version", on: true, get: (r) => r.version }, { id: "build", label: "Build", on: false, get: (r) => r.build },
    { id: "sessions", label: "Sessions", on: true, get: (r) => r.sessions }, { id: "cpu", label: "CPU %", on: true, get: (r) => m(r).cpuPercent },
    { id: "mem", label: "Memory %", on: true, get: (r) => m(r).memoryPercent },
    { id: "svc", label: "Services", on: true, get: (r) => (r.servicesTotal == null ? null : `${r.servicesOk ?? 0}/${r.servicesTotal}`) },
    { id: "repl", label: "Replication", on: true, get: (r) => (r.replTotal == null ? null : `${r.replOk ?? 0}/${r.replTotal}`) },
    { id: "cert", label: "Certificate days", on: true, get: (r) => r.certDaysLeft }, { id: "os", label: "OS", on: false, get: (r) => r.osVersion },
    { id: "tunnel", label: "Tunnel sessions", on: false, get: (r) => r.tunnelSessions },
  ];
  if (kind === "uag") return [
    { id: "pod", label: "Pod", on: true, get: (r) => r.podName }, env, { id: "type", label: "Type", on: true, get: (r) => r.type },
    { id: "cs", label: "Connection Server", on: true, get: (r) => r.csState }, { id: "admin", label: "UAG admin", on: true, get: (r) => (r.adminMonitored ? r.adminState : "Not monitored") },
    { id: "sessions", label: "Sessions", on: true, get: (r) => r.sessions }, { id: "auth", label: "Authenticated", on: false, get: (r) => r.authenticated },
    { id: "version", label: "Version", on: true, get: (r) => r.version },
    { id: "edge", label: "Edge services", on: false, get: (r) => (r.services ?? []).map((s: any) => `${s.label} ${s.statusLabel ?? s.status ?? ""}`.trim()).join(", ") || null },
    { id: "cert", label: "Certificate", on: false, get: (r) => r.certExpiresCt }, { id: "site", label: "Site", on: false, get: (r) => r.site },
  ];
  if (kind === "cluster") return [
    pod, env, { id: "hosts", label: "ESXi hosts", on: true, get: (r) => r.hosts }, { id: "down", label: "Not responding", on: true, get: (r) => r.down },
    { id: "warn", label: "Maintenance / warning", on: true, get: (r) => r.warn }, { id: "status", label: "Status", on: true, get: (r) => r.level },
  ];
  if (kind === "datastore") return [
    pod, env, { id: "vc", label: "vCenter", on: true, get: (r) => r.vCenter }, status,
    { id: "used", label: "Used %", on: true, get: (r) => (r.freePercent == null ? null : Math.round(100 - r.freePercent)) },
    { id: "cap", label: "Capacity GB", on: true, get: (r) => r.capacityGb }, { id: "free", label: "Free GB", on: true, get: (r) => r.freeGb },
    { id: "type", label: "Type", on: false, get: (r) => r.type }, { id: "by", label: "Used by", on: false, get: (r) => (r.usedBy ?? []).join(", ") || null },
  ];
  return [
    pod, env, { id: "farm", label: "Farm", on: true, get: (r) => r.farm }, { id: "state", label: "State", on: true, get: (r) => r.state },
    { id: "load", label: "Load %", on: true, get: (r) => r.loadPercent }, { id: "cpu", label: "CPU %", on: true, get: (r) => r.cpuPercent },
    { id: "mem", label: "Memory %", on: true, get: (r) => r.memoryPercent }, { id: "sessions", label: "Sessions", on: true, get: (r) => r.sessions },
    { id: "max", label: "Max sessions", on: false, get: (r) => r.maxSessions }, { id: "agent", label: "Agent", on: false, get: (r) => r.agentVersion },
    { id: "enabled", label: "Enabled", on: false, get: (r) => yn(r.enabled) },
  ];
}

/** Reports > Hardware. One table of the component you pick, from the last infrastructure read. A standard list (Columns, filters, Export CSV). */
export function HardwareReport() {
  const can = useCan();
  const cap = can("capacity.read");
  const kinds = KINDS.filter((k) => !k.cap || cap);
  const { data } = useReachData({ infra: true, capacity: cap, uag: can("insights.read") });
  const e = useEntities(data);
  const [kind, setKind] = useState<Kind>("esxi");
  const [pick, setPick] = useState<{ chart: string; key: string } | null>(null);

  const meta = kinds.find((k) => k.id === kind) ?? kinds[0];
  const all = useMemo(() => (kind === "esxi" ? e.esxi : kind === "vcenter" ? e.vcenters : kind === "cs" ? e.cs
    : kind === "uag" ? e.gatewaysAll : kind === "cluster" ? e.clusters : kind === "datastore" ? e.datastores : e.rds) as any[], [e, kind]);
  const charts = CHARTS[kind];
  const picked = pick ? charts.find((c) => c.id === pick.chart) : undefined;
  const rows = useMemo(() => (picked && pick ? all.filter((r) => sliceKey(picked, r) === pick.key) : all), [all, picked, pick]);
  const hrefKind = LINK[kind];
  const cols = useMemo<ListCol<any>[]>(() => [
    { key: "name", label: meta.name, value: (r) => r.name ?? null,
      render: (r) => (hrefKind && r.id ? <a className="rl-link" href={detailHref(hrefKind, String(r.id))}>{r.name}</a> : r.name) },
    ...colsFor(kind).map((c): ListCol<any> => ({
      key: c.id, label: c.label, secondary: !c.on,
      value: (r) => { const v = c.get(r); return typeof v === "number" ? Math.round(v * 10) / 10 : txt(v) || null; },
      render: c.id === "cluster" ? (r) => { const v = txt(c.get(r)); const pod = String(r.podId ?? ""); return v && pod ? <a className="rl-link" href={clusterHref(pod, v)}>{v}</a> : (v || "–"); } : undefined,
    })),
  ], [kind, meta.name, hrefKind]);

  return (
    <div className="hd-rep">
      <div className="hw-rep__bar">
        <label>
          <span className="muted small">Component</span>
          <select className="input" value={kind} onChange={(ev) => { setKind(ev.target.value as Kind); setPick(null); }}>
            {kinds.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}
          </select>
        </label>
      </div>
      <div className="rl-charts hw-rep__charts">
        {charts.map((c) => (
          <Donut key={`${kind}-${c.id}`} title={c.title} slices={slicesFor(c, all)} size={150} max={8} empty="None"
            onSlice={(k) => setPick((p) => (p && p.chart === c.id && p.key === k ? null : { chart: c.id, key: k }))} />
        ))}
      </div>
      <ListTable key={kind} id={`hw.${kind}`} rows={rows} cols={cols} rowKey={(r) => String(r.podId ?? "") + "|" + String(r.id ?? r.name)} initialSort={{ key: "name" }}
        csvName={`hardware-${kind}`} empty="None"
        tools={picked && pick ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setPick(null)}>{picked.title}: {pick.key} ✕</button> : null} />
    </div>
  );
}
