import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import { CapBar } from "../charts/Gauge";
import { ListHead, ListTable, StatusIcon, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { StatStrip, type Stat } from "../components/StatStrip";
import { envMatch, useScope } from "../scope";
import { poll, same } from "../utils/poll";
import { REFRESH_MS } from "../utils/reachData";
import { fmtIso } from "../utils/tz";

type Level = "ok" | "warn" | "down" | "unknown";
type Base = { id: string; source: string; sourceHost: string; env: string; stale: boolean; ageMin: number | null; level: Level };
type Prism = Omit<Base, "id"> & { id: number; url: string; version: string | null; status: string; readAt: string | null; error: string | null; notes: string[] };
type Usage = { cpuPercent?: number | null; memoryPercent?: number | null; latencyMs?: number | null; iops?: number | null };
type Cluster = Base & Usage & {
  name: string; status: string; version: string | null; hypervisors: string[]; nodes: number | null; vmCount: number | null; redundancyFactor: number | null;
  faultTolerance: number | null; address: string | null; usedBytes?: number | null; capacityBytes?: number | null; storagePercent?: number | null;
};
type Host = Base & Usage & {
  name: string; status: string; cluster: string | null; ip: string | null; cvmIp: string | null; hypervisor: string | null; version: string | null; vmCount: number | null;
  rebootPending: boolean | null; model: string | null; serial: string | null; cpuModel: string | null; sockets: number | null; cores: number | null; memoryGb: number | null;
  uptimeDays: number | null;
};
type Vm = Base & { name: string; power: string | null; cluster: string | null; host: string | null; vcpus: number | null; memoryGb: number | null; guestTools: string | null; guestOs: string | null };
type Container = Base & { name: string; cluster: string | null; usedBytes?: number | null; capacityBytes?: number | null; usedPercent?: number | null; replicationFactor: number | null; compression: boolean | null; encrypted: boolean | null };
type Alert = Base & { title: string; message: string | null; severity: string | null; acknowledged: boolean | null; createdAt: string | null; cluster: string | null; entity: string | null; entityType: string | null };
type Data = { enabled: boolean; prismCentrals: Prism[]; clusters: Cluster[]; hosts: Host[]; vms: Vm[]; storage: Container[]; alerts: Alert[] };

const RANK: Record<Level, number> = { down: 0, warn: 1, unknown: 2, ok: 3 };
const yesNo = (v: boolean | null | undefined) => (v == null ? null : v ? "Yes" : "No");
const tib = (b?: number | null) => (b == null ? null : Math.round((b / 1024 ** 4) * 100) / 100);
const size = (b?: number | null) => (b == null ? "–" : b >= 1024 ** 4 ? `${(b / 1024 ** 4).toFixed(1)} TiB` : `${Math.round(b / 1024 ** 3)} GiB`);
const age = (m: number | null) => (m == null ? "" : m < 60 ? `${m} min` : m < 2880 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} d`);

const status = <T extends Base>(word?: (r: T) => string | null): Col<T> => ({
  key: "status", label: "Status", width: 190, value: (r) => word?.(r) ?? r.level, sort: (r) => RANK[r.level],
  render: (r) => (
    <span title={r.stale ? `Last read ${age(r.ageMin)} ago` : undefined}>
      <StatusIcon level={r.level} /> {word?.(r) ?? ""}{r.stale ? <span className="pill pill--warn" style={{ marginLeft: 6 }}>{age(r.ageMin)} old</span> : null}
    </span>
  )
});
const tail = <T extends Base>(): Col<T>[] => [
  { key: "source", label: "Prism Central", value: (r) => r.source },
  { key: "env", label: "Env", value: (r) => r.env, secondary: true }
];
const pct = <T extends Base>(key: string, label: string, f: (r: T) => number | null | undefined): Col<T> =>
  ({ key, label, num: true, width: 130, value: f, render: (r) => <CapBar pct={f(r)} warn={80} crit={90} /> });
const io = <T extends Base & Usage>(): Col<T>[] => [
  { key: "latency", label: "Latency (ms)", num: true, value: (r) => r.latencyMs, secondary: true },
  { key: "iops", label: "IOPS", num: true, value: (r) => r.iops, secondary: true }
];

const CLUSTERS: Col<Cluster>[] = [
  status((r) => r.status),
  { key: "name", label: "Cluster", value: (r) => r.name },
  { key: "nodes", label: "Hosts", num: true, value: (r) => r.nodes },
  { key: "vms", label: "VMs", num: true, value: (r) => r.vmCount },
  pct("cpu", "CPU", (r) => r.cpuPercent),
  pct("memory", "Memory", (r) => r.memoryPercent),
  pct("storage", "Storage", (r) => r.storagePercent),
  { key: "version", label: "AOS", value: (r) => r.version },
  { key: "hypervisor", label: "Hypervisor", value: (r) => r.hypervisors.join(", "), secondary: true },
  { key: "rf", label: "RF", hint: "Redundancy factor", num: true, value: (r) => r.redundancyFactor, secondary: true },
  { key: "ft", label: "Fault tolerance", num: true, value: (r) => r.faultTolerance, secondary: true },
  { key: "address", label: "Address", value: (r) => r.address, secondary: true },
  { key: "capacity", label: "Capacity (TiB)", num: true, value: (r) => tib(r.capacityBytes), secondary: true },
  ...io<Cluster>(),
  ...tail<Cluster>()
];
const HOSTS: Col<Host>[] = [
  status((r) => r.status),
  { key: "name", label: "Host", value: (r) => r.name },
  { key: "cluster", label: "Cluster", value: (r) => r.cluster },
  pct("cpu", "CPU", (r) => r.cpuPercent),
  pct("memory", "Memory", (r) => r.memoryPercent),
  { key: "vms", label: "VMs", num: true, value: (r) => r.vmCount },
  { key: "uptime", label: "Uptime (days)", num: true, value: (r) => r.uptimeDays },
  { key: "ip", label: "Address", value: (r) => r.ip, secondary: true },
  { key: "cvm", label: "CVM address", value: (r) => r.cvmIp, secondary: true },
  { key: "hypervisor", label: "Hypervisor", value: (r) => r.version ?? r.hypervisor, secondary: true },
  { key: "model", label: "Model", value: (r) => r.model, secondary: true },
  { key: "serial", label: "Serial", value: (r) => r.serial, secondary: true },
  { key: "cpuModel", label: "CPU model", value: (r) => r.cpuModel, secondary: true },
  { key: "sockets", label: "Sockets", num: true, value: (r) => r.sockets, secondary: true },
  { key: "cores", label: "Cores", num: true, value: (r) => r.cores, secondary: true },
  { key: "memoryGb", label: "Memory (GiB)", num: true, value: (r) => r.memoryGb, secondary: true },
  { key: "reboot", label: "Reboot pending", value: (r) => yesNo(r.rebootPending), secondary: true },
  ...io<Host>(),
  ...tail<Host>()
];
const VMS: Col<Vm>[] = [
  status((r) => r.power),
  { key: "name", label: "VM", value: (r) => r.name },
  { key: "cluster", label: "Cluster", value: (r) => r.cluster },
  { key: "host", label: "Host", value: (r) => r.host },
  { key: "vcpus", label: "vCPUs", num: true, value: (r) => r.vcpus },
  { key: "memory", label: "Memory (GiB)", num: true, value: (r) => r.memoryGb },
  { key: "tools", label: "Guest tools", value: (r) => r.guestTools },
  { key: "os", label: "Guest OS", value: (r) => r.guestOs, secondary: true },
  ...tail<Vm>()
];
const STORAGE: Col<Container>[] = [
  status(),
  { key: "name", label: "Container", value: (r) => r.name },
  { key: "cluster", label: "Cluster", value: (r) => r.cluster },
  pct("used", "Used", (r) => r.usedPercent),
  { key: "usedBytes", label: "Used space", num: true, value: (r) => tib(r.usedBytes), render: (r) => size(r.usedBytes) },
  { key: "capacity", label: "Capacity", num: true, value: (r) => tib(r.capacityBytes), render: (r) => size(r.capacityBytes) },
  { key: "rf", label: "RF", hint: "Replication factor", num: true, value: (r) => r.replicationFactor },
  { key: "compression", label: "Compression", value: (r) => yesNo(r.compression), secondary: true },
  { key: "encrypted", label: "Encrypted", value: (r) => yesNo(r.encrypted), secondary: true },
  ...tail<Container>()
];
const ALERTS: Col<Alert>[] = [
  status((r) => r.severity),
  { key: "created", label: "Raised", width: 160, value: (r) => r.createdAt, render: (r) => (r.createdAt ? fmtIso(r.createdAt) : "–") },
  { key: "title", label: "Alert", value: (r) => r.title, render: (r) => <span title={r.message ?? undefined}>{r.title}</span> },
  { key: "entity", label: "Entity", value: (r) => r.entity },
  { key: "cluster", label: "Cluster", value: (r) => r.cluster },
  { key: "ack", label: "Acknowledged", value: (r) => yesNo(r.acknowledged) },
  { key: "message", label: "Message", value: (r) => r.message, secondary: true },
  { key: "type", label: "Entity type", value: (r) => r.entityType, secondary: true },
  ...tail<Alert>()
];
const TITLE: Record<string, string> = { clusters: "Nutanix clusters", hosts: "AHV hosts", vms: "Nutanix VMs", storage: "Storage containers", alerts: "Prism alerts" };

/** Infrastructure > Nutanix. Hub data only: opening the page never calls Prism Central. */
export function NutanixPage({ tab = "clusters" }: { tab?: string }) {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const exportRef = useRef<(() => void) | null>(null);
  const { env } = useScope();
  const load = useCallback(() => {
    api<Data>("/api/reach/nutanix").then((d) => { setData((p) => same(p, d)); setError(null); }).catch((e: unknown) => setError(e instanceof Error ? e.message : "Failed"));
  }, []);
  useEffect(() => { load(); return poll(load, REFRESH_MS); }, [load]);

  if (!data) return error ? <div className="error banner">{error}</div> : <Skeleton variant="page" />;
  const mine = <T extends { env: string }>(rows: T[]) => rows.filter((r) => envMatch(env, r.env));
  const pcs = mine(data.prismCentrals), clusters = mine(data.clusters), hosts = mine(data.hosts), vms = mine(data.vms), storage = mine(data.storage), alerts = mine(data.alerts);
  if (!pcs.length)
    return (
      <div className="mon-empty">
        <strong>No Prism Central{data.prismCentrals.length ? " in this environment" : " added yet"}.</strong>
        <a href="#/settings/components/nutanix">Settings › Prism Central</a>
      </div>
    );
  const count = (rows: { level: Level }[]): Pick<Stat, "level" | "sub"> => {
    const down = rows.filter((r) => r.level === "down").length, warn = rows.filter((r) => r.level === "warn").length;
    return { level: down ? "down" : warn ? "warn" : rows.length ? "ok" : undefined, sub: [down ? `${down} critical` : "", warn ? `${warn} warning` : ""].filter(Boolean).join(", ") || undefined };
  };
  const stats: Stat[] = [
    { label: "Prism Central", value: pcs.length, ...count(pcs) },
    { label: "Clusters", value: clusters.length, ...count(clusters) },
    { label: "AHV hosts", value: hosts.length, ...count(hosts) },
    { label: "VMs", value: vms.length, sub: `${vms.filter((v) => v.power === "On").length} on` },
    { label: "Storage", value: storage.length, ...count(storage) },
    { label: "Open alerts", value: alerts.length, ...count(alerts) }
  ];
  const key = (r: Base) => `${r.sourceHost}|${r.id}`;
  const common = { rowKey: key, exportRef, initialSort: { key: "status" }, csvName: `nutanix-${tab}` };
  return (
    <div>
      <ListHead title={TITLE[tab] ?? TITLE.clusters} onRefresh={load} onExport={() => exportRef.current?.()} />
      {error ? <div className="error banner">{error}</div> : null}
      {pcs.some((p) => p.error || p.notes.length || !p.readAt) ? (
        <ul className="rl-readnotes" role="note">
          {pcs.filter((p) => p.error || !p.readAt).map((p) => (
            <li key={p.sourceHost} className="rl-readnote rl-readnote--warn">{p.source}: {p.error ?? p.status}{p.error && p.readAt ? ` · last read ${fmtIso(p.readAt)}` : ""}</li>
          ))}
          {pcs.flatMap((p) => p.notes.map((n) => <li key={p.sourceHost + n} className="rl-readnote rl-readnote--info">{p.source} · {n}</li>))}
        </ul>
      ) : null}
      <StatStrip stats={stats} />
      {tab === "hosts" ? <ListTable<Host> key="hosts" id="nutanix.hosts" rows={hosts} cols={HOSTS} {...common} />
        : tab === "vms" ? <ListTable<Vm> key="vms" id="nutanix.vms" rows={vms} cols={VMS} {...common} initialSort={{ key: "name" }} />
        : tab === "storage" ? <ListTable<Container> key="storage" id="nutanix.storage" rows={storage} cols={STORAGE} {...common} />
        : tab === "alerts" ? <ListTable<Alert> key="alerts" id="nutanix.alerts" rows={alerts} cols={ALERTS} {...common} empty="No open alerts." />
        : <ListTable<Cluster> key="clusters" id="nutanix.clusters" rows={clusters} cols={CLUSTERS} {...common} />}
    </div>
  );
}
