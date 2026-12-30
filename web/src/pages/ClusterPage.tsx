import { useEffect, useMemo } from "react";
import { ListTable, StatusIcon, type Col } from "../components/ListTable";
import { PageTabs, type Badge } from "../components/Sidebar";
import { DETAIL_KINDS, clusterHref, detailHref, detailTabs, hashFor, parseClusterId } from "../nav";
import { useEntities, useReachData } from "../utils/reachData";

type Sensor = { name?: string; level?: string; state?: string; status?: string; detail?: string | null; value?: number | null; units?: string | null; type?: string | null };
type Host = {
  id?: string; name: string; level?: string | null; status?: string | null; podId: string; podName?: string; env?: string; group?: string | null;
  metrics?: { cpuPercent?: number | null; memoryPercent?: number | null; vmCount?: number | null; maintenance?: boolean | null; cpuCores?: number | null; memoryGb?: number | null };
  hardware?: { sensors?: Sensor[]; clusterHa?: boolean | null; clusterDrs?: boolean | null; clusterSettings?: Record<string, string>; maintenance?: boolean | null;
    version?: string | null; build?: string | null; vendor?: string | null; model?: string | null; connection?: string | null; power?: string | null;
    uptimeDays?: number | null; managementIp?: string | null };
  ome?: { state?: string; level?: string | null; status?: string | null };
};

type Issue = { key: string; host: string; hostId?: string; name: string; state: string; type: string; reading: string; level: string };

const SETTINGS: [string, string][] = [
  ["ha", "HA"], ["admission", "Admission control"], ["failoverLevel", "Failover level"], ["hostMonitoring", "Host monitoring"],
  ["vmMonitoring", "VM monitoring"], ["restartPriority", "Restart priority"], ["isolationResponse", "Isolation response"],
  ["drs", "DRS"], ["automation", "DRS automation"], ["vmotionRate", "vMotion rate"], ["dpm", "DPM"],
];

function sensorWords(s: Sensor): { status: string; reading: string | null } {
  if (s.status) return { status: s.status, reading: s.detail || null };
  const state = (s.state || "").toLowerCase();
  const word = state === "red" ? "Critical" : state === "yellow" ? "Warning" : state === "green" ? "OK" : "Unknown";
  const units = (s.units || "").trim();
  const discrete = !units || /discrete/i.test(units) || /discrete/i.test(s.type || "");
  if (discrete || typeof s.value !== "number") return { status: word, reading: null };
  return { status: word, reading: `${s.value} ${units}`.trim() };
}

const TYPE_WORD: Record<string, string> = {
  fan: "Fan", power: "Power", temperature: "Temperature", voltage: "Voltage", processor: "Processor",
  memory: "Memory", storage: "Storage", systemboard: "System board", battery: "Battery", bios: "BIOS",
};

function typeWord(t?: string | null): string {
  const raw = (t || "").trim();
  if (!raw || /discrete/i.test(raw)) return "";
  return TYPE_WORD[raw.toLowerCase().replace(/[\s-]/g, "")] || raw;
}

function pct(v?: number | null): string {
  return v == null ? "–" : String(Math.round(v * 10) / 10);
}

/** Cluster page from the ESXi rows already on the infrastructure read. Opening it does not call Horizon or vCenter. */
export function ClusterPage({ id, tab }: { id: string; tab?: string }) {
  const parsed = parseClusterId(id);
  const { data } = useReachData({ infra: true });
  const e = useEntities(data);
  const name = parsed?.name ?? id;
  const podId = parsed?.podId ?? "";
  const hosts = useMemo(
    () => (e.esxi as Host[]).filter((h) => h.podId === podId && (h.group || "Hosts") === name),
    [e.esxi, podId, name],
  );
  const cluster = e.clusters.find((c) => c.podId === podId && c.name === name);
  const settings = useMemo(() => {
    const found = hosts.map((h) => h.hardware?.clusterSettings).find((s) => s && Object.keys(s).length);
    const s = { ...(found ?? {}) };
    const h = hosts.find((x) => x.hardware && (x.hardware.clusterHa != null || x.hardware.clusterDrs != null));
    if (!s.ha && h?.hardware?.clusterHa != null) s.ha = h.hardware.clusterHa ? "On" : "Off";
    if (!s.drs && h?.hardware?.clusterDrs != null) s.drs = h.hardware.clusterDrs ? "On" : "Off";
    return s;
  }, [hosts]);
  const issues = useMemo(() => {
    const out: Issue[] = [];
    for (const h of hosts) {
      const ome = h.ome;
      if (ome?.state === "unmatched" || (ome?.state === "ok" && ome.level && ome.level !== "ok")) {
        out.push({ key: h.name + ":ome", host: h.name, hostId: h.id, name: "Dell OME", state: ome.status || "No match", type: "", reading: "", level: ome.level || "warn" });
      }
      for (const s of h.hardware?.sensors ?? []) {
        if (s.level !== "warn" && s.level !== "down") continue;
        const w = sensorWords(s);
        out.push({ key: h.name + ":" + (s.name || ""), host: h.name, hostId: h.id, name: s.name || "Sensor", state: w.status, type: typeWord(s.type), reading: w.reading || "", level: s.level });
      }
    }
    return out;
  }, [hosts]);
  const tabs = detailTabs("cluster");
  const active = tab && tabs.some((t) => t.id === tab) ? tab : "hosts";
  const where = [cluster?.podName ?? hosts[0]?.podName, cluster?.env ?? hosts[0]?.env].filter(Boolean).join(" · ");
  const badge: Partial<Record<string, Badge>> = issues.length ? { issues: { count: issues.length, level: issues.some((i) => i.level === "down") ? "down" : "warn" } } : {};
  useEffect(() => { document.title = `${name} · Cluster`; }, [name]);

  const hostCols: Col<Host>[] = [
    { key: "status", label: "", width: 36, value: (r) => r.level ?? "", render: (r) => <StatusIcon level={r.level} /> },
    { key: "name", label: "Host", value: (r) => r.name, render: (r) => <a className="rl-link" href={detailHref("esxi", r.id || r.name)}>{r.name}</a> },
    { key: "state", label: "State", value: (r) => (r.metrics?.maintenance || r.hardware?.maintenance ? "Maintenance" : r.status || "") },
    { key: "cpu", label: "CPU %", num: true, value: (r) => r.metrics?.cpuPercent ?? null, render: (r) => pct(r.metrics?.cpuPercent) },
    { key: "mem", label: "Memory %", num: true, value: (r) => r.metrics?.memoryPercent ?? null, render: (r) => pct(r.metrics?.memoryPercent) },
    { key: "vms", label: "VMs", num: true, value: (r) => r.metrics?.vmCount ?? null, render: (r) => (r.metrics?.vmCount == null ? "–" : String(r.metrics.vmCount)) },
    { key: "sensors", label: "Sensors", num: true, value: (r) => (r.hardware?.sensors ?? []).filter((s) => s.level === "warn" || s.level === "down").length,
      render: (r) => {
        const n = (r.hardware?.sensors ?? []).filter((s) => s.level === "warn" || s.level === "down").length;
        const all = r.hardware?.sensors?.length ?? 0;
        return all ? `${n} of ${all}` : "–";
      } },
    { key: "version", label: "Version", secondary: true, value: (r) => r.hardware?.version ?? "" },
    { key: "build", label: "Build", secondary: true, value: (r) => r.hardware?.build ?? "" },
    { key: "cores", label: "Cores", num: true, secondary: true, value: (r) => r.metrics?.cpuCores ?? null },
    { key: "ram", label: "RAM (GB)", num: true, secondary: true, value: (r) => r.metrics?.memoryGb ?? null },
    { key: "vendor", label: "Vendor", secondary: true, value: (r) => r.hardware?.vendor ?? "" },
    { key: "model", label: "Model", secondary: true, value: (r) => r.hardware?.model ?? "" },
    { key: "connection", label: "Connection", secondary: true, value: (r) => r.hardware?.connection ?? "" },
    { key: "power", label: "Power", secondary: true, value: (r) => r.hardware?.power ?? "" },
    { key: "uptime", label: "Uptime (days)", num: true, secondary: true, value: (r) => r.hardware?.uptimeDays ?? null },
    { key: "ip", label: "Management IP", secondary: true, value: (r) => r.hardware?.managementIp ?? "" },
  ];
  const issueCols: Col<Issue>[] = [
    { key: "status", label: "", width: 36, value: (r) => r.level, render: (r) => <StatusIcon level={r.level} /> },
    { key: "host", label: "Host", value: (r) => r.host, render: (r) => <a className="rl-link" href={detailHref("esxi", r.hostId || r.host, "issues")}>{r.host}</a> },
    { key: "name", label: "Sensor", value: (r) => r.name },
    { key: "state", label: "State", value: (r) => r.state },
    { key: "type", label: "Type", value: (r) => r.type, render: (r) => r.type || "–" },
    { key: "reading", label: "Reading", value: (r) => r.reading, render: (r) => r.reading || "–" },
  ];
  const shown = SETTINGS.filter(([k]) => settings[k]);

  return (
    <div className="hd-cp">
      <div className="hd-cp__head">
        <h1 className="hd-page-head__title hd-cp__title">
          <StatusIcon level={cluster?.level ?? "unknown"} />
          <span className="hd-cp__kind">{DETAIL_KINDS.cluster.label}:</span> <span className="hd-cp__name">{name}</span>
          {where ? <span className="hd-cp__where">{where}</span> : null}
          <a className="hd-cp__back" href={hashFor({ page: "clusters" })}>All Clusters</a>
        </h1>
      </div>
      <PageTabs label="Cluster views" tabs={tabs} active={active} badges={badge} hrefFor={(t) => clusterHref(podId, name, t === "hosts" ? undefined : t)} />
      {active === "issues" ? (
        <ListTable id="cluster-issues" rows={issues} cols={issueCols} rowKey={(r) => r.key} initialSort={{ key: "host" }} empty="No sensor problems" csvName="cluster-issues.csv" />
      ) : active === "settings" ? (
        <section className="ch-card" aria-label="Settings">
          <header className="ch-card__head"><h3 className="ch-card__title">Settings</h3></header>
          {shown.length ? (
            <table className="cp-ov__t">
              <tbody>
                {shown.map(([k, label]) => (
                  <tr key={k}><th scope="row">{label}</th><td>{settings[k]}</td></tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="ch-empty muted">No cluster settings</p>
          )}
        </section>
      ) : (
        <ListTable id="cluster-hosts" rows={hosts} cols={hostCols} rowKey={(r) => r.podId + "|" + r.name} initialSort={{ key: "name" }} empty="No hosts" csvName="cluster-hosts.csv"
          rowHref={(r) => detailHref("esxi", r.id || r.name)} />
      )}
    </div>
  );
}
