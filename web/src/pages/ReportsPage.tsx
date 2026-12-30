import { useEffect, useState, type ReactNode } from "react";
import { UserActivityReport } from "./UserActivity";
import { HardwareReport } from "./HardwareReport";
import { Skeleton } from "../components/Skeleton";
import { ListTable, type Col as ListCol } from "../components/ListTable";
import { fetchCapacityModel, fetchReport, peek, type ReportKind } from "../api/client";
import { StatStrip, type Stat } from "../components/StatStrip";
import { detailHref } from "../nav";
import { LicenseUsage, PeakReport } from "./ReachReports";
import { PeriodReport } from "./PeriodReport";
import type { PeriodKind } from "../api/client";
import { ExpiryList, ForecastTable } from "./HistoryViews";
import { DailyBars } from "../components/DailyBars";
import { useScope } from "../scope";
import type { CapacityModel } from "../api/reachTypes";
const DAYS = [1, 7, 14, 30, 90];
const KINDS: ReportKind[] = ["capacity", "availability", "sessions", "alarms", "expiry", "licence"];
const n = (v: unknown, suffix = "") => (v === null || v === undefined ? "–" : `${typeof v === "number" ? v.toLocaleString() : v}${suffix}`);

type Col = { key: string; label: string; fmt?: (v: any, row: any) => string; link?: (row: any) => string | null };


function Table({ title, cols: all, rows, file }: { title: string; cols: Col[]; rows: any[]; file: string }) {
  // No empty columns; a table whose only filled column is its key is not shown at all
  const blank = (v: unknown) => v == null || v === "" || v === "–" || v === "-" || v === "—";
  const cols = rows.length ? all.filter((c, i) => i === 0 || rows.some((r) => !blank(r[c.key]))) : all;
  if (rows.length && cols.length < 2) return null;
  const list: ListCol<any>[] = cols.map((c, j) => ({
    key: c.key, label: c.label,
    value: (r) => (c.fmt ? c.fmt(r[c.key], r) : typeof r[c.key] === "number" ? r[c.key] : r[c.key] ?? null),
    render: (r) => { const text = c.fmt ? c.fmt(r[c.key], r) : n(r[c.key]); const href = j === 0 && c.link ? c.link(r) : null; return href ? <a className="rl-link" href={href}>{text}</a> : text; },
  }));
  return (
    <section className="pr-table">
      <h3 className="pr-table__title">{title}</h3>
      <ListTable id={`report.${file.replace(/\.csv$/, "")}`} rows={rows.map((r, i) => ({ ...r, __i: i }))} cols={list} rowKey={(r) => String(r.__i)}
        initialSort={{ key: cols[0].key }} rowClass={(r) => (r.level ? `row--${r.level}` : undefined)} csvName={file.replace(/\.csv$/, "")} empty="No data for this period yet." />
    </section>
  );
}

const compLink = (r: any) => (["pod", "cs", "uag", "vcenter", "pool", "farm", "rds", "datastore"].includes(r.kind) ? detailHref(r.kind, r.podId ?? r.id) : null);

const PERIOD: PeriodKind[] = ["license", "peak", "unique", "uag", "capacity", "availability", "alarms", "pool"];
/** Every Reports tab opens with data (This month by default); Expiry is a point-in-time list. */
export function ReportsPage({ tab }: { tab?: string }) {
  const t = !tab ? "license" : tab === "sessions" ? "peak" : tab;
  if (t === "users") return <UserActivityReport />;
  if (t === "hardware") return <HardwareReport />;
  if (t === "pod-usage") return <PeriodReport key="pod" kind="pod" />;
  if (t === "app-usage") return <PeriodReport key="gapp" kind="gapp" />;
  if (PERIOD.includes(t as PeriodKind)) return <>{<PeriodReport key={t} kind={t as PeriodKind} />}{t === "capacity" ? <CapacityForecast /> : null}</>;
  return <HistoryReport tab={t} />;
}

/** Capacity forecast, shown under the Capacity report. */
function CapacityForecast() {
  const [f, setF] = useState<Record<string, any> | null>(null);
  useEffect(() => { fetchReport("capacity", 30).then((d) => setF(d.forecast ?? null), () => setF(null)); }, []);
  return <div className="hd-cp hd-rep">{f ? <ForecastTable data={f as Parameters<typeof ForecastTable>[0]["data"]} /> : null}<CapacityWhatIf /></div>;
}

function CapacityWhatIf() {
  const scope = useScope();
  const [data, setData] = useState<CapacityModel | null>(null);
  useEffect(() => { fetchCapacityModel(scope).then(setData, () => setData(null)); }, [scope.env, scope.pod]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!data) return null;
  const clusters = data.clusters.map((r) => ({ ...r, level: r.status === "Fits N+1" ? "ok" : r.status === "Over target" ? "down" : "unknown",
    hostsLabel: `${r.measuredHosts}/${r.activeHosts}${r.maintenanceHosts ? ` + ${r.maintenanceHosts} maint` : ""}`,
    reserve: r.reserveCpuHost === r.reserveMemoryHost ? r.reserveCpuHost : [r.reserveCpuHost && `CPU ${r.reserveCpuHost}`, r.reserveMemoryHost && `RAM ${r.reserveMemoryHost}`].filter(Boolean).join(" · "),
    evidence: r.missing.length ? r.missing.join(" · ") : `${r.confidence} confidence` }));
  const pools = data.pools.map((r) => ({ ...r, level: r.additionalSessionsAtP95 == null ? "unknown" : r.additionalSessionsAtP95 > 0 ? "ok" : "warn",
    evidence: r.missing.length ? r.missing.join(" · ") : `${r.confidence} confidence` }));
  return (
    <section className="pr-capmodel" aria-label="Capacity what-if">
      <div className="panel__head">Capacity what-if <span className="muted small">N+1 · CPU {data.cpuTarget}% · RAM {data.memoryTarget}% · {Math.round(data.hours / 24)}d p95</span></div>
      <Table title="Cluster N+1 headroom" file="capacity-n-plus-one.csv" rows={clusters} cols={[
        { key: "cluster", label: "Cluster" }, { key: "pod", label: "Pod" }, { key: "hostsLabel", label: "Measured / active" },
        { key: "status", label: "N+1" }, { key: "cpuAfterFailure", label: "CPU after", fmt: (v) => n(v, "%") },
        { key: "memoryAfterFailure", label: "RAM after", fmt: (v) => n(v, "%") },
        { key: "additionalVmEquivalent", label: "VM-equivalent headroom" }, { key: "evidence", label: "Evidence" },
      ]} />
      <Table title="Pool session headroom" file="capacity-pool-headroom.csv" rows={pools} cols={[
        { key: "pool", label: "Pool", link: (r) => detailHref("pool", r.poolId) }, { key: "pod", label: "Pod" },
        { key: "p95Sessions", label: "p95 sessions" }, { key: "maxMachines", label: "Max machines" },
        { key: "additionalSessionsAtP95", label: "Additional sessions" }, { key: "evidence", label: "Evidence" },
      ]} />
      <div className="pr-assumptions"><strong>Assumptions</strong>{data.assumptions.map((x) => <span key={x}>{x}</span>)}</div>
    </section>
  );
}

/** Older layouts, kept for direct links. */
export { LicenseUsage, PeakReport };

function HistoryReport({ tab }: { tab?: string }) {
  const t = tab === "certificates" ? "expiry" : tab;
  const kind: ReportKind = KINDS.includes(t as ReportKind) ? (t as ReportKind) : "capacity";
  // Certificates & licenses are point-in-time state, so no period picker or date range there.
  const pointInTime = kind === "expiry" || kind === "licence";
  const [days, setDays] = useState(7);
  const [data, setData] = useState<Record<string, any> | null>(() => peek(() => fetchReport(kind, 7)) ?? null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setData(peek(() => fetchReport(kind, days)) ?? null);
    setError(null);
    fetchReport(kind, days).then((d) => live && setData(d), (e) => live && setError(String(e?.message ?? e)));
    return () => {
      live = false;
    };
  }, [kind, days]);

  const s = data?.summary ?? {};
  let stats: Stat[] = [];
  let body: ReactNode = null;
  if (data) {
    if (kind === "sessions") {
      stats = [
        { label: "Peak concurrent", value: n(s.peakConcurrent), sub: s.peakCt ?? undefined },
        { label: "Peak unique users / day", value: n(s.peakUniqueUsersDay) },
        { label: "Unique users (period)", value: n(s.uniqueUsersPeriod) },
        { label: "Pods", value: n(data.pods.length) }
      ];
      body = (
        <>
          <section className="panel"><div className="panel__head">Daily peak concurrent sessions</div>
            <DailyBars rows={data.daily} series={[{ key: "peakConcurrent", color: "var(--accent)", label: "Peak concurrent" }]} label="Daily peak concurrent sessions" unit="Sessions" /></section>
          {data.uniqueUsersTracked ? (
            <section className="panel"><div className="panel__head">Unique users per day</div>
              <DailyBars rows={data.daily} series={[{ key: "uniqueUsers", color: "var(--navy, #0b2a4a)", label: "Unique users" }]} label="Unique users per day" unit="Users" /></section>
          ) : null}
          <Table title="Pods" file={`sessions-pods-${days}d.csv`} rows={data.pods} cols={[
            { key: "pod", label: "Pod", link: (r) => detailHref("pod", r.podId) }, { key: "peak", label: "Peak" }, { key: "peakCt", label: "Peak at" },
            { key: "average", label: "Average" }]} />
          <Table title="Busiest pools and farms" file={`sessions-busiest-${days}d.csv`} rows={data.busiest} cols={[
            { key: "id", label: "Name", link: compLink }, { key: "type", label: "Type" }, { key: "peak", label: "Peak" }, { key: "peakCt", label: "Peak at" },
            { key: "average", label: "Average" }]} />
        </>
      );
    } else if (kind === "capacity") {
      stats = [{ label: "Items", value: n(s.items) }, { label: "Warnings", value: n(s.warnings), level: s.warnings ? "warn" : "ok" }];
      const soon = (data.forecast?.rows ?? []).filter((r: any) => r.daysToLimit != null && r.daysToLimit < 90).length;
      if (data.forecast) stats.push({ label: "Full within 90 days", value: n(soon), level: soon ? "warn" : "ok" });
      body = (
        <>
          {data.forecast ? <ForecastTable data={data.forecast} /> : null}
          <Table title="Worst point in the period" file={`capacity-${days}d.csv`} rows={data.rows} cols={[
            { key: "id", label: "Name", link: compLink }, { key: "type", label: "Type" }, { key: "worst", label: "Worst", fmt: (v, r) => `${n(v)}${r.unit}` },
            { key: "worstCt", label: "At" }, { key: "average", label: "Average", fmt: (v) => n(v, "%") }, { key: "latest", label: "Latest", fmt: (v) => n(v, "%") }]} />
        </>
      );
    } else if (kind === "availability") {
      stats = [{ label: "Components", value: n(s.components) }, { label: "Below 99.9%", value: n(s.below999), level: s.below999 ? "warn" : "ok" },
        { label: "Lowest", value: n(s.lowest, "%") }];
      body = <Table title="Availability (share of polls up)" file={`availability-${days}d.csv`} rows={data.rows} cols={[
        { key: "id", label: "Name", link: compLink, fmt: (v, r) => r.name ?? v }, { key: "type", label: "Type" },
        { key: "availability", label: "Up", fmt: (v, r) => (v === null ? `score avg ${n(r.averageScore)} · low ${n(r.lowestScore)}` : `${v}%`) },
        { key: "hoursWithDowntime", label: "Hours with downtime" }, { key: "hours", label: "Hours sampled" }]} />;
    } else if (kind === "alarms") {
      stats = [{ label: "Opened", value: n(s.opened) }, { label: "Critical", value: n(s.down), level: s.down ? "down" : "ok" },
        { label: "Still open", value: n(s.stillOpen), level: s.stillOpen ? "warn" : "ok" }, { label: "Median time to clear", value: n(s.medianMinutesToClear, " min") }];
      body = (
        <>
          <section className="panel"><div className="panel__head">Alarms opened per day</div>
            <DailyBars rows={data.daily} series={[{ key: "down", color: "var(--bad)", label: "Critical" }, { key: "warn", color: "var(--warn)", label: "Warning" }]} label="Alarms opened per day" unit="Alarms" /></section>
          <Table title="By category" file={`alarms-categories-${days}d.csv`} rows={data.categories} cols={[{ key: "category", label: "Category" }, { key: "count", label: "Alarms" }]} />
          <Table title="Noisiest components" file={`alarms-noisiest-${days}d.csv`} rows={data.noisiest} cols={[
            { key: "object", label: "Component" }, { key: "pod", label: "Pod" }, { key: "category", label: "Category" }, { key: "count", label: "Alarms" },
            { key: "down", label: "Critical" }]} />
        </>
      );
    } else {
      const x = data.expiry;
      stats = x
        ? [{ label: "Red", value: n(x.counts.red), level: x.counts.red ? "down" : "ok", sub: `≤ ${x.criticalDays} days or expired` },
          { label: "Amber", value: n(x.counts.amber), level: x.counts.amber ? "warn" : "ok", sub: `≤ ${Math.max(x.certWarnDays, x.licenseWarnDays)} days` },
          { label: "Green", value: n(x.counts.green), level: "ok" },
          { label: "Soonest", value: x.soonest ? `${x.soonest.daysLeft} days` : "–", sub: x.soonest ? `${x.soonest.name} (${x.soonest.typeLabel})` : undefined, level: x.soonest?.level }]
        : [{ label: "Soonest license expiry", value: n(s.soonestExpiryDays, " days"), level: s.soonestExpiryDays !== null && s.soonestExpiryDays < 30 ? "warn" : undefined }];
      body = (
        <>
          {x ? <ExpiryList data={x} /> : null}
          <Table title="Licence per Pod (last poll)" file="licence.csv" rows={data.pods} cols={[
            { key: "pod", label: "Pod", link: (r) => detailHref("pod", r.podId) }, { key: "edition", label: "Edition" }, { key: "usageModel", label: "Usage model" },
            { key: "expiresCt", label: "Expires" }, { key: "daysLeft", label: "Days left" }, { key: "supportExpiresCt", label: "Support until" }]} />
        </>
      );
    }
  }

  return (
    <div className="hd-cp hd-rep">
      {pointInTime ? null : <div className="hd-rep__bar">
        <div className="hd-seg" role="group" aria-label="Period">
          {DAYS.map((d) => (
            <button key={d} type="button" className={d === days ? "is-active" : ""} aria-pressed={d === days} onClick={() => setDays(d)}>
              {d === 1 ? "Today" : `${d} days`}
            </button>
          ))}
        </div>
        {data ? <span className="muted">{data.fromCt} – {data.toCt}</span> : null}
      </div>}
      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}
      {!data && !error ? <Skeleton rows={3} /> : null}
      {data && !data.historyEnabled && !pointInTime ? <div className="banner">History is off.</div> : null}
      {data && kind === "sessions" && data.note ? <p className="muted hd-rep__note">{data.note}</p> : null}
      {stats.length ? <StatStrip stats={stats} /> : null}
      {body}
    </div>
  );
}
