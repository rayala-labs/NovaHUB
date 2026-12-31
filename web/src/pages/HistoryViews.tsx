import { stripZone } from "../utils/tz";
import { dropEmptyCols } from "../components/dropEmptyCols";
import { ct, ctStamp } from "../utils/ct";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { api, fetchChanges, fetchExpiry, fetchForecast, fetchLogonTrends, fetchUserTimeline, peek } from "../api/client";
import type {
  ChangeCategory, ChangeItem, ChangesResponse, ExpiryItem, ExpiryResponse, ForecastMetric, ForecastRow, ForecastSummary,
  LogonSlowUser, LogonTrendPool, ReachLevel, TimelineItem, TimelineKind
} from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { LineChart, type Marker, type Series } from "../charts/LineChart";
import { color, STATUS_COLOR } from "../charts/palette";
import { ListHead, ListTable, StatusIcon, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { StatStrip, type Stat } from "../components/StatStrip";
import { detailHref, hashFor, type DetailKind } from "../nav";
import { poll, same } from "../utils/poll";
import { REFRESH_MS } from "../utils/reachData";
import "../styles/history.css";
import { CHANGE_COLOR, changeHref, changeMarkers } from "../charts/changes";
export { CHANGE_COLOR, changeHref, changeMarkers };

/** Logon trends, capacity forecast, certificate / license expiry, change timeline and the Help Desk user timeline. All of them read
 * app endpoints with GET only; nothing here changes Horizon or a monitored component. */

/** Load + refresh one GET; keeps the last good value across refreshes (no flash). */
function useGet<T>(call: () => Promise<T>, deps: unknown[], every = REFRESH_MS) {
  const [d, setD] = useState<T | undefined>(() => peek(call));
  const [err, setErr] = useState<string | null>(null);
  const load = () => call().then((r) => { setD((p) => same(p, r)); setErr(null); }).catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  useEffect(() => {
    setD(peek(call));
    void load();
    return every ? poll(() => void load(), every) : undefined;
  }, deps); // eslint-disable-line react-hooks/exhaustive-deps
  const refreshWith = (other: () => Promise<T>) => other().then((r) => { setD((p) => same(p, r)); setErr(null); }).catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  return { d, err, load, refreshWith };
}

const secs = (v: number | null | undefined) => (v == null ? "–" : `${v.toFixed(v < 10 ? 1 : 0)} s`);
const lvlOf = (v: number | null | undefined, warn: number, down?: number): ReachLevel =>
  v == null ? "unknown" : down != null && v >= down ? "down" : v >= warn ? "warn" : "ok";
const userHref = (u: string) => hashFor({ page: "helpdesk", tab: "user", sub: u });
const sessionHref = (id: string) => hashFor({ page: "helpdesk", tab: "session", sub: id });
const lookupHref = (q: string) => hashFor({ page: "helpdesk", tab: "lookup", sub: q });

function Note({ children, tone = "info" }: { children: ReactNode; tone?: "info" | "warn" }) {
  return <div className={`hv-note hv-note--${tone}`} role="note">{children}</div>;
}

// ===================================================================== 1. Logon duration trends
/**
 * Overview > Logon Timing (all pools) and Desktop Pool > Logon (one pool). p95 per pool over the Timing Profiler lookback,
 * a p50 / p95 table and the slowest users (each opens in Help Desk). Max one chart.
 */
export function LogonTrends({ pool, embedded = false }: { pool?: string; embedded?: boolean }) {
  const can = useCan();
  const { d, err, load } = useGet(() => fetchLogonTrends(pool), [pool]);
  if (err && !d) return <div className="error banner">{err}</div>;
  if (!d) return <div className="ch-card"><Skeleton variant="card" /></div>;
  if (!d.configured) {
    // One plain sentence; the backend's setup steps are in the tooltip
    return <Note><span title={d.missing?.join("\n") || undefined}>Logon timing isn't set up for this environment yet.</span></Note>;
  }
  const warn = d.warnSeconds, down = d.downSeconds;
  const pools = d.pools;
  const top = [...pools].sort((a, b) => (b.p95 ?? 0) - (a.p95 ?? 0)).slice(0, 6);
  const series: Series[] = pool && pools[0]
    ? [
        { key: "p95", label: "p95", color: STATUS_COLOR.warn, points: pools[0].points.filter((p) => p.p95 != null).map((p) => ({ t: p.t, v: p.p95! })) },
        { key: "p50", label: "Median (p50)", color: color(1), points: pools[0].points.filter((p) => p.p50 != null).map((p) => ({ t: p.t, v: p.p50! })) }
      ]
    : top.map((p, i) => ({ key: p.poolId ?? p.pool, label: p.pool, color: color(i), points: p.points.filter((x) => x.p95 != null).map((x) => ({ t: x.t, v: x.p95! })) }));
  const stats: Stat[] = [
    { label: "Logons", value: d.overall.count },
    { label: "Median (p50)", value: secs(d.overall.p50), level: lvlOf(d.overall.p50, warn, down) },
    { label: "p95", value: secs(d.overall.p95), level: lvlOf(d.overall.p95, warn, down) },
    { label: `Slow (≥ ${warn} s)`, value: d.overall.slow, level: d.overall.slow ? "warn" : "ok" }
  ];
  const poolHref = (r: { poolId: string | null; pool: string | null }) => (r.poolId && can("capacity.read") ? detailHref("pool", r.poolId, "logon") : undefined);
  const poolCols: Col<LogonTrendPool>[] = [
    { key: "lv", label: "", width: 36, value: (r) => r.p95 ?? 0, render: (r) => <StatusIcon level={lvlOf(r.p95, warn, down)} /> },
    { key: "pool", label: "Pool", value: (r) => r.pool, render: (r) => { const h = poolHref(r); return h ? <a className="rl-link" href={h}>{r.pool}</a> : r.pool; } },
    { key: "n", label: "Logons", num: true, value: (r) => r.count },
    { key: "p50", label: "Median (p50)", num: true, value: (r) => r.p50, render: (r) => secs(r.p50) },
    { key: "p95", label: "p95", num: true, value: (r) => r.p95, render: (r) => secs(r.p95) },
    { key: "max", label: "Slowest", num: true, value: (r) => r.max, render: (r) => secs(r.max) },
    { key: "slow", label: `Slow (≥ ${warn} s)`, num: true, value: (r) => r.slow }
  ];
  const userCols: Col<LogonSlowUser>[] = [
    { key: "lv", label: "", width: 36, value: (r) => r.worstSeconds ?? 0, render: (r) => <StatusIcon level={r.level} /> },
    { key: "user", label: "User", value: (r) => r.user, render: (r) => (can("helpdesk.read") ? <a className="rl-link" href={userHref(r.user)}>{r.user}</a> : r.user) },
    { key: "worst", label: "Slowest", num: true, value: (r) => r.worstSeconds, render: (r) => secs(r.worstSeconds) },
    { key: "med", label: "Median", num: true, value: (r) => r.medianSeconds, render: (r) => secs(r.medianSeconds) },
    { key: "n", label: "Logons", num: true, value: (r) => r.count },
    { key: "when", label: "Slowest at", value: (r) => r.worstCt },
    ...(pool ? [] : [{ key: "pool", label: "Pool", value: (r: LogonSlowUser) => r.pool, render: (r: LogonSlowUser) => { const h = poolHref(r); return h ? <a className="rl-link" href={h}>{r.pool}</a> : r.pool ?? "–"; } }]),
    { key: "machine", label: "Machine", value: (r) => r.machine, render: (r) => (r.machine && can("helpdesk.read") ? <a className="rl-link" href={lookupHref(r.machine)}>{r.machine}</a> : r.machine ?? "–") },
    { key: "sess", label: "Session", value: (r) => r.sessionId, secondary: true, render: (r) => (r.sessionId && can("helpdesk.read") ? <a className="rl-link" href={sessionHref(r.sessionId)}>Open</a> : "–") }
  ];
  const span = d.lookbackHours >= 48 ? `last ${Math.round(d.lookbackHours / 24)} days` : `last ${d.lookbackHours} h`;
  return (
    <div className="hv">
      {embedded ? null : <ListHead title="Logon duration trends" onRefresh={() => void load()} />}
      <StatStrip stats={stats} />
      <LineChart title={pool ? "Logon duration" : "Logon duration p95 by pool"} sub={`(${span}, per ${d.bucket})`} series={series} hours={d.lookbackHours} unit=" s"
        height={200} empty="No logons with a duration in this window." />
      {pool ? null : (
        <section className="hv-sec">
          <h3 className="hv-h">Pools</h3>
          <ListTable id="hv.logon.pools" rows={pools} cols={poolCols} rowKey={(r) => r.poolId ?? r.pool} initialSort={{ key: "p95", desc: true }} csvName="logon-pools" empty="No pools with logons." />
        </section>
      )}
      <section className="hv-sec">
        <h3 className="hv-h">Slowest users</h3>
        <ListTable id={pool ? "hv.logon.users.pool" : "hv.logon.users"} rows={d.slowest} cols={userCols} rowKey={(r) => r.user} initialSort={{ key: "worst", desc: true }} csvName="logon-slowest-users" empty="No logons in this window." />
      </section>
      {(d.podNotes ?? []).map((n) => <Note key={n.podName} tone="warn">{n.podName}: {n.note}</Note>)}
      <p className="hv-foot">{d.note ? `${d.note} ` : ""}{d.limits}</p>
    </div>
  );
}

// ===================================================================== 2. Capacity forecast
const fmtV = (v: number | null | undefined, unit: string) => (v == null ? "–" : `${Math.round(v * 10) / 10}${unit}`);
function forecastLine(m: Pick<ForecastMetric, "status" | "daysToLimit" | "fullCt" | "trend" | "note" | "direction" | "limit">): { text: string; level: ReachLevel } {
  if (m.status === "none" || m.status === "short") return { text: m.note ?? "Not enough history yet.", level: "unknown" };
  if (m.limit == null) return { text: m.trend === "stable" ? "Stable." : m.trend === "rising" ? "Rising." : "Falling.", level: "ok" };
  if (m.daysToLimit == null) return { text: m.status === "flat" ? "Flat: not heading toward the limit." : "Not heading toward the limit.", level: "ok" };
  const d = Math.round(m.daysToLimit);
  return { text: d <= 0 ? "At the limit now." : `${m.direction === "down" ? "Runs out" : "Full"} in about ${d} day${d === 1 ? "" : "s"}${m.fullCt ? ` (${m.fullCt.split(" ")[0]})` : ""}.`, level: d < 30 ? "down" : d < 90 ? "warn" : "ok" };
}

function ForecastChart({ m }: { m: ForecastMetric }) {
  const hist = m.history ?? [];
  const proj = m.projected ?? [];
  const first = hist[0]?.t ?? Date.now();
  const end = proj.length ? proj[proj.length - 1].t : hist[hist.length - 1]?.t ?? Date.now();
  const hours = Math.max(1, Math.ceil((end - first) / 3_600_000));
  const line = forecastLine(m);
  const series: Series[] = [
    { key: "h", label: "History", color: color(1), points: hist },
    ...(proj.length ? [{ key: "p", label: "Projected", color: STATUS_COLOR[line.level === "unknown" ? "ok" : line.level], points: proj, dash: true }] : [])
  ];
  const markers: Marker[] = hist.length ? [{ t: hist[hist.length - 1].t, label: "Now", color: "var(--ink-faint)" }] : [];
  return (
    <div className="hv-fc">
      <div className={`hv-fc__head hv-lv--${line.level}`}>
        <StatusIcon level={line.level} />
        <b>{m.label}</b>
        <span>{fmtV(m.current, m.unit)} now</span>
        {m.slopePerDay != null && m.status !== "flat" ? <span className="muted">{m.slopePerDay > 0 ? "+" : ""}{Math.round(m.slopePerDay * 100) / 100}{m.unit}/day</span> : null}
        <span className="hv-fc__line">{line.text}</span>
      </div>
      {/* A metric without enough history says so once, in its heading line */}
      {m.status === "none" || m.status === "short"
        ? null
        : <LineChart title={m.label} sub={`(${m.method ?? "linear"} trend, r² ${m.r2 != null ? m.r2.toFixed(2) : "–"})`} series={series} hours={hours} now={end} height={180}
            unit={m.unit} yMax={m.unit === "%" ? 100 : undefined} markers={markers} />}
    </div>
  );
}

/** Desktop Pool / vCenter > Forecast tab. */
export function ForecastView({ kind, id }: { kind: "pool" | "vcenter"; id: string }) {
  const [days, setDays] = useState(30);
  const { d, err } = useGet(() => fetchForecast(kind, id, days), [kind, id, days], 5 * REFRESH_MS);
  if (err && !d) return <div className="error banner">{err}</div>;
  if (!d) return <div className="ch-card"><Skeleton variant="card" /></div>;
  return (
    <div className="hv">
      <div className="hv-bar">
        <span className="muted small">Last {d.lookbackDays} days · {ctStamp(d.generatedCt)}</span>
        <div className="hd-seg" role="group" aria-label="History used">
          {[7, 14, 30, 90].map((n) => <button key={n} type="button" className={n === days ? "is-active" : ""} aria-pressed={n === days} onClick={() => setDays(n)}>{n} d</button>)}
        </div>
      </div>
      {!d.historyEnabled ? <Note tone="warn">Capacity history is off (Settings › General).</Note> : null}
      {d.metrics.map((m) => <ForecastChart key={m.metric} m={m} />)}
    </div>
  );
}

/** Reports > Capacity: days-to-full for every pool and vCenter. */
export function ForecastTable({ data }: { data: ForecastSummary }) {
  const cols: Col<ForecastRow>[] = [
    { key: "lv", label: "", width: 36, value: (r) => r.daysToLimit ?? 1e9, render: (r) => <StatusIcon level={forecastLine({ ...r, fullCt: r.fullCt ?? undefined, trend: undefined, direction: r.metric === "free" ? "down" : "up", limit: 0 }).level} /> },
    { key: "name", label: "Name", value: (r) => r.name, render: (r) => <a className="rl-link" href={detailHref(r.kind as DetailKind, r.id, "forecast")}>{r.name}</a> },
    { key: "kind", label: "Type", value: (r) => (r.kind === "pool" ? "Desktop pool" : "vCenter") },
    { key: "pod", label: "Pod", value: (r) => r.pod },
    { key: "metric", label: "Metric", value: (r) => r.label },
    { key: "cur", label: "Now", num: true, value: (r) => r.current, render: (r) => fmtV(r.current, "%") },
    { key: "slope", label: "Per day", num: true, value: (r) => r.slopePerDay, render: (r) => (r.slopePerDay == null ? "–" : `${r.slopePerDay > 0 ? "+" : ""}${Math.round(r.slopePerDay * 100) / 100}`) },
    { key: "days", label: "Days to full", num: true, value: (r) => r.daysToLimit, render: (r) => (r.daysToLimit == null ? "–" : Math.round(r.daysToLimit)) },
    { key: "full", label: "Full on", value: (r) => r.fullCt?.split(" ")[0] },
    { key: "note", label: "Note", value: (r) => r.note ?? (r.status === "flat" ? "Flat" : r.daysToLimit == null ? "Not heading toward the limit" : "") }
  ];
  return (
    <section className="hv-sec">
      <h3 className="hv-h">Forecast <span className="muted small">({data.forecastable} of {data.total} with enough history · last {data.lookbackDays} days)</span></h3>
      {data.note ? <Note>{data.note}</Note> : null}
      <ListTable id="hv.forecast" rows={data.rows} cols={cols} rowKey={(r) => `${r.kind}:${r.id}:${r.metric}`} initialSort={{ key: "days" }} csvName="capacity-forecast" empty="No pools or vCenters in the last poll." />
    </section>
  );
}

// ===================================================================== 3. Certificate / license expiry
const EXP_KIND: Partial<Record<ExpiryItem["kind"], DetailKind>> = { cs: "cs", uag: "uag", vcenter: "vcenter", esxi: "esxi", license: "pod" };
const LV_WORD: Record<string, string> = { down: "Red", warn: "Amber", ok: "Green", unknown: "Unknown" };
export function expiryHref(it: ExpiryItem): string | undefined {
  const k = EXP_KIND[it.kind];
  if (!k) return undefined;
  return k === "pod" ? detailHref("pod", it.podId) : detailHref(k, it.id);
}

/** Reports > Expiry: runway (≤ N days) + full list; owners + Teams nudge. */
export function ExpiryList({ data: given }: { data?: ExpiryResponse }) {
  const can = useCan();
  const { d: fetched, err, load } = useGet(() => fetchExpiry(), [], given ? 0 : 5 * REFRESH_MS);
  const d = given ?? fetched;
  const [lv, setLv] = useState<string | null>(null);
  const [within, setWithin] = useState<number | null>(30);
  const [kind, setKind] = useState<string | null>(null);
  const [env, setEnv] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const canEdit = can("reach.settings.write") || can("settings.write");
  if (err && !d) return <div className="error banner">{err}</div>;
  if (!d) return <Skeleton rows={6} />;
  const envs = [...new Set(d.items.map((x) => x.env).filter(Boolean) as string[])].sort();
  const kinds = [...new Set(d.items.map((x) => x.kind))];
  const rows = d.items.filter((x) => {
    if (lv && x.level !== lv) return false;
    if (within != null && (x.daysLeft == null || x.daysLeft > within)) return false;
    if (kind && x.kind !== kind) return false;
    if (env && x.env !== env) return false;
    return true;
  });
  const saveOwner = (r: ExpiryItem, owner: string) => {
    if (!r.key || !canEdit) return;
    setBusy(true); setMsg(null);
    api("/api/reach/expiry/owner", { method: "PUT", body: JSON.stringify({ key: r.key, owner }) })
      .then(() => { setMsg("Owner saved"); void load(); })
      .catch((e: Error) => setMsg(e.message))
      .finally(() => setBusy(false));
  };
  const nudge = () => {
    setBusy(true); setMsg(null);
    const keys = rows.filter((r) => r.key && r.daysLeft != null).map((r) => r.key!);
    api<{ count: number; sent: number }>("/api/reach/expiry/nudge", {
      method: "POST", body: JSON.stringify({ days: within ?? 30, keys: keys.length ? keys : undefined }),
    })
      .then((r) => setMsg(`Teams nudge · ${r.count} items · ${r.sent} webhook(s) accepted`))
      .catch((e: Error) => setMsg(e.message))
      .finally(() => setBusy(false));
  };
  const cols: Col<ExpiryItem>[] = [
    { key: "lv", label: "", width: 36, value: (r) => ({ down: 0, warn: 1, ok: 2 } as Record<string, number>)[r.level] ?? 3, render: (r) => <StatusIcon level={r.level} title={LV_WORD[r.level]} /> },
    { key: "days", label: "Days left", num: true, value: (r) => r.daysLeft, render: (r) => <span className={`hv-days hv-lv--${r.level}`}>{r.daysLeft == null ? "–" : r.daysLeft}</span> },
    { key: "name", label: "Name", value: (r) => r.name, render: (r) => { const h = expiryHref(r); return h ? <a className="rl-link" href={h}>{r.name}</a> : r.name; } },
    { key: "cert", label: "On certificate", value: (r) => r.certName, render: (r) => r.certName ?? "–" },
    { key: "type", label: "Type", value: (r) => r.typeLabel },
    { key: "env", label: "Env", value: (r) => r.env },
    { key: "owner", label: "Owner", value: (r) => r.owner, render: (r) => canEdit ? (
      <input className="input" style={{ maxWidth: 140 }} defaultValue={r.owner ?? ""} placeholder="Owner" aria-label={`Owner ${r.name}`}
        disabled={busy || !r.key}
        onBlur={(e) => { const v = e.target.value.trim(); if (v !== (r.owner ?? "")) saveOwner(r, v); }}
        onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }} />
    ) : (r.owner ?? "–") },
    { key: "pod", label: "Pod", value: (r) => r.pod, render: (r) => (r.podId ? <a className="rl-link" href={detailHref("pod", r.podId)}>{r.pod}</a> : r.pod ?? "–") },
    { key: "exp", label: "Expires", value: (r) => r.expiresCt },
    { key: "src", label: "Read from", value: (r) => r.source },
    { key: "host", label: "Host", value: (r) => r.host, secondary: true },
    { key: "note", label: "Note", value: (r) => r.note }
  ];
  const chip = (k: string, label: string, n: number) => (
    <button type="button" className={`hv-chip hv-lv--${k}`} aria-pressed={lv === k} onClick={() => setLv(lv === k ? null : k)}><i />{label} <b>{n}</b></button>
  );
  return (
    <section className="hv">
      <div className="hv-chips" role="group" aria-label="Filter by status">
        {chip("down", `Red (≤ ${d.criticalDays} days or expired)`, d.counts.red)}
        {chip("warn", `Amber (≤ ${Math.max(d.certWarnDays, d.licenseWarnDays)} days)`, d.counts.amber)}
        {chip("ok", "Green", d.counts.green)}
        {d.counts.unknown ? chip("unknown", "Unknown", d.counts.unknown) : null}
      </div>
      <div className="hv-chips" role="group" aria-label="Runway">
        {[7, 30, 60].map((n) => (
          <button key={n} type="button" className="hv-chip" aria-pressed={within === n}
            onClick={() => setWithin(within === n ? null : n)}>≤ {n} d</button>
        ))}
        <button type="button" className="hv-chip" aria-pressed={within == null} onClick={() => setWithin(null)}>All days</button>
        <select className="input" aria-label="Type" value={kind ?? ""} onChange={(e) => setKind(e.target.value || null)}>
          <option value="">All types</option>
          {kinds.map((k) => <option key={k} value={k}>{EXP_KIND[k as ExpiryItem["kind"]] ? (d.items.find((x) => x.kind === k)?.typeLabel ?? k) : k}</option>)}
        </select>
        {envs.length ? (
          <select className="input" aria-label="Env" value={env ?? ""} onChange={(e) => setEnv(e.target.value || null)}>
            <option value="">All envs</option>
            {envs.map((e) => <option key={e} value={e}>{e}</option>)}
          </select>
        ) : null}
        {canEdit ? <button type="button" className="btn btn--sm btn--primary" disabled={busy || !rows.some((r) => r.daysLeft != null)} onClick={nudge}>Teams nudge</button> : null}
        <span className="muted small hv-push">
          {d.checking ? "Reading certificates… " : ""}{d.lastTlsReadCt ? `Certificates read ${ct(d.lastTlsReadCt)}. ` : ""}
          Thresholds: <a className="rl-link" href={hashFor({ page: "settings", tab: "alarms" })}>Settings › Alarms</a>
        </span>
      </div>
      {msg ? <p className="small muted" role="status">{msg}</p> : null}
      <ListTable id="hv.expiry" rows={rows} cols={dropEmptyCols(cols, d.items)} rowKey={(r) => `${r.kind}:${r.id}`} initialSort={{ key: "days" }} csvName="expiry" empty={d.pollerData ? "Nothing with an expiry date was found." : "Waiting for the first poll."} />
      {d.tlsProbe ? null : <p className="hv-foot">TLS handshake off (Expiry:TlsProbe)</p>}
    </section>
  );
}

// ===================================================================== 4. Change timeline
const HOURS = [24, 72, 168, 720];
/** Alarms > Changes: one chronological list (newest first) with the alarm activity chart and markers above it. */
export function ChangesPage() {
  const can = useCan();
  const [hours, setHours] = useState(24);
  const [off, setOff] = useState<Set<ChangeCategory>>(new Set());
  const { d, err, load } = useGet(() => fetchChanges(hours), [hours]);
  const items = useMemo(() => (d?.items ?? []).filter((c) => !off.has(c.category)), [d, off]);
  const toggle = (k: ChangeCategory) => setOff((p) => { const n = new Set(p); n.has(k) ? n.delete(k) : n.add(k); return n; });
  const groups = useMemo(() => {
    const m = new Map<string, ChangeItem[]>();
    for (const c of items) {
      const day = c.timeCt.split(" ")[0];
      m.set(day, [...(m.get(day) ?? []), c]);
    }
    return [...m.entries()];
  }, [items]);
  return (
    <div className="rl hv">
      <ListHead title="Changes" onRefresh={() => void load()} />
      {err && !d ? <div className="error banner">{err}</div> : !d ? <Skeleton rows={8} /> : (
        <>
          <ChangeCountsChart d={d} items={items} hours={hours} />
          <div className="hv-chips" role="group" aria-label="Change types">
            {d.categories.map((c) => (
              <button key={c.id} type="button" className="hv-chip" aria-pressed={!off.has(c.id)} onClick={() => toggle(c.id)}>
                <i style={{ background: CHANGE_COLOR[c.id] }} />{c.label} <b>{d.counts[c.id] ?? 0}</b>
              </button>
            ))}
            <div className="hd-seg hv-push" role="group" aria-label="Time range">
              {HOURS.map((h) => <button key={h} type="button" className={h === hours ? "is-active" : ""} aria-pressed={h === hours} onClick={() => setHours(h)}>{h < 48 ? `${h} h` : `${h / 24} d`}</button>)}
            </div>
          </div>
          {d.horizonNote ? <Note tone="warn">{d.horizonNote}</Note> : null}
          {groups.length === 0 ? <p className="muted">No changes from {stripZone(d.fromCt)} to {ct(d.toCt)}.</p> : (
            <ol className="hv-tl" aria-label="Changes, newest first">
              {groups.map(([day, list]) => (
                <li key={day} className="hv-tl__day">
                  <h4>{day}</h4>
                  <ol>
                    {list.map((c) => {
                      const h = changeHref(c);
                      return (
                        <li key={c.id} className="hv-tl__it">
                          <time>{c.timeCt.split(" ").slice(1).join(" ")}</time>
                          <i className="hv-dot" style={{ background: CHANGE_COLOR[c.category] }} aria-hidden="true" />
                          <span className="hv-tag" style={{ borderColor: CHANGE_COLOR[c.category] }}>{c.categoryLabel}</span>
                          <span className="hv-tl__title">{h ? <a className="rl-link" href={h}>{c.title}</a> : c.title}</span>
                          <span className="muted small">{[c.object && c.object !== c.title ? c.object : null, c.pod, c.by ? `by ${c.by}` : null, c.source].filter(Boolean).join(" · ")}</span>
                        </li>
                      );
                    })}
                  </ol>
                </li>
              ))}
            </ol>
          )}
          {d.truncated ? <p className="hv-foot">Newest {d.items.length} changes</p> : null}
          <p className="hv-foot">
            Sources: Horizon event database{can("audit.read") ? ", HUB audit log" : ""}, HUB alarm store.
          </p>
        </>
      )}
    </div>
  );
}

/** Changes per hour/day as one bar-like line, with every change as a marker. */
function ChangeCountsChart({ d, items, hours }: { d: ChangesResponse; items: ChangeItem[]; hours: number }) {
  const step = hours <= 72 ? 3_600_000 : 86_400_000;
  const series = useMemo<Series[]>(() => {
    const now = Date.now();
    const start = Math.floor((now - hours * 3_600_000) / step) * step;
    const buckets = new Map<number, number>();
    for (let t = start; t <= now; t += step) buckets.set(t, 0);
    for (const c of items) if (c.category !== "alarm") { const b = Math.floor(c.t / step) * step; buckets.set(b, (buckets.get(b) ?? 0) + 1); }
    const al = new Map<number, number>([...buckets.keys()].map((k) => [k, 0]));
    for (const c of items) if (c.category === "alarm") { const b = Math.floor(c.t / step) * step; al.set(b, (al.get(b) ?? 0) + 1); }
    return [
      { key: "changes", label: "Changes", color: CHANGE_COLOR.config, points: [...buckets.entries()].map(([t, v]) => ({ t, v })) },
      { key: "alarms", label: "Alarms raised", color: STATUS_COLOR.down, points: [...al.entries()].map(([t, v]) => ({ t, v })) }
    ];
  }, [items, hours, step]);
  return <LineChart title="Changes and alarms" sub={`(${stripZone(d.fromCt)} – ${ct(d.toCt)}, per ${step === 3_600_000 ? "hour" : "day"})`} series={series} hours={hours} height={170}
    markers={changeMarkers(items.filter((c) => c.category !== "alarm"))} />;
}

// ===================================================================== 6. Help Desk user timeline
const TL_COLOR: Record<TimelineKind, string> = {
  logon: STATUS_COLOR.ok, logoff: "#A9A9A9", disconnect: STATUS_COLOR.warn, reconnect: "#5B9BD5", error: STATUS_COLOR.down,
  session: "#7F86D6", duration: "#48CFAD", action: "#B276D1", alarm: STATUS_COLOR.down, maintenance: "#F6BB42", image: "#7F86D6", event: "#A9A9A9"
};
/** Help Desk > user: logons, logoffs, disconnects / reconnects, errors and logon durations, newest first. Read-only. */
export function UserTimeline({ user, sid }: { user: string; sid?: string }) {
  const can = useCan();
  const [hours, setHours] = useState(168);
  const [off, setOff] = useState<Set<TimelineKind>>(new Set());
  const { d, err, refreshWith } = useGet(() => fetchUserTimeline(user, hours, sid), [user, hours, sid]);
  if (err && !d) return <div className="error banner">{err}</div>;
  if (!d) return <Skeleton rows={5} />;
  const items = d.items.filter((x) => !off.has(x.kind));
  const toggle = (k: TimelineKind) => setOff((p) => { const n = new Set(p); n.has(k) ? n.delete(k) : n.add(k); return n; });
  const where = (x: TimelineItem) => (
    <>
      {x.machine ? <a className="rl-link" href={x.machineId ? hashFor({ page: "helpdesk", tab: "machine", sub: x.machineId }) : lookupHref(x.machine)}>{x.machine}</a> : null}
      {x.pool ? <span className="muted"> · {x.pool}</span> : null}
      {x.client || x.protocol ? <span className="muted"> · {[x.client, x.clientVersion, x.protocol].filter(Boolean).join(" ")}</span> : null}
    </>
  );
  return (
    <div className="hv">
      <div className="hv-chips" role="group" aria-label="Event types">
        {d.kinds.filter((k) => d.counts[k.id]).map((k) => (
          <button key={k.id} type="button" className="hv-chip" aria-pressed={!off.has(k.id)} onClick={() => toggle(k.id)}>
            <i style={{ background: TL_COLOR[k.id] }} />{k.label} <b>{d.counts[k.id]}</b>
          </button>
        ))}
        <div className="hd-seg hv-push" role="group" aria-label="Time range">
          {[24, 168, 720].map((h) => <button key={h} type="button" className={h === hours ? "is-active" : ""} aria-pressed={h === hours} onClick={() => setHours(h)}>{h < 48 ? "24 h" : `${h / 24} d`}</button>)}
        </div>
        <button type="button" className="btn btn--sm" onClick={() => void refreshWith(() => fetchUserTimeline(user, hours, sid, true))}>Refresh Horizon</button>
      </div>
      {items.length === 0 ? <p className="muted">No events in range</p> : (
        <ol className="hv-tl hv-tl--flat" aria-label={`Timeline for ${d.user}, newest first`}>
          {items.map((x) => (
            <li key={x.id} className="hv-tl__it">
              <time>{x.timeCt}</time>
              <i className="hv-dot" style={{ background: TL_COLOR[x.kind] }} aria-hidden="true" />
              <span className="hv-tag" style={{ borderColor: TL_COLOR[x.kind] }}>{x.kindLabel}</span>
              <span className="hv-tl__title">
                {x.sessionId && can("helpdesk.read") ? <a className="rl-link" href={sessionHref(x.sessionId)}>{x.title}</a> : x.title}
                {x.seconds != null ? <span className={`hv-days hv-lv--${x.level ?? "ok"}`}> {secs(x.seconds)}</span> : null}
              </span>
              <span className="small">{where(x)}</span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
