/* My dashboards: saved dashboards on a fixed 12-column grid. Every widget reads /api/dash/*, which serves stored history and the
   last poll only (never a Connection Server), so opening a dashboard adds no Horizon load. */
import { useEffect, useMemo, useState } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { api } from "../api/client";
import { ListHead } from "../components/ListTable";
import { LineChart, type Series } from "../charts/LineChart";
import { Bars } from "../charts/Bars";
import { Donut } from "../charts/Donut";
import { color } from "../charts/palette";
import { forecastText } from "./CriticalPoolsPage";
import { ctStamp } from "../utils/ct";
import { zoned } from "../utils/tz";
import { hashQuery } from "../nav";
import "../styles/dashboards.css";

type WidgetType = "kpi" | "trend" | "table" | "status" | "critical" | "bar" | "donut" | "alarms" | "insight";
export type Widget = { id: string; type: WidgetType; title: string; w: number; metric: string; split: "total" | "object"; n: number; order: "asc" | "desc"; kinds?: string[]; allowed?: boolean };
export type Filters = { env: string | null; pod: string | null; pool: string | null; ge: string | null; hours: number };
export type Dash = {
  id: string; name: string; owner: string | null; widgets: Widget[]; filters: Filters; sharedRoles: string[]; template: boolean; builtIn: boolean;
  mine: boolean; canEdit: boolean; canShare: boolean; canDelete: boolean;
};
type Opt = { id: string; name: string; env?: string | null; pod?: string; podId?: string };
type Catalog = {
  metrics: { id: string; label: string; unit: string }[]; widgets: WidgetType[]; statusKinds: { id: string; label: string }[];
  filters: { envs: string[]; pods: Opt[]; pools: Opt[]; ges: Opt[]; ranges: { hours: number; label: string }[]; updatedCt: string | null };
  roles: { id: string; name: string }[]; canCreate: boolean; canShare: boolean; historyEnabled: boolean;
};
type List = { dashboards: Dash[]; templates: Dash[]; defaultId: string; canCreate: boolean; canShare: boolean };
type Pt = { t: number; v: number };
type SeriesResp = { label: string; unit: string; points: Pt[]; series?: { key: string; label: string; points: Pt[] }[] };
type Kpi = { label: string; unit: string; value: number | null; delta: number | null; min: number | null; max: number | null; spark: number[] };
type Top = { label: string; unit: string; rows: { name: string; pod: string | null; env: string | null; value: number; max: number }[]; total: number };
type StatusItem = { id: string; name: string; fqdn?: string | null; pod?: string | null; env: string; level: string; state: string; alarms: number };
type Status = { groups: { id: string; label: string; items: StatusItem[]; counts: Record<string, number> }[]; updatedCt: string | null };
type Critical = { warn: number; crit: number; configured: boolean; rows: { id: string; name: string; found: boolean; sessions: number | null; maxVms: number | null; available: number | null; usedPercent: number | null; level: string; hoursToFull: number | null }[] };
type BarResp = { label: string; unit: string; bars: { key: string; label: string; value: number }[] };
type DonutResp = { label: string; unit: string; slices: { key: string; label: string; count: number }[] };
type AlarmFeed = { total: number; rows: { id: number; level: string; code: string; message: string; objectKind: string; objectId: string; objectName: string; podName: string; category: string }[] };
type Insight = { kind: string; label: string; value: number | null; status: string; detail: string | null };

const TYPE_LABEL: Record<WidgetType, string> = {
  kpi: "KPI", trend: "Trend", table: "Top N", status: "Status grid", critical: "Critical Pools",
  bar: "Bar chart", donut: "Donut", alarms: "Open alarms", insight: "Diagnostic insight"
};
const INSIGHTS = [
  { id: "experience", label: "Experience Score" }, { id: "correlation", label: "Correlation health" },
  { id: "maintenance", label: "Maintenance" }, { id: "idle", label: "Idle machines" }, { id: "imageDrift", label: "Image drift" }
];
const WIDTHS = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const JSON_HDR = { "Content-Type": "application/json" };
const num = (v: number | null | undefined, unit = "") => (v == null ? "–" : `${unit === "%" ? v.toFixed(v >= 10 ? 0 : 1) : Math.round(v).toLocaleString()}${unit}`);
const signed = (v: number, unit: string) => `${v > 0 ? "+" : v < 0 ? "−" : "±"}${num(Math.abs(v), unit)}`;
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

function qs(f: Filters, extra: Record<string, string | number> = {}) {
  const p = new URLSearchParams();
  for (const k of ["env", "pod", "pool", "ge"] as const) if (f[k]) p.set(k, String(f[k]));
  p.set("hours", String(f.hours));
  for (const [k, v] of Object.entries(extra)) p.set(k, String(v));
  return p.toString();
}

function urlFilters(base: Filters, cat: Catalog): Filters {
  const q = hashQuery();
  const h = Number(q.get("hours"));
  return {
    env: q.get("env") || base.env, pod: q.get("pod") || base.pod, pool: q.get("pool") || base.pool, ge: q.get("ge") || base.ge,
    hours: cat.filters.ranges.some((r) => r.hours === h) ? h : base.hours
  };
}

function persistUrl(id: string | null, f: Filters | null) {
  const p = new URLSearchParams();
  if (id) p.set("dash", id);
  if (f) {
    for (const k of ["env", "pod", "pool", "ge"] as const) if (f[k]) p.set(k, String(f[k]));
    p.set("hours", String(f.hours));
  }
  const base = window.location.hash.split("?")[0];
  window.history.replaceState(null, "", base + (p.size ? `?${p}` : ""));
}

function useGet<T>(url: string | null): { data: T | null; error: string | null } {
  const [s, setS] = useState<{ data: T | null; error: string | null }>({ data: null, error: null });
  useEffect(() => {
    if (!url) return;
    let live = true;
    api<T>(url).then((d) => live && setS({ data: d, error: null })).catch((e) => live && setS({ data: null, error: msg(e) }));
    return () => { live = false; };
  }, [url]);
  return s;
}

// ------------------------------------------------------------------ widgets
function Frame({ w, title, children, cls = "" }: { w: Widget; title: string; children: React.ReactNode; cls?: string }) {
  return (
    <section className={`card md-w md-w--${w.type} ${cls}`} style={{ gridColumn: `span ${w.w}` }} aria-label={title}>
      <h3 className="md-w__title" title={title}>{title}</h3>
      {children}
    </section>
  );
}

function Spark({ v, label }: { v: number[]; label: string }) {
  if (v.length < 2) return <div className="md-spark md-spark--empty" />;
  const lo = Math.min(...v), hi = Math.max(...v), W = 120, H = 28;
  const d = v.map((x, i) => `${i ? "L" : "M"}${((i / (v.length - 1)) * W).toFixed(1)},${(H - 2 - ((x - lo) / (hi - lo || 1)) * (H - 4)).toFixed(1)}`).join("");
  return <svg className="md-spark" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={label}><path d={d} /></svg>;
}

function KpiW({ w, f, cat }: { w: Widget; f: Filters; cat: Catalog }) {
  const { data, error } = useGet<Kpi>(`/api/dash/kpi?${qs(f, { metric: w.metric })}`);
  const title = w.title || cat.metrics.find((m) => m.id === w.metric)?.label || w.metric;
  const range = cat.filters.ranges.find((r) => r.hours === f.hours)?.label ?? `${f.hours}H`;
  return (
    <Frame w={w} title={title}>
      {error ? <p className="ig-err">{error}</p> : (
        <div className="md-kpi">
          <div className="md-kpi__val">{num(data?.value, data?.unit)}</div>
          <Spark v={data?.spark ?? []} label={`${title}, ${range}`} />
          <dl className="md-kpi__facts">
            <div><dt>Change</dt><dd>{data?.delta == null ? "–" : signed(data.delta, data.unit)}</dd></div>
            <div><dt>Min</dt><dd>{num(data?.min, data?.unit)}</dd></div>
            <div><dt>Max</dt><dd>{num(data?.max, data?.unit)}</dd></div>
          </dl>
        </div>
      )}
    </Frame>
  );
}

function TrendW({ w, f, cat }: { w: Widget; f: Filters; cat: Catalog }) {
  const { data, error } = useGet<SeriesResp>(`/api/dash/series?${qs(f, { metric: w.metric, split: w.split })}`);
  const m = cat.metrics.find((x) => x.id === w.metric);
  const title = w.title || m?.label || w.metric;
  const series: Series[] = useMemo(() => {
    if (!data) return [];
    if (w.split === "object" && data.series) return data.series.map((s, i) => ({ key: s.key, label: s.label, color: color(i), points: s.points }));
    return [{ key: "total", label: m?.label ?? title, color: color(0), points: data.points }];
  }, [data, w.split, m, title]);
  return (
    <div className="md-w md-w--trend" style={{ gridColumn: `span ${w.w}` }} aria-label={title}>
      {error ? <section className="card md-w"><h3 className="md-w__title">{title}</h3><p className="ig-err">{error}</p></section> : (
        <LineChart title={title} series={series} hours={f.hours} unit={m?.unit ?? ""} height={200} yLabel={m?.unit === "%" ? "Percent" : m?.label ?? "Count"}
          xLabel={zoned("Time")} empty={cat.historyEnabled ? "No data yet" : "History is off"} />
      )}
    </div>
  );
}

function TableW({ w, f, cat }: { w: Widget; f: Filters; cat: Catalog }) {
  const { data, error } = useGet<Top>(`/api/dash/top?${qs(f, { metric: w.metric, n: w.n, order: w.order })}`);
  const m = cat.metrics.find((x) => x.id === w.metric);
  const title = w.title || `Top ${w.n} by ${m?.label ?? w.metric}`;
  return (
    <Frame w={w} title={title}>
      {error ? <p className="ig-err">{error}</p> : (
        <table className="rl-table md-table">
          <thead><tr><th>Name</th><th>Pod</th><th className="num">Now</th><th className="num">Max</th></tr></thead>
          <tbody>
            {(data?.rows ?? []).map((r) => (
              <tr key={r.name + (r.pod ?? "")}><td title={r.name}>{r.name}</td><td title={r.pod ?? ""}>{r.pod ?? "–"}</td>
                <td className="num">{num(r.value, data?.unit)}</td><td className="num">{num(r.max, data?.unit)}</td></tr>
            ))}
            {data && !data.rows.length ? <tr><td colSpan={4} className="muted">No data yet</td></tr> : null}
          </tbody>
        </table>
      )}
    </Frame>
  );
}

function BarW({ w, f, cat }: { w: Widget; f: Filters; cat: Catalog }) {
  const { data, error } = useGet<BarResp>(`/api/dash/bar?${qs(f, { metric: w.metric, n: w.n, order: w.order })}`);
  const m = cat.metrics.find((x) => x.id === w.metric);
  const title = w.title || data?.label || m?.label || w.metric;
  if (error) return <Frame w={w} title={title}><p className="ig-err">{error}</p></Frame>;
  return (
    <div className="md-w md-w--chart" style={{ gridColumn: `span ${w.w}` }} aria-label={title}>
      <Bars title={title} bars={data?.bars ?? []} unit={data?.unit ?? m?.unit ?? ""} top={w.n} height={180} />
    </div>
  );
}

function DonutW({ w, f, cat }: { w: Widget; f: Filters; cat: Catalog }) {
  const { data, error } = useGet<DonutResp>(`/api/dash/donut?${qs(f, { metric: w.metric, n: w.n, order: w.order })}`);
  const m = cat.metrics.find((x) => x.id === w.metric);
  const title = w.title || data?.label || m?.label || w.metric;
  if (error) return <Frame w={w} title={title}><p className="ig-err">{error}</p></Frame>;
  return (
    <div className="md-w md-w--chart" style={{ gridColumn: `span ${w.w}` }} aria-label={title}>
      <Donut title={title} slices={data?.slices ?? []} size={150} max={w.n} />
    </div>
  );
}

function AlarmsW({ w, f }: { w: Widget; f: Filters }) {
  const { data, error } = useGet<AlarmFeed>(`/api/dash/alarms?${qs(f, { n: w.n })}`);
  const title = w.title || "Open alarms";
  return (
    <Frame w={w} title={title}>
      {error ? <p className="ig-err">{error}</p> : (
        <table className="rl-table md-table md-alarms">
          <thead><tr><th>Level</th><th>Object</th><th>Message</th><th>Pod</th></tr></thead>
          <tbody>
            {(data?.rows ?? []).map((r) => (
              <tr key={r.id}>
                <td><span className={`pill pill--${r.level === "down" ? "error" : "warn"}`}>{r.level === "down" ? "Critical" : "Warning"}</span></td>
                <td title={`${r.objectKind} · ${r.objectName}`}>{r.objectName}</td>
                <td title={r.message}>{r.message}</td>
                <td title={r.podName}>{r.podName || "–"}</td>
              </tr>
            ))}
            {data && !data.rows.length ? <tr><td colSpan={4} className="muted">No open alarms</td></tr> : null}
          </tbody>
        </table>
      )}
      {data && data.total > data.rows.length ? <span className="muted small">{data.rows.length} of {data.total}</span> : null}
    </Frame>
  );
}

const LV: Record<string, string> = { ok: "ok", warn: "warn", down: "down", unknown: "unknown" };
function StatusW({ w, f }: { w: Widget; f: Filters }) {
  const kinds = (w.kinds ?? []).join(",");
  const { data, error } = useGet<Status>(`/api/dash/status?${qs(f, { kinds })}`);
  const title = w.title || "Status";
  return (
    <Frame w={w} title={title}>
      {error ? <p className="ig-err">{error}</p> : (
        <div className="md-status">
          {(data?.groups ?? []).map((g) => (
            <div key={g.id} className="md-status__g">
              <div className="md-status__h"><span className="md-status__l" title={g.label}>{g.label}</span>
                <span className="md-status__n">{(["ok", "warn", "down", "unknown"] as const).filter((k) => g.counts[k]).map((k) => <span key={k} className={`md-cnt md-cnt--${k}`}>{g.counts[k]} {k === "ok" ? "OK" : k === "warn" ? "Warning" : k === "down" ? "Down" : "Unreachable"}</span>)}</span>
              </div>
              <div className="md-tiles">
                {g.items.map((i) => (
                  <div key={i.id} className={`md-tile md-tile--${LV[i.level] ?? "unknown"}`} title={`${i.fqdn ?? i.name} · ${i.state}`}>
                    <span className={`cp-dot cp-dot--${LV[i.level] ?? "unknown"}`} /><span className="md-tile__name">{i.name}</span><span className="md-tile__state">{i.state}</span>
                  </div>
                ))}
                {!g.items.length ? <span className="muted small">None</span> : null}
              </div>
            </div>
          ))}
        </div>
      )}
    </Frame>
  );
}

function CriticalW({ w, f }: { w: Widget; f: Filters }) {
  const { data, error } = useGet<Critical>(`/api/dash/critical?${qs(f)}`);
  const title = w.title || "Critical Pools";
  const wide = w.w >= 9;
  return (
    <Frame w={w} title={title}>
      {error ? <p className="ig-err">{error}</p> : data && !data.configured ? <p className="muted">No critical pools</p> : (
        <table className={`rl-table md-table md-crit${wide ? "" : " md-crit--narrow"}`}>
          <thead><tr><th>Global Entitlement</th><th>Usage</th><th className="num">Sessions / Max VMs</th>{wide ? <th className="num">Available VMs</th> : null}<th className="num">Time to full</th></tr></thead>
          <tbody>
            {(data?.rows ?? []).map((r) => (
              <tr key={r.id}>
                <td title={r.name}><span className={`cp-dot cp-dot--${r.level}`} /> {r.name}</td>
                <td>{r.found ? <span className="cp-use"><span className="cp-bar"><span className={`cp-bar__fill cp-l-bg--${r.level}`} style={{ width: `${Math.min(100, r.usedPercent ?? 0)}%` }} /></span><span className={`cp-use__pct cp-l--${r.level}`}>{num(r.usedPercent, "%")}</span></span> : <span className="muted">Not found</span>}</td>
                <td className="num">{num(r.sessions)} / {num(r.maxVms)}</td>
                {wide ? <td className="num">{num(r.available)}</td> : null}
                <td className="num">{r.found ? forecastText(r.hoursToFull) : "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Frame>
  );
}

function InsightW({ w, f }: { w: Widget; f: Filters }) {
  const { data, error } = useGet<Insight>(`/api/dash/insight?${qs(f, { kind: w.metric })}`);
  const title = w.title || data?.label || INSIGHTS.find((x) => x.id === w.metric)?.label || "Diagnostic insight";
  const href = w.metric === "idle" ? "#/reports/users" : w.metric === "maintenance" ? "#/monitoring/maintenance"
    : w.metric === "imageDrift" ? "#/environment/global-desktops" : undefined;
  return <Frame w={w} title={title}>
    {error ? <p className="ig-err">{error}</p> : <div className="md-kpi">
      <strong>{data?.value == null ? data?.status ?? "–" : data.value.toLocaleString()}</strong>
      {data?.value != null ? <span>{data.status}</span> : null}
      {data?.detail ? <span className="muted small">{data.detail}</span> : null}
      {href ? <a className="btn btn--ghost btn--sm" href={href}>Open</a> : null}
    </div>}
  </Frame>;
}

function WidgetView({ w, f, cat }: { w: Widget; f: Filters; cat: Catalog }) {
  if (w.allowed === false) return <Frame w={w} title={w.title || TYPE_LABEL[w.type]} cls="md-w--locked"><p className="muted">No access</p></Frame>;
  if (w.type === "kpi") return <KpiW w={w} f={f} cat={cat} />;
  if (w.type === "trend") return <TrendW w={w} f={f} cat={cat} />;
  if (w.type === "table") return <TableW w={w} f={f} cat={cat} />;
  if (w.type === "bar") return <BarW w={w} f={f} cat={cat} />;
  if (w.type === "donut") return <DonutW w={w} f={f} cat={cat} />;
  if (w.type === "alarms") return <AlarmsW w={w} f={f} />;
  if (w.type === "status") return <StatusW w={w} f={f} />;
  if (w.type === "critical") return <CriticalW w={w} f={f} />;
  if (w.type === "insight") return <InsightW w={w} f={f} />;
  return null;
}

// ------------------------------------------------------------------ filter bar
function FilterBar({ f, cat, onChange }: { f: Filters; cat: Catalog; onChange: (f: Filters) => void }) {
  const o = cat.filters;
  const pods = o.pods.filter((p) => !f.env || p.env === f.env);
  const pools = o.pools.filter((p) => (!f.env || p.env === f.env) && (!f.pod || p.podId === f.pod));
  const sel = (label: string, key: "env" | "pod" | "pool" | "ge", opts: { id: string; name: string }[], all: string) => (
    <label className="md-f">
      <span className="md-f__l">{label}</span>
      <select value={f[key] ?? ""} onChange={(e) => onChange({ ...f, [key]: e.target.value || null, ...(key === "env" ? { pod: null, pool: null } : key === "pod" ? { pool: null } : {}) })}>
        <option value="">{all}</option>
        {opts.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
      </select>
    </label>
  );
  return (
    <div className="md-filters" role="group" aria-label="Filters">
      {sel("ENV", "env", o.envs.map((e) => ({ id: e, name: e })), "All")}
      {sel("POD", "pod", pods, "All")}
      {sel("Pool", "pool", pools.map((p) => ({ id: p.id, name: `${p.name} · ${p.pod}` })), "All")}
      {sel("Global Entitlement", "ge", o.ges, "All")}
      <div className="md-f">
        <span className="md-f__l">Range</span>
        <div className="cp-seg" role="group" aria-label="Range">
          {o.ranges.map((r) => <button key={r.hours} type="button" className={f.hours === r.hours ? "is-active" : ""} aria-pressed={f.hours === r.hours} onClick={() => onChange({ ...f, hours: r.hours })}>{r.label}</button>)}
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ editor
const blank = (i: number, type: WidgetType, metric: string): Widget => ({
  id: `w${Date.now().toString(36)}${i}`, type, title: "",
  w: type === "kpi" || type === "insight" ? 3 : type === "status" || type === "critical" || type === "alarms" ? 12 : 6,
  metric, split: "total", n: type === "alarms" ? 15 : type === "donut" ? 8 : 10, order: "desc"
});

function Editor({ d, cat, filters, onSaved, onClose }: { d: Dash | null; cat: Catalog; filters: Filters; onSaved: (d: Dash) => void; onClose: () => void }) {
  const [name, setName] = useState(d?.name ?? "New dashboard");
  const [ws, setWs] = useState<Widget[]>(() => (d?.widgets ?? []).map((w) => ({ ...w })));
  const [roles, setRoles] = useState<string[]>(d?.sharedRoles ?? []);
  const [tpl, setTpl] = useState(d?.template ?? false);
  const [error, setError] = useState<string | null>(null);
  const metric0 = cat.metrics[0]?.id ?? "";
  const set = (i: number, p: Partial<Widget>) => setWs(ws.map((w, j) => (j === i ? { ...w, ...p } : w)));
  const move = (i: number, by: number) => { const n = [...ws]; const [x] = n.splice(i, 1); n.splice(Math.max(0, Math.min(n.length, i + by)), 0, x); setWs(n); };
  const save = async () => {
    const body: Record<string, unknown> = { name, widgets: ws.map(({ allowed: _a, ...w }) => w), filters };
    if (cat.canShare) Object.assign(body, { sharedRoles: roles, template: tpl });
    try {
      const out = d ? await api<Dash>(`/api/dash/dashboards/${encodeURIComponent(d.id)}`, { method: "PUT", headers: JSON_HDR, body: JSON.stringify(body) })
        : await api<Dash>("/api/dash/dashboards", { method: "POST", headers: JSON_HDR, body: JSON.stringify(body) });
      onSaved(out);
    } catch (e) { setError(msg(e)); }
  };
  return (
    <div className="ig-back" onClick={onClose}>
      <div className="ig-dlg md-edit" role="dialog" aria-label={d ? "Edit dashboard" : "New dashboard"} onClick={(e) => e.stopPropagation()}>
        <div className="ig-dlg__head">{d ? "Edit dashboard" : "New dashboard"}</div>
        <label className="ig-field">Name<input value={name} maxLength={80} onChange={(e) => setName(e.target.value)} /></label>
        <table className="rl-table md-edit__t">
          <thead><tr><th>Widget</th><th>Metric</th><th>Title</th><th>Width</th><th>Options</th><th /></tr></thead>
          <tbody>
            {ws.map((w, i) => (
              <tr key={w.id}>
                <td><select aria-label="Widget" value={w.type} onChange={(e) => {
                  const type = e.target.value as WidgetType; set(i, { type, metric: type === "insight" ? "experience" : w.metric });
                }}>{cat.widgets.map((t) => <option key={t} value={t}>{TYPE_LABEL[t]}</option>)}</select></td>
                <td>{w.type === "insight" ? <select aria-label="Insight" value={w.metric} onChange={(e) => set(i, { metric: e.target.value })}>{INSIGHTS.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}</select>
                  : w.type === "status" || w.type === "critical" || w.type === "alarms" ? "–"
                  : <select aria-label="Metric" value={w.metric} onChange={(e) => set(i, { metric: e.target.value })}>{cat.metrics.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}</select>}</td>
                <td><input aria-label="Title" value={w.title} maxLength={60} onChange={(e) => set(i, { title: e.target.value })} /></td>
                <td><select aria-label="Width" value={w.w} onChange={(e) => set(i, { w: Number(e.target.value) })}>{WIDTHS.map((x) => <option key={x} value={x}>{x} / 12</option>)}</select></td>
                <td>
                  {w.type === "trend" ? <select aria-label="Lines" value={w.split} onChange={(e) => set(i, { split: e.target.value as Widget["split"] })}><option value="total">Total</option><option value="object">By object</option></select> : null}
                  {w.type === "table" || w.type === "bar" || w.type === "donut" ? <><input aria-label="Rows" type="number" min={1} max={25} value={w.n} onChange={(e) => set(i, { n: Number(e.target.value) })} />
                    <select aria-label="Order" value={w.order} onChange={(e) => set(i, { order: e.target.value as Widget["order"] })}><option value="desc">Highest</option><option value="asc">Lowest</option></select></> : null}
                  {w.type === "alarms" ? <input aria-label="Rows" type="number" min={1} max={25} value={w.n} onChange={(e) => set(i, { n: Number(e.target.value) })} /> : null}
                  {w.type === "status" ? cat.statusKinds.map((k) => <label key={k.id} className="ig-check md-edit__k"><input type="checkbox" checked={(w.kinds ?? []).includes(k.id)}
                    onChange={(e) => set(i, { kinds: e.target.checked ? [...(w.kinds ?? []), k.id] : (w.kinds ?? []).filter((x) => x !== k.id) })} />{k.label}</label>) : null}
                </td>
                <td className="md-edit__act">
                  <button type="button" className="btn btn--ghost btn--sm" aria-label="Move up" disabled={!i} onClick={() => move(i, -1)}>↑</button>
                  <button type="button" className="btn btn--ghost btn--sm" aria-label="Move down" disabled={i === ws.length - 1} onClick={() => move(i, 1)}>↓</button>
                  <button type="button" className="btn btn--ghost btn--sm" aria-label="Remove" onClick={() => setWs(ws.filter((_, j) => j !== i))}>✕</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <div><button type="button" className="btn btn--ghost btn--sm" disabled={ws.length >= 24} onClick={() => setWs([...ws, blank(ws.length, "kpi", metric0)])}>Add widget</button></div>
        {cat.canShare ? (
          <div className="md-edit__share">
            <span className="md-f__l">Share with roles</span>
            {cat.roles.map((r) => <label key={r.id} className="ig-check"><input type="checkbox" checked={roles.includes(r.id)} onChange={(e) => setRoles(e.target.checked ? [...roles, r.id] : roles.filter((x) => x !== r.id))} />{r.name}</label>)}
            <label className="ig-check"><input type="checkbox" checked={tpl} onChange={(e) => setTpl(e.target.checked)} />Publish as template</label>
          </div>
        ) : null}
        {error ? <p className="ig-err" role="alert">{error}</p> : null}
        <div className="ig-dlg__foot">
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn--primary btn--sm" disabled={!name.trim()} onClick={() => void save()}>Save</button>
        </div>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ page
export function MyDashboardsPage() {
  const [list, setList] = useState<List | null>(null);
  const [cat, setCat] = useState<Catalog | null>(null);
  const [id, setId] = useState<string | null>(null);
  const [f, setF] = useState<Filters | null>(null);
  const [edit, setEdit] = useState<"new" | "edit" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const load = async (pick?: string) => {
    try {
      const [l, c] = await Promise.all([api<List>("/api/dash/dashboards"), api<Catalog>("/api/dash/catalog")]);
      setList(l); setCat(c); setError(null);
      const requested = hashQuery().get("dash");
      setId((cur) => pick ?? (requested && [...l.dashboards, ...l.templates].some((d) => d.id === requested) ? requested
        : cur && [...l.dashboards, ...l.templates].some((d) => d.id === cur) ? cur : l.defaultId));
    } catch (e) { setError(msg(e)); }
  };
  useEffect(() => { void load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const all = useMemo(() => (list ? [...list.dashboards, ...list.templates] : []), [list]);
  const d = all.find((x) => x.id === id) ?? null;
  useEffect(() => {
    if (d && cat) {
      const next = urlFilters({ ...d.filters }, cat);
      setF(next);
      persistUrl(d.id, next);
    }
  }, [d?.id, cat]); // eslint-disable-line react-hooks/exhaustive-deps
  const choose = (next: string) => { setId(next); persistUrl(next, f); };
  const filter = (next: Filters) => { setF(next); persistUrl(id, next); };
  const act = async (path: string, method: string, body?: unknown) => {
    try { return await api<Dash & { defaultId?: string }>(path, { method, headers: JSON_HDR, body: body === undefined ? undefined : JSON.stringify(body) }); } catch (e) { setError(msg(e)); return null; }
  };
  const clone = async () => { if (!d) return; const n = await act(`/api/dash/dashboards/${encodeURIComponent(d.id)}/clone`, "POST", {}); if (n) await load(n.id); };
  const del = async () => { if (!d || !await confirmDialog(`Delete ${d.name}?`)) return; if (await act(`/api/dash/dashboards/${encodeURIComponent(d.id)}`, "DELETE")) { setId(null); await load(); } };
  const setDefault = async () => { if (!d) return; if (await act("/api/dash/default", "PUT", { id: d.id })) await load(d.id); };
  const mine = list?.dashboards.filter((x) => x.mine) ?? [], shared = list?.dashboards.filter((x) => !x.mine) ?? [];
  return (
    <div className="rl md">
      <ListHead title="My dashboards" onRefresh={() => { setTick(tick + 1); void load(); }} />
      <div className="md-bar">
        <label className="md-f md-f--dash">
          <span className="md-f__l">Dashboard</span>
          <select value={id ?? ""} onChange={(e) => choose(e.target.value)}>
            {mine.length ? <optgroup label="Mine">{mine.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</optgroup> : null}
            {shared.length ? <optgroup label="Shared with me">{shared.map((x) => <option key={x.id} value={x.id}>{x.name} · {x.owner}</option>)}</optgroup> : null}
            {list?.templates.length ? <optgroup label="Templates">{list.templates.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</optgroup> : null}
          </select>
        </label>
        {d && list?.defaultId === d.id ? <span className="cp-env md-default">Default</span> : null}
        {d?.template ? <span className="cp-env">Template</span> : null}
        <div className="md-actions">
          {d && list?.defaultId !== d.id ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => void setDefault()}>Set as default</button> : null}
          {d ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => void clone()}>Clone</button> : null}
          {d?.canEdit ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setEdit("edit")}>Edit</button> : null}
          {d?.canDelete ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => void del()}>Delete</button> : null}
          {list?.canCreate ? <button type="button" className="btn btn--primary btn--sm" onClick={() => setEdit("new")}>New dashboard</button> : null}
        </div>
      </div>
      {cat && f ? <FilterBar f={f} cat={cat} onChange={filter} /> : null}
      {cat?.filters.updatedCt ? <div className="md-upd muted small">Last poll {ctStamp(cat.filters.updatedCt)}</div> : null}
      {error ? <p className="ig-err" role="alert">{error}</p> : null}
      {d && cat && f ? (
        <div className="md-grid" key={`${d.id}#${tick}`}>
          {d.widgets.map((w) => <WidgetView key={w.id} w={w} f={f} cat={cat} />)}
        </div>
      ) : null}
      {edit && cat && f ? <Editor d={edit === "edit" ? d : null} cat={cat} filters={f} onClose={() => setEdit(null)} onSaved={(n) => { setEdit(null); void load(n.id); }} /> : null}
    </div>
  );
}
