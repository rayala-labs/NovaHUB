import { dropEmptyCols } from "../components/dropEmptyCols";
import { useEffect, useMemo, useState } from "react";
import { fetchPeriodReport, type PeriodKind, type PeriodPreset } from "../api/client";
import { Fragment } from "react";
import type { AvailRow, PeriodChart, PeriodReport as Report, PeriodTable, PeriodTile } from "../api/reachTypes";
import { color } from "../charts/palette";
import { ListHead, ListTable, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { detailHref, hashQuery, hashWith, type DetailKind } from "../nav";
import { useScope } from "../scope";
import { useEntities, useReachData } from "../utils/reachData";
import { useWidth } from "../utils/useWidth";
import "../styles/session.css";
import { shiftHourGrid, zoneLabel } from "../utils/tz";

/** Every period report has the same layout: preset chips → tiles (with Δ vs the previous equal period) → chart(s) → table. */
export const PERIOD_TITLES: Record<PeriodKind, string> = {
  license: "License Usage", peak: "Peak Usage", unique: "Peak Unique Users", uag: "Peak UAG Usage", capacity: "Capacity", availability: "Availability", alarms: "Alarms",
  pool: "Pool Usage", pod: "Pod Usage", gapp: "Global App Usage"
};
const ONE: Partial<Record<PeriodKind, { ls: string; tab: string; none: string; pools: string }>> = {
  pool: { ls: "hd.reports.poolTarget", tab: "pool", none: "No pool selected", pools: "local pool" },
  gapp: { ls: "hd.reports.appTarget", tab: "app-usage", none: "No application selected", pools: "application pool" }
};

/** One Global Application Entitlement (gapp:<id>); the list comes back with every report. */
function AppPicker({ data, target, onPick }: { data: Report | null; target: string; onPick: (t: string) => void }) {
  const apps = data?.targets?.apps ?? [];
  return (
    <span className="pr-target pr-target--app">
      <select aria-label="Global application" value={target.startsWith("gapp:") ? target : ""} onChange={(ev) => ev.target.value && onPick(ev.target.value)} disabled={!data?.targets}>
        <option value="">{`Global application (${apps.length})`}</option>
        {apps.map((a) => <option key={a.id} value={`gapp:${a.id}`}>{a.name}</option>)}
      </select>
    </span>
  );
}

/** One desktop pool (pool:<id>) or global desktop pool (ge:<id>); the lists come back with every pool report. */
function TargetPicker({ data, target, pods, onPick }: { data: Report | null; target: string; pods: string[]; onPick: (t: string) => void }) {
  const [kind, setKind] = useState<"pool" | "ge">(() => (target.startsWith("ge:") ? "ge" : "pool"));
  useEffect(() => { if (target) setKind(target.startsWith("ge:") ? "ge" : "pool"); }, [target]);
  const keep = useMemo(() => new Set(pods.map((p) => p.toLowerCase())), [pods]);
  const pools = (data?.targets?.pools ?? []).filter((p) => !keep.size || keep.has(p.podId.toLowerCase()));
  const byPod = useMemo(() => {
    const m = new Map<string, typeof pools>();
    for (const p of pools) m.set(p.pod, [...(m.get(p.pod) ?? []), p]);
    return [...m].sort((a, b) => a[0].localeCompare(b[0]));
  }, [pools]);
  const ges = data?.targets?.ges ?? [];
  const value = target.startsWith(kind + ":") ? target : "";
  return (
    <span className="pr-target">
      <select aria-label="Type" value={kind} onChange={(ev) => setKind(ev.target.value as "pool" | "ge")}>
        <option value="pool">Desktop pool</option>
        <option value="ge">Global desktop pool</option>
      </select>
      <select aria-label={kind === "ge" ? "Global desktop pool" : "Desktop pool"} value={value} onChange={(ev) => ev.target.value && onPick(ev.target.value)} disabled={!data?.targets}>
        <option value="">{kind === "ge" ? `Global desktop pool (${ges.length})` : `Desktop pool (${pools.length})`}</option>
        {kind === "ge"
          ? ges.map((g) => <option key={g.id} value={`ge:${g.id}`}>{g.name}</option>)
          : byPod.map(([pod, rows]) => <optgroup key={pod} label={pod}>{rows.map((p) => <option key={`${p.podId}|${p.id}`} value={`pool:${p.id}`}>{p.name}</option>)}</optgroup>)}
      </select>
    </span>
  );
}
const PRESETS: { id: PeriodPreset; label: string }[] = [
  { id: "this-month", label: "This month" }, { id: "last-month", label: "Last month" }, { id: "30d", label: "30 days" }, { id: "60d", label: "60 days" }, { id: "90d", label: "90 days" },
  { id: "180d", label: "180 days" }, { id: "365d", label: "365 days" }, { id: "ytd", label: "Year to date" }, { id: "custom", label: "Custom" }
];
const LS = "hd.reports.preset";
const fmt = (v: unknown, unit = "") => (v === null || v === undefined || v === "" ? "—" : typeof v === "number" ? `${v.toLocaleString()}${unit}` : `${v}${unit}`);
const iso = (d: Date) => d.toISOString().slice(0, 10);

function Delta({ t }: { t: PeriodTile }) {
  if (t.delta === undefined) return null;
  if (t.delta === null) return null;
  if (t.delta === 0) return <span className="pr-delta muted">no change vs previous</span>;
  const up = t.delta > 0;
  const good = (t.good ?? "up") === "up" ? up : !up;
  const pct = t.deltaPct === null || t.deltaPct === undefined ? "" : ` (${up ? "+" : ""}${t.deltaPct}%)`;
  return <span className={`pr-delta ${good ? "pr-delta--good" : "pr-delta--bad"}`}>{up ? "▲" : "▼"} {up ? "+" : ""}{t.delta.toLocaleString()}{t.unit === "%" ? " pts" : ""}{pct} vs previous</span>;
}

function Tiles({ tiles }: { tiles: PeriodTile[] }) {
  return (
    <div className={`pr-tiles${tiles.length === 8 ? " pr-tiles--4" : ""}`}>
      {tiles.map((t) => (
        <div key={t.label} className={`pr-tile${t.level ? ` pr-tile--${t.level}` : ""}`}>
          <div className="pr-tile__label">{t.label}</div>
          <div className="pr-tile__value">{fmt(t.value, t.unit && t.value !== null ? t.unit : "")}</div>
          {t.sub ? <div className="pr-tile__sub muted">{t.sub}</div> : null}
          <Delta t={t} />
        </div>
      ))}
    </div>
  );
}

function DayBars({ c }: { c: Extract<PeriodChart, { type: "bars" }> }) {
  const [ref, W] = useWidth<HTMLElement>();
  const H = 200, pad = { l: 48, r: 10, t: 12, b: 24 };
  const bars = c.series.filter((s) => !s.line), lines = c.series.filter((s) => s.line);
  const totals = c.x.map((_, i) => (c.stacked ? bars.reduce((n, s) => n + (s.values[i] ?? 0), 0) : Math.max(0, ...bars.map((s) => s.values[i] ?? 0))));
  const max = Math.max(1, ...totals, ...lines.flatMap((s) => s.values.map((v) => v ?? 0)), c.limit ?? 0) * 1.05;
  const n = Math.max(1, c.x.length);
  const slot = (W - pad.l - pad.r) / n;
  const bw = Math.max(1, Math.min(48, slot - 2) / (c.stacked ? 1 : Math.max(1, bars.length)));
  const y = (v: number) => pad.t + (1 - v / max) * (H - pad.t - pad.b);
  const every = Math.ceil(n / Math.max(2, Math.min(12, Math.floor(W / 70))));
  const tone = (s: { tone?: string }, i: number) => (s.tone === "down" ? "var(--bad, #c62828)" : s.tone === "warn" ? "var(--warn, #ef8f00)" : color(i));
  const empty = c.series.every((s) => s.values.every((v) => v === null || v === 0));
  // The y axis always names its unit
  const t = c.title.toLowerCase();
  const unit = c.unit ?? (t.includes("user") ? "Users" : t.includes("session") ? "Sessions" : t.includes("alarm") ? "Alarms" : t.includes("uag") || t.includes("connection") ? "Connections" : "Count");
  return (
    <figure className="panel pr-chart" aria-label={c.title} ref={ref}>
      <div className="panel__head">{c.title}</div>
      {empty ? <p className="muted pr-chart__empty">No data in this period yet.</p> : (
        <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} role="img" aria-label={c.title}>
          <line x1={pad.l} x2={W - pad.r} y1={y(0)} y2={y(0)} stroke="var(--border, #ddd)" />
          <text x={pad.l - 6} y={y(max / 1.05) + 4} textAnchor="end" className="pr-axis">{Math.round(max / 1.05).toLocaleString()}</text>
          <text x={pad.l - 6} y={y(0) + 4} textAnchor="end" className="pr-axis">0</text>
          <text transform={`translate(12 ${(pad.t + H - pad.b) / 2}) rotate(-90)`} textAnchor="middle" className="pr-axis">{unit}</text>
          {c.limit ? <><line x1={pad.l} x2={W - pad.r} y1={y(c.limit)} y2={y(c.limit)} stroke="var(--bad, #c62828)" strokeDasharray="5 4" />
            <text x={W - pad.r} y={y(c.limit) - 4} textAnchor="end" className="pr-axis">{c.limitLabel ?? "Licensed"} {c.limit.toLocaleString()}</text></> : null}
          {c.x.map((d, i) => {
            let acc = 0;
            return (
              <g key={d}>
                {bars.map((s, k) => {
                  const v = s.values[i] ?? 0;
                  if (!v) return null;
                  const x = pad.l + i * slot + (c.stacked ? (slot - bw) / 2 : (slot - bw * bars.length) / 2 + k * bw);
                  const y0 = c.stacked ? y(acc) : y(0), y1 = c.stacked ? y(acc + v) : y(v);
                  if (c.stacked) acc += v;
                  return <rect key={s.key} x={x} width={Math.max(1, bw - (c.stacked ? 0 : 1))} y={y1} height={Math.max(0, y0 - y1)} fill={tone(s, k)}><title>{`${d} · ${s.label}: ${v.toLocaleString()}`}</title></rect>;
                })}
                {i % every === 0 ? <text x={pad.l + i * slot + slot / 2} y={H - 6} textAnchor="middle" className="pr-axis">{d.length > 7 ? d.slice(5) : d}</text> : null}
              </g>
            );
          })}
          {lines.map((s, k) => (
            <polyline key={s.key} fill="none" stroke={color(bars.length + k)} strokeWidth={2}
              points={s.values.map((v, i) => (v === null ? null : `${pad.l + i * slot + slot / 2},${y(v)}`)).filter(Boolean).join(" ")} />
          ))}
        </svg>
      )}
      {c.series.length > 0 ? (
        <figcaption className="pr-legend">
          {c.series.map((s) => <span key={s.key}><i style={{ background: s.line ? color(bars.length + lines.indexOf(s)) : tone(s, bars.indexOf(s)) }} />{s.label}</span>)}
        </figcaption>
      ) : null}
    </figure>
  );
}

function Heatmap({ c }: { c: Extract<PeriodChart, { type: "heatmap" }> }) {
  const values = shiftHourGrid(c.values); // Hub-zone buckets re-expressed in the user's zone
  const max = Math.max(1, ...values.flat().map((v) => v ?? 0));
  const any = values.some((r) => r.some((v) => v !== null));
  return (
    <figure className="panel pr-chart" aria-label={c.title}>
      <div className="panel__head">{c.title}</div>
      {!any ? <p className="muted pr-chart__empty">No data in this period yet.</p> : (
        <table className="pr-heat">
          <thead><tr><th />{c.cols.map((h, j) => <th key={h} scope="col" title={`${h}:00 ${zoneLabel()}`}>{c.cols.length > 12 && j % 3 ? "" : h}</th>)}</tr></thead>
          <tbody>
            {c.rows.map((r, i) => (
              <tr key={r}><th scope="row">{r}</th>
                {values[i].map((v, j) => (
                  <td key={j} style={{ background: v === null ? "transparent" : `color-mix(in srgb, var(--series-1) ${Math.round(8 + 92 * (v / max))}%, transparent)` }} title={`${r} ${c.cols[j]}:00 ${zoneLabel()} · ${fmt(v)}`} />
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </figure>
  );
}

function HBars({ c }: { c: Extract<PeriodChart, { type: "hbars" }> }) {
  const lo = c.min ?? 0;
  const max = Math.max(lo + 1, 100, ...c.bars.map((b) => b.value));
  return (
    <figure className="panel pr-chart" aria-label={c.title}>
      <div className="panel__head">{c.title}</div>
      {!c.bars.length ? <p className="muted pr-chart__empty">No data in this period yet.</p> : (
        <ul className="pr-hbars">
          {c.bars.map((b) => (
            <li key={`${b.linkId}-${b.label}`}>
              <span className="pr-hbars__label">{b.linkKind && b.linkId ? <a className="rl-link" href={detailHref(b.linkKind as DetailKind, b.linkId)}>{b.label}</a> : b.label}</span>
              <span className="pr-hbars__track"><span className="pr-hbars__fill" style={{ width: `${Math.max(1, (100 * (Math.max(lo, b.value) - lo)) / (max - lo))}%` }} /></span>
              <span className="pr-hbars__v">{fmt(b.value, c.unit ?? "")}</span>
            </li>
          ))}
        </ul>
      )}
    </figure>
  );
}

/** Peak sessions / machines per pool, sorted desc, amber >= 80 %, red >= 95 %; pools without a machine count show '–'. */
function Util({ c }: { c: Extract<PeriodChart, { type: "util" }> }) {
  return (
    <figure className="panel pr-chart" aria-label={c.title}>
      <div className="panel__head">{c.title}</div>
      {!c.bars.length ? <p className="muted pr-chart__empty">No data</p> : (
        <ul className="pr-hbars pr-util">
          {c.bars.map((b) => (
            <li key={`${b.linkId}-${b.label}`}>
              <span className="pr-hbars__label" title={b.label}>{b.linkKind && b.linkId ? <a className="rl-link" href={detailHref(b.linkKind as DetailKind, b.linkId)}>{b.label}</a> : b.label}</span>
              <span className="pr-hbars__track">{b.pct === null ? null : <span className={`pr-hbars__fill pr-util--${b.level ?? "ok"}`} style={{ width: `${Math.min(100, Math.max(1, b.pct))}%` }} />}</span>
              <span className="pr-hbars__v">{b.pct === null || !b.seats ? "–" : `${b.peak.toLocaleString()} / ${b.seats.toLocaleString()} (${b.pct}%)`}</span>
            </li>
          ))}
        </ul>
      )}
    </figure>
  );
}

function Chart({ c }: { c: PeriodChart }) {
  return c.type === "bars" ? <DayBars c={c} /> : c.type === "heatmap" ? <Heatmap c={c} /> : c.type === "util" ? <Util c={c} /> : <HBars c={c} />;
}

const hm = (m: number) => `${Math.floor(m / 60)}:${String(m % 60).padStart(2, "0")}`;

/** Availability grouped by site then type; uptime colour, a status strip per day (or hour), outages; a row opens its outage list. */
function AvailabilityTable({ a }: { a: NonNullable<Report["availability"]> }) {
  const [open, setOpen] = useState<string | null>(null);
  const groups = useMemo(() => {
    const m = new Map<string, Map<string, AvailRow[]>>();
    for (const r of a.rows) {
      const s = m.get(r.site) ?? new Map<string, AvailRow[]>();
      s.set(r.type, [...(s.get(r.type) ?? []), r]);
      m.set(r.site, s);
    }
    for (const s of m.values()) for (const [k, v] of s) s.set(k, [...v].sort((x, y) => x.availability - y.availability || x.name.localeCompare(y.name)));
    return m;
  }, [a.rows]);
  if (!a.rows.length) return <section className="pr-table"><p className="rl-empty muted">No data</p></section>;
  return (
    <section className="pr-table">
      <table className="data av-table" aria-label="Availability">
        <thead><tr><th>Component</th><th className="num">Uptime</th><th>Status ({a.strip === "hour" ? "hourly" : "daily"})</th><th className="num">Outages</th>
          <th className="num">Downtime</th><th>Last outage</th><th className="num">Polls</th></tr></thead>
        <tbody>
          {[...groups].map(([site, types]) => (
            <Fragment key={site}>
              <tr className="av-site"><th colSpan={7}>{site}</th></tr>
              {[...types].map(([type, rows]) => (
                <Fragment key={type}>
                  <tr className="av-type"><th colSpan={7}>{type}</th></tr>
                  {rows.map((r) => {
                    const k = `${r.linkKind}:${r.linkId}`;
                    return (
                      <Fragment key={k}>
                        <tr className={`av-row${open === k ? " is-open" : ""}`} onClick={() => setOpen(open === k ? null : k)} tabIndex={0}
                          onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setOpen(open === k ? null : k))} aria-expanded={open === k}>
                          <td><a className="rl-link" href={detailHref(r.linkKind as DetailKind, r.linkId)} onClick={(e) => e.stopPropagation()}>{r.name}</a></td>
                          <td className={`num av-up av-up--${r.level}`}>{r.availability.toFixed(2)}%</td>
                          <td><span className="av-strip" aria-hidden="true">{(r.timeline ?? []).map((s, i) => <i key={i} className={`av-seg av-seg--${s}`} />)}</span></td>
                          <td className="num">{r.outages}</td>
                          <td className="num">{hm(r.downtimeMin)}</td>
                          <td>{r.lastOutageCt ?? "–"}</td>
                          <td className="num">{r.polls.toLocaleString()}</td>
                        </tr>
                        {open === k ? (
                          <tr className="av-outages"><td colSpan={7}>
                            {r.outageList.length ? (
                              <table className="data av-olist"><thead><tr><th>Start</th><th>End</th><th className="num">Downtime</th></tr></thead>
                                <tbody>{r.outageList.map((o, i) => <tr key={i}><td>{o.startCt}</td><td>{o.endCt}</td><td className="num">{hm(o.minutes)}</td></tr>)}</tbody></table>
                            ) : <span className="muted">No outages</span>}
                          </td></tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </Fragment>
              ))}
            </Fragment>
          ))}
        </tbody>
      </table>
    </section>
  );
}

const span = (a?: string | null, b?: string | null) => (a && a === b ? a : `${a ?? "–"} – ${b ?? "–"}`);
const range = (d: Report) => `${span(d.from, d.to)}${d.hasPrevious === false ? "" : ` · vs ${span(d.previousFrom, d.previousTo)}`}`;

export function PeriodReport({ kind }: { kind: PeriodKind }) {
  const scope = useScope();
  const { data: rd } = useReachData({ infra: true, uag: kind === "uag" });
  const e = useEntities(rd);
  const [preset, setPreset] = useState<PeriodPreset>(() => { const s = localStorage.getItem(LS); return s === "12m" ? "365d" : PRESETS.some((p) => p.id === s) ? (s as PeriodPreset) : "this-month"; });
  const today = new Date();
  const [start, setStart] = useState(iso(new Date(today.getFullYear(), today.getMonth(), 1)));
  const [end, setEnd] = useState(iso(today));
  const [data, setData] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const oneCfg = ONE[kind];
  const [target, setTarget] = useState(() => (oneCfg ? hashQuery().get("t") || localStorage.getItem(oneCfg.ls) || "" : ""));
  const pickTarget = (t: string) => {
    if (!oneCfg) return;
    setTarget(t);
    localStorage.setItem(oneCfg.ls, t);
    window.history.replaceState(null, "", hashWith({ page: "reports", tab: oneCfg.tab }, { t }));
  };
  const scoped = scope.env !== "all" || scope.pod !== "all";
  const pods = useMemo(() => (scoped ? e.pods.map((p) => p.id) : []), [scoped, e.pods]);
  const uags = useMemo(() => (scoped && kind === "uag" ? e.uags.map((u) => u.host ?? u.name).filter(Boolean) as string[] : []), [scoped, kind, e.uags]);
  const waitScope = scoped && !rd.infra;
  const noScope = scoped && !!rd.infra && !e.pods.length;
  const one = !!oneCfg;

  useEffect(() => {
    if (waitScope || noScope) return;
    let live = true;
    setError(null);
    fetchPeriodReport(kind, { preset, start, end, pods: one ? [] : pods, uags, target: one ? target : undefined })
      .then((d) => live && setData(d), (x) => live && setError(String(x?.message ?? x)));
    return () => { live = false; };
  }, [kind, preset, start, end, pods.join(","), uags.join(","), tick, waitScope, noScope, target]); // eslint-disable-line react-hooks/exhaustive-deps

  const pick = (p: PeriodPreset) => { setPreset(p); localStorage.setItem(LS, p); };
  const tables: PeriodTable[] = data ? [...(data.table ? [data.table] : []), ...(data.tables ?? [])] : [];
  const colsOf = (t: PeriodTable): Col<Record<string, any>>[] => t.columns.filter((c) => !(c.delta && data?.hasPrevious === false)).map((c) => ({
    key: c.key, label: c.label, num: c.num, width: c.width, hint: c.hint,
    value: (r) => r[c.key] ?? null,
    render: (r) => {
      const v = r[c.key];
      if (c.delta) return v === null || v === undefined ? <span className="muted">—</span> : <span className={v > 0 ? "pr-up" : v < 0 ? "pr-down" : ""}>{v > 0 ? "+" : ""}{v.toLocaleString()}</span>;
      const text = fmt(v, c.unit ?? "");
      const kindOf = c.link === "*" ? r.linkKind : c.link;
      return kindOf && r.linkId ? <a className="rl-link" href={detailHref(kindOf as DetailKind, r.linkId)}>{text}</a> : r.total ? <b>{text}</b> : text;
    }
  }));
  const title = PERIOD_TITLES[kind];
  return (
    <div className="rl pr">
      <ListHead title={title} onRefresh={() => setTick((n) => n + 1)} />
      <div className="pr-bar">
        {kind === "pool" ? <TargetPicker data={data} target={target} pods={pods} onPick={pickTarget} /> : null}
        {kind === "gapp" ? <AppPicker data={data} target={target} onPick={pickTarget} /> : null}
        <div className="pr-chips" role="group" aria-label="Period">
          {PRESETS.map((p) => (
            <button key={p.id} type="button" className={`pr-chip${p.id === preset ? " is-on" : ""}`} aria-pressed={p.id === preset} onClick={() => pick(p.id)}>{p.label}</button>
          ))}
        </div>
        {preset === "custom" ? (
          <span className="pr-custom">
            <label>From <input type="date" value={start} max={end} onChange={(ev) => ev.target.value && setStart(ev.target.value)} /></label>
            <label>To <input type="date" value={end} min={start} max={iso(today)} onChange={(ev) => ev.target.value && setEnd(ev.target.value)} /></label>
          </span>
        ) : null}
        {data && !one ? <span className="muted small pr-range">{range(data)}</span> : null}
      </div>
      {noScope ? <p className="rl-empty muted">{scope.pod !== "all" ? "This Pod" : scope.env !== "all" ? scope.env : "This environment"} not configured on this server</p> : null}
      {error ? <div className="banner banner--error" role="alert">{error}</div> : null}
      {!data && !error && !noScope ? <Skeleton rows={5} /> : null}
      {data && !noScope ? (
        <>
          {data.historyNote ? <p className="pr-note muted">{data.historyNote}</p> : null}
          {one && data.target ? (
            <h3 className="pr-target__name">
              <a className="rl-link" href={detailHref(data.target.kind as DetailKind, data.target.id)}>{data.target.name}</a>
              {data.target.sub ? <span className="muted"> · {data.target.sub}</span> : null}
              {data.target.localPools !== null ? <span className="muted"> · {data.target.localPools} {oneCfg!.pools}{data.target.localPools === 1 ? "" : "s"}</span> : null}
              <span className="muted small pr-range"> · {range(data)}</span>
            </h3>
          ) : null}
          {one && !data.target ? <p className="rl-empty muted">{oneCfg!.none}</p> : null}
          <Tiles tiles={kind === "license" ? data.tiles.filter((x) => x.value !== null || x.sub) : data.tiles} />
          {(kind === "license" || one) && data.note ? <p className="pr-note muted">{data.note}</p> : null}
          {data.charts.length ? <div className={`pr-charts${data.charts.length > 1 ? " pr-charts--2" : ""}`}>{data.charts.map((c) => <Chart key={c.title} c={c} />)}</div> : null}
          {data.availability ? <AvailabilityTable a={data.availability} /> : null}
          {tables.map((t, i) => (
            <section className="pr-table" key={t.title}>
              <h3 className="pr-table__title">{t.title}</h3>
              <ListTable id={`period.${kind}${i ? `.${i}` : ""}`} rows={t.rows} initialSort={t.sort} cols={dropEmptyCols(colsOf(t), t.rows)} rowKey={(r) => `${r.month ?? ""}|${r.linkId ?? ""}|${r.pod ?? ""}|${r.object ?? ""}|${r.name ?? ""}|${r.server ?? ""}`}
                csvName={`${kind}${i ? `-${i}` : ""}-${data.from}-to-${data.to}`} empty="No data in this period yet." />
            </section>
          ))}
        </>
      ) : null}
    </div>
  );
}
