/* Critical Pools wall. One strip per group (usage % area coloured green / amber / red by the thresholds), every group on one
   screen without scrolling, shared time cursor. Full screen adds the overall sessions; a group at or above the flash % blinks red / blue. */
import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { detailHref } from "../nav";
import { tzFmt } from "../utils/tz";
import type { CriticalRow, CriticalView } from "./CriticalPoolsPage";

type Pt = { t: number; sessions: number; pct: number | null };
export type WallView = CriticalView;

const T = tzFmt({ hour: "numeric", minute: "2-digit" });
const TH = tzFmt({ hour: "numeric" });
const D = tzFmt({ month: "short", day: "numeric" });
const DT = tzFmt({ month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
const n0 = (v: number | null | undefined) => (v == null ? "–" : Math.round(v).toLocaleString());
const pc = (v: number | null | undefined) => (v == null ? "–" : `${v.toFixed(v >= 10 ? 0 : 1)}%`);
const NAME_W = 210;
const STAT_W = 330;
const AXIS_H = 18;
const FIT_PAD = 30;

export function wallRange(v: WallView, now: number): [number, number] {
  const t1 = v.to ?? now;
  return [v.from ?? t1 - v.hours * 3_600_000, t1];
}

export function tickFmt(span: number) {
  return span > 36 * 3_600_000 ? (t: number) => D.format(t) : span >= 6 * 3_600_000 ? (t: number) => TH.format(t) : (t: number) => T.format(t);
}

/** Nearest stored point to t, within 2.5 of the series' median step (min 10 min); null when the group has no point there. */
export function pointAt(series: Pt[], t: number): Pt | null {
  if (!series.length) return null;
  let lo = 0, hi = series.length - 1;
  while (hi - lo > 1) { const m = (lo + hi) >> 1; if (series[m].t <= t) lo = m; else hi = m; }
  const p = Math.abs(series[lo].t - t) <= Math.abs(series[hi].t - t) ? series[lo] : series[hi];
  const step = series.length > 1 ? (series[series.length - 1].t - series[0].t) / (series.length - 1) : 0;
  return Math.abs(p.t - t) <= Math.max(600_000, 2.5 * step) ? p : null;
}

export const levelOf = (u: number | null | undefined, v: WallView) => (u == null ? "unknown" : u >= v.crit ? "down" : u >= v.warn ? "warn" : "ok");
export const alarmOf = (u: number | null | undefined, v: WallView) => u != null && u >= (v.alarmPct ?? 95);

function useSize<T extends HTMLElement>(): [React.RefObject<T | null>, { w: number; h: number }] {
  const ref = useRef<T>(null);
  const [s, setS] = useState({ w: 600, h: 40 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const set = () => setS({ w: Math.max(80, Math.round(el.clientWidth)), h: Math.max(10, Math.round(el.clientHeight)) });
    set();
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, s];
}

type HoverProps = { t0: number; t1: number; hover: number | null; setHover: (t: number | null) => void };

/** Usage % area, clipped into the green / amber / red bands, with dashed amber and red lines. */
function Strip({ points, warn, crit, t0, t1, hover, setHover, ticks }: HoverProps & { points: Pt[]; warn: number; crit: number; ticks: number[] }) {
  const id = useId().replace(/:/g, "");
  const [ref, { w, h }] = useSize<HTMLDivElement>();
  const pts = points.filter((p) => p.pct != null);
  const x = (t: number) => ((t - t0) / (t1 - t0)) * w;
  const y = (v: number) => h - (Math.min(100, Math.max(0, v)) / 100) * (h - 1);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.pct as number).toFixed(1)}`).join("");
  const area = pts.length ? `${line}L${x(pts[pts.length - 1].t).toFixed(1)},${h}L${x(pts[0].t).toFixed(1)},${h}Z` : "";
  const bands: [string, number, number][] = [["ok", 0, warn], ["warn", warn, crit], ["down", crit, 100]];
  return (
    <div className="cpw-strip" ref={ref}>
      <svg width={w} height={h} role="img" aria-label="Usage % of max VMs"
        onMouseMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); setHover(t0 + ((e.clientX - r.left) / r.width) * (t1 - t0)); }}
        onMouseLeave={() => setHover(null)}>
        <defs>{bands.map(([k, a, b]) => <clipPath key={k} id={`${id}${k}`}><rect x={0} y={y(b)} width={w} height={Math.max(0, y(a) - y(b))} /></clipPath>)}</defs>
        {ticks.map((t) => <line key={t} x1={x(t)} x2={x(t)} y1={0} y2={h} className="cpw-grid" />)}
        {bands.map(([k]) => <path key={k} d={area} className={`cpw-fill cpw-fill--${k}`} clipPath={`url(#${id}${k})`} />)}
        {bands.map(([k]) => <path key={k + "l"} d={line} className={`cpw-line cpw-line--${k}`} clipPath={`url(#${id}${k})`} />)}
        <line x1={0} x2={w} y1={y(warn)} y2={y(warn)} className="cpw-th cpw-th--warn" />
        <line x1={0} x2={w} y1={y(crit)} y2={y(crit)} className="cpw-th cpw-th--down" />
        {hover != null ? <line x1={x(hover)} x2={x(hover)} y1={0} y2={h} className="cpw-cursor" /> : null}
      </svg>
      {!pts.length ? <span className="cpw-strip__none muted">No history</span> : null}
    </div>
  );
}

/** Overall sessions (all groups summed) for the full-screen header. */
function TotalStrip({ points, t0, t1, hover, setHover, ticks, fmt }: HoverProps & { points: Pt[]; ticks: number[]; fmt: (t: number) => string }) {
  const [ref, { w, h }] = useSize<HTMLDivElement>();
  const L = 52, B = 16, pw = Math.max(10, w - L), ph = Math.max(10, h - B);
  const top = Math.max(1, ...points.map((p) => p.sessions)) * 1.08;
  const x = (t: number) => L + ((t - t0) / (t1 - t0)) * pw;
  const y = (v: number) => ph - (v / top) * ph;
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.sessions).toFixed(1)}`).join("");
  const area = points.length ? `${line}L${x(points[points.length - 1].t).toFixed(1)},${ph}L${x(points[0].t).toFixed(1)},${ph}Z` : "";
  const yt = [0, top / 2, top / 1.08];
  return (
    <div className="cpw-total" ref={ref}>
      <svg width={w} height={h} role="img" aria-label="Overall sessions"
        onMouseMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); const px = e.clientX - r.left - L; if (px >= 0) setHover(t0 + (px / pw) * (t1 - t0)); }}
        onMouseLeave={() => setHover(null)}>
        {yt.map((v) => <g key={v}><line x1={L} x2={L + pw} y1={y(v)} y2={y(v)} className="cpw-grid" /><text x={L - 6} y={y(v) + 4} textAnchor="end" className="cpw-tick">{n0(v)}</text></g>)}
        <path d={area} className="cpw-total__fill" />
        <path d={line} className="cpw-total__line" />
        {ticks.map((t, i) => <text key={t} x={x(t)} y={h - 3} textAnchor={i === 0 ? "start" : i === ticks.length - 1 ? "end" : "middle"} className="cpw-tick">{fmt(t)}</text>)}
        {hover != null ? <line x1={x(hover)} x2={x(hover)} y1={0} y2={ph} className="cpw-cursor" /> : null}
      </svg>
    </div>
  );
}

function Stat({ label, value, cls = "" }: { label: string; value: ReactNode; cls?: string }) {
  return <div className={`cpw-stat ${cls}`}><span className="cpw-stat__v">{value}</span><span className="cpw-stat__l">{label}</span></div>;
}

function WallRow({ r, v, hover, small, ...hp }: HoverProps & { r: CriticalRow; v: WallView; small: boolean; ticks: number[] }) {
  const at = hover != null ? pointAt(r.series, hover) : null;
  const pct = hover != null ? at?.pct ?? null : r.usedPercent;
  const sess = hover != null ? at?.sessions ?? null : r.sessions;
  const lv = levelOf(pct, v);
  const alarm = hover == null && alarmOf(r.usedPercent, v);
  const href = detailHref(r.type === "pool" ? "pool" : "ge", r.id);
  return (
    <div className={`cpw-row${alarm ? " cpw-row--alarm" : ""}${small ? " cpw-row--sm" : ""}`}>
      <div className="cpw-name" style={{ width: NAME_W }}>
        <a className="cpw-name__t rl-link" href={href} title={r.name}>{r.name}</a>
        {small ? null : <span className="cpw-name__s">{[r.env, r.type === "pool" ? "Pool" : r.localPools ? `${r.localPools} pools` : null].filter(Boolean).join(" · ")}</span>}
      </div>
      {r.found ? <Strip points={r.series} warn={v.warn} crit={v.crit} hover={hover} {...hp} /> : <div className="cpw-strip cpw-strip--nf muted">Not found on the polled Pods</div>}
      <div className="cpw-stats" style={{ width: STAT_W }}>
        {small ? null : <Stat label="Min – Max" value={`${pc(r.min)} – ${pc(r.max)}`} cls="cpw-stat--range" />}
        <Stat label="Sessions" value={n0(sess)} />
        <Stat label="Max VMs" value={n0(r.maxVms)} />
        <Stat label="Usage" value={pc(pct)} cls={`cpw-stat--pct cp-l--${lv}`} />
      </div>
    </div>
  );
}

export function CriticalWall({ v, now, full, tools }: { v: WallView; now: number; full: boolean; tools?: ReactNode }) {
  const [hover, setHover] = useState<number | null>(null);
  const [t0, t1] = wallRange(v, now);
  const fmt = tickFmt(t1 - t0);
  const NT = 6;
  const edge = Array.from({ length: NT + 1 }, (_, i) => t0 + (i * (t1 - t0)) / NT);
  const ticks = edge.slice(1, -1);
  const hostRef = useRef<HTMLDivElement>(null);
  const [rowsH, setRowsH] = useState(480);
  useLayoutEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const set = () => setRowsH(el.clientHeight);
    set();
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const wallRef = useRef<HTMLDivElement>(null);
  const [fitH, setFitH] = useState<number | null>(null);
  const fit = () => {
    const el = wallRef.current;
    if (!el || full) { setFitH(null); return; }
    const h = Math.max(360, Math.floor(window.innerHeight - el.getBoundingClientRect().top - FIT_PAD));
    setFitH((o) => (o === h ? o : h));
  };
  useLayoutEffect(fit);
  useLayoutEffect(() => {
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  });
  const rows = v.rows;
  const small = rowsH / Math.max(1, rows.length) < 40;
  const alarms = rows.filter((r) => alarmOf(r.usedPercent, v));
  const above = rows.filter((r) => levelOf(r.usedPercent, v) !== "ok" && levelOf(r.usedPercent, v) !== "unknown").length;
  const tot = v.totals;
  const totAt = hover != null ? pointAt(v.totalSeries ?? [], hover) : null;
  const hp = { t0, t1, hover, setHover, ticks };
  return (
    <div className={`cpw${full ? " cpw--full" : ""}`} ref={wallRef} style={fitH ? { height: fitH } : undefined}>
      {full ? (
        <div className="cpw-top">
          <div className="cpw-top__id">
            <span className="cpw-top__title">Critical Pools</span>
            <span className="cpw-top__at">{hover != null ? DT.format(hover) : `${DT.format(t0)} – ${DT.format(t1)}`}</span>
            {v.generatedAtCt ? <span className="cpw-top__at">Updated {v.generatedAtCt}</span> : null}
          </div>
          <div className="cpw-top__nums">
            <Stat label="Overall sessions" value={n0(hover != null ? totAt?.sessions : tot.sessions)} cls="cpw-stat--hero" />
            <Stat label="Max VMs" value={n0(tot.maxVms)} />
            <Stat label="Available VMs" value={n0(tot.available)} />
            <Stat label="Usage" value={pc(hover != null ? totAt?.pct : tot.usedPercent)} cls={`cp-l--${levelOf(hover != null ? totAt?.pct : tot.usedPercent, v)}`} />
            <Stat label="Above amber" value={above} cls={above ? "cp-l--warn" : ""} />
          </div>
          <div className="cpw-top__tools">{tools}</div>
        </div>
      ) : null}
      {full ? <div className="cpw-total__lbl">Overall sessions · all groups</div> : null}
      {full ? <TotalStrip points={v.totalSeries ?? []} fmt={fmt} {...hp} ticks={edge} /> : null}
      <div className="cpw-legend">
        <span><i className="cpw-key cpw-key--ok" />Below {v.warn}%</span>
        <span><i className="cpw-key cpw-key--warn" />Amber {v.warn}%</span>
        <span><i className="cpw-key cpw-key--down" />Red {v.crit}%</span>
        <span><i className="cpw-key cpw-key--alarm" />Flash {v.alarmPct ?? 95}%</span>
        {!full ? <span className="cpw-legend__at">{hover != null ? DT.format(hover) : `${DT.format(t0)} – ${DT.format(t1)}`}</span> : null}
        {alarms.length ? <span className="cpw-alarm" role="alert">{alarms.length} at {v.alarmPct ?? 95}%+ · {alarms.map((r) => r.name).join(", ")}</span> : null}
      </div>
      <div className="cpw-rows" ref={hostRef}>
        {rows.map((r) => <WallRow key={(r.env ?? "") + r.id} r={r} v={v} small={small} {...hp} />)}
      </div>
      <div className="cpw-axis" style={{ paddingLeft: NAME_W, paddingRight: STAT_W, height: AXIS_H }}>
        <div className="cpw-axis__in">
          {edge.map((t, i) => <span key={t} style={{ left: `${((t - t0) / (t1 - t0)) * 100}%` }} className={i === 0 ? "is-first" : i === edge.length - 1 ? "is-last" : ""}>{fmt(t)}</span>)}
        </div>
      </div>
    </div>
  );
}
