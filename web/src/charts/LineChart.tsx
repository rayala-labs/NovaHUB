import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { HistoryPoint } from "../api/reachTypes";
import { color, downloadText, niceTicks, seriesColor, toCsv } from "./palette";
import { tzFmt, zoneLabel, zoned } from "../utils/tz";

export type Series = { key: string; label: string; color?: string; points: HistoryPoint[]; dash?: boolean; line?: boolean; step?: boolean };
/** Vertical markers (changes, alarms) drawn over the lines; each links to where it came from. */
export type Marker = { t: number; label: string; color: string; href?: string };
export type Band = { from: number; to: number; label: string; color: string };
export const RANGES = [{ h: 1, label: "1 Hour" }, { h: 4, label: "4 Hours" }, { h: 24, label: "24 Hours" }, { h: 168, label: "7 Days" }, { h: 720, label: "30 Days" }];
/** A 0/1 or mostly-zero series is a set of events: drawn as bars, not a thin spiky line. */
export const isSpiky = (p: HistoryPoint[]) => p.length > 2 && (p.every((q) => q.v === 0 || q.v === 1) || p.filter((q) => q.v === 0).length >= p.length * 0.8);
/** CT calendar day of a timestamp (for date labels where the range crosses midnight). */
const ctDay = (t: number) => CT_D.format(t);

/** Whole-number counts (problem machines, alarms) as a step line: no curve between polls, never below 0. */
export function stepPath(p: [number, number][]): string {
  let d = "";
  p.forEach((q, i) => { d += i ? `H${q[0].toFixed(1)}V${q[1].toFixed(1)}` : `M${q[0].toFixed(1)},${q[1].toFixed(1)}`; });
  return d;
}

/** Smooth path through the points (Catmull-Rom as cubic Beziers). */
function smooth(p: [number, number][]): string {
  if (p.length < 3) return p.map((q, i) => `${i ? "L" : "M"}${q[0].toFixed(1)},${q[1].toFixed(1)}`).join("");
  let d = `M${p[0][0].toFixed(1)},${p[0][1].toFixed(1)}`;
  for (let i = 0; i < p.length - 1; i++) {
    const p0 = p[i - 1] ?? p[i], p1 = p[i], p2 = p[i + 1], p3 = p[i + 2] ?? p2;
    const c1x = p1[0] + (p2[0] - p0[0]) / 6, c1y = p1[1] + (p2[1] - p0[1]) / 6;
    const c2x = p2[0] - (p3[0] - p1[0]) / 6, c2y = p2[1] - (p3[1] - p1[1]) / 6;
    d += `C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
  }
  return d;
}

const CT_T = tzFmt({ hour: "numeric", minute: "2-digit" });
const CT_D = tzFmt({ month: "short", day: "numeric" });
const CT_FULL = tzFmt({ month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

/**
 * Activity chart: several series over a time window (CT). Legend toggles a series, hover shows values,
 * top-right has the range picker and CSV / PNG download. Inline SVG, no chart library.
 */
export function LineChart({ title, series, hours, onHours, height = 220, now = Date.now(), unit = "", empty = "No data yet", markers, bands, tools, yMax, sub, yLabel, bars, stacked, xLabel }: {
  title: string; series: Series[]; hours: number; onHours?: (h: number) => void; height?: number; now?: number; unit?: string; empty?: string;
  markers?: Marker[]; bands?: Band[]; tools?: ReactNode; yMax?: number; sub?: string;
  /** Y-axis label (default from the unit: %, seconds, else count). */
  yLabel?: string;
  /** Draw every series as bars (events); otherwise spike-only series are drawn as bars automatically. */
  bars?: boolean;
  /** One bar per poll with the visible series stacked (counts by type). */
  stacked?: boolean;
  /** X-axis title under the time ticks. */
  xLabel?: string;
}) {
  const yl = yLabel ?? (unit.trim() === "%" ? "Percent" : unit.trim() === "s" ? "Seconds" : "Count");
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [hover, setHover] = useState<number | null>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [menu, setMenu] = useState(false);
  const plotRef = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(760);
  const [PH, setPH] = useState(0);
  useLayoutEffect(() => {
    const el = plotRef.current;
    if (!el) return;
    const set = () => { const w = Math.round(el.clientWidth); if (w > 0) setW(w); setPH(Math.round(el.clientHeight)); };
    set();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const H = Math.max(height, PH), pad = { l: 56, r: 14, t: 10, b: xLabel ? 38 : 22 };
  const from = now - hours * 3_600_000;
  // The x-axis ends at the newest point (no dead space after the last poll), never shorter than a quarter of the range.
  const lastT = Math.max(0, ...series.flatMap((s) => s.points.filter((p) => p.t >= from && p.t <= now).map((p) => p.t)));
  const end = lastT > from ? Math.max(lastT, from + hours * 900_000) : now;
  const vis = series.filter((s) => !hidden.has(s.key));
  const pts = (s: Series) => s.points.filter((p) => p.t >= from && p.t <= end);
  const stackTot = new Map<number, number>();
  if (stacked) for (const s of vis) for (const p of pts(s)) stackTot.set(p.t, (stackTot.get(p.t) ?? 0) + p.v);
  const vmax = stacked ? Math.max(0, ...stackTot.values()) : Math.max(0, ...vis.flatMap((s) => pts(s).map((p) => p.v)));
  const [max, yTicks] = niceTicks(yMax ?? vmax, 4, !(vmax > 0 && vmax < 4 && unit === "%"));
  const sc = (s: Series, i: number) => s.color ?? seriesColor(s.key) ?? seriesColor(s.label) ?? color(i);
  const xa = (px: number) => (px - pad.l < 28 ? "start" : W - pad.r - px < 28 ? "end" : "middle");
  const marks = (markers ?? []).filter((m) => m.t >= from && m.t <= end);
  const spansInRange = (bands ?? []).filter((b) => b.to >= from && b.from <= end);
  const x = (t: number) => pad.l + ((t - from) / (end - from)) * (W - pad.l - pad.r);
  const y = (v: number) => pad.t + (1 - v / max) * (H - pad.t - pad.b);
  const ticks = useMemo(() => {
    const step = hours <= 1 ? 15 * 60_000 : hours <= 4 ? 60 * 60_000 : hours <= 12 ? 2 * 3_600_000 : hours <= 24 ? 4 * 3_600_000 : hours <= 168 ? 24 * 3_600_000 : 5 * 24 * 3_600_000;
    const out: number[] = [];
    for (let t = Math.ceil(from / step) * step; t <= end; t += step) out.push(t);
    return out;
  }, [from, end, hours]);
  const times = useMemo(() => [...new Set(vis.flatMap((s) => pts(s).map((p) => p.t)))].sort((a, b) => a - b), [vis, from, end]); // eslint-disable-line react-hooks/exhaustive-deps
  const hasData = series.some((s) => pts(s).length > 0);
  // The date is shown on the first tick and on the first tick of each new CT day when the range spans midnight.
  const spans = ctDay(from) !== ctDay(end);
  const fmt = (t: number, i: number) => (hours > 24 ? CT_D.format(t)
    : spans && (i === 0 || ctDay(ticks[i - 1]) !== ctDay(t)) ? `${CT_D.format(t)}, ${CT_T.format(t)}` : CT_T.format(t));

  function onMove(e: React.MouseEvent<SVGSVGElement>) {
    if (!times.length) return;
    const r = e.currentTarget.getBoundingClientRect();
    const t = from + ((((e.clientX - r.left) / r.width) * W - pad.l) / (W - pad.l - pad.r)) * (end - from);
    let best = times[0];
    for (const tt of times) if (Math.abs(tt - t) < Math.abs(best - t)) best = tt;
    setHover(best);
  }
  function csv() {
    const all = [...new Set(series.flatMap((s) => pts(s).map((p) => p.t)))].sort((a, b) => a - b);
    const rows = all.map((t) => [CT_FULL.format(t) + " " + zoneLabel(), ...series.map((s) => s.points.find((p) => p.t === t)?.v ?? "")]);
    downloadText(`${title.replace(/\W+/g, "-").toLowerCase()}.csv`, toCsv([zoned("Time"), ...series.map((s) => s.label)], rows));
  }

  return (
    <div className="ch-card ch-line">
      <div className="ch-card__head">
        <h3 className="ch-card__title">{title}{yl && !title.toLowerCase().includes(yl.toLowerCase()) ? <span className="ch-card__unit"> ({yl.toLowerCase()})</span> : null}{sub ? <span className="ch-card__sub">{sub}</span> : onHours ? <span className="ch-card__sub">({RANGES.find((r) => r.h === hours)?.label ?? `${hours} Hours`})</span> : null}</h3>
        <div className="ch-tools">
          {tools}
          <button type="button" className="ch-icon" title="Download CSV" aria-label="Download CSV" onClick={csv} disabled={!hasData}>
            <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M8 2v8M4.5 6.5 8 10l3.5-3.5M3 13h10" fill="none" stroke="currentColor" strokeWidth="1.6" /></svg>
          </button>
          {onHours ? (
            <span className="ch-range">
              <button type="button" className="ch-icon ch-icon--wide" aria-haspopup="menu" aria-expanded={menu} aria-label="Time range" title="Time range" onClick={() => setMenu(!menu)}>
                <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" strokeWidth="1.4" /><path d="M8 4.6V8l2.4 1.6" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg>
                <span aria-hidden="true" className="ch-caret">▾</span>
              </button>
              {menu ? (
                <span className="ch-range__menu" role="menu" onMouseLeave={() => setMenu(false)}>
                  {RANGES.map((r) => (
                    <button key={r.h} type="button" role="menuitemradio" aria-checked={hours === r.h} className={hours === r.h ? "is-on" : undefined} onClick={() => { onHours(r.h); setMenu(false); }}>{r.label}</button>
                  ))}
                </span>
              ) : null}
            </span>
          ) : null}
        </div>
      </div>
      <div className="ch-line__plot" ref={plotRef}>
        <svg ref={svgRef} viewBox={`0 0 ${W} ${H}`} className="ch-line__svg" style={{ height: H }} role="img"
          aria-label={`${title}, last ${hours} hours (${zoneLabel()})`} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
          {spansInRange.map((b, i) => <rect key={`b${i}`} x={x(Math.max(from, b.from))} y={pad.t}
            width={Math.max(1, x(Math.min(end, b.to)) - x(Math.max(from, b.from)))} height={H - pad.t - pad.b}
            fill={b.color} fillOpacity=".12"><title>{b.label}</title></rect>)}
          {yTicks.map((v) => (
            <g key={v}>
              <line x1={pad.l} x2={W - pad.r} y1={y(v)} y2={y(v)} className="ch-grid" />
              <text x={pad.l - 6} y={y(v)} textAnchor="end" dominantBaseline="central" className="ch-axis">{v}{unit}</text>
            </g>
          ))}
          <text transform={`translate(12 ${pad.t + (H - pad.t - pad.b) / 2}) rotate(-90)`} textAnchor="middle" className="ch-axis ch-axis--label">{yl}</text>
          {axisLabels(ticks.map((t, i) => ({ t, px: x(t), label: fmt(t, i), anchor: xa(x(t)) }))).map((l) => <text key={l.t} x={l.px} y={xLabel ? H - pad.b + 14 : H - 6} textAnchor={l.anchor} className="ch-axis">{l.label}</text>)}
          {xLabel ? <text x={pad.l + (W - pad.l - pad.r) / 2} y={H - 2} textAnchor="middle" className="ch-axis ch-axis--label">{xLabel}</text> : null}
          {stacked ? (() => {
            const bw = Math.max(2, Math.min(10, ((W - pad.l - pad.r) / Math.max(1, hours * 12)) * 0.8));
            const base = new Map<number, number>();
            return <g className="ch-events ch-stack">
              {series.map((s, i) => hidden.has(s.key) ? null : pts(s).filter((q) => q.v > 0).map((q) => {
                const b0 = base.get(q.t) ?? 0; base.set(q.t, b0 + q.v);
                return <rect key={`${s.key}${q.t}`} x={x(q.t) - bw / 2} y={y(b0 + q.v)} width={bw} height={Math.max(1, y(b0) - y(b0 + q.v))} fill={sc(s, i)} />;
              }))}
              <line x1={pad.l} x2={W - pad.r} y1={y(0)} y2={y(0)} className="ch-grid" />
            </g>;
          })() : null}
          {stacked ? null : series.map((s, i) => {
            if (hidden.has(s.key)) return null;
            const p = pts(s);
            if (p.length === 0) return null;
            const xy = p.map((q) => [x(q.t), y(q.v)] as [number, number]);
            const c = sc(s, i);
            if (bars || (!s.line && isSpiky(p))) {
              const bw = Math.max(2, Math.min(10, ((W - pad.l - pad.r) / Math.max(1, hours * 12)) * 0.8));
              return (
                <g key={s.key} className="ch-events">
                  {p.filter((q) => q.v > 0).map((q) => <rect key={q.t} x={x(q.t) - bw / 2} y={y(q.v)} width={bw} height={Math.max(1, y(0) - y(q.v))} fill={c} rx="1" />)}
                  <line x1={pad.l} x2={W - pad.r} y1={y(0)} y2={y(0)} stroke={c} strokeOpacity=".35" />
                </g>
              );
            }
            return (
              <g key={s.key}>
                <path d={s.step ? stepPath(xy) : smooth(xy)} fill="none" stroke={c} strokeWidth="1.8" vectorEffect="non-scaling-stroke" strokeLinejoin="round" strokeDasharray={s.dash ? "5 4" : undefined} />
                {xy.length <= 60 ? xy.map(([px, py], j) => <circle key={j} cx={px} cy={py} r="2.4" className="ch-pt" />) : null}
              </g>
            );
          })}
          {marks.map((m, i) => {
            const mk = <g key={`m${i}`} className="ch-mark"><line x1={x(m.t)} x2={x(m.t)} y1={pad.t} y2={H - pad.b} stroke={m.color} strokeWidth="1" strokeDasharray="2 3" />
              <path d={`M${x(m.t) - 4},${pad.t} h8 l-4,6z`} fill={m.color} /><title>{`${CT_FULL.format(m.t)} ${zoneLabel()} · ${m.label}`}</title></g>;
            return m.href ? <a key={`m${i}`} href={m.href} aria-label={m.label}>{mk}</a> : mk;
          })}
          {hover !== null ? <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={H - pad.b} className="ch-cursor" /> : null}
        </svg>
        {!hasData ? <p className="ch-empty ch-empty--over muted small">{empty}</p> : null}
        {hover !== null ? (
          <div className="ch-tip" style={{ left: `${Math.min(80, Math.max(2, ((x(hover) / W) * 100)))}%` }} role="status">
            <b>{CT_FULL.format(hover)} {zoneLabel()}</b>
            {vis.map((s) => {
              const v = s.points.find((p) => p.t === hover)?.v;
              return v === undefined ? null : <span key={s.key}><i style={{ background: sc(s, series.indexOf(s)) }} />{s.label}: {Math.round(v * 10) / 10}{unit}</span>;
            })}
          </div>
        ) : null}
      </div>
      {series.length > 1 ? <ul className="ch-legend ch-legend--row">
        {series.map((s, i) => (
          <li key={s.key}>
            <button type="button" className={`ch-legend__btn${hidden.has(s.key) ? " is-off" : ""}`} aria-pressed={!hidden.has(s.key)}
              onClick={() => setHidden((h) => { const n = new Set(h); if (n.has(s.key)) n.delete(s.key); else n.add(s.key); return n; })}>
              <i className={`ch-sw${s.dash ? " ch-sw--dash" : ""}`} style={{ borderColor: sc(s, i) }} /><span className="ch-legend__label">{s.label}</span>
            </button>
          </li>
        ))}
      </ul> : null}
    </div>
  );
}

/** Sums several stored series point-by-point (same poll timestamps across pods are bucketed to the minute). */
export function sumSeries(lists: HistoryPoint[][]): HistoryPoint[] {
  const m = new Map<number, number>();
  for (const l of lists) for (const p of l) { const k = Math.round(p.t / 60_000) * 60_000; m.set(k, (m.get(k) ?? 0) + p.v); }
  return [...m.entries()].sort((a, b) => a[0] - b[0]).map(([t, v]) => ({ t, v }));
}

/** Drop x-axis labels that would overlap the previous one (long first "date, time" label, end-anchored last label). */
type AxisLabel = { t: number; px: number; label: string; anchor: "start" | "middle" | "end" };
export function axisLabels(ls: AxisLabel[], charPx = 6.2, gap = 10): AxisLabel[] {
  const out: AxisLabel[] = []; let right = -Infinity;
  for (const l of ls) {
    const w = l.label.length * charPx;
    const left = l.anchor === "start" ? l.px : l.anchor === "end" ? l.px - w : l.px - w / 2;
    if (left < right + gap) continue;
    out.push(l); right = left + w;
  }
  return out;
}
