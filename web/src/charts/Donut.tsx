import { useState } from "react";
import { color, seriesColor } from "./palette";

export type Slice = { key: string; label: string; count: number; color?: string };

function arc(cx: number, cy: number, r0: number, r1: number, a0: number, a1: number) {
  const big = a1 - a0 > Math.PI ? 1 : 0;
  const p = (r: number, a: number) => `${(cx + r * Math.sin(a)).toFixed(2)},${(cy - r * Math.cos(a)).toFixed(2)}`;
  if (a1 - a0 >= Math.PI * 2 - 1e-6) {
    return `M${p(r1, 0)}A${r1},${r1} 0 1 1 ${p(r1, Math.PI)}A${r1},${r1} 0 1 1 ${p(r1, 0)}M${p(r0, 0)}A${r0},${r0} 0 1 0 ${p(r0, Math.PI)}A${r0},${r0} 0 1 0 ${p(r0, 0)}Z`;
  }
  return `M${p(r1, a0)}A${r1},${r1} 0 ${big} 1 ${p(r1, a1)}L${p(r0, a1)}A${r0},${r0} 0 ${big} 0 ${p(r0, a0)}Z`;
}

/** Donut (or pie when `pie`) with counts on the larger segments, a legend, and an expand button. Clicking a slice or legend row calls onSlice. */
export function Donut({ title, slices, onSlice, size = 176, pie = false, max = 6, empty = "No data" }: {
  title: string; slices: Slice[]; onSlice?: (key: string) => void; size?: number; pie?: boolean; max?: number; empty?: string;
}) {
  const [big, setBig] = useState(false);
  title = title.replace(/\s*:\s*$/, "");
  const sorted = [...slices].filter((s) => s.count > 0).sort((a, b) => b.count - a.count);
  const shown = sorted.length > max ? [...sorted.slice(0, max - 1), { key: "__other", label: "Other", count: sorted.slice(max - 1).reduce((n, s) => n + s.count, 0) }] : sorted;
  const body = (sz: number, all: Slice[]) => <DonutSvg slices={all} size={sz} pie={pie} title={title} onSlice={onSlice} />;
  return (
    <div className="ch-card ch-donut">
      <div className="ch-card__head">
        <h3 className="ch-card__title">{title}</h3>
        {sorted.length ? (
          <button type="button" className="ch-icon" aria-label={`Expand ${title}`} title="Expand" onClick={() => setBig(true)}>
            <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M2 6V2h4M10 2h4v4M14 10v4h-4M6 14H2v-4" fill="none" stroke="currentColor" strokeWidth="1.6" /></svg>
          </button>
        ) : null}
      </div>
      {shown.length === 0 ? <p className="muted small ch-empty">{empty}</p> : (
        <div className="ch-donut__body">
          {body(size, shown)}
          <Legend slices={shown} onSlice={onSlice} showPct />
        </div>
      )}
      {big ? (
        <div className="ch-modal" role="dialog" aria-modal="true" aria-label={title} onClick={() => setBig(false)} onKeyDown={(e) => e.key === "Escape" && setBig(false)}>
          <div className="ch-modal__box" onClick={(e) => e.stopPropagation()}>
            <div className="ch-card__head">
              <h3 className="ch-card__title">{title}</h3>
              <button type="button" className="btn btn--ghost btn--sm" autoFocus onClick={() => setBig(false)}>Close</button>
            </div>
            <div className="ch-donut__body ch-donut__body--big">
              {body(260, sorted.slice(0, 12))}
              <Legend slices={sorted} onSlice={onSlice} showPct />
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function DonutSvg({ slices, size, pie, title, onSlice }: { slices: Slice[]; size: number; pie: boolean; title: string; onSlice?: (k: string) => void }) {
  const total = slices.reduce((n, s) => n + s.count, 0) || 1;
  const c = size / 2, r1 = c - 2, r0 = pie ? 0 : r1 * 0.5;
  let a = 0;
  return (
    <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} role="img" aria-label={`${title}: ${slices.map((s) => `${s.label} ${s.count}`).join(", ")}`}>
      {slices.map((s, i) => {
        const a0 = a, a1 = a + (s.count / total) * Math.PI * 2;
        a = a1;
        const mid = (a0 + a1) / 2, rl = pie ? r1 * 0.62 : (r0 + r1) / 2;
        const clickable = onSlice && s.key !== "__other";
        return (
          <g key={s.key} className={clickable ? "ch-hit" : undefined} onClick={clickable ? () => onSlice!(s.key) : undefined}>
            <path d={arc(c, c, r0, r1, a0, a1)} fill={s.color ?? seriesColor(s.label) ?? color(i)} stroke="var(--surface, #fff)" strokeWidth="1.5">
              <title>{`${s.label}: ${s.count} (${Math.round((s.count / total) * 100)}%)`}</title>
            </path>
            {pie && a1 - a0 > 0.42 ? (
              <text x={c + rl * Math.sin(mid)} y={c - rl * Math.cos(mid)} textAnchor="middle" dominantBaseline="central" className="ch-seg-label">{s.count}</text>
            ) : null}
          </g>
        );
      })}
      {!pie ? (
        <g aria-hidden="true">
          <text x={c} y={c - 3} textAnchor="middle" dominantBaseline="central" className="ch-donut__total" style={{ fontSize: Math.max(13, size * 0.13) /* typography-allow: scales with the chart size */ }}>{total.toLocaleString()}</text>
          <text x={c} y={c + size * 0.1} textAnchor="middle" dominantBaseline="central" className="ch-donut__cap">total</text>
        </g>
      ) : null}
    </svg>
  );
}

function Legend({ slices, onSlice, showPct }: { slices: Slice[]; onSlice?: (k: string) => void; showPct?: boolean }) {
  const total = slices.reduce((n, s) => n + s.count, 0) || 1;
  return (
    <ul className="ch-legend">
      {slices.map((s, i) => (
        <li key={s.key}>
          {onSlice && s.key !== "__other" ? (
            <button type="button" className="ch-legend__btn" onClick={() => onSlice(s.key)}>
              <i style={{ background: s.color ?? seriesColor(s.label) ?? color(i) }} /><span className="ch-legend__label">{s.label}</span><b>{s.count}</b>{showPct ? <em>{Math.round((s.count / total) * 100)}%</em> : null}
            </button>
          ) : (
            <span className="ch-legend__btn"><i style={{ background: s.color ?? seriesColor(s.label) ?? color(i) }} /><span className="ch-legend__label">{s.label}</span><b>{s.count}</b>{showPct ? <em>{Math.round((s.count / total) * 100)}%</em> : null}</span>
          )}
        </li>
      ))}
    </ul>
  );
}
