import type { HistoryPoint } from "../api/reachTypes";

export type Stat = { label: string; value: string | number; level?: "ok" | "warn" | "down" | "unknown"; sub?: string; spark?: HistoryPoint[]; title?: string };

/** Tiny SVG sparkline (no chart library). */
export function Sparkline({ points, width = 96, height = 22 }: { points: HistoryPoint[]; width?: number; height?: number }) {
  if (points.length < 2) return null;
  const t0 = points[0].t;
  const t1 = points[points.length - 1].t || t0 + 1;
  const max = Math.max(1, ...points.map((p) => p.v));
  const d = points
    .map((p, i) => `${i ? "L" : "M"}${(((p.t - t0) / (t1 - t0 || 1)) * width).toFixed(1)},${(height - 1 - (p.v / max) * (height - 2)).toFixed(1)}`)
    .join("");
  return (
    <svg viewBox={`0 0 ${width} ${height}`} width={width} height={height} aria-hidden="true">
      <path d={d} fill="none" stroke="var(--accent)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

/** One row of compact tiles at the top of a page: health, counts, key metric vs threshold. */
export function StatStrip({ stats }: { stats: Stat[] }) {
  return (
    <div className="hd-stats">
      {stats.map((s) => (
        <div key={s.label} className={`hd-stat${s.level ? ` hd-stat--${s.level}` : ""}`} title={s.title}>
          <span className="hd-stat__label">{s.label}</span>
          <span className="hd-stat__value">{s.value}</span>
          {s.sub ? <span className="hd-stat__sub">{s.sub}</span> : null}
          {s.spark ? <Sparkline points={s.spark} /> : null}
        </div>
      ))}
    </div>
  );
}
