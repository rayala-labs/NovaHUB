import { useWidth } from "../utils/useWidth";

/** Daily bars in plain SVG. */
export function DailyBars({ rows, series, label, unit = "Count" }: { rows: any[]; series: { key: string; color: string; label: string }[]; label: string; unit?: string }) {
  const [ref, W] = useWidth<HTMLElement>();
  const H = 150, pad = { l: 44, r: 8, t: 10, b: 22 };
  const max = Math.max(1, ...rows.map((r) => series.reduce((s, k) => s + (r[k.key] ?? 0), 0)));
  const bw = Math.min(56, (W - pad.l - pad.r) / Math.max(1, rows.length));
  const y = (v: number) => pad.t + (1 - v / max) * (H - pad.t - pad.b);
  const every = Math.ceil(rows.length / Math.max(2, Math.min(10, Math.floor(W / 70))));
  return (
    <figure className="hd-bars" aria-label={label} ref={ref}>
      <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} role="img" aria-label={label}>
        <line x1={pad.l} x2={W - pad.r} y1={y(0)} y2={y(0)} stroke="var(--border)" />
        <text x={pad.l - 6} y={y(max) + 4} textAnchor="end" className="hd-bars__axis">{max.toLocaleString()}</text>
        {max >= 2 ? <text x={pad.l - 6} y={y(Math.round(max / 2)) + 4} textAnchor="end" className="hd-bars__axis">{Math.round(max / 2).toLocaleString()}</text> : null}
        <text x={pad.l - 6} y={y(0) + 4} textAnchor="end" className="hd-bars__axis">0</text>
        {/* Every chart carries its unit on the y axis */}
        <text transform={`translate(10 ${(pad.t + H - pad.b) / 2}) rotate(-90)`} textAnchor="middle" className="hd-bars__axis">{unit}</text>
        {rows.map((r, i) => {
          let acc = 0;
          return (
            <g key={r.day}>
              {series.map((s) => {
                const v = r[s.key] ?? 0;
                const y0 = y(acc), y1 = y(acc + v);
                acc += v;
                return v > 0 ? (
                  <rect key={s.key} x={pad.l + i * bw + 2} width={Math.max(1, bw - 4)} y={y1} height={y0 - y1} fill={s.color}>
                    <title>{`${r.day} · ${s.label}: ${v.toLocaleString()}`}</title>
                  </rect>
                ) : null;
              })}
              {i % every === 0 ? <text x={pad.l + i * bw + bw / 2} y={H - 6} textAnchor="middle" className="hd-bars__axis">{r.day.slice(5)}</text> : null}
            </g>
          );
        })}
      </svg>
      {series.length > 0 ? (
        <figcaption className="hd-bars__legend">
          {series.map((s) => <span key={s.key}><i style={{ background: s.color }} />{s.label}</span>)}
        </figcaption>
      ) : null}
    </figure>
  );
}
