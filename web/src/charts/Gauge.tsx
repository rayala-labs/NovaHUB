/** Half-ring gauge for a percentage. Colour follows warn/critical thresholds. */
export function Gauge({ label, value, warn = 75, crit = 90, href, sub }: { label: string; value: number | null | undefined; warn?: number; crit?: number; href?: string; sub?: string }) {
  const v = value ?? null;
  const pct = v === null ? 0 : Math.max(0, Math.min(100, v));
  const R = 46, C = Math.PI * R;
  const col = v === null ? "var(--ink-faint)" : pct >= crit ? "#d64545" : pct >= warn ? "#d4a106" : "#1f9d55";
  const body = (
    <>
      <svg viewBox="0 0 120 70" width="132" height="77" aria-hidden="true">
        <path d="M14 62a46 46 0 0 1 92 0" fill="none" stroke="var(--surface-sunk, #eceae6)" strokeWidth="10" strokeLinecap="round" />
        <path d="M14 62a46 46 0 0 1 92 0" fill="none" stroke={col} strokeWidth="10" strokeLinecap="round" strokeDasharray={`${(pct / 100) * C} ${C}`} />
        <text x="60" y="56" textAnchor="middle" className="ch-gauge__val">{v === null ? "–" : `${Math.round(pct)}%`}</text>
      </svg>
      <span className="ch-gauge__label">{label}</span>
      {sub ? <span className="ch-gauge__sub muted small">{sub}</span> : null}
    </>
  );
  return href ? <a className="ch-gauge" href={href} aria-label={`${label} ${v === null ? "not reported" : Math.round(pct) + "%"}`}>{body}</a> : <div className="ch-gauge">{body}</div>;
}

/** Thin used-capacity bar with the % beside it. */
export function CapBar({ pct, warn = 80, crit = 95 }: { pct: number | null | undefined; warn?: number; crit?: number }) {
  if (pct === null || pct === undefined || !Number.isFinite(pct)) return <span className="muted">–</span>;
  const p = Math.max(0, Math.min(100, pct));
  const cls = p >= crit ? "is-down" : p >= warn ? "is-warn" : "is-ok";
  return (
    <span className="ch-cap" title={`${Math.round(p)}% used`}>
      <span className="ch-cap__track"><span className={`ch-cap__fill ${cls}`} style={{ width: `${p}%` }} /></span>
      <span className="ch-cap__txt">{Math.round(p)}%</span>
    </span>
  );
}
