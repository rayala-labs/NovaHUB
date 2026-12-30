import { color, niceMax } from "./palette";

export type Bar = { key: string; label: string; value: number; href?: string };
export type BarGroup = { key: string; label: string; href?: string; values: number[] };

const TICKS = [0, 0.2, 0.4, 0.6, 0.8, 1];

function Axis({ max, unit }: { max: number; unit: string }) {
  return (
    <div className="ch-bars__axis" aria-hidden="true">
      {[...TICKS].reverse().map((f) => <span key={f}>{Math.round(max * f * 10) / 10}{unit}</span>)}
    </div>
  );
}

/** Bar chart: y axis with gridlines, pastel bars (one per object, top N), the object names in a legend on the right. Each bar and
 * legend row links to the object. */
export function Bars({ title, bars, unit = "", top = 10, height = 190, empty = "No data", caption }: {
  title: string; bars: Bar[]; unit?: string; top?: number; height?: number; empty?: string; caption?: string;
}) {
  const list = [...bars].sort((a, b) => b.value - a.value).slice(0, top);
  const max = niceMax(Math.max(0, ...list.map((b) => b.value)));
  return (
    <div className="ch-card ch-bars">
      <div className="ch-card__head"><h3 className="ch-card__title">{title}</h3></div>
      {list.length === 0 ? <p className="muted small ch-empty">{empty}</p> : (
        <div className="ch-bars__body">
          <div className="ch-bars__chart">
            <div className="ch-bars__frame" style={{ height }}>
              <Axis max={max} unit={unit} />
              <div className="ch-bars__plot">
                {list.map((b, i) => {
                  const bar = <span className="ch-bars__bar" style={{ height: `${(b.value / max) * 100}%`, background: color(i) }} />;
                  const tip = `${b.label}: ${Math.round(b.value * 10) / 10}${unit}`;
                  return b.href ? <a key={b.key} className="ch-bars__col" href={b.href} title={tip} aria-label={tip}>{bar}</a>
                    : <div key={b.key} className="ch-bars__col" title={tip}>{bar}</div>;
                })}
              </div>
            </div>
            <div className="ch-bars__cap">{caption ?? title}</div>
          </div>
          <ul className="ch-legend ch-bars__legend">
            {list.map((b, i) => (
              <li key={b.key}>
                {b.href ? <a className="ch-legend__btn" href={b.href} title={`${b.label}: ${b.value}${unit}`}><i style={{ background: color(i) }} /><span className="ch-legend__label">{b.label}</span></a>
                  : <span className="ch-legend__btn" title={`${b.label}: ${b.value}${unit}`}><i style={{ background: color(i) }} /><span className="ch-legend__label">{b.label}</span></span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** Grouped bars: one group per measure on the x axis, one bar per object (legend on the right). */
export function GroupedBars({ title, measures, groups, height = 190 }: { title: string; measures: string[]; groups: BarGroup[]; height?: number }) {
  const max = niceMax(Math.max(0, ...groups.flatMap((g) => g.values)));
  return (
    <div className="ch-card ch-bars">
      <div className="ch-card__head"><h3 className="ch-card__title">{title}</h3></div>
      {groups.length === 0 ? <p className="muted small ch-empty">No data</p> : (
        <div className="ch-bars__body">
          <div className="ch-bars__chart">
            <div className="ch-bars__frame" style={{ height }}>
              <Axis max={max} unit="" />
              <div className="ch-bars__plot ch-bars__plot--grouped">
                {measures.map((m, mi) => (
                  <div key={m} className="ch-bars__col ch-bars__col--group" title={m}>
                    <span className="ch-gbars">
                      {groups.map((g, gi) => <span key={g.key} className="ch-bars__bar" title={`${g.label} · ${m}: ${g.values[mi] ?? 0}`} style={{ height: `${((g.values[mi] ?? 0) / max) * 100}%`, background: color(gi) }} />)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
            <div className="ch-bars__xlabels" aria-hidden="true">{measures.map((m) => <span key={m}>{m}</span>)}</div>
          </div>
          <ul className="ch-legend ch-bars__legend">
            {groups.map((g, i) => (
              <li key={g.key}>
                {g.href ? <a className="ch-legend__btn" href={g.href}><i style={{ background: color(i) }} /><span className="ch-legend__label">{g.label}</span></a>
                  : <span className="ch-legend__btn"><i style={{ background: color(i) }} /><span className="ch-legend__label">{g.label}</span></span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export type HSeg = { label: string; value: number; color?: string };
export type HBar = { key: string; label: string; href?: string; segs: HSeg[]; sort?: number; text?: string; tip?: string };

/**
 * Horizontal bars with the object's name on every bar (truncated, full name on hover), sorted largest first, the value
 * at the end of the bar and on hover. Two or more segments stack (e.g. Desktops in use + available) with a legend under the chart.
 */
export function HBars({ title, bars, top = 12, empty = "No data", segLegend }: { title: string; bars: HBar[]; top?: number; empty?: string; segLegend?: HSeg[] }) {
  const tot = (b: HBar) => b.segs.reduce((n, s) => n + (s.value || 0), 0);
  const list = [...bars].sort((a, b) => (b.sort ?? tot(b)) - (a.sort ?? tot(a)) || a.label.localeCompare(b.label)).slice(0, top);
  const max = Math.max(1, ...list.map(tot));
  return (
    <div className="ch-card ch-hbars">
      <div className="ch-card__head"><h3 className="ch-card__title">{title}</h3></div>
      {list.length === 0 ? <p className="muted small ch-empty">{empty}</p> : (
        <>
          <ul className="ch-hbars__list">
            {list.map((b, i) => {
              const tip = b.tip ?? `${b.label}: ${b.segs.map((s) => (b.segs.length > 1 ? `${s.label} ${s.value}` : `${s.value}`)).join(" · ")}`;
              const name = b.href ? <a className="ch-hbars__name rl-link" href={b.href} title={tip}>{b.label}</a> : <span className="ch-hbars__name" title={tip}>{b.label}</span>;
              return (
                <li key={b.key} className="ch-hbars__row" title={tip}>
                  {name}
                  <span className="ch-hbars__track" aria-label={tip}>
                    {b.segs.map((s, si) => <span key={s.label} className="ch-hbars__seg" title={`${b.label} · ${s.label}: ${s.value}`}
                      style={{ width: `${((s.value || 0) / max) * 100}%`, background: s.color ?? (b.segs.length > 1 ? color(si) : color(i)) }} />)}
                  </span>
                  <span className="ch-hbars__val">{b.text ?? tot(b).toLocaleString()}</span>
                </li>
              );
            })}
          </ul>
          {segLegend && segLegend.length > 1 ? (
            <ul className="ch-legend ch-legend--row">
              {segLegend.map((s, i) => <li key={s.label}><span className="ch-legend__btn"><i style={{ background: s.color ?? color(i) }} /><span className="ch-legend__label">{s.label}</span></span></li>)}
            </ul>
          ) : null}
        </>
      )}
    </div>
  );
}
