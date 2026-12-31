import { useMemo, useState, type KeyboardEvent } from "react";
import type { ReachClientMix, ReachCount, ReachLevel } from "../api/reachTypes";
import { detailHref, hashFor } from "../nav";
import { STATUS_COLOR, color } from "./palette";

/** Session flow (dashboard home). Clients -> session state ring -> pods. Hover highlights a flow; click opens the filtered list.
 * Reads only the clients mix the dashboard already loads (per-pod mix from the poller snapshot). */
export type FlowPod = { podId: string; name: string; level: ReachLevel | string; mix?: ReachClientMix | null };
export type FlowTimeTravel = {
  points: { ts: number }[];
  selectedTs: number | null;
  busy?: boolean;
  label: string;
  onSelect: (ts: number | null) => void;
};

const W = 1000, H = 300, CX = 500, CY = 150, R = 68, BAND = 64, MAX_L = 6, MAX_R = 7;
const STATE_COLOR: Record<string, string> = { CONNECTED: "#1f9d55", DISCONNECTED: "#d64545", IDLE: "#d4a106", PENDING: "#8a94a6" };
const OTHER = "__other";
type Hover = { side: "l" | "r" | "s"; key: string } | null;
type Node = { key: string; label: string; href: string };

const fmt = (n: number) => n.toLocaleString();
const lookup = (field: string, k: string) => hashFor({ page: "helpdesk", tab: "lookup", sub: `${field}:${k}` });

function arc(r: number, a0: number, a1: number) {
  const p = (a: number) => `${CX + r * Math.cos(a)} ${CY + r * Math.sin(a)}`;
  return `M ${p(a0)} A ${r} ${r} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${p(a1)}`;
}
function band(ax: number, ay: number, bx: number, by: number, th: number) {
  const m = (ax + bx) / 2, h = th / 2;
  return `M ${ax} ${ay - h} C ${m} ${ay - h} ${m} ${by - h} ${bx} ${by - h} L ${bx} ${by + h} C ${m} ${by + h} ${m} ${ay + h} ${ax} ${ay + h} Z`;
}
const mid = (ax: number, ay: number, bx: number, by: number) => `M ${ax} ${ay} C ${(ax + bx) / 2} ${ay} ${(ax + bx) / 2} ${by} ${bx} ${by}`;
const spread = (n: number) => Array.from({ length: n }, (_, i) => (n === 1 ? CY : 40 + (i * (H - 80)) / (n - 1)));
const cut = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

/** Top clients (rest folded into Other) x pods (rest folded into Other pods) session matrix. */
export function flowModel(total: ReachClientMix, pods: FlowPod[]) {
  const top = total.clientTypes.slice(0, total.clientTypes.length > MAX_L ? MAX_L - 1 : MAX_L);
  const left: Node[] = top.map((c) => ({ key: c.key, label: c.label || c.key, href: lookup("client", c.key) }));
  if (total.clientTypes.length > top.length) left.push({ key: OTHER, label: "Other clients", href: hashFor({ page: "helpdesk" }) });
  const live = pods.filter((p) => p.mix && p.mix.sessions > 0).sort((a, b) => b.mix!.sessions - a.mix!.sessions);
  const shown = live.length > MAX_R ? live.slice(0, MAX_R - 1) : live;
  const right = shown.map((p) => ({ key: p.podId, label: p.name, href: detailHref("pod", p.podId), level: String(p.level) }));
  const rest = live.slice(shown.length);
  if (rest.length) right.push({ key: OTHER, label: `Other pods (${rest.length})`, href: hashFor({ page: "environment", tab: "pods" }), level: "unknown" });
  const li = (k: string) => { const i = left.findIndex((n) => n.key === k); return i >= 0 ? i : left.length - 1; };
  const m = left.map(() => right.map(() => 0));
  live.forEach((p) => {
    const j = Math.min(shown.indexOf(p) >= 0 ? shown.indexOf(p) : right.length - 1, right.length - 1);
    p.mix!.clientTypes.forEach((c) => { m[li(c.key)][j] += c.count; });
  });
  return { left, right, m };
}

export function SessionFlow({ total, pods, timeTravel }: { total: ReachClientMix; pods: FlowPod[]; timeTravel?: FlowTimeTravel }) {
  const [hv, setHv] = useState<Hover>(null);
  const { left, right, m } = useMemo(() => flowModel(total, pods), [total, pods]);
  const states: ReachCount[] = total.states.filter((s) => s.count > 0);
  const rowSum = m.map((r) => r.reduce((a, b) => a + b, 0));
  const colSum = right.map((_, j) => m.reduce((a, r) => a + r[j], 0));
  const sum = rowSum.reduce((a, b) => a + b, 0);
  if (!sum || !left.length || !right.length) return null;
  const k = BAND / sum;
  const ly = spread(left.length), ry = spread(right.length);
  const lx = 230, rx = 760, inX = CX - R - 24, outX = CX + R + 24;
  const stack = (vals: number[]) => { let a = CY - BAND / 2; return vals.map((v) => { const y = a + (v * k) / 2; a += v * k; return y; }); };
  const inY = stack(rowSum), outY = stack(colSum);
  const li = hv?.side === "l" ? left.findIndex((n) => n.key === hv.key) : -1;
  const rj = hv?.side === "r" ? right.findIndex((n) => n.key === hv.key) : -1;
  const ss = hv?.side === "s" ? states.find((s) => s.key === hv.key) : undefined;
  const lv = (i: number) => (rj >= 0 ? m[i][rj] : rowSum[i]);
  const rv = (j: number) => (li >= 0 ? m[li][j] : colSum[j]);
  const lOn = (i: number) => !hv || ss !== undefined || li === i || (rj >= 0 && m[i][rj] > 0);
  const rOn = (j: number) => !hv || ss !== undefined || rj === j || (li >= 0 && m[li][j] > 0);
  const stTotal = states.reduce((a, s) => a + s.count, 0) || 1;
  const gap = states.length > 1 ? 0.06 : 0;
  let a = -Math.PI / 2;
  const segs = states.map((s, i) => { const sp = (s.count / stTotal) * Math.PI * 2; const o = { s, a0: a + gap / 2, a1: a + sp - gap / 2, c: STATE_COLOR[s.key.toUpperCase()] ?? color(i) }; a += sp; return o; });
  const big = ss ? ss.count : li >= 0 ? rowSum[li] : rj >= 0 ? colSum[rj] : total.sessions;
  const cap = ss ? (ss.label || ss.key) : li >= 0 ? left[li].label : rj >= 0 ? right[rj].label : "Sessions";
  const go = (href: string) => { window.location.hash = href; };
  const hover = (h: Hover) => ({ onMouseEnter: () => setHv(h), onMouseLeave: () => setHv(null), onFocus: () => setHv(h), onBlur: () => setHv(null) });
  const key = (href: string) => ({ tabIndex: 0, role: "link", onClick: () => go(href), onKeyDown: (e: KeyboardEvent) => { if (e.key === "Enter") go(href); } });
  const selectedIndex = timeTravel?.selectedTs == null ? (timeTravel?.points.length ?? 0)
    : Math.max(0, timeTravel.points.findIndex((p) => p.ts === timeTravel.selectedTs));

  return (
    <section className="ch-card sf" aria-label="Session flow">
      <div className="ch-card__head">
        <h3 className="ch-card__title">Session Flow</h3>
        {timeTravel ? <div className="sf-time__state"><span>{timeTravel.label}</span>
          <button type="button" className={timeTravel.selectedTs == null ? "is-live" : ""} disabled={timeTravel.selectedTs == null || timeTravel.busy}
            onClick={() => timeTravel.onSelect(null)}>Live</button></div> : null}
      </div>
      <svg className="sf-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Session flow: ${fmt(total.sessions)} sessions from ${left.length} client types to ${right.length} pods`}>
        <text x={lx - 12} y={16} textAnchor="end" className="sf-cap">Clients</text>
        <text x={rx + 16} y={16} className="sf-cap">Pods</text>
        {left.map((n, i) => {
          const th = Math.max(2, rowSum[i] * k), hl = li === i ? th : rj >= 0 ? m[i][rj] * k : 0;
          return (
            <g key={n.key} opacity={lOn(i) ? 1 : 0.2}>
              <path d={band(lx, ly[i], inX, inY[i], th)} className="sf-band" />
              {hl > 0 && <path d={band(lx, ly[i], inX, inY[i], Math.max(2, hl))} className="sf-band is-hl" />}
              <circle r={2.4} className="sf-dot"><animateMotion dur={`${3 + i * 0.4}s`} repeatCount="indefinite" path={mid(lx, ly[i], inX, inY[i])} /></circle>
            </g>
          );
        })}
        {right.map((n, j) => {
          const th = Math.max(2, colSum[j] * k), hl = rj === j ? th : li >= 0 ? m[li][j] * k : 0;
          return (
            <g key={n.key} opacity={rOn(j) ? 1 : 0.2}>
              <path d={band(outX, outY[j], rx, ry[j], th)} className="sf-band" />
              {hl > 0 && <path d={band(outX, outY[j], rx, ry[j], Math.max(2, hl))} className="sf-band is-hl" />}
              <circle r={2.4} className="sf-dot"><animateMotion dur={`${3.2 + j * 0.35}s`} repeatCount="indefinite" path={mid(outX, outY[j], rx, ry[j])} /></circle>
            </g>
          );
        })}
        {segs.map(({ s, a0, a1, c }) => (
          <path key={s.key} d={arc(R, a0, a1)} stroke={c} strokeWidth={ss?.key === s.key ? 17 : 12} fill="none" strokeLinecap={states.length > 1 ? "round" : "butt"}
            className="sf-hit" opacity={ss && ss.key !== s.key ? 0.35 : 1} aria-label={`${s.label || s.key}: ${fmt(s.count)} sessions`}
            {...hover({ side: "s", key: s.key })} {...key(lookup("state", s.key))}>
            <title>{`${s.label || s.key}: ${fmt(s.count)}`}</title>
          </path>
        ))}
        <circle cx={CX} cy={CY} r={R - 15} className="sf-core" />
        <text x={CX} y={CY + 3} textAnchor="middle" className="sf-big">{fmt(big)}</text>
        <text x={CX} y={CY + 21} textAnchor="middle" className="sf-cap">{cut(cap, 16)}</text>
        {left.map((n, i) => (
          <g key={n.key} className="sf-hit" opacity={lOn(i) ? 1 : 0.35} aria-label={`${n.label}: ${fmt(rowSum[i])} sessions`} {...hover({ side: "l", key: n.key })} {...key(n.href)}>
            <rect x={lx - 200} y={ly[i] - 18} width={204} height={36} rx={6} className={li === i ? "sf-row is-on" : "sf-row"} />
            <text x={lx - 12} y={ly[i] - 2} textAnchor="end" className="sf-name">{cut(n.label, 24)}</text>
            <text x={lx - 12} y={ly[i] + 13} textAnchor="end" className="sf-sub">{fmt(lv(i))} sessions</text>
          </g>
        ))}
        {right.map((n, j) => (
          <g key={n.key} className="sf-hit" opacity={rOn(j) ? 1 : 0.35} aria-label={`${n.label}: ${fmt(colSum[j])} sessions`} {...hover({ side: "r", key: n.key })} {...key(n.href)}>
            <rect x={rx - 4} y={ry[j] - 18} width={232} height={36} rx={6} className={rj === j ? "sf-row is-on" : "sf-row"} />
            <rect x={rx + 4} y={ry[j] - 10} width={4} height={20} rx={1} fill={STATUS_COLOR[n.level] ?? STATUS_COLOR.unknown} />
            <text x={rx + 16} y={ry[j] + 5} className="sf-num">{fmt(rv(j))}</text>
            <text x={rx + 70} y={ry[j] + 5} className="sf-name">{cut(n.label, 20)}</text>
          </g>
        ))}
      </svg>
      <div className="sf-legend">
        {segs.map(({ s, c }) => (
          <a key={s.key} href={lookup("state", s.key)} className="sf-chip"><i style={{ background: c }} />{s.label || s.key} <b>{fmt(s.count)}</b></a>
        ))}
      </div>
      {timeTravel ? <div className="sf-time">
        <span>{timeTravel.points.length ? "Earlier" : "No history"}</span>
        <input type="range" min={0} max={Math.max(0, timeTravel.points.length)} step={1} value={selectedIndex}
          disabled={!timeTravel.points.length || timeTravel.busy} aria-label="Session Flow time"
          onChange={(e) => {
            const i = Number(e.currentTarget.value);
            timeTravel.onSelect(i >= timeTravel.points.length ? null : timeTravel.points[i].ts);
          }} />
        <span>Live</span>
      </div> : null}
    </section>
  );
}
