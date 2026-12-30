/* Critical Pools (Overview). One row per critical Global Entitlement: usage of its max VMs now, today's peak, a usage chart with
   amber / red bands, the split by Pod and a time-to-full forecast. From the last poll and stored session history only. */
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import { detailHref } from "../nav";
import { ListHead } from "../components/ListTable";
import { StatStrip } from "../components/StatStrip";
import { Skeleton } from "../components/Skeleton";
import { useEntities, useReachData, type GeEntity } from "../utils/reachData";
import { tzFmt } from "../utils/tz";
import { useCan } from "../appAuthContext";

type Pt = { t: number; sessions: number; pct: number | null };
type PodSplit = { pod: string; pool?: string; poolId?: string; label?: string; env?: string | null; sessions: number; maxVms: number; usedPercent: number | null; sharePercent?: number | null };
export type CriticalRow = {
  id: string; type?: "ge" | "pool"; localPools?: number; name: string; env?: string | null; found: boolean; sessions: number | null; maxVms: number | null; available: number | null;
  usedPercent: number | null; level: string; peak: { pct: number | null; sessions: number; at: number; atCt: string | null } | null;
  min: number | null; max: number | null; series: Pt[]; pods: PodSplit[]; hoursToFull: number | null;
};
export type CriticalView = { warn: number; crit: number; hours: number; from?: number; to?: number; totalSeries?: Pt[]; alarmPct?: number; rows: CriticalRow[]; totals: { sessions: number | null; maxVms: number | null; usedPercent: number | null; available: number | null; critical: number; warning: number }; generatedAtCt?: string; historyEnabled?: boolean };
export type Config = { names: string[]; ids: string[]; warn: number; crit: number; alertPct?: number; alarmPct?: number; canEdit?: boolean };

const RANGES = [{ h: 1, l: "1H" }, { h: 6, l: "6H" }, { h: 24, l: "24H" }, { h: 168, l: "7D" }, { h: 720, l: "30D" }];
const key = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
const n0 = (v: number | null | undefined) => (v == null ? "–" : v.toLocaleString());
const pc = (v: number | null | undefined) => (v == null ? "–" : `${v.toFixed(v >= 10 ? 0 : 1)}%`);
const T = tzFmt({ hour: "numeric", minute: "2-digit" });
const TH = tzFmt({ hour: "numeric" });
const D = tzFmt({ month: "short", day: "numeric" });

/** A row is a Global Desktop Entitlement (default) or a plain desktop pool, saved as "pool:<id>". */
export type Pick = { id: string; name: string; env: string; type: "ge" | "pool" };
export function pickRows(ge: GeEntity[], pools: { id: string; name?: string | null; displayName?: string | null; podName: string; env: string }[], cfg: Config): Pick[] {
  const out: Pick[] = pickCritical(ge, cfg).map((g) => ({ id: g.id, name: g.name, env: g.env, type: "ge" as const }));
  for (const raw of cfg.ids ?? []) {
    if (!raw.toLowerCase().startsWith("pool:")) continue;
    const pid = raw.slice(5).toLowerCase();
    const p = pools.find((x) => String(x.id).toLowerCase() === pid);
    out.push({ id: "pool:" + (p?.id ?? raw.slice(5)), name: p ? `${p.displayName || p.name || p.id} · ${p.podName}` : raw.slice(5), env: p?.env ?? "", type: "pool" });
  }
  return out;
}

/** The critical GEs: saved ids, else the configured names matched to the polled GEs (one row per GE and federation). */
export function pickCritical(ge: GeEntity[], cfg: Config): GeEntity[] {
  const desk = ge.filter((g) => !/app/i.test(g.kind));
  if (cfg.ids?.length) {
    const want = new Set(cfg.ids.map((x) => x.toLowerCase()));
    return desk.filter((g) => want.has(g.id.toLowerCase()));
  }
  const order = cfg.names.map(key);
  return desk.filter((g) => order.includes(key(g.name))).sort((a, b) => order.indexOf(key(a.name)) - order.indexOf(key(b.name)) || a.env.localeCompare(b.env));
}

export function forecastText(h: number | null): string {
  if (h == null) return "Not filling";
  if (h <= 0) return "Full";
  if (h < 1) return `${Math.max(1, Math.round(h * 60))} min`;
  if (h < 48) return `${h.toFixed(h < 10 ? 1 : 0)} h`;
  return `${Math.round(h / 24)} d`;
}

function useWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [w, setW] = useState(480);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const set = () => setW(Math.max(200, Math.round(el.clientWidth)));
    set();
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

/** Usage % area with the amber and red bands; labelled axes (time / % of max VMs). */
export function UsageArea({ points, hours, warn, crit, now, height = 132 }: { points: Pt[]; hours: number; warn: number; crit: number; now: number; height?: number }) {
  const [ref, W] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const L = 34, R = 8, Tp = 6, B = 30;
  const pw = W - L - R, ph = height - Tp - B;
  const t0 = now - hours * 3_600_000;
  const pts = points.filter((p) => p.pct != null);
  const top = Math.max(100, ...pts.map((p) => p.pct as number));
  const x = (t: number) => L + ((t - t0) / (now - t0)) * pw;
  const y = (v: number) => Tp + ph - (Math.min(v, top) / top) * ph;
  const NX = pw < 360 ? 3 : 5;
  const xt = Array.from({ length: NX }, (_, i) => t0 + (i * (now - t0)) / (NX - 1));
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.pct as number).toFixed(1)}`).join("");
  const area = pts.length ? `${line}L${x(pts[pts.length - 1].t).toFixed(1)},${y(0)}L${x(pts[0].t).toFixed(1)},${y(0)}Z` : "";
  const last = pts[pts.length - 1];
  const stroke = last && last.pct! >= crit ? "var(--bad)" : last && last.pct! >= warn ? "var(--warn)" : "var(--brand-blue)";
  const hv = hover != null ? pts[hover] : null;
  return (
    <div className="cp-chart" ref={ref}>
      {!pts.length ? <div className="cp-chart__empty muted" style={{ height }}>No session history for this range</div> : (
        <svg width={W} height={height} role="img" aria-label="Usage % of max VMs"
          onMouseMove={(e) => {
            const r = (e.currentTarget as SVGSVGElement).getBoundingClientRect();
            const t = t0 + ((e.clientX - r.left - L) / pw) * (now - t0);
            let bi = 0;
            pts.forEach((p, i) => { if (Math.abs(p.t - t) < Math.abs(pts[bi].t - t)) bi = i; });
            setHover(bi);
          }} onMouseLeave={() => setHover(null)}>
          <rect x={L} y={y(top)} width={pw} height={y(crit) - y(top)} fill="var(--bad-soft)" />
          <rect x={L} y={y(crit)} width={pw} height={y(warn) - y(crit)} fill="var(--warn-soft)" />
          {[0, 25, 50, 75, 100].map((v) => (
            <g key={v}>
              <line x1={L} x2={L + pw} y1={y(v)} y2={y(v)} stroke="var(--rule)" />
              <text x={L - 4} y={y(v) + 3} textAnchor="end" className="cp-tick">{v}</text>
            </g>
          ))}
          <line x1={L} x2={L + pw} y1={y(warn)} y2={y(warn)} stroke="var(--warn)" strokeDasharray="4 3" />
          <line x1={L} x2={L + pw} y1={y(crit)} y2={y(crit)} stroke="var(--bad)" strokeDasharray="4 3" />
          <path d={area} fill="var(--brand-blue)" opacity="0.16" />
          <path d={line} fill="none" stroke={stroke} strokeWidth="1.8" />
          {xt.map((t, i) => <text key={i} x={x(t)} y={height - 16} textAnchor={i === 0 ? "start" : i === NX - 1 ? "end" : "middle"} className="cp-tick">{hours > 24 ? D.format(t) : hours >= 6 ? TH.format(t) : T.format(t)}</text>)}
          <text x={L + pw / 2} y={height - 2} textAnchor="middle" className="cp-axis">Time</text>
          <text x={10} y={Tp + ph / 2} textAnchor="middle" className="cp-axis" transform={`rotate(-90 10 ${Tp + ph / 2})`}>% of max VMs</text>
          {hv ? (
            <g>
              <line x1={x(hv.t)} x2={x(hv.t)} y1={Tp} y2={Tp + ph} stroke="var(--ink-faint)" />
              <circle cx={x(hv.t)} cy={y(hv.pct as number)} r="3" fill={stroke} />
              <text x={Math.min(x(hv.t) + 6, L + pw - 120)} y={Tp + 12} className="cp-tip">{`${(hours > 24 ? D.format(hv.t) + " " : "") + T.format(hv.t)} · ${pc(hv.pct)} · ${n0(Math.round(hv.sessions))}`}</text>
            </g>
          ) : null}
        </svg>
      )}
    </div>
  );
}

const dot = (l: string) => <span className={`cp-dot cp-dot--${l}`} aria-label={l} />;

const lv = (u: number | null | undefined, v: CriticalView) => (u != null && u >= v.crit ? "down" : u != null && u >= v.warn ? "warn" : "ok");
const TOP = 6;

/** Pools of a GE, worst first: Pool, Pod, Sessions / Max, Usage, Available. Top 6, then "Show all N". */
export function sortPools(pods: PodSplit[]): PodSplit[] {
  return [...pods].sort((a, b) => (b.usedPercent ?? -1) - (a.usedPercent ?? -1) || b.sessions - a.sessions || (a.pool ?? a.pod).localeCompare(b.pool ?? b.pod));
}

function PoolTable({ pods, v }: { pods: PodSplit[]; v: CriticalView }) {
  const [all, setAll] = useState(false);
  const rows = sortPools(pods);
  const shown = all ? rows : rows.slice(0, TOP);
  return (
    <div className="cp-pools">
      <table className="rl-table cp-pools__t">
        <colgroup><col /><col className="cp-pools__c-pod" /><col className="cp-pools__c-num" /><col className="cp-pools__c-use" /><col className="cp-pools__c-num" /></colgroup>
        <thead><tr><th>Pool</th><th>Pod</th><th className="num">Sessions / Max</th><th>Usage</th><th className="num">Available</th></tr></thead>
        <tbody>
          {shown.map((p) => {
            const name = p.pool ?? p.pod;
            const l = lv(p.usedPercent, v);
            return (
              <tr key={(p.poolId ?? "") + p.pod}>
                <td className="cp-pools__name" title={name}>{p.poolId ? <a className="rl-link" href={detailHref("pool", p.poolId)}>{name}</a> : name}</td>
                <td className="cp-pools__pod" title={p.pod}>{p.pool ? p.pod : "–"}</td>
                <td className="num">{n0(p.sessions)} / {n0(p.maxVms)}</td>
                <td><span className="cp-use"><span className="cp-bar"><span className={`cp-bar__fill cp-l-bg--${l}`} style={{ width: `${Math.min(100, p.usedPercent ?? 0)}%` }} /></span><span className={`cp-use__pct cp-l--${l}`}>{pc(p.usedPercent)}</span></span></td>
                <td className="num">{n0(Math.max(0, p.maxVms - p.sessions))}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {rows.length > TOP ? <button type="button" className="btn btn--ghost btn--sm cp-pools__more" aria-expanded={all} onClick={() => setAll(!all)}>{all ? "Show top " + TOP : `Show all ${rows.length}`}</button> : null}
    </div>
  );
}

function CriticalCard({ r, v, now }: { r: CriticalRow; v: CriticalView; now: number }) {
  const href = detailHref(r.type === "pool" ? "pool" : "ge", r.id);
  const count = r.type === "pool" ? null : r.localPools ?? r.pods.length;
  return (
    <section className={`card cpg-card cpg-card--${r.level}`}>
      <div className="cp-hd">
        <div className="cp-hd__id">
          <div className="cpg-card__head">{dot(r.level)}<a className="cpg-card__name rl-link" href={href} title={r.name}>{r.name}</a></div>
          <div className="cp-hd__tags">
            {r.env ? <span className="cp-env">{r.env}</span> : null}
            {r.type === "pool" ? <span className="cp-env">Pool</span> : count ? <span className="muted small">{count} local {count === 1 ? "pool" : "pools"}</span> : null}
          </div>
        </div>
        {!r.found ? <div className="cp-hd__nf muted">Not found on the polled Pods</div> : (
          <>
            <div className="cp-hd__big">
              <div className={`cp-big__pct cp-l--${r.level}`}>{pc(r.usedPercent)}</div>
              <div className="cp-hd__sub"><b>{n0(r.sessions)} / {n0(r.maxVms)}</b> <span className="cp-big__lbl">Sessions / Max VMs</span></div>
            </div>
            <dl className="cp-facts">
              <div><dt>Available VMs</dt><dd>{n0(r.available)}</dd></div>
              <div><dt>Today's peak</dt><dd>{r.peak ? <>{pc(r.peak.pct)} <span className="muted">{T.format(r.peak.at)}</span></> : "–"}</dd></div>
              <div><dt>Min / Max</dt><dd>{pc(r.min)} / {pc(r.max)}</dd></div>
              <div><dt>Time to full</dt><dd>{forecastText(r.hoursToFull)}</dd></div>
            </dl>
          </>
        )}
      </div>
      {r.found ? (
        <>
          <UsageArea points={r.series} hours={v.hours} warn={v.warn} crit={v.crit} now={now} height={140} />
          {r.pods.length ? <PoolTable pods={r.pods} v={v} /> : null}
        </>
      ) : null}
    </section>
  );
}

export type PoolPick = { id: string; name?: string | null; displayName?: string | null; podName: string; env: string };
export function EditList({ ge, pools, cfg, onSaved, onClose, flash = false }: { ge: GeEntity[]; pools: PoolPick[]; cfg: Config; onSaved: (c: Config) => void; onClose: () => void; flash?: boolean }) {
  const desk = ge.filter((g) => !/app/i.test(g.kind));
  const [kind, setKind] = useState<"ge" | "pool">("ge");
  const [sel, setSel] = useState<Set<string>>(() => new Set([...pickCritical(ge, cfg).map((g) => g.id.toLowerCase()), ...(cfg.ids ?? []).filter((x) => x.toLowerCase().startsWith("pool:")).map((x) => x.toLowerCase())]));
  const tog = (k: string, on: boolean) => { const n = new Set(sel); if (on) n.add(k); else n.delete(k); setSel(n); };
  const [warn, setWarn] = useState(cfg.warn);
  const [crit, setCrit] = useState(cfg.crit);
  const [alertPct, setAlertPct] = useState(cfg.alertPct ?? 5);
  const [alarmPct, setAlarmPct] = useState(cfg.alarmPct ?? 95);
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  const save = async () => {
    try {
      const v = await api<Config>("/api/reach/critical-pools/config", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ids: [...sel], names: cfg.names, warn, crit, alertPct, ...(flash ? { alarmPct } : {}) }) });
      onSaved({ ...cfg, ...v }); onClose();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  return (
    <div className="ig-back" onClick={onClose}>
      <div className="ig-dlg cp-edit" role="dialog" aria-label="Critical pools" onClick={(e) => e.stopPropagation()}>
        <div className="ig-dlg__head">Critical pools</div>
        <div className="cp-edit__th">
          <label className="ig-field">Amber %<input type="number" min={1} max={99} value={warn} onChange={(e) => setWarn(Number(e.target.value))} /></label>
          <label className="ig-field">Red %<input type="number" min={2} max={100} value={crit} onChange={(e) => setCrit(Number(e.target.value))} /></label>
          {flash ? <label className="ig-field">Flash %<input type="number" min={2} max={100} value={alarmPct} onChange={(e) => setAlarmPct(Number(e.target.value))} /></label> : null}
          <label className="ig-field">Teams alert below % available<input type="number" min={0.5} max={50} step={0.5} value={alertPct} onChange={(e) => setAlertPct(Number(e.target.value))} /></label>
        </div>
        <div className="hd-tabs" role="tablist" aria-label="Type">
          <button type="button" role="tab" aria-selected={kind === "ge"} className={`hd-tabs__tab${kind === "ge" ? " hd-tabs__tab--active" : ""}`} onClick={() => setKind("ge")}>Global Desktops</button>
          <button type="button" role="tab" aria-selected={kind === "pool"} className={`hd-tabs__tab${kind === "pool" ? " hd-tabs__tab--active" : ""}`} onClick={() => setKind("pool")}>Desktop pools</button>
        </div>
        <input className="cp-edit__q" placeholder={kind === "ge" ? "Find a Global Desktop" : "Find a desktop pool"} value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="cp-edit__list">
          {kind === "ge" ? desk.filter((g) => !q || g.name.toLowerCase().includes(q.toLowerCase())).map((g) => (
            <label key={g.fed + g.id} className="ig-check"><input type="checkbox" checked={sel.has(g.id.toLowerCase())}
              onChange={(e) => tog(g.id.toLowerCase(), e.target.checked)} /> {g.name} <span className="cp-env">{g.env}</span></label>
          )) : pools.filter((p) => !q || `${p.displayName ?? ""} ${p.name ?? ""}`.toLowerCase().includes(q.toLowerCase())).map((p) => (
            <label key={p.podName + p.id} className="ig-check"><input type="checkbox" checked={sel.has("pool:" + String(p.id).toLowerCase())}
              onChange={(e) => tog("pool:" + String(p.id).toLowerCase(), e.target.checked)} /> {p.displayName || p.name || p.id} <span className="muted small">{p.podName}</span> <span className="cp-env">{p.env}</span></label>
          ))}
        </div>
        {error ? <p className="ig-err" role="alert">{error}</p> : null}
        <div className="ig-dlg__foot">
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn--primary btn--sm" onClick={() => void save()}>Save</button>
        </div>
      </div>
    </div>
  );
}

export function useCriticalConfig(): [Config | null, (c: Config) => void] {
  const [cfg, setCfg] = useState<Config | null>(null);
  useEffect(() => { api<Config>("/api/reach/critical-pools/config").then(setCfg).catch(() => setCfg({ names: [], ids: [], warn: 70, crit: 85 })); }, []);
  return [cfg, setCfg];
}

export function CriticalPoolsPage() {
  const { data, reload } = useReachData({ global: true, capacity: true });
  const e = useEntities(data);
  const can = useCan();
  const [cfg, setCfg] = useCriticalConfig();
  const [hours, setHours] = useState(24);
  const [view, setView] = useState<CriticalView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [edit, setEdit] = useState(false);
  const picked = useMemo(() => (cfg ? pickRows(e.ge, e.pools as unknown as PoolPick[], cfg) : []), [e.ge, e.pools, cfg]);
  const q = picked.map((g) => g.id).join("|") + "#" + hours + "#" + (cfg?.warn ?? "") + (cfg?.crit ?? "") + (data.global ? "1" : "0");
  useEffect(() => {
    if (!cfg || !data.global) return;
    let live = true;
    const p = new URLSearchParams({ ids: picked.map((g) => g.id).join("|"), names: picked.map((g) => g.name).join("|"), envs: picked.map((g) => g.env).join("|"), hours: String(hours) });
    api<CriticalView>("/api/reach/critical-pools?" + p.toString()).then((v) => { if (live) { setView(v); setError(null); } }).catch((x) => live && setError(x instanceof Error ? x.message : String(x)));
    return () => { live = false; };
  }, [q]); // eslint-disable-line react-hooks/exhaustive-deps
  const now = Date.now();
  const t = view?.totals;
  const lvl = (v: number | null | undefined) => (v == null || !view ? undefined : v >= view.crit ? "down" : v >= view.warn ? "warn" : "ok");
  return (
    <div className="rl cp">
      <ListHead title="Critical Pools" onRefresh={() => void reload()} />
      <div className="cp-head">
        <StatStrip stats={[
          { label: "Usage", value: pc(t?.usedPercent), level: lvl(t?.usedPercent) },
          { label: "Current sessions", value: n0(t?.sessions) },
          { label: "Max VMs", value: n0(t?.maxVms) },
          { label: "Available VMs", value: n0(t?.available) },
          { label: "Above amber", value: t ? t.critical + t.warning : "–", level: t ? (t.critical ? "down" : t.warning ? "warn" : "ok") : undefined }
        ]} />
        <div className="cp-tools">
          <div className="cp-seg" role="group" aria-label="Range">
            {RANGES.map((r) => <button key={r.h} type="button" className={hours === r.h ? "is-active" : ""} aria-pressed={hours === r.h} onClick={() => setHours(r.h)}>{r.l}</button>)}
          </div>
          {cfg?.canEdit || can("settings.write") ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setEdit(true)}>Edit list</button> : null}
        </div>
      </div>
      {error ? <p className="ig-err" role="alert">{error}</p> : null}
      {!view ? <Skeleton variant="page" /> : !view.rows.length ? <p className="rl-empty muted">No critical pools chosen</p> : (
        <div className="cpg-list">{view.rows.map((r) => <CriticalCard key={(r.env ?? "") + r.id} r={r} v={view} now={now} />)}</div>
      )}
      {edit && cfg ? <EditList ge={e.ge} pools={e.pools as unknown as PoolPick[]} cfg={cfg} onSaved={setCfg} onClose={() => setEdit(false)} /> : null}
    </div>
  );
}

/** 'Critical' flag on a Global Desktop page; adds or removes it from the Critical Pools list. */
export function CriticalFlag({ id, name }: { id: string; name: string }) {
  const { data } = useReachData({ global: true });
  const e = useEntities(data);
  const [cfg, setCfg] = useCriticalConfig();
  const [error, setError] = useState<string | null>(null);
  if (!cfg) return null;
  const cur = pickCritical(e.ge, cfg).map((g) => g.id.toLowerCase());
  const on = cur.includes(id.toLowerCase()) || (!cfg.ids?.length && cfg.names.map(key).includes(key(name)));
  const toggle = async () => {
    const base = cfg.ids?.length ? cfg.ids.map((x) => x.toLowerCase()) : cur;
    const ids = on ? base.filter((x) => x !== id.toLowerCase()) : [...new Set([...base, id.toLowerCase()])];
    try {
      const v = await api<Config>("/api/reach/critical-pools/config", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ids, names: cfg.names, warn: cfg.warn, crit: cfg.crit }) });
      setCfg({ ...cfg, ...v }); setError(null);
    } catch (x) { setError(x instanceof Error ? x.message : String(x)); }
  };
  return (
    <span className="cp-flag">
      {cfg.canEdit ? (
        <label className="ig-check"><input type="checkbox" checked={on} onChange={() => void toggle()} /> Critical</label>
      ) : on ? <span className="cp-env">Critical</span> : null}
      {error ? <span className="ig-err" role="alert">{error}</span> : null}
    </span>
  );
}
