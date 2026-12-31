import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { fetchHistory } from "../api/client";
import { sumSeries } from "../charts/LineChart";
import { fetchAlarms, fetchExpiry, fetchFederationPods, fetchSessionFlowHistory, fetchSessionFlowSnapshot, peek } from "../api/client";
import type { AlarmListResponse, ExpiryResponse, FederationPod, ReachClientMix, ReachCount, ReachLevel, SessionFlowHistory, SessionFlowSnapshot } from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { Activity } from "../charts/Activity";
import { Donut, type Slice } from "../charts/Donut";
import { CapBar, Gauge } from "../charts/Gauge";
import { SessionFlow, type FlowPod } from "../charts/SessionFlow";
import { STATUS_COLOR } from "../charts/palette";
import { Skeleton } from "../components/Skeleton";
import { detailHref, hashFor, hashWith, type DetailKind, type Route } from "../nav";
import type { TabId } from "../types";
import { poll, same } from "../utils/poll";
import { REFRESH_MS, entities, levelCount, scopeAlarms, useEntities, useReachData, type Entities, type ReachData } from "../utils/reachData";
import { envOfPod, useEnvList, useScope } from "../scope";
import { stripZone, tzFmt, zoneLabel } from "../utils/tz";
import { shortHost } from "../utils/sites";
import { usePageActions } from "../utils/pageActions";

const CMP_KEY = "hd.web.dashboardCompare";
const FLOW_TIME = tzFmt({ weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

/** Dashboard: one line of what needs attention, health + activity, session snapshot and top-5 cards, donuts, vCenter gauges. */
export function DashboardPage() {
  const can = useCan();
  const scope = useScope();
  const { data } = useReachData({ infra: true, capacity: true, uag: true, clients: true, global: true });
  const e = useEntities(data);
  const allAlarms = useAlarms(can("alarms.read"));
  const alarms = useMemo(() => scopeAlarms(allAlarms, scope), [allAlarms, scope]);
  const expiry = useExpiry(can("infrastructure.read"));
  const [cmp, setCmp] = useState(() => localStorage.getItem(CMP_KEY) === "1");
  const setCompare = (on: boolean) => { setCmp(on); localStorage.setItem(CMP_KEY, on ? "1" : "0"); };
  const mix = useMemo(() => scopedMix(data.clients, new Set(e.pods.map((p) => p.id))), [data.clients, e.pods]);
  const flowPods = useMemo<FlowPod[]>(() => {
    const lv = new Map(e.pods.map((p) => [p.id, p.level]));
    return (data.clients?.pods ?? []).filter((p) => lv.has(p.podId)).map((p) => ({ podId: p.podId, name: p.podName, level: lv.get(p.podId) ?? p.level, mix: p.mix }));
  }, [data.clients, e.pods]);
  const [flowHistory, setFlowHistory] = useState<SessionFlowHistory>();
  const [flowPast, setFlowPast] = useState<SessionFlowSnapshot>();
  const [flowBusy, setFlowBusy] = useState(false);
  const flowRequest = useRef(0);
  useEffect(() => {
    if (!data.clients) return;
    let active = true;
    const load = () => fetchSessionFlowHistory().then((x) => active && setFlowHistory(x)).catch(() => undefined);
    void load();
    const stop = poll(() => void load(), 5 * REFRESH_MS);
    return () => { active = false; stop(); };
  }, [!!data.clients]);
  const selectFlowTime = (ts: number | null) => {
    const request = ++flowRequest.current;
    if (ts == null) { setFlowPast(undefined); setFlowBusy(false); return; }
    setFlowBusy(true);
    fetchSessionFlowSnapshot(ts).then((x) => { if (flowRequest.current === request) setFlowPast(x); })
      .catch(() => undefined).finally(() => { if (flowRequest.current === request) setFlowBusy(false); });
  };
  const flowKeep = useMemo(() => new Set(e.pods.map((p) => p.id)), [e.pods]);
  const flowMix = useMemo(() => flowPast ? scopedMix(flowPast, flowKeep) : mix, [flowPast, flowKeep, mix]);
  const shownFlowPods = useMemo<FlowPod[]>(() => flowPast
    ? flowPast.pods.filter((p) => flowKeep.has(p.podId)).map((p) => ({ podId: p.podId, name: p.podName, level: p.level, mix: p.mix }))
    : flowPods, [flowPast, flowKeep, flowPods]);
  usePageActions({
    links: [
      ...(can("alarms.read") ? [{ label: "Alarms", url: hashFor({ page: "alarms" }) }] : []),
      ...(can("capacity.read") ? [{ label: "Problem Machines", url: hashFor({ page: "problem-machines" }) }] : []),
      ...(can("reach.config.read") || can("settings.write") ? [{ label: "Monitoring Status", url: hashFor({ page: "monitoring", tab: "status" }) }] : []),
    ],
  });
  if (!data.infra && data.loading) return <Skeleton variant="page" />;
  const podIds = e.pods.map((p) => p.id);
  const bar = (
    <div className="db-bar">
      <div className="hd-seg" role="group" aria-label="Dashboard view">
        <button type="button" className={cmp ? "" : "is-active"} aria-pressed={!cmp} onClick={() => setCompare(false)}>Overview</button>
        <button type="button" className={cmp ? "is-active" : ""} aria-pressed={cmp} onClick={() => setCompare(true)}>By environment</button>
      </div>
    </div>
  );
  if (cmp) return <div className="db db2"><HeadSlot>{bar}</HeadSlot><EnvCompare data={data} alarms={allAlarms} /></div>;
  const gwName = gatewayNamer(e);
  return (
    <div className="db db2">
      <HeadSlot>{bar}</HeadSlot>
      {/* Order: Session flow | Health + Activity | 4 donuts | Snapshot, Pods, vCenters, Pools, Farms | Global Desktops + Apps | extras */}
      {flowMix && flowMix.sessions > 0 ? <SessionFlow total={flowMix} pods={shownFlowPods} timeTravel={{
        points: flowHistory?.points ?? [], selectedTs: flowPast?.ts ?? null, busy: flowBusy,
        label: flowPast ? FLOW_TIME.format(new Date(flowPast.ts)) : "Live",
        onSelect: selectFlowTime,
      }} /> : null}
      <div className="db2-row db2-row--ha">
        <Health e={e} alarms={alarms} expiry={expiry} updated={data.infra?.generatedAtCt} />
        <Activity prefix="pod:" ids={podIds} title="Activity" height={250} />
      </div>
      {mix ? (
        <div className="db2-row db2-row--4">
          <MixDonut title="Session Status" field="state" counts={mix.states} />
          <MixDonut title="Clients" field="client" counts={mix.clientTypes} />
          <MixDonut title="Protocols" field="protocol" counts={mix.protocols} />
          <MixDonut title="Sessions by Gateway" field="gateway" counts={mix.gateways.map((g) => ({ ...g, label: g.label && g.label !== g.key ? g.label : gwName(g.key) }))} />
        </div>
      ) : null}
      <div className="db2-row db2-row--5">
        <Snapshot e={e} mix={mix} />
        <Top title="Pods" rows={e.pods.map((p) => ({ k: p.id, name: p.name, v: p.sessions, href: detailHref("pod", p.id), level: p.level }))} />
        <Top title="vCenters" rows={byVcenter(e)} />
        <Top title="Pools" rows={e.pools.map((p) => ({ k: p.podId + p.id, name: p.name, v: p.sessions, href: detailHref("pool", p.id), level: p.level }))} />
        {/* Global Desktops and Global Apps have their own cards below */}
        <Top title="Farms" rows={farmRows(e)} />
      </div>
      <div className="db2-row db2-row--2">
        <GlobalCard title="Global Desktops" rows={e.ge.filter((g) => !/app/i.test(g.kind)).map((g) => ({ k: g.fed + g.id, name: g.name, v: g.sessions, href: detailHref("ge", g.id) }))} />
        <GlobalCard title="Global Apps" hideZero rows={e.ge.filter((g) => /app/i.test(g.kind)).map((g) => ({ k: g.fed + g.id, name: g.name, v: g.sessions, href: detailHref("ge", g.id) }))} />
      </div>
      <div className="db2-row db2-row--2">
        <PeakTile ids={podIds} />
        <BusiestPools rows={e.pools.map((p) => ({ k: p.podId + p.id, name: p.name, v: p.sessions, href: detailHref("pool", p.id), level: p.level }))} />
      </div>
    </div>
  );
}

/** Puts the Overview / By environment toggle on the page title line, right-aligned. */
function HeadSlot({ children }: { children: ReactNode }) {
  const [el, setEl] = useState<HTMLElement | null>(null);
  useEffect(() => { setEl(document.getElementById("hd-head-slot")); }, []);
  return el ? createPortal(<div className="db2-headbar">{children}</div>, el) : <div className="db2-headbar db2-headbar--inline">{children}</div>;
}

/** Gateway key from the session (UAG name or client-facing IP) -> UAG name when we know it, else the IP; 'Direct' stays. */
function gatewayNamer(e: Entities) {
  const rows = e.gatewaysAll;
  return (k?: string | null) => {
    if (!k) return "–";
    if (/^direct$/i.test(k)) return "Direct";
    const lk = k.toLowerCase();
    const hit = rows.find((g) => [g.name, g.host, g.id].some((x) => x && (x.toLowerCase() === lk || x.toLowerCase().split(".")[0] === lk)));
    return hit ? hit.name : k;
  };
}

function useExpiry(on: boolean) {
  const [x, setX] = useState<ExpiryResponse | undefined>(() => (on ? peek(fetchExpiry) : undefined));
  useEffect(() => {
    if (!on) return;
    let live = true;
    const load = () => fetchExpiry().then((r) => live && setX((p) => same(p, r))).catch(() => undefined);
    void load();
    const stop = poll(() => void load(), 5 * REFRESH_MS);
    return () => { live = false; stop(); };
  }, [on]);
  return x;
}

function useAlarms(on: boolean) {
  const [a, setA] = useState<AlarmListResponse | undefined>(() => (on ? peek(fetchAlarms) : undefined));
  useEffect(() => {
    if (!on) return;
    let live = true;
    const load = () => fetchAlarms({ state: "open" }).then((r) => live && setA((p) => same(p, r))).catch(() => undefined);
    void load();
    const stop = poll(() => void load(), REFRESH_MS);
    return () => { live = false; stop(); };
  }, [on]);
  return a;
}

function scopedMix(c: { total: ReachClientMix; pods: { podId: string; mix?: ReachClientMix | null }[] } | undefined, keep: Set<string>): ReachClientMix | null {
  if (!c) return null;
  const pods = c.pods.filter((p) => keep.has(p.podId) && p.mix);
  if (pods.length === c.pods.filter((p) => p.mix).length) return c.total;
  const merge = (k: "protocols" | "clientTypes" | "states" | "gateways"): ReachCount[] => {
    const m = new Map<string, ReachCount>();
    for (const p of pods) for (const x of p.mix![k]) {
      const o = m.get(x.key);
      m.set(x.key, o ? { ...o, count: o.count + x.count } : { ...x });
    }
    return [...m.values()].sort((a, b) => b.count - a.count);
  };
  return { sessions: pods.reduce((n, p) => n + p.mix!.sessions, 0), protocols: merge("protocols"), clientTypes: merge("clientTypes"), states: merge("states"), gateways: merge("gateways"), versions: [], outdatedClients: pods.reduce((n, p) => n + p.mix!.outdatedClients, 0) };
}

type Lv = { level: ReachLevel | string };
const HEALTH_ICON: Record<string, ReactNode> = {
  Pools: <path d="M3 4h14v4H3zM3 10h14v6H3z" />,
  Farms: <path d="M4 3h5v14H4zM11 3h5v14h-5z" />,
  vCenters: <path d="M3 4h14v9H3zM7 16h6" />,
  "Connection Servers": <path d="M4 3h12v5H4zM4 11h12v5H4z" />,
  UAGs: <path d="M10 2 17 6v8l-7 4-7-4V6z" />,
  Expiry: <path d="M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM10 6v4l3 2" />
};

/** Health card: icon + name on the left, three fixed-width soft count pills (critical, warning, healthy), whole rows clickable. */
const CT_CLOCK = tzFmt({ hour: "numeric", minute: "2-digit" });
function Health({ e, alarms, expiry, updated }: { e: Entities; alarms?: AlarmListResponse; expiry?: ExpiryResponse; updated?: string }) {
  const rows: { label: string; c: { down: number; warn: number; ok: number }; total: number; route: Route; href: string; icon: string; title?: string }[] = ([
    ["Pools", e.pools, { page: "environment", tab: "pools" }],
    ["Farms", e.farms, { page: "environment", tab: "farms" }],
    ["vCenters", e.totals.vcenters, { page: "vcenters" }],
    ["Connection Servers", e.cs, { page: "connection-servers" }],
    ["UAGs", e.gatewaysAll, { page: "uags" }]
  ] as [string, Lv[], Route][]).map(([label, xs, route]) => ({ label, c: levelCount(xs), total: xs.length, route, href: hashFor(route), icon: label }));
  if (expiry) {
    const s = expiry.soonest;
    rows.push({ label: "Certs & licenses", c: { down: expiry.counts.red, warn: expiry.counts.amber, ok: expiry.counts.green }, total: expiry.items.length,
      route: { page: "reports", tab: "certificates" }, href: hashFor({ page: "reports", tab: "certificates" }), icon: "Expiry",
      title: s ? `Soonest: ${s.name} (${s.typeLabel}) in ${s.daysLeft} days` : "Nothing with an expiry date yet" });
  }
  const time = ctClock(updated);
  const crit = alarms?.counts.down ?? 0;
  return (
    <section className="ch-card hc" aria-label="Health">
      <div className="hc-head">
        <h3 className="ch-card__title">
          <svg viewBox="0 0 20 20" width="15" height="15" aria-hidden="true"><path d="M10 17s-6.5-4-6.5-8.6A3.5 3.5 0 0 1 10 6a3.5 3.5 0 0 1 6.5 2.4C16.5 13 10 17 10 17z" fill="#e53935" /></svg>
          Health
        </h3>
        <div className="hc-legend" aria-hidden="true"><span><i className="is-down" />Critical</span><span><i className="is-warn" />Warning</span><span><i className="is-ok" />Healthy</span></div>
      </div>
      <ul className="hc-rows">
        {rows.map((r) => {
          const worst = r.c.down ? "down" : r.c.warn ? "warn" : r.total ? "ok" : "unknown";
          return (
            <li key={r.label}>
              <div className="hc-row" title={r.title}>
              <a className="hc-name-link" href={r.href} title={r.title} aria-label={`${r.label}: ${r.c.down} critical, ${r.c.warn} warning, ${r.c.ok} healthy`}>
                <span className="hc-name">
                  <svg viewBox="0 0 20 20" width="16" height="16" aria-hidden="true" fill="none" stroke={STATUS_COLOR[worst]} strokeWidth="1.7" strokeLinejoin="round">{HEALTH_ICON[r.icon]}</svg>
                  {r.label}
                </span>
              </a>
              <span className="restricted-row__tot" title={`${r.total} in total`}>{r.total}</span>
              <StatusChips c={r.c} label={r.label} href={(lv) => hashWith(r.route, { level: lv })} />
              </div>
            </li>
          );
        })}
      </ul>
      <div className="hc-foot">
        {alarms ? <a className={`hc-alarms${crit ? " is-on" : ""}`} href={hashFor({ page: "alarms" })}>{crit} critical alarm{crit === 1 ? "" : "s"}</a> : <span />}
        <span className="muted small">Updated {time ?? "–"} {zoneLabel()}</span>
      </div>
    </section>
  );
}

/** "2026-10-31 21:31 CT" (or any string with a time) -> "9:31 PM", never "CT CT". */
function ctClock(v?: string | null) {
  if (!v) return null;
  const m = /(\d{4}-\d{2}-\d{2})[ T](\d{2}):(\d{2})/.exec(v);
  if (m) { const h = +m[2]; return `${h % 12 || 12}:${m[3]} ${h < 12 ? "AM" : "PM"}`; }
  const t = /(\d{1,2}:\d{2})(:\d{2})?\s*([AP]M)/i.exec(v);
  return t ? `${t[1]} ${t[3].toUpperCase()}` : stripZone(v);
}

/**
 * One card per user-defined environment. Header: name, pod count, status, sessions.
 * Component health rows + chips; ignores the Env picker so every environment is visible side by side.
 */
type EnvId = string;
const LV_LABEL: Record<string, string> = { down: "Critical", warn: "Warning", ok: "Healthy", unknown: "Unknown" };
function LvIcon({ lv, size = 14 }: { lv: string; size?: number }) {
  const c = STATUS_COLOR[lv] ?? STATUS_COLOR.unknown;
  return (
    <svg viewBox="0 0 16 16" width={size} height={size} aria-label={LV_LABEL[lv] ?? lv} role="img" className="restricted-ic">
      {lv === "down" ? <><circle cx="8" cy="8" r="7" fill={c} /><path d="M5.5 5.5l5 5M10.5 5.5l-5 5" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" /></>
        : lv === "warn" ? <><path d="M8 1.5 15 14H1z" fill={c} /><path d="M8 6v3.6M8 11.6v.1" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" /></>
        : lv === "ok" ? <><circle cx="8" cy="8" r="7" fill={c} /><path d="M4.8 8.2l2.2 2.2 4.2-4.4" stroke="#fff" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round" /></>
        : <><circle cx="8" cy="8" r="7" fill={c} /><path d="M6.2 6.2a1.9 1.9 0 1 1 2.6 1.8c-.5.2-.8.6-.8 1.1v.4M8 11.6v.1" stroke="#fff" strokeWidth="1.6" fill="none" strokeLinecap="round" /></>}
    </svg>
  );
}

/** Critical / warning / healthy count chips; zero chips are muted and not clickable. */
export function StatusChips({ c, label, href }: { c: { down: number; warn: number; ok: number }; label: string; href: (lv: "down" | "warn" | "ok") => string }) {
  return (
    <span className="restricted-chips">
      {(["down", "warn", "ok"] as const).map((lv) => {
        const n = c[lv];
        const t = `${n} ${LV_LABEL[lv].toLowerCase()} ${label}`;
        return n ? (
          <a key={lv} className={`restricted-chip is-${lv}`} href={href(lv)} title={t} aria-label={t}><LvIcon lv={lv} size={12} />{n}</a>
        ) : (
          <span key={lv} className="restricted-chip is-zero" title={t} aria-label={t}><LvIcon lv={lv} size={12} />0</span>
        );
      })}
    </span>
  );
}

function EnvCompare({ data, alarms }: { data: ReachData; alarms?: AlarmListResponse }) {
  const can = useCan();
  const names = useEnvList();
  const [fed, setFed] = useState<FederationPod[]>(() => peek(fetchFederationPods)?.pods ?? []);
  useEffect(() => { void fetchFederationPods().then((r) => setFed(r.pods)).catch(() => undefined); }, [data.infra?.generatedAtCt]);
  const fedOf = (env: string) => fed.filter((p) => (p.env || "").toLowerCase() === env.toLowerCase());
  const envs = useMemo(() => {
    const fromFed = fed.map((p) => p.env).filter(Boolean);
    const all = [...new Set([...names, ...fromFed])].filter(Boolean);
    return all.map((env) => ({ env, e: entities(data, { env, pod: "all" }) }))
      .filter((x) => x.e.pods.length || fedOf(x.env).length);
  }, [data, names.join("|"), fed]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!envs.length) {
    return (
      <div className="restricted-grid" aria-label="Environments">
        <section className="ch-card restricted-card is-empty">
          <p className="restricted-none">No environments yet</p>
          <p className="muted small"><a href={CS_SETTINGS}>Add a Connection Server</a></p>
        </section>
        <div className="db-foot restricted-foot">Updated {ctClock(data.infra?.generatedAtCt) ?? "–"} {zoneLabel()}</div>
      </div>
    );
  }
  return (
    <div className="restricted-grid" aria-label="Environments side by side">
      {envs.map(({ env, e }) => <EnvCard key={env} env={env} e={e} data={data} alarms={alarms} can={can} fed={fedOf(env)} />)}
      <div className="db-foot restricted-foot">Not filtered by Env · Updated {ctClock(data.infra?.generatedAtCt) ?? "–"} {zoneLabel()}</div>
    </div>
  );
}

const CS_SETTINGS = hashFor({ page: "settings", tab: "components", sub: "cs" });

function EnvCard({ env, e, data, alarms, can, fed = [] }: { env: EnvId; e: Entities; data: ReachData; alarms?: AlarmListResponse; can: (p: string) => boolean; fed?: FederationPod[] }) {
  const polled = new Set(e.pods.map((p) => p.name.toLowerCase()));
  const unmon = fed.filter((p) => !p.monitored && !polled.has(p.name.toLowerCase()));
  const nPods = e.pods.length + unmon.length;
  const unmonLine = unmon.length ? (
    <p className="restricted-unmon small">
      {unmon.map((p) => (
        <a key={p.id} className="restricted-unmon__pod" href={CS_SETTINGS} title={`${p.name}${p.siteName ? ` (site ${p.siteName})` : ""}: no onboarded Connection Server`}>
          {p.name} <span className="pill pill--warn">Not monitored</span>
        </a>
      ))}
    </p>
  ) : null;
  const name = env;
  const worst = e.pods.some((p) => p.level === "down") ? "down" : e.pods.some((p) => p.level === "warn") ? "warn" : e.pods.length ? "ok" : "unknown";
  const mix = scopedMix(data.clients, new Set(e.pods.map((p) => p.id)));
  const sessions = e.pods.reduce((n, p) => n + (p.sessions ?? 0), 0);
  const disc = mix?.states.filter((s) => /disconnected/i.test(s.key)).reduce((a, s) => a + s.count, 0);
  const head = (
    <header className="restricted-head">
      <LvIcon lv={worst} size={18} />
      <h3 className="restricted-head__t">{name}</h3>
      <span className="restricted-head__pods" title="Pods in this Environment's federations / pods with an onboarded Connection Server">{nPods} pod{nPods === 1 ? "" : "s"} ({e.pods.length} monitored)</span>
      <span className="hd-topbar__spacer" />
      {e.pods.length ? (
        <span className="restricted-head__nums">
          <span title="Sessions now"><b>{sessions.toLocaleString()}</b> sessions</span>
          <span title="Disconnected sessions now"><b>{disc == null ? "–" : disc.toLocaleString()}</b> disconnected</span>
        </span>
      ) : null}
    </header>
  );
  if (!e.pods.length) {
    return (
      <section className="ch-card restricted-card is-empty" aria-label={name}>
        {head}
        <p className="restricted-none">Not onboarded</p>
        {unmonLine}
      </section>
    );
  }
  const rows: [string, Lv[], Route][] = [
    ["Pods", e.pods, { page: "environment", tab: "pods" }],
    ["Pools", e.pools, { page: "environment", tab: "pools" }],
    ["Farms", e.farms, { page: "environment", tab: "farms" }],
    ["vCenters", e.totals.vcenters, { page: "vcenters" }],
    ["Connection Servers", e.cs, { page: "connection-servers" }],
    ["UAGs", e.gatewaysAll, { page: "uags" }]
  ];
  const al = (lv: string) => (alarms?.alarms ?? []).filter((a) => a.level === lv && envOfPod(a.podName) === env).length;
  const used = e.pools.map((p) => (p.freePercent == null ? null : 100 - p.freePercent)).filter((x): x is number => x != null);
  const poolUsed = used.length ? Math.round(used.reduce((a, b) => a + b, 0) / used.length) : null;
  const uagSes = e.uags.reduce((n, u) => n + (u.sessions ?? 0), 0);
  const uagLim = e.uags.reduce((n, u) => n + (u.sessionLimit ?? 0), 0);
  const tiles: { k: string; v: ReactNode; sub?: string; lv?: string; href?: string; show: boolean }[] = [
    { k: "Sessions", v: sessions.toLocaleString(), sub: disc != null ? `${disc.toLocaleString()} disconnected` : undefined, href: can("helpdesk.read") ? hashFor({ page: "helpdesk" }) : undefined, show: can("infrastructure.read") },
    { k: "Problem machines", v: e.problems.length, lv: e.problems.some((p) => p.level === "down") ? "down" : e.problems.length ? "warn" : undefined, href: hashWith({ page: "problem-machines" }, { env }), show: can("capacity.read") },
    { k: "Alarms", v: alarms ? <><span className={al("down") ? "is-down" : "is-zero"} title="Critical">{al("down")}</span> / <span className={al("warn") ? "is-warn" : "is-zero"} title="Warning">{al("warn")}</span></> : "–", sub: "critical / warning", href: hashFor({ page: "alarms", tab: "active", sub: encodeURIComponent(env) }), show: can("alarms.read") },
    { k: "Pool capacity used", v: poolUsed == null ? "–" : `${poolUsed}%`, sub: "average of pools", lv: poolUsed == null ? undefined : poolUsed >= 90 ? "down" : poolUsed >= 80 ? "warn" : undefined, href: hashFor({ page: "environment", tab: "pools" }), show: can("capacity.read") },
    { k: "UAG sessions", v: uagLim ? `${uagSes.toLocaleString()} / ${uagLim.toLocaleString()}` : uagSes.toLocaleString(), sub: uagLim ? `of session limit (${((100 * uagSes) / uagLim).toFixed(1)}%)` : "session limit not reported", href: hashFor({ page: "uags" }), show: true }
  ];
  return (
    <section className="ch-card restricted-card" aria-label={name}>
      {head}
      {unmonLine}
      {can("infrastructure.read") ? (
        <ul className="restricted-rows">
          {rows.map(([label, xs, route]) => {
            const c = levelCount(xs);
            const tot = xs.length;
            return (
              <li key={label}>
                <a className="restricted-row__n" href={hashWith(route, { env })} title={`All ${label} in ${name}`}>
                  <svg viewBox="0 0 20 20" width="15" height="15" aria-hidden="true" fill="none" stroke={STATUS_COLOR[c.down ? "down" : c.warn ? "warn" : tot ? "ok" : "unknown"]} strokeWidth="1.7" strokeLinejoin="round">{HEALTH_ICON[label] ?? HEALTH_ICON.Pools}</svg>
                  {label}
                </a>
                <span className="restricted-row__tot" title={`${tot} ${label} in total`}>{tot}</span>
                <StatusChips c={c} label={label} href={(lv) => hashWith(route, { level: lv, env })} />
              </li>
            );
          })}
        </ul>
      ) : null}
      <div className="restricted-tiles">
        {tiles.filter((t) => t.show).map((t) => {
          const body = <><span className="restricted-tile__k">{t.k}</span><b className={`restricted-tile__v${t.lv ? ` is-${t.lv}` : ""}`}>{t.v}</b>{t.sub ? <span className="restricted-tile__s">{t.sub}</span> : null}</>;
          return t.href ? <a key={t.k} className="restricted-tile" href={t.href}>{body}</a> : <div key={t.k} className="restricted-tile">{body}</div>;
        })}
      </div>
    </section>
  );
}

function Snapshot({ e, mix }: { e: Entities; mix: ReachClientMix | null }) {
  const st = (k: RegExp) => mix?.states.filter((s) => k.test(s.key)).reduce((n, s) => n + s.count, 0);
  const total = mix?.sessions ?? e.pods.reduce((n, p) => n + (p.sessions ?? 0), 0);
  const rows: [string, number | undefined, string?][] = [
    ["Total", total, hashFor({ page: "helpdesk" })],
    ["Active", st(/^connected$/i), hashFor({ page: "helpdesk", tab: "lookup", sub: "state:CONNECTED" })],
    ["Disconnected", st(/disconnected/i), hashFor({ page: "helpdesk", tab: "lookup", sub: "state:DISCONNECTED" })],
    ["Idle", st(/idle/i)],
    ["Problem machines", e.problems.length, hashFor({ page: "problem-machines" })]
  ];
  return (
    <section className="ch-card" aria-label="Session snapshot">
      <div className="ch-card__head"><h3 className="ch-card__title">Session Snapshot</h3></div>
      <dl className="db-snap">
        {rows.filter((r) => r[1] !== undefined).map(([l, v, href]) => (
          <div key={l}><dt>{l}</dt><dd>{href ? <a href={href}>{v!.toLocaleString()}</a> : v!.toLocaleString()}</dd></div>
        ))}
      </dl>
    </section>
  );
}

type TopRow = { k: string; name: string; v?: number | null; pct?: number | null; href: string; level?: ReachLevel; full?: string };

/** Global Desktops / Apps: sorted by sessions; zero-session entries hidden by default (toggle to show). */
function GlobalCard({ title, rows, hideZero }: { title: string; rows: TopRow[]; hideZero?: boolean }) {
  const [all, setAll] = useState(!hideZero);
  const sorted = [...rows].sort((a, b) => (b.v ?? 0) - (a.v ?? 0) || a.name.localeCompare(b.name));
  const zero = sorted.filter((r) => !r.v).length;
  const shown = (all ? sorted : sorted.filter((r) => r.v)).slice(0, 10);
  const max = Math.max(1, ...sorted.map((r) => r.v ?? 0));
  return (
    <section className="ch-card db2-glob" aria-label={title}>
      <div className="ch-card__head">
        <h3 className="ch-card__title">{title}</h3>
        <span className="muted small">{sorted.length} total{zero && hideZero ? <> · <button type="button" className="linkish" onClick={() => setAll(!all)}>{all ? "Hide" : "Show"} {zero} with no sessions</button></> : null}</span>
      </div>
      {shown.length ? (
        <ol className="db2-bars">
          {shown.map((r) => (
            <li key={r.k}>
              <a className="rl-link" href={r.href} title={r.name}>{r.name}</a>
              <span className="db2-bar"><i style={{ width: `${(100 * (r.v ?? 0)) / max}%` }} /></span>
              <b className={r.v ? "" : "muted"}>{(r.v ?? 0).toLocaleString()}</b>
            </li>
          ))}
        </ol>
      ) : <p className="muted small ch-empty">{sorted.length ? "None with active sessions" : "No data"}</p>}
    </section>
  );
}

/** Top 5 busiest pools as horizontal bars. */
function BusiestPools({ rows }: { rows: TopRow[] }) {
  const top = rows.filter((r) => (r.v ?? 0) > 0).sort((a, b) => (b.v ?? 0) - (a.v ?? 0)).slice(0, 5);
  const max = Math.max(1, ...top.map((r) => r.v ?? 0));
  return (
    <section className="ch-card db2-glob" aria-label="Top 5 busiest pools">
      <div className="ch-card__head"><h3 className="ch-card__title">Top 5 busiest pools</h3><span className="muted small">Sessions</span></div>
      {top.length ? (
        <ol className="db2-bars db2-bars--accent">
          {top.map((r) => (
            <li key={r.k}><a className="rl-link" href={r.href} title={r.name}>{r.name}</a><span className="db2-bar"><i style={{ width: `${(100 * (r.v ?? 0)) / max}%` }} /></span><b>{(r.v ?? 0).toLocaleString()}</b></li>
          ))}
        </ol>
      ) : <p className="muted small ch-empty">No pool session counts yet</p>}
    </section>
  );
}

/** Peak sessions today (CT midnight onward) vs now, with a sparkline from the stored history. */
function PeakTile({ ids }: { ids: string[] }) {
  const [pts, setPts] = useState<{ t: number; v: number }[] | null>(null);
  const key = ids.join("|");
  useEffect(() => {
    let live = true;
    const keep = new Set(ids);
    const load = () => fetchHistory({ prefix: "pod:", hours: 24 }).then((r) => {
      if (!live) return;
      const lists = r.series.filter((x) => x.name.endsWith(":sessions") && keep.has(x.name.split(":").slice(1, -1).join(":"))).map((x) => x.points);
      setPts(sumSeries(lists));
    }).catch(() => live && setPts([]));
    void load();
    const stop = poll(() => void load(), REFRESH_MS);
    return () => { live = false; stop(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  const midnight = ctMidnight();
  const today = (pts ?? []).filter((p) => p.t >= midnight);
  const peak = today.reduce<{ t: number; v: number } | null>((m, p) => (!m || p.v > m.v ? p : m), null);
  const now = pts && pts.length ? pts[pts.length - 1].v : null;
  const w = 260, h = 56;
  const max = Math.max(1, ...today.map((p) => p.v));
  const t0 = today[0]?.t ?? midnight, t1 = today[today.length - 1]?.t ?? t0 + 1;
  const path = today.map((p, i) => `${i ? "L" : "M"}${((p.t - t0) / Math.max(1, t1 - t0)) * w},${h - 4 - (p.v / max) * (h - 8)}`).join("");
  return (
    <section className="ch-card db2-peak" aria-label="Peak today vs now">
      <div className="ch-card__head"><h3 className="ch-card__title">Peak today vs now</h3><span className="muted small">Sessions</span></div>
      {pts === null ? <p className="muted small ch-empty">Loading…</p> : !today.length ? <p className="muted small ch-empty">No session history yet today</p> : (
        <div className="db2-peak__body">
          <div className="db2-peak__nums">
            <div><span className="muted small">Peak</span><b>{peak!.v.toLocaleString()}</b><span className="muted small">at {CT_CLOCK.format(peak!.t)} {zoneLabel()}</span></div>
            <div><span className="muted small">Now</span><b className="is-accent">{(now ?? 0).toLocaleString()}</b><span className="muted small">{peak!.v ? `${Math.round((100 * (now ?? 0)) / peak!.v)}% of peak` : ""}</span></div>
          </div>
          <svg className="db2-spark" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" role="img" aria-label={`Sessions today, peak ${peak!.v}`}>
            <path d={`${path}L${w},${h}L0,${h}Z`} className="db2-spark__fill" />
            <path d={path} className="db2-spark__line" />
          </svg>
        </div>
      )}
    </section>
  );
}

function ctMidnight() {
  const p = tzFmt({ hour: "numeric", minute: "numeric", second: "numeric", hourCycle: "h23" }).formatToParts(new Date());
  const g = (k: string) => +(p.find((x) => x.type === k)?.value ?? 0);
  return Date.now() - ((g("hour") * 60 + g("minute")) * 60 + g("second")) * 1000;
}
function Top({ title, rows, bar }: { title: string; rows: TopRow[]; bar?: boolean }) {
  const top = rows.filter((r) => r.v != null).sort((a, b) => (b.v ?? 0) - (a.v ?? 0)).slice(0, 5);
  return (
    <section className="ch-card db-top" aria-label={`Most active ${title}`}>
      <div className="ch-card__head"><h3 className="ch-card__title">{title}</h3><span className="muted small">Sessions</span></div>
      {top.length ? (
        <ol>
          {top.map((r) => (
            <li key={r.k}>
              {r.level ? <i className="db-dot" style={{ background: STATUS_COLOR[r.level] ?? STATUS_COLOR.unknown }} /> : null}
              <a className="rl-link db-top__n" href={r.href} title={r.full ?? r.name}>{r.name}</a>
              {bar ? <CapBar pct={r.pct} /> : null}
              <b>{(r.v ?? 0).toLocaleString()}</b>
            </li>
          ))}
        </ol>
      ) : <p className="muted small">No data</p>}
    </section>
  );
}

function byVcenter(e: Entities): TopRow[] {
  const m = new Map<string, number>();
  for (const p of [...e.pools, ...e.farms]) if (p.vCenter && p.sessions != null) m.set(p.vCenter, (m.get(p.vCenter) ?? 0) + p.sessions);
  return [...m.entries()].map(([name, v]) => {
    const vc = e.vcenters.find((r) => (r.name ?? "").toLowerCase() === name.toLowerCase());
    return { k: name, name: shortHost(name), full: name, v, href: vc ? detailHref("vcenter", vc.id ?? vc.name) : hashFor({ page: "vcenters" }), level: vc?.level };
  });
}

/** The busiest farms by sessions, across every pod in scope. */
function farmRows(e: Entities): TopRow[] {
  return e.farms.map((f) => ({ k: f.podId + f.id, name: f.name, full: `${f.name} · ${f.podName}`, v: f.sessions, href: detailHref("farm", f.id), level: f.level }));
}

const SLICE_COLOR: Record<string, string> = { CONNECTED: "#1f9d55", DISCONNECTED: "#d64545", IDLE: "#d4a106", PENDING: "#8a94a6" };
function MixDonut({ title, field, counts }: { title: string; field: string; counts: ReachCount[] }) {
  const slices: Slice[] = counts.map((c) => ({ key: c.key, label: c.label, count: c.count, color: field === "state" ? SLICE_COLOR[c.key.toUpperCase()] : undefined }));
  return <Donut title={title} slices={slices} size={124} onSlice={(k) => { window.location.hash = hashFor({ page: "helpdesk", tab: "lookup", sub: `${field}:${k}` }); }} />;
}

export function VcGauges({ e }: { e: Entities }) {
  const t = e.totals, hosts = t.esxi.filter((h) => h.metrics);
  const avg = (k: "cpuPercent" | "memoryPercent") => {
    const v = hosts.map((h) => h.metrics![k]).filter((x): x is number => x != null);
    return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null;
  };
  const cap = t.datastores.reduce((n, d) => n + (d.capacityGb ?? 0), 0), free = t.datastores.reduce((n, d) => n + (d.freeGb ?? 0), 0);
  const vms = hosts.reduce((n, h) => n + (h.metrics!.vmCount ?? 0), 0);
  const tb = (gb: number) => (gb >= 1024 ? `${(gb / 1024).toFixed(1)} TB` : `${Math.round(gb)} GB`);
  const totals: [string, ReactNode, TabId, string?][] = [
    ["vCenters", t.vcenters.length, "vcenters"], ["ESXi Hosts", t.esxi.length, "esxi-hosts"], ["Datastores", t.datastores.length, "overview", "datastores"],
    ["VMs", vms || "–", "esxi-hosts"], ["Capacity", cap ? tb(cap) : "–", "overview", "datastores"], ["Free", cap ? tb(free) : "–", "overview", "datastores"]
  ];
  return (
    <section className="ch-card db-vc db-span4" aria-label="vCenter capacity">
      <div className="ch-card__head"><h3 className="ch-card__title">vCenter</h3></div>
      <div className="db-vc__row">
        <Gauge label="CPU" value={avg("cpuPercent")} href={hashFor({ page: "esxi-hosts" })} />
        <Gauge label="Memory" value={avg("memoryPercent")} href={hashFor({ page: "esxi-hosts" })} />
        <Gauge label="Storage" value={cap ? (100 * (cap - free)) / cap : null} warn={80} crit={90} href={hashFor({ page: "datastores" })} />
        <dl className="db-snap db-vc__tot">
          {totals.map(([l, v, page, tab]) => <div key={l}><dt>{l}</dt><dd><a href={hashFor({ page, tab } as Route)}>{v}</a></dd></div>)}
        </dl>
      </div>
    </section>
  );
}

export type { DetailKind };
