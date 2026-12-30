import { useEffect, useMemo, useRef, useState } from "react";
import { mb } from "../utils/size";
import { ViewTabs } from "../components/Sidebar";
import { api } from "../api/client";
import { ListHead, ListTable, type Col } from "../components/ListTable";
import "../styles/session.css";
import { stamp } from "../utils/tz";
import { Skeleton } from "../components/Skeleton";
import { useScope } from "../scope";
import { useEntities, useReachData } from "../utils/reachData";
import { useCan } from "../appAuthContext";
import { groupHref, hashFor } from "../nav";
import { DailyBars } from "../components/DailyBars";
import { StatStrip } from "../components/StatStrip";

/** Per-user session history (User page) and the Unique users report with its export (Reports). Read-only. */
export type ActSession = { id: string; pod: string | null; env: string | null; kind: string; desktop: string | null; machine: string | null; client: string | null; clientOs: string | null;
  protocol: string | null; state: string | null; startMs: number; start: string | null; end: string | null; open: boolean; durationS: number; disconnectedS: number };
export type ActMachine = { machine: string; pod: string | null; env: string | null; desktop: string | null; sessions: number; totalS: number; avgS: number; longestS: number; disconnectedS: number; first: string | null; last: string | null };
export type ActDay = { day: string; machine: string; pod: string | null; env: string | null; sessions: number; totalS: number; login: string | null; logoff: string | null; loginMs: number | null };
type UserRes = { rows: ActSession[]; machines: ActMachine[]; daily: ActDay[]; days: number; enabled: boolean; retentionDays: number; since: string | null; sessions: number; totalS: number; avgS: number };

export type ActUserRow = { sid: string; user: string; displayName: string | null; upn: string | null; domain: string | null; env: string; firstMs: number; lastMs: number; sessions: number;
  totalS: number; avgS: number; disconnectedS: number; desktops: string[]; pods: string[]; clients: string[]; adGroups: string[]; entitledDesktops: string[]; entitledGlobal: string[];
  entitledApps: string[]; appsUsed: string[]; activeDays?: number };
type DayStats = { peakUsers?: number; peakDay?: string | null; avgDailyUsers?: number };
type UsersRes = DayStats & { rows: ActUserRow[]; days: number; count: number; enabled: boolean; retentionDays: number; since: string | null; generatedAt: string };
export type ActDailyRow = { day: string; sid: string; user: string; displayName: string | null; env: string; sessions: number; minutes: number; avgMinutes: number };
type DailyWire = DayStats & { people: [string, string, string | null][]; rows: [string, number, string, number, number, number][]; days: number; count: number; users: number;
  enabled: boolean; since: string | null; generatedAt: string };
type DailyRes = Omit<DailyWire, "rows"> & { rows: ActDailyRow[] };
const unpack = (w: DailyWire): DailyRes => ({ ...w, rows: w.rows.map(([day, p, env, sessions, minutes, avgMinutes]) => {
  const [sid, user, displayName] = w.people[p] ?? ["", "", null];
  return { day, sid, user, displayName, env, sessions, minutes, avgMinutes };
}) });
export type ActPoolRow = { id: string; key: string; name: string; kind: string | null; env: string; localPools: number; users: number; sessions: number; activeDays: number;
  peakUsers: number; peakDay: string; minutes: number; avgMinutes: number };
export type ActPoolUserRow = { pool: string; sid: string; user: string; displayName: string | null; env: string; sessions: number; activeDays: number; lastDay: string;
  minutes: number; avgMinutes: number };
type PoolsRes = DayStats & { rows: ActPoolRow[]; users: ActPoolUserRow[] | null; ge: ActPoolRow | null; daily?: { day: string; users: number }[] | null;
  groups?: ActGroupRow[] | null; inactive?: ActInactiveRow[] | null; uniqueUsers?: number; days: number; count: number; enabled: boolean; since: string | null; generatedAt: string };
type IdleMachine = { id: string; name: string; state: string | null; podId: string; pod: string | null; env: string | null; poolId: string | null; pool: string | null;
  lastMs: number | null; sid: string | null; user: string | null; displayName: string | null };
type IdleRes = { rows: IdleMachine[]; days: number; count: number; inventoryAvailable: boolean; enabled: boolean; since: string | null; generatedAt: string };
type Status = { enabled: boolean; retentionDays: number; rows: number; open: number; oldestMs: number | null; newestMs: number | null; bytes: number; lastWriteMs: number | null; lastError: string | null };

export const dur = (s?: number | null) => {
  if (s == null) return "–";
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  return h < 48 ? `${h}h ${m % 60}m` : `${Math.floor(h / 24)}d ${h % 24}h`;
};
const list = (a: string[]) => (a.length > 2 ? `${a.slice(0, 2).join(", ")} +${a.length - 2}` : a.join(", "));
const DAYS = [7, 30, 60, 90, 180, 365];

function sessionCols(): Col<ActSession>[] {
  return [
    { key: "start", label: "Start", value: (r) => r.startMs, render: (r) => stamp(r.startMs) },
    { key: "end", label: "End", value: (r) => (r.open ? "Active" : r.end), render: (r) => (r.open ? "Active" : r.end ?? "–") },
    { key: "dur", label: "Duration", value: (r) => r.durationS, render: (r) => dur(r.durationS), num: true },
    { key: "disc", label: "Disconnected", value: (r) => r.disconnectedS, render: (r) => dur(r.disconnectedS), num: true },
    { key: "desktop", label: "Desktop", value: (r) => r.desktop },
    { key: "machine", label: "Machine", value: (r) => r.machine },
    { key: "pod", label: "Pod", value: (r) => r.pod },
    { key: "env", label: "Environment", value: (r) => r.env },
    { key: "client", label: "Client", value: (r) => r.client },
    { key: "os", label: "Client OS", value: (r) => r.clientOs, secondary: true },
    { key: "proto", label: "Protocol", value: (r) => r.protocol, secondary: true },
    { key: "state", label: "State", value: (r) => r.state, secondary: true }
  ];
}

const Chips = ({ v, set }: { v: number; set: (n: number) => void }) => (
  <div className="pr-bar">
    <div className="pr-chips" role="group" aria-label="Period">
      {DAYS.map((d) => <button key={d} type="button" className={`pr-chip${d === v ? " is-on" : ""}`} aria-pressed={d === v} onClick={() => set(d)}>{d} days</button>)}
    </div>
  </div>
);

const Tiles = ({ items }: { items: [string, string | number][] }) => <StatStrip stats={items.map(([label, value]) => ({ label, value }))} />;

function machineCols(): Col<ActMachine>[] {
  return [
    { key: "machine", label: "Machine", value: (r) => r.machine },
    { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
    { key: "total", label: "Time in period", value: (r) => r.totalS, render: (r) => dur(r.totalS), num: true },
    { key: "avg", label: "Average session", value: (r) => r.avgS, render: (r) => dur(r.avgS), num: true },
    { key: "longest", label: "Longest", value: (r) => r.longestS, render: (r) => dur(r.longestS), num: true },
    { key: "disc", label: "Disconnected", value: (r) => r.disconnectedS, render: (r) => dur(r.disconnectedS), num: true, secondary: true },
    { key: "first", label: "First login", value: (r) => r.first },
    { key: "last", label: "Last logoff", value: (r) => r.last },
    { key: "desktop", label: "Desktop", value: (r) => r.desktop },
    { key: "pod", label: "Pod", value: (r) => r.pod, secondary: true },
    { key: "env", label: "Environment", value: (r) => r.env, secondary: true }
  ];
}

function dayCols(): Col<ActDay>[] {
  return [
    { key: "day", label: "Date", value: (r) => r.day },
    { key: "machine", label: "Machine", value: (r) => r.machine },
    { key: "login", label: "Login", value: (r) => r.login },
    { key: "logoff", label: "Logoff", value: (r) => r.logoff },
    { key: "total", label: "Time", value: (r) => r.totalS, render: (r) => dur(r.totalS), num: true },
    { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
    { key: "pod", label: "Pod", value: (r) => r.pod, secondary: true },
    { key: "env", label: "Environment", value: (r) => r.env, secondary: true }
  ];
}

type View = "machines" | "daily" | "sessions";
const VIEWS: [View, string][] = [["machines", "By machine"], ["daily", "By day"], ["sessions", "Sessions"]];

/** User page > History: machines connected to with time per machine, login/logoff per day and machine, and every session. Export per view (admins). */
export function UserHistory({ sid, user }: { sid?: string | null; user: string }) {
  const can = useCan();
  const [days, setDays] = useState(30);
  const [view, setView] = useState<View>("machines");
  const [d, setD] = useState<UserRes | null | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  const qs = `days=${days}&user=${encodeURIComponent(user)}${sid ? "&sid=" + encodeURIComponent(sid) : ""}`;
  useEffect(() => {
    let live = true;
    setErr(null);
    api<UserRes>(`/api/reach/activity/user?${qs}`)
      .then((r) => live && setD(r), (e) => live && (setD(null), setErr(e instanceof Error ? e.message : String(e))));
    return () => { live = false; };
  }, [qs]);
  if (d === undefined) return <Skeleton rows={3} />;
  if (!d) return <p className="rr-reason">{err ?? "History is unavailable."}</p>;
  const nm = user.replace(/\W+/g, "-");
  const tools = can("users.export") ? <a className="btn btn--sm" href={`/api/reach/activity/user/export?${qs}&view=${view}`} download>Export</a> : null;
  return (
    <div className="rl pr">
      <Chips v={days} set={setDays} />
      <Tiles items={[["Machines", d.machines.length], ["Sessions", d.sessions], ["Total time", dur(d.totalS)], ["Average session", dur(d.avgS)], ["Recording", d.enabled ? "On" : "Off"], ["Recorded since", d.since ?? "–"]]} />
      <ViewTabs small label="User activity" active={view} onPick={(k) => setView(k as typeof view)} tabs={VIEWS.map(([k, l]) => ({ id: k, label: l }))} />
      <section className="pr-table">
        {view === "machines" ? (
          <ListTable id="hdk.u.machines" rows={d.machines} cols={machineCols()} rowKey={(r) => r.machine} initialSort={{ key: "total", desc: true }} csvName={`machines-${nm}`} tools={tools} empty="No machines recorded in this period." />
        ) : view === "daily" ? (
          <ListTable id="hdk.u.daily" rows={d.daily} cols={dayCols()} rowKey={(r) => r.day + r.machine} initialSort={{ key: "day", desc: true }} csvName={`daily-${nm}`} tools={tools} empty="No days recorded in this period." />
        ) : (
          <ListTable id="hdk.u.history" rows={d.rows} cols={sessionCols()} rowKey={(r) => r.id + r.startMs} initialSort={{ key: "start", desc: true }} csvName={`history-${nm}`} tools={tools} empty="No sessions recorded in this period." />
        )}
      </section>
    </div>
  );
}

function userCols(): Col<ActUserRow>[] {
  const l = (key: string, label: string, f: (r: ActUserRow) => string[], secondary = false): Col<ActUserRow> =>
    ({ key, label, value: (r) => f(r).join(", "), render: (r) => <span title={f(r).join(", ")}>{list(f(r))}</span>, items: f, secondary });
  return [
    { key: "user", label: "User", value: (r) => r.user, render: (r) => <a href={userHref(r.user)}>{r.user}</a> },
    { key: "name", label: "Display name", value: (r) => r.displayName },
    { key: "upn", label: "UPN", value: (r) => r.upn, secondary: true },
    { key: "env", label: "Environment", value: (r) => r.env },
    { key: "first", label: "First seen", value: (r) => r.firstMs, render: (r) => stamp(r.firstMs), secondary: true },
    { key: "last", label: "Last seen", value: (r) => r.lastMs, render: (r) => stamp(r.lastMs) },
    { key: "days", label: "Active days", value: (r) => r.activeDays ?? 0, num: true },
    { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
    { key: "total", label: "Time in period", value: (r) => r.totalS, render: (r) => dur(r.totalS), num: true },
    { key: "avg", label: "Average session", value: (r) => r.avgS, render: (r) => dur(r.avgS), num: true },
    { key: "disc", label: "Disconnected", value: (r) => r.disconnectedS, render: (r) => dur(r.disconnectedS), num: true, secondary: true },
    l("desktops", "Desktops used", (r) => r.desktops, true),
    l("pods", "Pods", (r) => r.pods, true),
    l("clients", "Clients", (r) => r.clients, true),
    l("groups", "AD groups", (r) => r.adGroups, true),
    l("ed", "Entitled desktops", (r) => r.entitledDesktops, true),
    l("eg", "Entitled global desktops", (r) => r.entitledGlobal, true),
    l("ea", "Entitled apps", (r) => r.entitledApps, true),
    l("au", "Apps used", (r) => r.appsUsed, true)
  ];
}

/** Reports > User Activity: unique users per environment with groups and apps, and the CSV export (all columns, audited). */
function dailyCols(): Col<ActDailyRow>[] {
  return [
    { key: "day", label: "Date", value: (r) => r.day },
    { key: "user", label: "User", value: (r) => r.user, render: (r) => <a href={userHref(r.user)}>{r.user}</a> },
    { key: "name", label: "Display name", value: (r) => r.displayName },
    { key: "env", label: "Environment", value: (r) => r.env },
    { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
    { key: "minutes", label: "Total minutes", value: (r) => r.minutes, render: (r) => r.minutes.toLocaleString(), num: true },
    { key: "avg", label: "Average minutes per session", value: (r) => r.avgMinutes, num: true }
  ];
}

function poolCols(label: string, open: (r: ActPoolRow) => void): Col<ActPoolRow>[] {
  return [
    { key: "name", label, value: (r) => r.name, render: (r) => <button type="button" className="ua-link" onClick={() => open(r)}>{r.name}</button> },
    { key: "env", label: "Environment", value: (r) => r.env },
    { key: "local", label: "Local pools", value: (r) => r.localPools, num: true },
    { key: "users", label: "Users", value: (r) => r.users, render: (r) => r.users.toLocaleString(), num: true },
    { key: "sessions", label: "Sessions", value: (r) => r.sessions, render: (r) => r.sessions.toLocaleString(), num: true },
    { key: "days", label: "Active days", value: (r) => r.activeDays, num: true },
    { key: "peak", label: "Peak daily users", value: (r) => r.peakUsers, render: (r) => r.peakUsers.toLocaleString(), num: true },
    { key: "peakDay", label: "Peak day", value: (r) => r.peakDay }
  ];
}

function poolUserCols(): Col<ActPoolUserRow>[] {
  return [
    { key: "user", label: "User", value: (r) => r.user, render: (r) => <a href={userHref(r.user)}>{r.user}</a> },
    { key: "name", label: "Display name", value: (r) => r.displayName },
    { key: "env", label: "Environment", value: (r) => r.env },
    { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
    { key: "days", label: "Active days", value: (r) => r.activeDays, num: true },
    { key: "last", label: "Last day", value: (r) => r.lastDay }
  ];
}

export type ActGroupRow = { sid: string; name: string; domain: string | null; members: number; truncated: boolean; active: number; pctActive: number | null };

function groupCols(): Col<ActGroupRow>[] {
  return [
    { key: "name", label: "AD group", value: (r) => r.name, render: (r) => <a href={groupHref(r.sid)}>{r.name}</a> },
    { key: "domain", label: "Domain", value: (r) => r.domain },
    { key: "members", label: "Members", value: (r) => r.members, render: (r) => `${r.members.toLocaleString()}${r.truncated ? "+" : ""}`, num: true },
    { key: "active", label: "Active members", value: (r) => r.active, render: (r) => r.active.toLocaleString(), num: true },
    { key: "pct", label: "% active", value: (r) => r.pctActive, render: (r) => (r.pctActive == null ? "–" : `${r.pctActive}%`), num: true }
  ];
}

export type ActInactiveRow = { user: string; displayName: string | null; sid: string | null; groups: string[]; lastMs: number | null; last: string | null };

function inactiveCols(): Col<ActInactiveRow>[] {
  return [
    { key: "user", label: "User", value: (r) => r.user, render: (r) => <a href={userHref(r.user)}>{r.user}</a> },
    { key: "name", label: "Display name", value: (r) => r.displayName },
    { key: "groups", label: "AD groups", value: (r) => r.groups.join(", "), items: (r) => r.groups },
    { key: "last", label: "Last session", value: (r) => r.last ?? "Never recorded", sort: (r) => r.lastMs ?? 0 }
  ];
}

function idleCols(): Col<IdleMachine>[] {
  return [
    { key: "name", label: "Machine", value: (r) => r.name },
    { key: "state", label: "State", value: (r) => r.state },
    { key: "pool", label: "Pool", value: (r) => r.pool ?? r.poolId },
    { key: "pod", label: "Pod", value: (r) => r.pod ?? r.podId },
    { key: "env", label: "Environment", value: (r) => r.env },
    { key: "last", label: "Last session", value: (r) => r.lastMs ?? 0, render: (r) => r.lastMs ? stamp(r.lastMs) : "Never recorded" },
    { key: "user", label: "Last user", value: (r) => r.user ?? r.sid, render: (r) => r.user ? <a href={userHref(r.user)}>{r.user}</a> : r.sid ?? "–", secondary: true },
    { key: "display", label: "Display name", value: (r) => r.displayName, secondary: true }
  ];
}

const userHref = (user: string) => hashFor({ page: "helpdesk", tab: "user", sub: user });
type RepView = "users" | "daily" | "idle" | "gdesk" | "gapp";
const REP_VIEWS: [RepView, string][] = [["users", "By user"], ["daily", "By day"], ["idle", "Idle machines"], ["gdesk", "By global desktop"], ["gapp", "By global app"]];
const POOL_KIND: Partial<Record<RepView, { kind: string; label: string; plural: string }>> = {
  gdesk: { kind: "desktop", label: "Global desktop", plural: "Global desktops" }, gapp: { kind: "application", label: "Global app", plural: "Global apps" } };
const EXPORT: Record<RepView, string> = { users: "export", daily: "daily/export", idle: "idle-machines/export", gdesk: "pools/export", gapp: "pools/export" };
type PoolTab = "users" | "groups" | "inactive";
const LS_VIEW = "hd.reports.users.view";

/** Reports > User Activity: per user (sessions, active days, time, groups, apps) or per user per day (sessions, minutes) over 7 / 30 / 90 days,
 *  in the top-bar scope. Each view exports every row (audited). */
export function UserActivityReport() {
  const scope = useScope();
  const { data: rd } = useReachData({ infra: true });
  const e = useEntities(rd);
  const scoped = scope.env !== "all" || scope.pod !== "all";
  const pods = useMemo(() => (scoped ? e.pods.map((p) => p.id) : []), [scoped, e.pods]);
  const waitScope = scoped && !rd.infra;
  const [days, setDays] = useState(() => { const n = Number(localStorage.getItem("hd.reports.users.days")); return DAYS.includes(n) ? n : 30; });
  const pickDays = (n: number) => { setDays(n); try { localStorage.setItem("hd.reports.users.days", String(n)); } catch { /* ignore */ } };
  const [view, setView] = useState<RepView>(() => { const v = localStorage.getItem(LS_VIEW); return v === "pools" ? "gdesk" : REP_VIEWS.some(([k]) => k === v) ? (v as RepView) : "users"; });
  const [ge, setGe] = useState<{ key: string; name: string } | null>(null);
  const [poolTab, setPoolTab] = useState<PoolTab>("users");
  const [q, setQ] = useState("");
  const [qd, setQd] = useState("");
  const pickView = (v: RepView) => { setView(v); setGe(null); setQ(""); setQd(""); try { localStorage.setItem(LS_VIEW, v); } catch { /* ignore */ } };
  const openPool = (r: ActPoolRow) => { setGe({ key: r.key, name: r.name }); setPoolTab("users"); setQ(""); setQd(""); };
  const pk = POOL_KIND[view];
  const [tick, setTick] = useState(0);
  useEffect(() => { const h = setTimeout(() => setQd(q.trim()), 300); return () => clearTimeout(h); }, [q]);
  const [res, setRes] = useState<{ key: string; data: UsersRes | DailyRes | PoolsRes | IdleRes | null } | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  const qs = `days=${days}&q=${encodeURIComponent(qd)}${pods.length ? "&pods=" + encodeURIComponent(pods.join(",")) : ""}`
    + (pk ? `&kind=${pk.kind}${ge ? "&ge=" + encodeURIComponent(ge.key) : ""}` : "");
  const path = view === "daily" ? "/api/reach/activity/daily" : view === "idle" ? "/api/reach/activity/idle-machines"
    : pk ? "/api/reach/activity/pools" : "/api/reach/activity/users";
  const key = `${path}?${qs}`;
  const fresh = useRef(false);
  useEffect(() => {
    if (waitScope) return;
    let live = true;
    setErr(null);
    const url = fresh.current ? `${key}&fresh=1` : key;
    fresh.current = false;
    api<UsersRes | DailyWire | PoolsRes | IdleRes>(url).then((r) => live && setRes({ key, data: "people" in r ? unpack(r) : r }), (x) => live && (setRes({ key, data: null }), setErr(x instanceof Error ? x.message : String(x))));
    return () => { live = false; };
  }, [key, tick, waitScope]);
  const d = res && res.key === key ? res.data : undefined;
  const where = scope.pod !== "all" ? e.pods.map((p) => p.name).join(", ") || "pod" : scope.env !== "all" ? scope.env : "all";
  const file = `${where.replace(/[^\w-]+/g, "-")}-${days}d`;
  const groupsTab = !!ge && poolTab === "groups";
  const inactiveTab = !!ge && poolTab === "inactive";
  const tools = <>
    {ge ? <button type="button" className="btn btn--sm" onClick={() => { setGe(null); setQ(""); setQd(""); }}>All {pk?.plural.toLowerCase()}</button> : null}
    {groupsTab || inactiveTab ? null : <label className="rl-sel">{view === "idle" ? "Machine" : pk && !ge ? pk.label : "User"} <input type="search" value={q} onChange={(x) => setQ(x.target.value)} /></label>}
    <a className="btn btn--sm" href={`/api/reach/activity/${EXPORT[view]}?${qs}${groupsTab ? "&tab=groups" : inactiveTab ? "&tab=inactive" : ""}`} download>Export</a>
  </>;
  const users = d && view === "users" ? (d as UsersRes) : null;
  const daily = d && view === "daily" ? (d as DailyRes) : null;
  const idle = d && view === "idle" ? (d as IdleRes) : null;
  const pools = d && pk ? (d as PoolsRes) : null;
  const one = pools && ge ? pools.users ?? [] : null;
  const sessions = users ? users.rows.reduce((n, r) => n + r.sessions, 0) : daily ? daily.rows.reduce((n, r) => n + r.sessions, 0)
    : one ? one.reduce((n, r) => n + r.sessions, 0) : pools ? pools.rows.reduce((n, r) => n + r.sessions, 0) : 0;
  const totalS = users ? users.rows.reduce((n, r) => n + r.totalS, 0) : daily ? daily.rows.reduce((n, r) => n + r.minutes * 60, 0) : 0;
  const st = (d ?? {}) as DayStats;
  const peak = (n?: number, day?: string | null) => `${(n ?? 0).toLocaleString()}${day ? ` · ${day.slice(5)}` : ""}`;
  const tiles: [string, string | number][] = pools && ge
    ? [[pk!.label, ge.name], ["Users", one!.length.toLocaleString()], ["Sessions", sessions.toLocaleString()], ["Peak daily users", peak(pools.ge?.peakUsers, pools.ge?.peakDay)],
       ["Inactive users", pools.inactive ? pools.inactive.length.toLocaleString() : "–"]]
    : pools
      ? [[pk!.plural, pools.count], ["Users", (pools.uniqueUsers ?? 0).toLocaleString()], ["Sessions", sessions.toLocaleString()],
         ["Peak daily users", peak(st.peakUsers, st.peakDay)], ["Average daily users", (st.avgDailyUsers ?? 0).toLocaleString()]]
      : idle ? [["Idle machines", idle.count.toLocaleString()], ["Inventory", idle.inventoryAvailable ? "Available" : "Unavailable"],
         ["Window", `${idle.days} days`], ["Recording", idle.enabled ? "On" : "Off"]]
      : [["Users", (users ? users.count : daily ? daily.users : 0).toLocaleString()], ["Sessions", sessions.toLocaleString()],
         ["Average session", dur(sessions ? Math.round(totalS / sessions) : 0)], ["Peak daily users", peak(st.peakUsers, st.peakDay)],
         ["Average daily users", (st.avgDailyUsers ?? 0).toLocaleString()]];
  return (
    <div className="rl pr">
      <ListHead title="User Activity" onRefresh={() => { fresh.current = true; setTick((n) => n + 1); }} />
      <div className="ua-bar"><Chips v={days} set={pickDays} />{d?.since ? <span className="ua-since">Recorded since {d.since}</span> : null}</div>
      <ViewTabs small label="User activity view" active={view} onPick={(k) => pickView(k as RepView)} tabs={REP_VIEWS.map(([k, l]) => ({ id: k, label: l }))} />
      {d === undefined ? <Skeleton rows={5} /> : !d ? <p className="rr-reason">{err ?? "User activity is unavailable."}</p> : (
        <>
          <Tiles items={tiles} />
          {pools && ge && pools.daily ? (
            <section className="panel ua-chart"><div className="panel__head">Unique users per day</div>
              <DailyBars rows={pools.daily} series={[{ key: "users", color: "var(--navy, #0b2a4a)", label: "Unique users" }]} label="Unique users per day" unit="Users" /></section>
          ) : null}
          {pools && ge ? <ViewTabs small label={`${pk!.label} detail`} active={poolTab} onPick={(k) => setPoolTab(k as PoolTab)} tabs={[{ id: "users", label: "Users" }, { id: "groups", label: "AD groups" }, { id: "inactive", label: "Inactive" }]} /> : null}
          <section className="pr-table">
            {users ? (
              <ListTable id="rep.users.v2" rows={users.rows} cols={userCols()} rowKey={(r) => r.sid} initialSort={{ key: "user" }} csvName={`users-${file}`}
                rowHref={(r) => userHref(r.user)} tools={tools} empty="No users recorded in this period." />
            ) : daily ? (
              <ListTable id="rep.users.daily" rows={daily.rows} cols={dailyCols()} rowKey={(r) => r.sid + r.day} initialSort={{ key: "day", desc: true }} csvName={`user-sessions-by-day-${file}`}
                rowHref={(r) => userHref(r.user)} tools={tools} empty="No sessions recorded in this period." />
            ) : idle ? (
              <ListTable id="rep.users.idle" rows={idle.rows} cols={idleCols()} rowKey={(r) => r.podId + "|" + r.id} initialSort={{ key: "last" }}
                csvName={`idle-machines-${file}`} tools={tools}
                empty={idle.inventoryAvailable ? "No idle machines in this period." : "Machine inventory is unavailable."} />
            ) : groupsTab ? (
              <ListTable id="rep.users.poolgroups" rows={pools!.groups ?? []} cols={groupCols()} rowKey={(r) => r.sid} initialSort={{ key: "members", desc: true }}
                csvName={`${pk!.kind}-${ge!.name.replace(/[^\w-]+/g, "-")}-ad-groups-${file}`} rowHref={(r) => groupHref(r.sid)} tools={tools}
                empty={pools!.groups ? "No AD groups entitled to this pool." : "No AD group data."} />
            ) : inactiveTab ? (
              <ListTable id="rep.users.poolinactive" rows={pools!.inactive ?? []} cols={inactiveCols()} rowKey={(r) => r.user} initialSort={{ key: "last" }}
                csvName={`${pk!.kind}-${ge!.name.replace(/[^\w-]+/g, "-")}-inactive-users-${file}`} rowHref={(r) => userHref(r.user)} tools={tools}
                empty={pools!.inactive ? "Every entitled member used this pool in this period." : "No AD group data."} />
            ) : one ? (
              <ListTable id="rep.users.pool" rows={one} cols={poolUserCols()} rowKey={(r) => r.sid} initialSort={{ key: "sessions", desc: true }}
                csvName={`${pk!.kind}-${ge!.name.replace(/[^\w-]+/g, "-")}-users-${file}`} rowHref={(r) => userHref(r.user)} tools={tools} empty="No sessions in this pool in this period." />
            ) : pools ? (
              <ListTable id={`rep.users.${view}`} rows={pools.rows} cols={poolCols(pk!.label, openPool)} rowKey={(r) => r.key} initialSort={{ key: "users", desc: true }}
                csvName={`${pk!.kind}s-${file}`} tools={tools} empty={`No ${pk!.label.toLowerCase()} sessions recorded in this period.`} />
            ) : null}
          </section>
        </>
      )}
    </div>
  );
}

/** Settings > General: recording on/off, retention and store size. */
export function ActivitySettingsCard({ onError }: { onError?: (m: string | null) => void }) {
  const [st, setSt] = useState<Status | null>(null);
  const [ret, setRet] = useState("");
  const [busy, setBusy] = useState(false);
  const load = () => api<Status>("/api/reach/activity/status").then((s) => { setSt(s); setRet(String(s.retentionDays)); }, () => setSt(null));
  useEffect(() => { void load(); }, []);
  const save = async (b: { enabled?: boolean; retentionDays?: number }) => {
    setBusy(true); onError?.(null);
    try { await api<Status>("/api/reach/activity/settings", { method: "PUT", body: JSON.stringify(b) }); await load(); }
    catch (e) { onError?.(e instanceof Error ? e.message : "Save failed"); }
    finally { setBusy(false); }
  };
  if (!st) return null;
  const n = Number(ret);
  const bad = !Number.isInteger(n) || n < 1 || n > 3650;
  return (
    <section className="card design-b-card st-card">
      <h3 className="st-card__title">User activity</h3>
      <p className="st-row">
        <span className="muted small">Record user sessions</span>
        <input type="checkbox" aria-label="Record user sessions" checked={st.enabled} disabled={busy} onChange={(e) => void save({ enabled: e.target.checked })} />
      </p>
      <p className="st-row">
        <span className="muted small">Keep days</span>
        <input className="input" style={{ width: 90 }} inputMode="numeric" aria-label="Keep days" value={ret} onChange={(e) => setRet(e.target.value)} aria-invalid={bad} />
        <button type="button" className="btn btn--primary btn--sm" disabled={busy || bad || ret === String(st.retentionDays)} onClick={() => void save({ retentionDays: n })}>Save</button>
      </p>
      <dl className="st-kv">
        <dt>Sessions stored</dt><dd>{st.rows.toLocaleString()}</dd>
        <dt>Open sessions</dt><dd>{st.open.toLocaleString()}</dd>
        <dt>Size</dt><dd>{mb(st.bytes)}</dd>
        <dt>Last write</dt><dd>{st.lastWriteMs != null ? `${st.lastWriteMs.toLocaleString()} ms` : "–"}</dd>
        {st.lastError ? <><dt>Last error</dt><dd className="st-kv__wide">{st.lastError}</dd></> : null}
      </dl>
    </section>
  );
}
