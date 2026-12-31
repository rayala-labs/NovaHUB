import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ViewTabs } from "../components/Sidebar";
import { UserCell } from "../components/UserCell";
import { api, fetchEvents, fetchMachineDetail, fetchMachines, fetchReachLogon, fetchReachUag, fetchSessionDetail, fetchSessions, peek, searchPeople } from "../api/client";
import type { ReachLogonRow } from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { consoleUrl, ListTable, StatusIcon, type ActionLink, type Col } from "../components/ListTable";
import { Sparkline } from "../components/StatStrip";
import { usePageActions } from "../utils/pageActions";
import "../styles/session.css";
import { Skeleton } from "../components/Skeleton";
import { hashFor, detailHref } from "../nav";
import { matchMachine, matchSession, personKeys } from "../utils/lookupMatch";
import type { AuditEventRow, MachineDetail, MachineRow, Person, SessionDetail, SessionMetricKey, SessionObservation, SessionRow } from "../types";
import { poll, same } from "../utils/poll";
import { REFRESH_MS, useEntities, useReachData } from "../utils/reachData";
import { machineLevel, PROBLEM_STATES } from "./EnvironmentLists";
import { UserTimeline } from "./HistoryViews";
import { UserHistory } from "./UserActivity";
import { nameOr } from "../utils/nameOr";
import { AccountHealth, Ents, HealthPill } from "./AccountHealth";
import { SessionProcesses, VmServices } from "../components/RemoteReadPanel";
import { ActionLog, AdUnlockButton, FslogixPanel, MachineActions, SessionActions, TemplatesEditor, useHdCanEnd } from "../components/HelpdeskActions";
import { ScreenConnectMenu } from "../components/ScreenConnect";
import { protoText, sessionHref, statePill, userKey, userTitle, vsphereVmUrl } from "../utils/sessionLinks";
import { gwInfo, gwLabel, gwTitle, useGatewayNames } from "../utils/gatewayNames";
import { stamp, tzFmt, zoneLabel } from "../utils/tz";
import { safeExternalUrl } from "../utils/externalUrl";

/** Help Desk: service-desk lookup. Actions (log off, reset, message…) run with the admin's own Horizon login, never the read-only service account. */
const go = (tab: string, sub?: string) => hashFor({ page: "helpdesk", tab, sub });
const pretty = (s?: string | null) => (s ? s.replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase()) : "–");
const lc = (s?: string | null) => (s ?? "").toLowerCase();
const LOGON_FAIL = /(LOGON|LOGIN|AUTH)[A-Z_]*(FAIL|DENIED|REJECT)|(FAIL|DENIED)[A-Z_]*(LOGON|LOGIN|AUTH)/i;
const sessionLevel = (s: SessionRow) => (s.sessionState === "DISCONNECTED" ? "warn" : s.sessionState === "CONNECTED" ? "ok" : "unknown");

function useLive<T>(fn: () => Promise<T>, ms = REFRESH_MS, enabled = true) {
  const [v, setV] = useState<T | undefined>(() => (enabled ? peek(fn) : undefined));
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    const load = () => fn().then((r) => { if (live) { setV((p) => same(p, r)); setErr(null); } }).catch((e) => live && setErr(e instanceof Error ? e.message : String(e)));
    void load();
    const stop = poll(load, ms);
    return () => { live = false; stop(); };
  }, [fn, ms, enabled]);
  return { v, err };
}
const allSessions = () => fetchSessions();
const events24 = () => fetchEvents(24);
const events7d = () => fetchEvents(168);
/** Audit events are a slow Connection Server query (20-40 s on a large pod); read them every 5 minutes. */
const EVENTS_MS = 300_000;
/** Horizon's machine inventory has no vCPU count, and this app does not read vCenter VMs (read-only, no vCenter credential). */
const NO_CPU = "Not reported by Horizon (vCenter VM data isn't read)";

/** The AD tab as one sectioned table (same table styling as the other Help Desk tabs). */
function KvTable({ label, groups }: { label: string; groups: [string, [string, ReactNode][]][] }) {
  return (
    <table className="es-t es-t--tight hd-kv" aria-label={label}>
      <tbody>
        {groups.map(([t, rows]) => [
          <tr key={t} className="es-t__sec"><td colSpan={2}>{t}</td></tr>,
          ...rows.map(([k, v]) => <tr key={t + k}><th scope="row">{k}</th><td>{v === null || v === undefined || v === "" ? "–" : v}</td></tr>)
        ])}
      </tbody>
    </table>
  );
}

export function sessionCols(): Col<SessionRow>[] {
  return [
    { key: "status", label: "", value: (r) => r.sessionState, render: (r) => <StatusIcon level={sessionLevel(r)} />, width: 36 },
    { key: "user", label: "User", value: (r) => r.userName, render: (r) => <UserCell r={r} href={go("user", userKey(r.userName))} /> },
    { key: "machine", label: "Machine", value: (r) => r.machineName, render: (r) => <a className="rl-link" href={go("session", r.id)}>{r.machineName ?? r.id}</a> },
    { key: "desktop", label: "Desktop / App", value: (r) => r.desktopName ?? r.poolName },
    { key: "state", label: "State", value: (r) => pretty(r.sessionState), render: (r) => { const p = statePill(r.sessionState); return <span className={p.cls}>{p.text}</span>; } },
    { key: "protocol", label: "Protocol", value: (r) => protoText(r.protocol) },
    { key: "duration", label: "Duration", value: (r) => r.duration, secondary: false },
    { key: "pod", label: "Pod", value: (r) => r.podName },
    { key: "client", label: "Client", value: (r) => r.clientName, secondary: true },
    { key: "clientver", label: "Client version", value: (r) => r.clientVersion, secondary: true },
    { key: "gateway", label: "Gateway", value: (r) => gwLabel(r.gatewayHost ?? r.gatewayAddress), render: (r) => <span title={gwTitle(r.gatewayHost ?? r.gatewayAddress)}>{gwLabel(r.gatewayHost ?? r.gatewayAddress)}</span>, secondary: true },
    { key: "start", label: "Start", value: (r) => r.startTime, secondary: true }
  ];
}
function machineCols(): Col<MachineRow>[] {
  return [
    { key: "status", label: "", value: (r) => ({ down: 0, warn: 1, ok: 2, unknown: 3 })[machineLevel(r.state)], render: (r) => <StatusIcon level={machineLevel(r.state)} />, width: 36 },
    { key: "name", label: "Machine", value: (r) => r.name, render: (r) => <a className="rl-link" href={go("machine", r.id)}>{r.name ?? r.id}</a> },
    { key: "state", label: "State", value: (r) => pretty(r.state) },
    { key: "user", label: "User", value: (r) => r.userName, render: (r) => <UserCell r={r} /> },
    { key: "pool", label: "Pool", value: (r) => r.poolName },
    { key: "agent", label: "Agent", value: (r) => r.agentVersion },
    { key: "os", label: "OS", value: (r) => r.operatingSystem, secondary: true },
    { key: "dns", label: "DNS Name", value: (r) => r.dnsName, secondary: true }
  ];
}
function eventCols(): Col<AuditEventRow>[] {
  return [
    { key: "time", label: "Time", value: (r) => r.timeMs ?? r.time, render: (r) => (r.timeMs != null ? stamp(r.timeMs) : r.time ?? "–") },
    { key: "sev", label: "", value: (r) => r.severity, render: (r) => <StatusIcon level={/ERROR|AUDIT_FAIL/i.test(r.severity ?? "") ? "down" : /WARN/i.test(r.severity ?? "") ? "warn" : "ok"} />, width: 36 },
    { key: "type", label: "Type", value: (r) => pretty(r.eventType) },
    { key: "user", label: "User", value: (r) => r.userName, render: (r) => <UserCell r={r} /> },
    { key: "machine", label: "Machine", value: (r) => r.machineName },
    { key: "message", label: "Message", value: (r) => r.message },
    { key: "pod", label: "Pod", value: (r) => r.pod, secondary: true }
  ];
}

function Panel({ title, children, open = true, count }: { title: string; children: ReactNode; open?: boolean; count?: number }) {
  return (
    <details className="rl-panel" open={open}>
      <summary>{title}{count != null ? <span className="rl-panel__n">{count}</span> : null}</summary>
      <div className="rl-panel__body">{children}</div>
    </details>
  );
}
/** Directory people per query, cached for the session (read-only Horizon AD lookup). */
const PEOPLE = new Map<string, Promise<Person[]>>();
const peopleFor = (q: string) => {
  const k = q.trim().toLowerCase();
  if (!PEOPLE.has(k)) PEOPLE.set(k, searchPeople(q.trim(), 25).catch(() => { PEOPLE.delete(k); return [] as Person[]; }));
  return PEOPLE.get(k)!;
};
function Search({ initial, options }: { initial?: string; options?: string[] }) {
  const [q, setQ] = useState(initial ?? "");
  useEffect(() => setQ(initial ?? ""), [initial]);
  const submit = (e: FormEvent) => { e.preventDefault(); const t = q.trim(); location.hash = go("lookup", t || undefined); };
  return (
    <form className="hdk-search" role="search" onSubmit={submit}>
      <input className="hdk-search__input" type="search" list="hdk-suggest" value={q} onChange={(e) => setQ(e.target.value)} placeholder="User, machine or session" aria-label="Search user, machine or session" autoFocus />
      <button type="submit" className="btn btn--primary">Search</button>
      {options?.length && q.trim().length >= 2 ? <datalist id="hdk-suggest">{options.filter((o) => o.toLowerCase().includes(q.trim().toLowerCase())).slice(0, 12).map((o) => <option key={o} value={o} />)}</datalist> : null}
    </form>
  );
}

type Tile = "active" | "disconnected" | "problems" | "failures";
/** Drill-down filters from the Dashboard donuts: state:DISCONNECTED, protocol:BLAST, client:Windows, gateway:uag01, pod:..., pool:... */
const FIELD_Q = /^(state|protocol|client|gateway|pod|pool|type):(.+)$/i;
const FIELDS: Record<string, (s: SessionRow) => (string | undefined)[]> = {
  state: (s) => [s.sessionState], protocol: (s) => [s.protocol], client: (s) => [s.clientOs], gateway: (s) => [s.gatewayHost, s.gatewayAddress, s.gatewayHost ?? s.gatewayAddress ? gwLabel(s.gatewayHost ?? s.gatewayAddress) : undefined, s.gatewayHost ? undefined : "direct"],
  pod: (s) => [s.podName], pool: (s) => [s.poolName, s.desktopName], type: (s) => [s.sessionType]
};

function Lookup({ q }: { q?: string }) {
  const sessions = useLive(allSessions);
  const machines = useLive(fetchMachines);
  const events = useLive(events24, EVENTS_MS);
  const [tile, setTile] = useState<Tile>("active");
  const [people, setPeople] = useState<Person[] | null>(null);
  useEffect(() => {
    setPeople(null);
    if (!q || q.length < 2) return;
    let live = true;
    peopleFor(q).then((p) => live && setPeople(p));
    return () => { live = false; };
  }, [q]);
  const field = FIELD_Q.exec(q ?? "");
  const free = q && !field ? q : "";
  const keys = useMemo(() => personKeys(free, people), [free, people]);
  const S0 = sessions.v ?? [], M0 = machines.v ?? [], E0 = events.v ?? [];
  // One box filters everything below, the cards included.
  const S = free ? S0.filter((s) => matchSession(s, free, keys)) : S0;
  const M = free ? M0.filter((m) => matchMachine(m, free, keys)) : M0;
  const E = free ? E0.filter((e) => matchSession({ userName: e.userName, machineName: e.machineName }, free, keys)) : E0;
  const suggest = useMemo(() => [...new Set([...S0.map((s) => s.userName), ...S0.map((s) => s.machineName), ...M0.map((m) => m.name)].filter((x): x is string => !!x))].sort(), [S0, M0]);
  const problems = M.filter((m) => PROBLEM_STATES.has((m.state ?? "").toUpperCase()));
  const failures = E.filter((e) => LOGON_FAIL.test(e.eventType ?? ""));
  const counts: Record<Tile, number | undefined> = {
    active: sessions.v ? S.filter((s) => s.sessionState === "CONNECTED").length : undefined,
    disconnected: sessions.v ? S.filter((s) => s.sessionState === "DISCONNECTED").length : undefined,
    problems: machines.v ? problems.length : undefined,
    failures: events.v ? failures.length : undefined
  };
  const labels: Record<Tile, string> = { active: "Active sessions", disconnected: "Disconnected", problems: "Problem machines", failures: "Logon failures (24h)" };
  const gwv = useGatewayNames(((sessions.v ?? []) as SessionRow[]).map((x) => x.gatewayHost ?? x.gatewayAddress));
  const sCols = useMemo(sessionCols, [gwv]), mCols = useMemo(machineCols, []), eCols = useMemo(eventCols, []);
  const t = lc(field ? field[2] : q);
  if (q && field) {
    const pick = FIELDS[field[1].toLowerCase()];
    const rows = S.filter((s) => pick(s).some((x) => lc(x).replace(/[\s_-]/g, "") === t.replace(/[\s_-]/g, "") || (t.length > 2 && lc(x).includes(t))));
    return (
      <>
        <Search initial={q} options={suggest} />
        <Panel title={`Sessions · ${field[1]} ${field[2]}`} count={sessions.v ? rows.length : undefined}>
          {!sessions.v ? <Skeleton rows={6} /> : <ListTable id="hdk.f.sessions" rows={rows} cols={sCols} rowKey={(r) => r.id} rowHref={sessionHref} initialSort={{ key: "user" }} csvName="sessions" empty="No matching sessions." />}
        </Panel>
      </>
    );
  }
  const tiles = (
    <>
      <div className="hdk-tiles">
        {(Object.keys(labels) as Tile[]).map((k) => (
          <button key={k} type="button" className={"hdk-tile" + (tile === k ? " is-on" : "") + (k !== "active" && (counts[k] ?? 0) > 0 ? " is-warn" : "")} onClick={() => setTile(k)} aria-pressed={tile === k}>
            <span className="hdk-tile__n">{counts[k] ?? "–"}</span><span className="hdk-tile__l">{labels[k]}</span>
          </button>
        ))}
      </div>
      <div className="rl-table-card">
        {tile === "active" || tile === "disconnected" ? (
          !sessions.v ? <Skeleton rows={6} /> : <ListTable id="hdk.sessions" rows={S.filter((s) => s.sessionState === (tile === "active" ? "CONNECTED" : "DISCONNECTED"))} cols={sCols} rowKey={(r) => r.id} initialSort={{ key: "user" }} csvName={tile + "-sessions"} rowHref={sessionHref} empty={free ? "No matching sessions." : undefined} />
        ) : tile === "problems" ? (
          !machines.v ? <Skeleton rows={6} /> : <ListTable id="hdk.problems" rows={problems} cols={mCols} rowKey={(r) => r.id} initialSort={{ key: "status" }} csvName="problem-machines" empty="No problem machines." />
        ) : !events.v ? <Skeleton rows={6} /> : <ListTable id="hdk.failures" rows={failures} cols={eCols} rowKey={(r) => (r.id ?? "") + (r.timeMs ?? "")} initialSort={{ key: "time", desc: true }} csvName="logon-failures" empty="No logon failures in 24h." />}
      </div>
    </>
  );
  const loaded = !!sessions.v && !!machines.v && (people !== null || (q ?? "").length < 2);
  const none = free && loaded && !S.length && !M.length && !(people ?? []).length;
  return (
    <>
      <Search initial={q} options={suggest} />
      {none ? <div className="hdk-empty">No matches for "{free}"</div> : free ? (
        <>
          {people && people.length ? (
            <Panel title="Users" count={people.length}>
              <ul className="hdk-people">{people.map((p) => <li key={p.id}><a className="rl-link" href={go("user", p.loginName ?? p.name ?? p.id)}>{p.displayName ?? p.name ?? p.loginName}</a> <span className="muted small">{[p.loginName, p.domain, p.email].filter(Boolean).join(" · ")}</span></li>)}</ul>
            </Panel>
          ) : null}
          {tiles}
          <Panel title="Machines and assignments" count={machines.v ? M.length : undefined}>
            <ListTable id="hdk.q.machines" rows={M} cols={mCols} rowKey={(r) => r.id} initialSort={{ key: "name" }} csvName="machines" empty="No matching machines." />
          </Panel>
        </>
      ) : tiles}
      {sessions.err && !sessions.v ? <div className="error banner">{sessions.err}</div> : null}
    </>
  );
}

function useLogon(enabled: boolean) {
  const r = useLive(fetchReachLogon, REFRESH_MS * 2, enabled);
  return useMemo(() => (r.v?.pods ?? []).flatMap((p) => p.rows.map((x) => ({ ...x, pod: p.podName }))), [r.v]);
}
function logonCols(): Col<ReachLogonRow & { pod: string }>[] {
  return [
    { key: "status", label: "", value: (r) => r.level, render: (r) => <StatusIcon level={r.level} />, width: 36 },
    { key: "time", label: "Time", value: (r) => r.timeCt },
    { key: "user", label: "User", value: (r) => r.user },
    { key: "total", label: "Total (s)", value: (r) => r.totalSeconds, num: true },
    ...["brokering", "profile", "gpo", "shell"].map((k) => ({ key: k, label: pretty(k === "gpo" ? "GPO" : k), num: true, value: (r: ReachLogonRow) => r.segments.find((s) => s.key.toLowerCase().includes(k))?.seconds ?? null })),
    { key: "pod", label: "Pod", value: (r) => r.pod, secondary: true }
  ] as Col<ReachLogonRow & { pod: string }>[];
}

type UserAcct = { sid?: string | null; found: boolean; status: string; sam?: string | null; displayName?: string | null; mail?: string | null; upn?: string | null; enabled?: boolean;
  locked?: boolean; disabled?: boolean; passwordExpired?: boolean; passwordNeverExpires?: boolean; passwordExpiresUtc?: string | null; passwordDaysLeft?: number | null;
  pwdLastSetUtc?: string | null; lastLogonUtc?: string | null; badPwdCount?: number | null; badPasswordTimeUtc?: string | null; accountExpiresUtc?: string | null; lockoutTimeUtc?: string | null };
type UserAcctRes = { available: boolean; reason?: string | null; domainController?: string | null; domain?: string | null; account?: UserAcct | null; expiringDays: number };
const fetchUserAccount = (u: string) => api<UserAcctRes>("/api/helpdesk/user-account?user=" + encodeURIComponent(u));
/** One user's sessions from the server (cache first, then every pod live, in parallel). */
type PodState = { name: string; state: "ok" | "timeout" | "error"; ms: number };
type UserSess = { user: { login: string | null; sid: string | null; upn: string | null; sam: string | null }; sessions: SessionRow[]; pods: PodState[]; complete: boolean; source: "cache" | "live"; ms: number };
const fetchUserSessions = (user: string, mode: "cache" | "live", sid?: string | null) =>
  api<UserSess>(`/api/helpdesk/user-sessions?user=${encodeURIComponent(user)}&mode=${mode}${sid ? "&sid=" + encodeURIComponent(sid) : ""}`);
/** Shows cached rows at once; `done` turns true only when the live read has an answer (or a timeout) from every pod. */
function useUserSessions(user: string, sid?: string | null) {
  const [st, setSt] = useState<{ rows: SessionRow[]; pods: PodState[]; done: boolean; login: string | null; sid: string | null }>({ rows: [], pods: [], done: false, login: null, sid: null });
  useEffect(() => {
    let live = true;
    setSt({ rows: [], pods: [], done: false, login: null, sid: null });
    fetchUserSessions(user, "cache", sid).then((r) => live && setSt((p) => (p.done ? p : { ...p, rows: r.sessions, login: r.user.login, sid: r.user.sid }))).catch(() => undefined);
    const load = () => fetchUserSessions(user, "live", sid)
      .then((r) => live && setSt({ rows: r.sessions, pods: r.pods, done: true, login: r.user.login, sid: r.user.sid }))
      .catch(() => live && setSt((p) => ({ ...p, done: true, pods: [{ name: "Horizon", state: "error", ms: 0 }] })));
    void load();
    const stop = poll(load, REFRESH_MS);
    return () => { live = false; stop(); };
  }, [user, sid]);
  return st;
}
const yesNo = (v?: boolean | null) => (v == null ? null : v ? "Yes" : "No");

/** One user, in the same layout as the session and machine views. Writes only through Help Desk actions. */
function UserView({ id }: { id: string }) {
  const can = useCan();
  const machines = useLive(fetchMachines);
  const logon = useLogon(can("insights.read"));
  const events = useLive(events7d, EVENTS_MS);
  const key = userKey(id);
  const [tab, setTab] = useState<"sessions" | "history" | "entitlements" | "machines" | "profile" | "events" | "ad" | "actions">("sessions");
  const canAct = useHdCanEnd();
  const [entCount, setEntCount] = useState<number | undefined>(undefined);
  const [acct, setAcct] = useState<UserAcctRes | null | undefined>(undefined);
  const [acctErr, setAcctErr] = useState<string | null>(null);
  const [person, setPerson] = useState<Person | null | undefined>(undefined);
  const [personSid, setPersonSid] = useState<string | null>(null);
  const us = useUserSessions(id, personSid);
  // Machine / pod / pool from the machines list when the session read has only the machine id (actions need the pod).
  const mine = useMemo(() => {
    const byId = new Map((machines.v ?? []).map((m) => [m.id.toLowerCase(), m]));
    return us.rows.map((s) => {
      const m = s.machineId ? byId.get(s.machineId.toLowerCase()) : undefined;
      return m ? { ...s, machineName: s.machineName ?? m.name ?? m.dnsName, podId: s.podId ?? m.podId, podName: s.podName ?? m.podName, poolName: s.poolName ?? m.poolName } : s;
    });
  }, [us.rows, machines.v]);
  const [selId, setSelId] = useState<string | null>(null);
  const fullName = us.login ?? (id.includes("\\") ? id : null);
  useEffect(() => {
    setAcct(undefined); setPerson(undefined);
    fetchUserAccount(fullName ?? key).then(setAcct).catch((e) => { setAcct(null); setAcctErr(e instanceof Error ? e.message : String(e)); });
    searchPeople(key, 10).then((ps) => setPerson(ps.find((p) => userKey(p.loginName ?? p.name) === key) ?? null)).catch(() => setPerson(null));
  }, [key, fullName]);
  useEffect(() => { const x = person?.id; if (x && /^S-1-/i.test(x)) setPersonSid(x); }, [person?.id]);
  const myMachines = useMemo(() => {
    const ids = new Set(mine.map((s) => s.machineId).filter(Boolean));
    return (machines.v ?? []).filter((m) => userKey(m.userName) === key || ids.has(m.id));
  }, [machines.v, mine, key]);
  const myLogon = logon.filter((r) => userKey(r.user) === key);
  // A user's events by SID (Horizon events carry the display name, so a name filter misses them), all pods, 7 days.
  const sid = [acct?.account?.sid, person?.id, us.sid, mine.find((s) => s.userId)?.userId].find((x) => !!x && /^S-1-/i.test(x)) ?? undefined;
  const [sidEvents, setSidEvents] = useState<AuditEventRow[] | null>(null);
  useEffect(() => { setSidEvents(null); if (sid) fetchEvents(168, sid).then(setSidEvents).catch(() => setSidEvents(null)); }, [sid]);
  const myEvents = sidEvents ?? (events.v ?? []).filter((e) => userKey(e.userName) === key || (!!sid && (e.userId ?? "").toLowerCase() === sid.toLowerCase()));
  const a = acct?.account ?? null;
  const display = a?.displayName ?? person?.displayName ?? person?.name ?? null;
  // NETBIOS\\sam from the domain config (Horizon's people search gives the DNS name)
  const login = fullName ?? key;
  const netbios = login.includes("\\") ? login.split("\\")[0] : null;
  const timedOut = us.pods.filter((p) => p.state !== "ok");
  const days = a?.passwordDaysLeft;
  const pwdLvl: Lvl = !a?.found ? "unknown" : a.passwordNeverExpires ? "ok" : a.passwordExpired ? "down" : days != null && days <= (acct?.expiringDays ?? 14) ? "warn" : "ok";
  const tiles: MetricTile[] = [
    { label: "Locked", value: a?.found ? yesNo(a.locked) : null, level: a?.found ? (a.locked ? "down" : "ok") : "unknown" },
    { label: "Enabled", value: a?.found ? yesNo(a.enabled ?? !a.disabled) : null, level: a?.found ? (a.disabled ? "down" : "ok") : "unknown" },
    { label: "Password last set", value: a?.found ? ctTime(a.pwdLastSetUtc) : null, level: "unknown" },
    { label: "Password expires", value: !a?.found ? null : a.passwordNeverExpires ? "Never" : a.passwordExpired ? "Expired" : days != null ? `${days} days` : null,
      unit: a?.found && !a.passwordNeverExpires && a.passwordExpiresUtc ? ctTime(a.passwordExpiresUtc) : undefined, level: pwdLvl },
    { label: "Bad password count", value: a?.found && a.badPwdCount != null ? String(a.badPwdCount) : null, level: !a?.found || a.badPwdCount == null ? "unknown" : a.badPwdCount >= 3 ? "warn" : "ok" },
    { label: "Last logon", value: a?.found ? ctTime(a.lastLogonUtc) : null, level: "unknown" }
  ];
  const disc = mine.filter((s) => s.sessionState === "DISCONNECTED").length;
  const badMachines = myMachines.filter((m) => m.inMaintenanceMode || PROBLEM_STATES.has((m.state ?? "").toUpperCase()));
  const logonFails = myEvents.filter((e) => LOGON_FAIL.test(e.eventType ?? "")).length;
  const adRead = !!acct?.available;
  const acctWord = !adRead ? "Not read" : !a?.found ? "Not found" : a.locked ? "Locked" : a.disabled ? "Disabled" : a.passwordExpired ? "Password expired" : "OK";
  const check: MetricTile[] = [
    { label: "AD account", value: acct === undefined ? null : acctWord, level: acct === undefined || !adRead ? "unknown" : acctWord === "OK" ? "ok" : "down" },
    { label: "Entitlements", value: entCount ?? null, level: entCount === undefined ? "unknown" : entCount ? "ok" : "down", note: "Not read" },
    { label: "Sessions", value: us.done ? (mine.length || "None") : null, unit: disc ? `${disc} disconnected` : undefined, level: disc ? "warn" : mine.length ? "ok" : "unknown", note: "Checking…" },
    { label: "Machines", value: machines.v ? (badMachines.length ? badMachines.map((m) => m.name).join(", ") : myMachines.length ? "OK" : "None") : null,
      level: badMachines.length ? "down" : myMachines.length ? "ok" : "unknown", note: "Checking…" },
    { label: "Logon failures (7d)", value: events.v || sidEvents ? logonFails : null, level: logonFails ? "warn" : "ok", note: "Checking…" }
  ];
  const gwv = useGatewayNames(mine.map((x) => x.gatewayHost ?? x.gatewayAddress));
  const sCols = useMemo(sessionCols, [gwv]), mCols = useMemo(machineCols, []), eCols = useMemo(eventCols, []);
  if (!us.done && !mine.length && acct === undefined) return <Skeleton variant="page" />;
  const cur = [...mine].sort((x, y) => (x.sessionState === "CONNECTED" ? 0 : 1) - (y.sessionState === "CONNECTED" ? 0 : 1))[0];
  const sel = mine.find((s) => s.id === selId) ?? cur;
  return (
    <div className="sv">
      <Search initial={key} />
      <header className="sv-head">
        <div className="sv-head__who">
          <span className="sv-avatar" aria-hidden="true">{(display ?? key ?? "?").slice(0, 2).toUpperCase()}</span>
          <div>
            <h2 className="sv-head__name">{userTitle(login, display).title} {acct === undefined ? null : <HealthPill status={a?.status ?? "unknown"} />}</h2>
            <span className="sv-head__sub">{[login, a?.upn ?? person?.email].filter(Boolean).join(" · ")}</span>
          </div>
        </div>
        <div className="sv-head__meta">
          <span><small>Current session</small>{cur ? `${pretty(cur.sessionState)} · ${cur.machineName ?? "—"}` : us.done ? "None" : "Checking…"}</span>
          <span><small>Pool</small>{cur?.desktopName ?? cur?.poolName ?? "—"}</span>
          <span><small>Sessions</small>{us.done ? mine.length : mine.length ? `${mine.length}…` : "…"}</span>
          <span><small>Domain</small>{netbios ?? acct?.domain ?? person?.domain ?? "—"}</span>
        </div>
      </header>

      <div className="sv-path__head"><span className="sv-path__title">Account health</span>
        {a?.locked && (a.sid ?? sid) ? <AdUnlockButton sid={(a.sid ?? sid)!} user={login} domain={acct?.domain ?? netbios}
          onDone={() => void fetchUserAccount(fullName ?? key).then(setAcct).catch(() => undefined)} /> : null}</div>
      {acct === undefined ? <Skeleton rows={1} /> : <Tiles label="Account health" tiles={tiles} cols={tiles.length % 3 === 0 ? 3 : Math.min(tiles.length, 4)} />}
      {acct === null ? <p className="rr-reason"><b>Account health could not be read.</b> {acctErr}</p>
        : acct && !acct.available ? <p className="rr-reason ah-err" title={acct.reason || undefined}>{acct.reason || "AD read failed"}</p>
        : acct && !a?.found ? <p className="rr-reason"><b>{key} was not found in Active Directory.</b></p> : null}

      <div className="sv-path__head"><span className="sv-path__title">Can't connect check</span></div>
      <div className="hd-check"><Tiles label="Can't connect check" tiles={check} cols={5} /></div>

      <Tabs label="User detail" tab={tab} setTab={setTab} tabs={[["sessions", "Sessions", us.done ? mine.length : undefined], ["history", "History"], ["entitlements", "Entitlements", entCount], ["machines", "Machines", machines.v ? myMachines.length : undefined], ...(canAct ? [["profile", "Profile"] as ["profile", string]] : []), ["events", "Events", events.v ? myEvents.length : undefined], ["ad", "AD"], ["actions", "Actions"]]} />
      <div className="sv-tabbody">
        {tab === "sessions" && timedOut.length ? <p className="rr-reason">No answer from {timedOut.map((p) => p.name).join(", ")} ({timedOut.some((p) => p.state === "timeout") ? "timed out" : "read failed"}).</p> : null}
        {tab === "sessions" ? (!mine.length && !us.done ? <><p className="muted small">Checking every pod…</p><Skeleton rows={3} /></>
          : !mine.length ? <p className="muted small">{timedOut.length ? `No session found on the pods that answered.` : `${display ?? key} has no Horizon session right now.`}</p> : <>
          {mine.length > 1 ? <div className="hd-seg" role="group" aria-label="Session">
            {mine.map((s) => <button key={s.id} type="button" aria-pressed={sel?.id === s.id} className={sel?.id === s.id ? "is-active" : ""} onClick={() => setSelId(s.id)}>
              {s.machineName ?? s.desktopName ?? s.poolName ?? "Session"} · {pretty(s.sessionState)}</button>)}
          </div> : null}
          {sel ? <div key={sel.id}><UserSessionPath s={sel} /><SessionActions s={sel} /><ScreenConnectMenu sessionId={sel.id} podId={sel.podId} machine={sel.machineName} user={sel.userName} /></div> : null}
          <ListTable id="hdk.u.sessions" rows={mine} cols={sCols} rowKey={(r) => r.id} csvName={"sessions-" + key} rowHref={sessionHref} />
        </>) : null}
        {tab === "history" ? <UserHistory sid={sid} user={login} /> : null}
        {tab === "entitlements" ? (person === undefined ? <Skeleton rows={2} /> : !person && !a?.sid ? <p className="muted small">User not found in Horizon.</p>
          : <Ents u={{ sid: person?.id ?? a?.sid ?? "", userName: login, sam: a?.sam ?? person?.loginName ?? key, fullName: display ?? undefined, status: a?.status ?? "unknown", sessions: [], assignedMachines: [] }} onCount={setEntCount} />) : null}
        {tab === "machines" ? (!machines.v ? <Skeleton rows={3} /> : <ListTable id="hdk.u.machines" rows={myMachines} cols={mCols} rowKey={(r) => r.id} initialSort={{ key: "name" }} csvName={"machines-" + key} rowHref={(r) => go("machine", r.id)} empty="No assigned machines and no machine in use." />) : null}
        {tab === "profile" && canAct ? <FslogixPanel sam={a?.sam ?? person?.loginName ?? key} sid={sid} user={login} sessions={mine} /> : null}
        {tab === "events" ? <>
          <h4 className="sv-card__t">Timeline</h4><UserTimeline user={login} sid={sid} />
          {can("insights.read") ? <><h4 className="sv-card__t">Logon history</h4><ListTable id="hdk.u.logon" rows={myLogon} cols={logonCols()} rowKey={(r) => (r.sessionId ?? "") + r.timeCt} initialSort={{ key: "time", desc: true }} csvName={"logons-" + key} empty="No logons in the lookback window." /></> : null}
          <h4 className="sv-card__t">Horizon events (7 days)</h4>
          {!events.v ? <Skeleton rows={3} /> : <ListTable id="hdk.u.events" rows={myEvents} cols={eCols} rowKey={(r) => (r.id ?? "") + (r.timeMs ?? "")} initialSort={{ key: "time", desc: true }} csvName={"events-" + key} empty="No events in 7 days." />}
        </> : null}
        {tab === "ad" ? <KvTable label="Active Directory" groups={[
          ["Identity", [["Display name", a?.displayName], ["sAMAccountName", a?.sam], ["UPN", a?.upn], ["Email", a?.mail ?? person?.email], ["Domain", acct?.domain ?? person?.domain]]],
          ["Account", [["Status", a ? <HealthPill status={a.status} /> : null], ["Enabled", yesNo(a?.enabled)], ["Locked", yesNo(a?.locked)], ["Locked at", a?.lockoutTimeUtc ? ctTime(a.lockoutTimeUtc) : null], ["Account expires", a?.accountExpiresUtc ? ctTime(a.accountExpiresUtc) : "Never"]]],
          ["Password", [["Last set", ctTime(a?.pwdLastSetUtc)], ["Expires", a?.passwordNeverExpires ? "Never" : ctTime(a?.passwordExpiresUtc)], ["Days left", days ?? null], ["Bad password count", a?.badPwdCount ?? null], ["Last bad password", ctTime(a?.badPasswordTimeUtc)]]],
          ["Logon", [["Last logon (replicated)", ctTime(a?.lastLogonUtc)], ["Domain controller", acct?.domainController]]],
        ]} /> : null}
        {tab === "actions" ? <ActionLog id="hdk.u.actions" user={login} hours={24 * 30} compact /> : null}
      </div>
    </div>
  );
}

function UserSessionPath({ s }: { s: SessionRow }) {
  const [cs, setCs] = useState<string | null>(null);
  useEffect(() => { setCs(null); fetchSessionDetail(s).then((d) => setCs(d?.connectivity?.connectionServer ?? null)).catch(() => setCs(null)); }, [s.id]); // eslint-disable-line react-hooks/exhaustive-deps
  const gw = s.gatewayDomain ?? s.gatewayHost ?? s.gatewayAddress ?? null;
  const app = (s.sessionType ?? "").toUpperCase() === "APPLICATION";
  return (
    <section className="sv-path" aria-label={"Connection path " + (s.machineName ?? "")}>
      <div className="sv-path__head"><a className="sv-path__title rl-link" href={go("session", s.id)}>{s.machineName ?? "Session"}</a><span className={"sv-pill sv-pill--" + stateLevel(s.sessionState)}>{pretty(s.sessionState)}</span><span className="muted small sv-path__start">Started {ctTime(s.startTime)}</span></div>
      <div className="sv-path__row">
        <PathNode kind="client" role="Client device" name={s.clientName} lines={[s.clientAddress, s.clientOs]} level={stateLevel(s.sessionState)} />
        <PathLink label={s.protocol} />
        {gw ? <><PathNode kind="uag" role="Unified Access Gateway" name={gw} lines={[s.gatewayLocation ? pretty(s.gatewayLocation) : null]} level="unknown" /><PathLink label="HTTPS" /></> : null}
        <PathNode kind="cs" role="Connection Server" name={cs ?? undefined} lines={[s.podName]} level={cs ? "ok" : "unknown"} />
        <PathLink />
        <PathNode kind="pool" role={app ? "Application" : "Pool"} name={s.desktopName ?? s.poolName} lines={[s.globalEntitlement]} level="unknown" />
        <PathLink label={s.protocol} />
        <PathNode kind="desktop" role={app ? "RDS host" : "Machine"} name={s.machineName} lines={[s.agentVersion && "Agent " + s.agentVersion]} level={stateLevel(s.sessionState)} href={s.machineId ? go("machine", s.machineId) : undefined} />
      </div>
    </section>
  );
}

type Lvl = "ok" | "warn" | "down" | "unknown";
type SvTile = { key: SessionMetricKey | "logon"; label: string; unit: string; warn?: number; bad?: number; low?: boolean; scale?: number; digits?: number };
const TILES: SvTile[] = [
  { key: "latencyMs", label: "Latency", unit: "ms", warn: 120, bad: 250 },
  { key: "jitterMs", label: "Jitter", unit: "ms", warn: 20, bad: 40, digits: 1 },
  { key: "packetLossPct", label: "Packet loss", unit: "%", warn: 0.5, bad: 5, digits: 1 },
  { key: "bandwidthKbps", label: "Bandwidth", unit: "Mbps", scale: 0.001, digits: 1 },
  { key: "fps", label: "FPS", unit: "fps", warn: 15, bad: 10, low: true },
  { key: "cpuPct", label: "CPU", unit: "%", warn: 70, bad: 85 },
  { key: "memPct", label: "Memory", unit: "%", warn: 80, bad: 90 },
  { key: "diskIops", label: "Disk IOPS", unit: "" },
  { key: "logon", label: "Logon duration", unit: "s", digits: 1 }
];
const tileLevel = (t: SvTile, v: number | null | undefined): Lvl =>
  v == null || t.warn == null || t.bad == null ? "unknown" : t.low ? (v < t.bad ? "down" : v < t.warn ? "warn" : "ok") : v >= t.bad ? "down" : v >= t.warn ? "warn" : "ok";
const fmtN = (v: number, d = 0) => v.toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: 0 });
const metricPair = (a: number | null | undefined, b: number | null | undefined, scale: number, unit: string) =>
  a == null && b == null ? "Unavailable" : `${a == null ? "—" : fmtN(a * scale, 1)} / ${b == null ? "—" : fmtN(b * scale, 1)} ${unit}`;
const isFqdn = (h?: string | null) => !!h && /\.[a-z]{2,}$/i.test(h) && !/^\d+\.\d+\.\d+\.\d+$/.test(h);
const stateLevel = (s?: string | null): Lvl => (s === "CONNECTED" ? "ok" : s === "DISCONNECTED" ? "warn" : "unknown");

function PathIcon({ kind }: { kind: "client" | "uag" | "cs" | "desktop" | "pool" }) {
  const p = {
    client: "M3 5h18v11H3zM1 19h22",
    uag: "M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z",
    cs: "M4 3h16v6H4zM4 13h16v6H4zM7 6h.01M7 16h.01",
    desktop: "M3 4h18v12H3zM8 20h8M12 16v4",
    pool: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z"
  }[kind];
  return <svg className="sv-node__icon" viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><path d={p} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" /></svg>;
}
function PathNode({ kind, role, name, lines, level, href }: { kind: Parameters<typeof PathIcon>[0]["kind"]; role: string; name?: string | null; lines: (string | null | undefined)[]; level: Lvl; href?: string }) {
  return (
    <div className="sv-node">
      <div className="sv-node__top"><PathIcon kind={kind} /><span className={"sv-dot sv-dot--" + level} title={{ ok: "Healthy", warn: "Warning", down: "Down", unknown: "Unknown" }[level]} /></div>
      <span className="sv-node__role">{role}</span>
      <strong className="sv-node__name" title={name ?? undefined}>{href && name ? <a className="rl-link" href={href}>{name}</a> : name || "—"}</strong>
      {lines.filter(Boolean).map((l, i) => <span key={i} className="sv-node__line" title={l ?? undefined}>{l}</span>)}
    </div>
  );
}
function PathLink({ label }: { label?: string | null }) {
  return <div className="sv-link" aria-hidden={!label}><span className="sv-link__label">{label || ""}</span><span className="sv-link__line" /></div>;
}

const CT_DT = tzFmt({ month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
/** ISO / epoch / "… CT" -> "Oct 31, 9:31 PM CT"; already-CT strings pass through once. */
function ctTime(v?: string | number | null): string {
  if (v == null || v === "") return "—";
  if (typeof v === "string" && /\s[A-Z]{2,4}$/.test(v.trim())) return v.trim();
  const d = typeof v === "number" ? new Date(v) : /^\d{4}-\d{2}-\d{2}T/.test(v) ? new Date(v) : null;
  return d && !isNaN(d.getTime()) ? `${CT_DT.format(d)} ${zoneLabel()}` : String(v);
}
function Card({ title, rows }: { title: string; rows: [string, ReactNode][] }) {
  return (
    <section className="sv-card">
      <h4 className="sv-card__t">{title}</h4>
      <dl className="sv-card__kv">{rows.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v === null || v === undefined || v === "" ? "—" : v}</dd></div>)}</dl>
    </section>
  );
}
function Tabs<T extends string>({ tabs, tab, setTab, label }: { tabs: [T, string, number?][]; tab: T; setTab: (t: T) => void; label: string }) {
  return (
    <ViewTabs small label={label} active={tab} onPick={(k) => setTab(k as T)} tabs={tabs.map(([k, l, n]) => ({ id: k, label: l, count: n }))} />
  );
}
type MetricTile = { label: string; value: ReactNode; unit?: string; level?: Lvl; spark?: { t: number; v: number }[]; note?: string | null };
function Tiles({ tiles, label, cols }: { tiles: MetricTile[]; label: string; cols?: number }) {
  return (
    <section className="sv-tiles" aria-label={label} style={cols ? { gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` } : undefined}>
      {tiles.map((t) => {
        const na = t.value == null || t.value === "";
        return (
          <div key={t.label} className={"sv-tile sv-tile--" + (na ? "na" : t.level ?? "unknown")}>
            <span className="sv-tile__label">{t.label}</span>
            <span className="sv-tile__value">{na ? "—" : t.value}{!na && t.unit ? <small> {t.unit}</small> : null}</span>
            {na && t.note ? <span className="sv-tile__note" title={t.note}>{t.note}</span> : null}
            <span className="sv-tile__spark">{t.spark && t.spark.length > 1 ? <Sparkline points={t.spark} width={110} height={24} /> : null}</span>
          </div>
        );
      })}
    </section>
  );
}

function ObservationPanel({ observation }: { observation: SessionObservation }) {
  const score = observation.score;
  const scoreLevel: Lvl = score.band === "Good" ? "ok" : score.band === "Fair" ? "warn" : score.band === "Poor" ? "down" : "unknown";
  const hopLevel = (status: string): Lvl => /error|down|critical|unreachable/i.test(status) ? "down" : /warn|stale|degraded/i.test(status) ? "warn" : /ok|healthy|connected|available/i.test(status) ? "ok" : "unknown";
  const age = (seconds?: number | null) => seconds == null ? "Age unavailable" : seconds < 60 ? `${seconds}s old` : seconds < 3600 ? `${Math.floor(seconds / 60)}m old` : `${Math.floor(seconds / 3600)}h old`;
  const metricText = (metrics: Record<string, unknown>) => {
    const labels: Record<string, string> = { protocol: "Protocol", state: "State", cpuPercent: "CPU", memoryPercent: "RAM", diskIops: "IOPS", cpuReadyPercent: "CPU Ready", coStopPercent: "co-stop" };
    const out = Object.entries(metrics).flatMap(([key, value]) => {
      if (key === "hardware" || key === "ome") {
        const level = value && typeof value === "object" ? (value as Record<string, unknown>).level : null;
        return level ? [`${key === "ome" ? "OME" : "Hardware"} ${String(level)}`] : [];
      }
      if (value == null || !labels[key]) return [];
      const unit = /Percent$/.test(key) ? "%" : "";
      return [`${labels[key]} ${String(value)}${unit}`];
    });
    return out.slice(0, 4).join(" · ");
  };
  return (
    <section className="sv-observation" aria-label="Session diagnostic observation">
      <header className="sv-observation__head">
        <div><span className="sv-observation__title">Experience score</span><strong className={"sv-score sv-score--" + scoreLevel}>{score.value ?? "—"}</strong><span className={"sv-pill sv-pill--" + scoreLevel}>{score.band}</span></div>
        <span className="muted small">v{score.version} · {score.confidence} confidence · {observation.completeness}% evidence</span>
      </header>
      <div className="sv-observation__hops">
        {observation.hops.map((hop) => (
          <div className={"sv-hop sv-hop--" + hopLevel(hop.status)} key={hop.kind}>
            <span className="sv-hop__label">{hop.label}</span>
            <strong title={hop.name ?? hop.missing ?? "Unavailable"}>{hop.name || "Unavailable"}</strong>
            {metricText(hop.metrics) ? <span title={metricText(hop.metrics)}>{metricText(hop.metrics)}</span> : null}
            <span title={`${hop.source} · ${age(hop.ageSeconds)}`}>{hop.source} · {age(hop.ageSeconds)}</span>
            <span title={`${hop.confidence} confidence${hop.missing ? ` · ${hop.missing}` : ""}`}>{hop.confidence} confidence{hop.missing ? ` · ${hop.missing}` : ""}</span>
          </div>
        ))}
      </div>
      {observation.lastMile ? <LastMilePanel data={observation.lastMile} /> : null}
      <div className="sv-observation__lower">
        <div className="sv-scoreparts">
          {score.components.map((part) => <div key={part.name}><span>{part.name} · {part.weight}%</span><strong>{part.value ?? "—"}</strong><small title={part.reason}>{part.reason}</small></div>)}
        </div>
        <div className="sv-hints">
          {observation.hints.map((hint, i) => <div className={"sv-hint sv-hint--" + hint.severity} key={`${hint.cause}-${i}`}>
            <strong>{hint.cause}</strong><span>{hint.evidence}</span><small>Next check · {hint.nextCheck}</small>
          </div>)}
        </div>
      </div>
    </section>
  );
}

function LastMilePanel({ data }: { data: SessionObservation["lastMile"] }) {
  const q = data.quality;
  const show = (v?: string | null) => v || "—";
  const pair = (a: unknown, b: unknown, unit: string) => a == null && b == null ? "—" : `${a ?? "—"} / ${b ?? "—"} ${unit}`;
  const one = (v: unknown, unit: string) => v == null ? "—" : `${String(v)} ${unit}`;
  return (
    <section className="sv-lastmile" aria-label="Client and last-mile evidence">
      <header><strong>Client and last-mile evidence</strong><span>{data.source} · {data.confidence} confidence</span></header>
      <div>
        <Card title="Endpoint" rows={[["Client", show(data.client.name)], ["Address", show(data.client.address)], ["OS", show(data.client.os)], ["Version", show(data.client.version)]]} />
        <Card title="Connection path" rows={[["Gateway", show(data.path.gateway)], ["Location", show(data.path.location)], ["Protocol", show(data.path.protocol)], ["Connection Server", show(data.path.connectionServer)]]} />
        <Card title="Protocol quality" rows={[["RTT", one(q.latencyMs, "ms")], ["Jitter Tx / Rx", pair(q.jitterTxMs ?? q.jitterMs, q.jitterRxMs ?? q.jitterMs, "ms")],
          ["Loss up / down", pair(q.packetLossUplinkPct ?? q.packetLossPct, q.packetLossDownlinkPct ?? q.packetLossPct, "%")],
          ["Bandwidth up / down", pair(q.bandwidthUplinkKbps == null ? null : Number(q.bandwidthUplinkKbps) / 1000, q.bandwidthDownlinkKbps == null ? null : Number(q.bandwidthDownlinkKbps) / 1000, "Mbps")]]} />
        <Card title="Disconnect evidence" rows={[["State", show(data.disconnect.state)], ["Disconnected", data.disconnect.at ? ctTime(data.disconnect.at) : "—"],
          ["Reason", show(data.disconnect.reason)], ["Missing", data.missing.join(" · ") || "—"]]} />
      </div>
    </section>
  );
}

function SessionView({ id }: { id: string }) {
  const can = useCan();
  const sessions = useLive(allSessions);
  const row = (sessions.v ?? []).find((s) => s.id === id);
  const [detail, setDetail] = useState<SessionDetail | null | undefined>(undefined);
  const [machine, setMachine] = useState<MachineDetail | null>(null);
  const [person, setPerson] = useState<Person | null>(null);
  const [adName, setAdName] = useState<string | null>(null);
  const [tab, setTab] = useState<"details" | "sessions" | "processes" | "services" | "events" | "agent" | "actions">("details");
  const uags = useLive(fetchReachUag, REFRESH_MS * 2);
  const cachedLogon = detail?.observation?.logon;
  const logon = useLogon(can("insights.read") && detail != null && !cachedLogon?.available).filter((r) => r.sessionId === id);
  const loaded = useRef<string | null>(null);
  useEffect(() => {
    if (!row || loaded.current === row.id) return;
    loaded.current = row.id;
    fetchSessionDetail(row).then((d) => { setDetail(d); setMachine(d.machineDetail ?? null); }).catch(() => { setDetail(null); setMachine(null); });
    const u = userKey(row.userName);
    if (u) searchPeople(u, 10).then((ps) => setPerson(ps.find((p) => userKey(p.loginName ?? p.name) === u) ?? null)).catch(() => setPerson(null));
    // The AD display name when Horizon people search has none.
    if (row.userName) fetchUserAccount(row.userName).then((r) => setAdName(r?.account?.displayName ?? null)).catch(() => setAdName(null));
  }, [row]);
  const c = detail?.connectivity;
  const gwRaw = row?.gatewayDomain ?? row?.gatewayHost ?? row?.gatewayAddress ?? null;
  useGatewayNames([row?.gatewayHost ?? row?.gatewayAddress]);
  const gwName = gwRaw && gwInfo(row?.gatewayHost ?? row?.gatewayAddress) ? gwLabel(row?.gatewayHost ?? row?.gatewayAddress) : gwRaw;
  const uag = useMemo(() => {
    if (!gwName) return null;
    const g = lc(gwName), a = lc(row?.gatewayAddress);
    return (uags.v?.appliances ?? []).find((u) => [lc(u.host), lc(u.name)].some((x) => x && (x === g || x === a || g.startsWith(x + ".") || x.startsWith(g + ".")))) ?? null;
  }, [uags.v, gwName, row?.gatewayAddress]);
  const csHost = c?.connectionServer ?? null;
  const esxi = machine?.machine.hostName ?? null;
  const links = useMemo<ActionLink[]>(() => {
    const out: ActionLink[] = [];
    if (csHost) out.push({ label: "Horizon Console", url: consoleUrl.cs(csHost), group: "Session" });
    if (uag?.host || isFqdn(gwName)) out.push({ label: "UAG admin", url: consoleUrl.uag(uag?.host ?? gwName!, uag?.adminUrl), group: "Session" });
    const vc = vsphereVmUrl(machine?.vCenterName, machine?.machine.name ?? row?.machineName, machine?.vmMoref, machine?.vcInstanceUuid);
    if (vc) out.push({ label: "vCenter", url: vc, group: "Session" });
    return out;
  }, [csHost, uag, gwName, machine, row?.machineName]);
  usePageActions(links.length ? { links } : null);
  if (!sessions.v) return <Skeleton variant="page" />;
  if (!row) return <><Search /><p className="muted">Session {id} is not active any more.</p></>;
  const m = detail?.metrics;
  const vals = m?.values ?? {};
  const kind = c?.pathKind ?? (row.gatewayLocation ? (/^EXTERNAL/i.test(row.gatewayLocation) ? "external" : "internal") : gwName ? "gateway" : "direct");
  const pathLabel = { external: "External via UAG", internal: "Internal via UAG", gateway: "Via UAG", direct: "Direct" }[kind];
  const lat = vals.latencyMs;
  const proto = vals.protocol ?? row.protocol ?? c?.protocol;
  const logonRow = cachedLogon?.available ? cachedLogon : logon[0];
  const logonTotal = logonRow?.totalSeconds ?? null;
  const app = (row.sessionType ?? "").toUpperCase() === "APPLICATION";
  const display = person?.displayName ?? adName ?? null;
  const dash = (v?: string | null) => v || "—";
  const others = (sessions.v ?? []).filter((x) => (!!row.userId && !!x.userId && x.userId.toLowerCase() === row.userId.toLowerCase()) || userKey(x.userName) === userKey(row.userName)); // SID first
  const logonCard: [string, ReactNode][] = logonRow ? [
    ["Source", cachedLogon?.available ? cachedLogon.source : "Horizon Timing Profiler"],
    ...([{ label: "Total", seconds: logonRow.totalSeconds }, ...logonRow.segments].map((x) => [x.label, x.seconds != null ? fmtN(x.seconds, 1) + " s" : "—"] as [string, ReactNode])),
  ] : [];
  return (
    <div className="sv">
      <Search />
      <header className="sv-head">
        <div className="sv-head__who">
          <span className="sv-avatar" aria-hidden="true">{(display ?? userKey(row.userName) ?? "?").slice(0, 2).toUpperCase()}</span>
          <div>
            <h2 className="sv-head__name">{userTitle(row.userName, display).title} <span className={"sv-pill sv-pill--" + stateLevel(row.sessionState)}>{pretty(row.sessionState)}</span></h2>
            <span className="sv-head__sub">{[row.userName, app ? "Application session" : "Desktop session", row.podName].filter(Boolean).join(" · ")}</span>
          </div>
        </div>
        <div className="sv-head__meta">
          <span><small>Machine</small>{row.machineName ?? "—"}</span><span><small>{app ? "Application" : "Pool"}</small>{row.desktopName ?? row.poolName ?? "—"}</span>
          <span><small>Started</small>{ctTime(row.startTime)}</span><span><small>Duration</small>{row.duration || "—"}</span>
        </div>
        <div className="sv-head__actions">
          {links.flatMap((l) => {
            const url = safeExternalUrl(l.url);
            return url ? [<a key={url} className="btn btn--ghost btn--sm" href={url} target="_blank" rel="noopener noreferrer">{l.label}</a>] : [];
          })}
          <ScreenConnectMenu sessionId={row.id} podId={row.podId} machine={row.machineName} user={row.userName} />
        </div>
      </header>
      <SessionActions s={row} />

      <section className="sv-path" aria-label="Connection path">
        <div className="sv-path__head"><span className="sv-path__title">Connection path</span><span className={"sv-pill sv-pill--" + (kind === "external" ? "warn" : "unknown")}>{pathLabel}</span></div>
        <div className="sv-path__row">
          <PathNode kind="client" role="Client device" name={c?.clientName ?? row.clientName} lines={[c?.clientAddress ?? row.clientAddress, c?.clientOs ?? row.clientOs, (c?.clientVersion ?? row.clientVersion) && "Client " + (c?.clientVersion ?? row.clientVersion)]} level={stateLevel(row.sessionState)} />
          <PathLink label={[proto, lat != null ? fmtN(lat) + " ms" : null].filter(Boolean).join(" · ")} />
          {gwName ? <>
            <PathNode kind="uag" role="Unified Access Gateway" name={uag?.name ?? gwName} lines={[row.gatewayAddress, row.gatewayLocation ? pretty(row.gatewayLocation) : null, uag?.site]}
              level={(uag?.level as Lvl) ?? "unknown"} href={uag ? detailHref("uag", uag.host ?? uag.name) : undefined} />
            <PathLink label="HTTPS" />
          </> : null}
          <PathNode kind="cs" role="Connection Server" name={csHost} lines={[row.podName]} level={csHost ? "ok" : "unknown"} />
          <PathLink />
          <PathNode kind="pool" role={app ? "Application" : "Pool"} name={row.desktopName ?? row.poolName} lines={[row.poolName && row.poolName !== row.desktopName ? row.poolName : null, row.globalEntitlement]}
            level="ok" href={row.desktopPoolId ? detailHref("pool", row.desktopPoolId) : undefined} />
          <PathLink label={proto ? proto + (kind === "direct" ? " direct" : " tunnel") : null} />
          <PathNode kind="desktop" role={app ? "RDS host" : "Machine"} name={row.machineName} lines={[row.agentVersion && "Agent " + row.agentVersion, esxi && "ESXi " + esxi]}
            level={machine ? machineLevel(machine.machine.state) as Lvl : stateLevel(row.sessionState)} href={row.machineId ? go("machine", row.machineId) : undefined} />
        </div>
      </section>

      {detail?.observation ? <ObservationPanel observation={detail.observation} /> : null}

      <Tiles label="Session metrics" tiles={TILES.map((t) => {
        const raw = t.key === "logon" ? logonTotal : (vals[t.key] ?? null);
        const v = raw == null ? null : raw * (t.scale ?? 1);
        return { label: t.label, value: v == null ? null : fmtN(v, t.digits ?? 0), unit: t.unit, level: t.key === "logon" ? ((logonRow?.level as Lvl) ?? "unknown") : tileLevel(t, raw),
          spark: t.key === "logon" ? [] : (m?.series?.[t.key] ?? []).map(([tt, vv]) => ({ t: tt, v: vv * (t.scale ?? 1) })),
          note: t.key !== "logon" && m?.unavailable?.includes(t.key) ? "Unavailable" : null };
      })} />

      <Tabs label="Session detail" tab={tab} setTab={setTab} tabs={[["details", "Details"], ["sessions", "Sessions", others.length], ["processes", "Processes"], ["services", "Services"], ["events", "Events"], ["agent", "Agent"], ["actions", "Actions"]]} />
      <div className="sv-tabbody">
        {tab === "details" ? (
          <div className="sv-cards">
            <Card title="User" rows={[["User", <a className="rl-link" href={go("user", userKey(row.userName))}>{row.userName}</a>], ["Display name", dash(display)], ["Email", dash(person?.email)], ["Global entitlement", dash(row.globalEntitlement)]]} />
            <Card title="Session" rows={[["Type", pretty(row.sessionType)], ["State", pretty(row.sessionState)], ["Protocol", dash(proto)], ["Encoder", dash(vals.encoder)],
              ["Started", ctTime(row.startTime)], ["Duration", dash(row.duration)], ["Idle", dash(row.idle)], ["Disconnected", row.disconnectTime ? ctTime(row.disconnectTime) : "—"]]} />
            <Card title="Protocol metrics" rows={[["Source", dash(m?.source)], ["Collected", ctTime(m?.collectedAtMs)],
              ["Packet loss up / down", metricPair(vals.packetLossUplinkPct, vals.packetLossDownlinkPct, 1, "%")],
              ["Bandwidth up / down", metricPair(vals.bandwidthUplinkKbps, vals.bandwidthDownlinkKbps, 0.001, "Mbps")],
              ["Jitter Tx / Rx", metricPair(vals.jitterTxMs, vals.jitterRxMs, 1, "ms")]]} />
            <Card title="Client" rows={[["Name", dash(c?.clientName ?? row.clientName)], ["IP address", dash(c?.clientAddress ?? row.clientAddress)], ["OS", dash(c?.clientOs ?? row.clientOs)], ["Version", dash(c?.clientVersion ?? row.clientVersion)]]} />
            <Card title="Connection" rows={[["Path", pathLabel], ["Gateway", dash(uag?.name ?? gwName)], ["Gateway address", dash(row.gatewayAddress)], ["Connection Server", dash(csHost)], ["Pod", dash(row.podName)],
              ["Pool / farm", row.desktopPoolId ? <a className="rl-link" href={detailHref("pool", row.desktopPoolId)}>{nameOr(row.poolName, row.desktopPoolId)}</a> : dash(row.poolName)]]} />
            {logonCard.length ? <Card title="Logon breakdown" rows={logonCard} /> : null}
          </div>
        ) : null}
        {tab === "sessions" ? <ListTable id="hdk.s.others" rows={others} cols={sessionCols()} rowKey={(r) => r.id} rowHref={sessionHref} empty="No other sessions for this user." /> : null}
        {tab === "processes" ? <SessionProcesses sessionId={row.id} machine={machine?.machine.dnsName ?? row.machineName} user={row.userName} podId={row.isRemote ? row.podId : null}
          endCtx={{ podId: row.podId, podName: row.podName, sessionId: row.id, user: row.userName, machine: row.machineName }} /> : null}
        {tab === "services" ? <>
          <VmServices machineId={row.machineId ?? row.rdsServerId ?? "-"} machine={machine?.machine.dnsName ?? row.machineName} />
          <div className="sv-cards"><Card title="Profile" rows={[["FSLogix", dash(detail?.fsLogix?.status)], ["Profile path", dash(detail?.fsLogix?.path)]]} /></div>
        </> : null}
        {tab === "events" ? <UserTimeline user={row.userName ?? id} /> : null}
        {tab === "agent" ? (
          <div className="sv-cards">
            <Card title="Agent" rows={[["Version", dash(machine?.machine.agentVersion ?? row.agentVersion)], ["Build", dash(machine?.machine.agentBuildNumber)], ["Pairing", machine?.machine.pairingState ? pretty(machine.machine.pairingState) : "—"], ["Message security", machine?.machine.messageSecurityMode ? pretty(machine.machine.messageSecurityMode) : "—"]]} />
            <Card title="Machine" rows={[["Name", row.machineId ? <a className="rl-link" href={go("machine", row.machineId)}>{row.machineName}</a> : dash(row.machineName)], ["State", machine ? pretty(machine.machine.state) : "—"], ["OS", dash(machine?.machine.operatingSystem)], ["ESXi host", dash(esxi)]]} />
          </div>
        ) : null}
        {tab === "actions" ? <ActionLog id="hdk.s.actions" user={row.userName} hours={24 * 30} compact /> : null}
      </div>
    </div>
  );
}

function MachineView({ id }: { id: string }) {
  const [d, setD] = useState<MachineDetail | null | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  const [tab, setTab] = useState<"details" | "sessions" | "processes" | "services" | "events" | "agent" | "actions">("details");
  const sessions = useLive(allSessions);
  const events = useLive(events7d, EVENTS_MS);
  const list = useLive(fetchMachines);
  const canAct = useHdCanEnd();
  const pools = useEntities(useReachData(canAct ? { capacity: true } : {}).data).pools;
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!n) setD(undefined);
    fetchMachineDetail(id).then(setD).catch((e) => { setD(null); setErr(e instanceof Error ? e.message : String(e)); });
  }, [id, n]);
  const m = d?.machine;
  const pod = (list.v ?? []).find((x) => x.id === id);
  const on = (sessions.v ?? []).filter((x) => m && (x.machineId === m.id || lc(x.machineName) === lc(m.name)));
  const procSession = on.find((x) => x.sessionState === "CONNECTED") ?? on[0];
  const esxi = m?.hostName ?? null;
  const vcName = d?.vCenterName ?? null;
  const links = useMemo<ActionLink[]>(() => {
    const out: ActionLink[] = [];
    const vc = vsphereVmUrl(vcName, m?.name, d?.vmMoref, d?.vcInstanceUuid);
    if (vc) out.push({ label: "vCenter", url: vc, group: "Machine" });
    const cs0 = d?.connectionServers?.find((x) => isFqdn(x));
    if (cs0) out.push({ label: "Horizon Console", url: consoleUrl.cs(cs0), group: "Machine" });
    return out;
  }, [m?.name, vcName, d?.vmMoref, d?.vcInstanceUuid, d?.connectionServers]);
  usePageActions(links.length ? { links } : null);
  if (d === undefined) return <Skeleton variant="page" />;
  if (d === null || !m) return <><Search /><div className="error banner">{err}</div></>;
  const ev = (events.v ?? []).filter((e) => lc(e.machineName) === lc(m.name) || lc(e.machineName) === lc(m.dnsName));
  const lvl = machineLevel(m.state) as Lvl;
  const sessCount = d.activeSessionCount ?? on.length;
  const nets = d.networks?.length ? d.networks : d.networkDisplay ? d.networkDisplay.split(/,\s*/) : [];
  const sCols: Col<NonNullable<MachineDetail["sessions"]>[number]>[] = [
    { key: "user", label: "User", value: (r) => r.userName, render: (r) => <UserCell r={r} href={go("user", userKey(r.userName))} empty="—" /> },
    { key: "state", label: "State", value: (r) => pretty(r.sessionState) },
    { key: "type", label: "Type", value: (r) => pretty(r.sessionType) },
    { key: "protocol", label: "Protocol", value: (r) => r.protocol },
    { key: "client", label: "Client", value: (r) => r.clientName },
    { key: "start", label: "Started", value: (r) => ctTime(r.startTime) }
  ];
  const detailSessions = d.sessions?.length ? d.sessions : on.map((x) => ({ id: x.id, userName: x.userName, clientName: x.clientName, protocol: x.protocol, sessionState: x.sessionState, sessionType: x.sessionType, startTime: x.startTime }));
  return (
    <div className="sv">
      <Search />
      <header className="sv-head">
        <div className="sv-head__who">
          <span className="sv-avatar sv-avatar--machine" aria-hidden="true"><PathIcon kind="desktop" /></span>
          <div>
            <h2 className="sv-head__name">{m.name} <span className={"sv-pill sv-pill--" + lvl}>{pretty(m.state)}</span>{m.inMaintenanceMode ? <span className="sv-pill sv-pill--warn">Maintenance</span> : null}</h2>
            <span className="sv-head__sub">{[m.dnsName, pretty(m.type), m.operatingSystem].filter((x) => x && x !== "–").join(" · ")}</span>
          </div>
        </div>
        <div className="sv-head__meta">
          <span><small>Pool</small>{nameOr(m.poolName, m.desktopPoolId, "—")}</span><span><small>User</small><UserCell r={m} empty="—" /></span><span><small>Power</small>{m.powerState ? pretty(m.powerState) : "—"}</span>
        </div>
        <div className="sv-head__actions">
          {links.flatMap((l) => {
            const url = safeExternalUrl(l.url);
            return url ? [<a key={url} className="btn btn--ghost btn--sm" href={url} target="_blank" rel="noopener noreferrer">{l.label}</a>] : [];
          })}
          <ScreenConnectMenu machine={m.name} podId={pod?.podId} user={m.userName} />
        </div>
      </header>
      <MachineActions m={{ id: m.id, name: m.name, poolName: m.poolName, userName: m.userName, inMaintenanceMode: m.inMaintenanceMode, podId: pod?.podId, podName: pod?.podName }}
        users={d.assignedUsers} dedicated={(pools.find((p) => p.id === m.desktopPoolId)?.assignment ?? "").toUpperCase() === "DEDICATED"}
        onDone={() => window.setTimeout(() => setN((x) => x + 1), 1500)} />

      <section className="sv-path" aria-label="Placement">
        <div className="sv-path__head"><span className="sv-path__title">Placement</span></div>
        <div className="sv-path__row">
          <PathNode kind="cs" role="ESXi host" name={esxi} lines={[m.vcenterPath]} level={esxi ? "ok" : "unknown"} href={esxi ? detailHref("esxi", esxi) : undefined} />
          <PathLink />
          <PathNode kind="uag" role="vCenter" name={vcName} lines={[]} level={vcName ? "ok" : "unknown"} href={d.vCenterId ? detailHref("vcenter", d.vCenterId) : undefined} />
          <PathLink />
          <PathNode kind="desktop" role="Machine" name={m.name} lines={[m.agentVersion && "Agent " + m.agentVersion]} level={lvl} />
          <PathLink />
          <PathNode kind="pool" role="Pool" name={nameOr(m.poolName, m.desktopPoolId, "")} lines={[]} level="ok" href={m.desktopPoolId ? detailHref("pool", m.desktopPoolId) : undefined} />
        </div>
      </section>

      <Tiles label="Machine metrics" tiles={[
        { label: "State", value: pretty(m.state), level: lvl }, { label: "Power", value: m.powerState ? pretty(m.powerState) : null, level: /ON/i.test(m.powerState ?? "") ? "ok" : "unknown" },
        { label: "Sessions", value: sessCount, level: "unknown" }, { label: "vCPUs", value: d.cpuCount ?? null, note: NO_CPU },
        { label: "Memory", value: d.memoryDisplay ?? null, note: "Horizon reported no memory size" },
        { label: "Disk", value: d.diskDisplay ?? null, note: "Horizon reported no virtual disks" }, { label: "Agent", value: m.agentVersion ?? null },
        { label: "Events (7d)", value: events.v ? ev.length : null, note: events.err ? "Events can't be read: " + events.err : "Loading 7 days of events…" }
      ]} />

      <Tabs label="Machine detail" tab={tab} setTab={setTab} tabs={[["details", "Details"], ["sessions", "Sessions", detailSessions.length], ["processes", "Processes"], ["services", "Services"], ["events", "Events", events.v ? ev.length : undefined], ["agent", "Agent"], ["actions", "Actions"]]} />
      <div className="sv-tabbody">
        {tab === "details" ? (
          <div className="sv-cards">
            <Card title="Machine" rows={[["Name", m.name], ["DNS name", m.dnsName], ["Type", m.type ? pretty(m.type) : null], ["OS", [m.operatingSystem, m.operatingSystemArchitecture].filter(Boolean).join(" · ")], ["Assigned user", m.userName ? <a className="rl-link" href={go("user", userKey(m.userName))}>{m.userName}</a> : null]]} />
            <Card title="Placement" rows={[["Pool", m.desktopPoolId ? <a className="rl-link" href={detailHref("pool", m.desktopPoolId)}>{nameOr(m.poolName, m.desktopPoolId)}</a> : m.poolName], ["ESXi host", esxi], ["vCenter", vcName], ["vCenter path", m.vcenterPath], ["Connection Servers", d.connectionServers?.length ? d.connectionServers.join(", ") : null]]} />
            <Card title="Resources" rows={[["vCPUs", d.cpuCount ?? NO_CPU], ["Memory", d.memoryDisplay ?? "Not reported by Horizon"], ["Disk", d.diskDisplay ?? "Horizon reported no virtual disks"], ["Maintenance", m.inMaintenanceMode ? "Yes" : "No"]]} />
            <Card title="Network" rows={nets.length ? nets.map((n, k) => [`NIC ${k + 1}`, n] as [string, ReactNode]) : [["Network", null]]} />
          </div>
        ) : null}
        {tab === "sessions" ? <ListTable id="hdk.m.sessions" rows={detailSessions} cols={sCols} rowKey={(r) => r.id ?? String(r.startTime)} rowHref={sessionHref} empty="No sessions on this machine." /> : null}
        {tab === "processes" ? (!procSession ? <p className="muted small">No user signed in to {m.name}.</p>
          : <SessionProcesses sessionId={procSession.id} machine={m.dnsName ?? m.name} user={procSession.userName} podId={procSession.isRemote ? procSession.podId : null}
            endCtx={{ podId: procSession.podId, podName: procSession.podName, sessionId: procSession.id, user: procSession.userName, machine: m.name }} />) : null}
        {tab === "services" ? <VmServices machineId={m.id} machine={m.dnsName ?? m.name} /> : null}
        {tab === "events" ? (!events.v ? <Skeleton rows={3} /> : <ListTable id="hdk.m.events" rows={ev} cols={eventCols()} rowKey={(r) => (r.id ?? "") + (r.timeMs ?? "")} initialSort={{ key: "time", desc: true }} csvName={"events-" + (m.name ?? id)} empty="No events in 7 days." />) : null}
        {tab === "agent" ? <div className="sv-cards"><Card title="Horizon Agent" rows={[["Version", m.agentVersion], ["Build", m.agentBuildNumber], ["Pairing", m.pairingState ? pretty(m.pairingState) : null], ["Message security", m.messageSecurityMode ? pretty(m.messageSecurityMode) : null]]} /></div> : null}
        {tab === "actions" ? <ActionLog id="hdk.m.actions" machine={m.name} hours={24 * 30} compact /> : null}
      </div>
    </div>
  );
}

const LOG_HOURS: [string, string][] = [["24", "24 hours"], ["168", "7 days"], ["720", "30 days"], ["2160", "90 days"]];

function ActionLogPage() {
  const [sub, setSub] = useState<"log" | "templates">("log");
  const [hours, setHours] = useState("168");
  return (
    <div className="sv">
      <Tabs label="Action log" tab={sub} setTab={setSub} tabs={[["log", "Actions"], ["templates", "Message templates"]]} />
      {sub === "log" ? <>
        <ViewTabs small label="Window" active={hours} onPick={setHours} tabs={LOG_HOURS.map(([k, l]) => ({ id: k, label: l }))} />
        <ActionLog key={hours} id="hdk.actions" hours={Number(hours)} />
      </> : <TemplatesEditor />}
    </div>
  );
}

export default function HelpdeskPage({ view, id }: { view?: string; id?: string }) {
  const v = view || "lookup";
  return (
    <div className="rl hdk">
      {/* Lookup / Users stay visible on the user, session and machine views */}
      <ViewTabs label="Help Desk" active={v === "accounts" || v === "actions" ? v : "lookup"}
        tabs={[{ id: "lookup", label: "Lookup", href: "#/helpdesk/lookup" }, { id: "accounts", label: "Users", href: "#/helpdesk/accounts" }, { id: "actions", label: "Action log", href: "#/helpdesk/actions" }]} />
      {v === "accounts" ? <AccountHealth /> : v === "actions" ? <ActionLogPage /> : v === "user" && id ? <UserView id={id} /> : v === "session" && id ? <SessionView id={id} /> : v === "machine" && id ? <MachineView id={id} /> : <Lookup q={id} />}
    </div>
  );
}
