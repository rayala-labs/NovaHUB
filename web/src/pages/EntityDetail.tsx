import { useEffect, useMemo, useState, type ReactNode } from "react";
import { UserCell } from "../components/UserCell";
import { appNames } from "../lib/sessionMatch";
import { api, fetchApplications, fetchEvents, fetchMachines, fetchSessions, peek } from "../api/client";
import { ListTable, StatusIcon, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { DETAIL_KINDS, detailHref, hashFor, hashQuery, type DetailKind } from "../nav";
import type { ApplicationRow, AuditEventRow, MachineRow, SessionRow } from "../types";
import { useEntities, useReachData } from "../utils/reachData";
import { machineLevel } from "./EnvironmentLists";

/** Application and Machine detail pages. Only user names open the Help Desk; every other entity opens its own page. */
type Tagged = { podId?: string; podName?: string; env?: string };
type GroupRow = { sid: string; name: string; domain?: string | null; members?: number | null };

export const userHref = (u: string) => hashFor({ page: "helpdesk", tab: "user", sub: u });
const pretty = (s?: string | null) => (s ? s.replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase()) : "–");

function pick<T extends { id: string } & Tagged>(rows: T[] | undefined, id: string, pod: string | null): T | undefined {
  // By id, else by name (change markers and alarms only carry the machine / app name)
  const l = id.toLowerCase();
  const byId = (rows ?? []).filter((r) => r.id.toLowerCase() === l);
  const nm = (r: T) => String((r as unknown as { name?: string | null }).name ?? "").toLowerCase();
  const hits = byId.length ? byId : (rows ?? []).filter((r) => nm(r) === l || nm(r).split(".")[0] === l.split(".")[0]);
  return (pod ? hits.find((r) => (r.podId ?? "").toLowerCase() === pod.toLowerCase()) : undefined) ?? hits[0];
}

function useLoad<T>(fn: () => Promise<T>, key: string): T | null | undefined {
  const [v, setV] = useState<T | null | undefined>(() => peek(fn));
  useEffect(() => {
    let live = true;
    fn().then((r) => live && setV(r)).catch(() => live && setV((p) => p ?? null));
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return v;
}

function Fields({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="ed-fields">
      {rows.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v ?? "–"}</dd></div>)}
    </dl>
  );
}

function Head({ kind, name, where }: { kind: DetailKind; name: string; where?: string }) {
  const meta = DETAIL_KINDS[kind];
  return (
    <div className="hd-cp__head">
      <h1 className="hd-page-head__title hd-cp__title">
        <span className="hd-cp__kind">{meta.label}:</span> <span className="hd-cp__name" title={name}>{name}</span>
        {where ? <span className="hd-cp__where">{where}</span> : null}
        <a className="hd-cp__back" href={hashFor({ page: meta.parent, tab: meta.parentTab })}>All {meta.label}s</a>
      </h1>
    </div>
  );
}

const sessionCols: Col<SessionRow>[] = [
  { key: "user", label: "User", value: (r) => r.userName, render: (r) => <UserCell r={r} href={r.userName ? userHref(r.userName) : null} /> },
  { key: "state", label: "State", value: (r) => pretty(r.sessionState) },
  { key: "machine", label: "Machine", value: (r) => r.machineName },
  { key: "pod", label: "Pod", value: (r) => r.podName, render: (r) => (r.podId ? <a className="rl-link" href={detailHref("pod", r.podId)}>{r.podName ?? r.podId}</a> : r.podName ?? "–") },
  { key: "protocol", label: "Protocol", value: (r) => r.protocol },
  { key: "start", label: "Started", value: (r) => r.startTime }
];

export function EntityDetail({ kind, id }: { kind: DetailKind; id: string }) {
  return kind === "app" ? <AppDetail id={id} /> : <MachineDetailPage id={id} />;
}

/** Farm, pod, env, enabled, AD-resolved entitlements, current sessions and the global application. */
export function AppDetail({ id }: { id: string }) {
  const pod = hashQuery().get("pod");
  const apps = useLoad(fetchApplications, "apps");
  const sessions = useLoad(() => fetchSessions(true), "sessions");
  const { data } = useReachData({ capacity: true, global: true });
  const e = useEntities(data);
  const a = pick((apps ?? undefined) as (ApplicationRow & Tagged)[] | undefined, id, pod);
  const groups = useLoad(() => api<{ rows: GroupRow[] }>(`/api/reach/ad/groups?pool=${encodeURIComponent(id)}`).then((r) => r.rows ?? []), "g" + id);
  const pool = e.appPools.find((p) => p.id.toLowerCase() === id.toLowerCase() && (!a?.podId || p.podId === a.podId));
  const gae = pool?.globalEntitlementId ? e.ge.find((g) => g.id.toLowerCase() === pool.globalEntitlementId!.toLowerCase()) : undefined;
  const mine = useMemo(() => (sessions ?? []).filter((s) => s.sessionType === "APPLICATION" && a && appNames(s).some((n) => [a.displayName, a.name, a.id].some((k) => !!k && k.toLowerCase() === n)) && (!a.podId || !s.podId || s.podId === a.podId)), [sessions, a]);
  if (apps === undefined) return <Skeleton variant="page" />;
  if (!a) return <div className="hd-cp"><Head kind="app" name={id} /><p className="muted">Not found</p></div>;
  const name = a.displayName ?? a.name ?? a.id;
  return (
    <div className="hd-cp ed">
      <Head kind="app" name={name} where={a.podName} />
      <section className="ch-card">
        <Fields rows={[
          ["Farm", a.farmId ? <a className="rl-link" href={detailHref("farm", a.farmId)}>{a.farmName ?? a.farmId}</a> : a.farmName],
          ["Pod", a.podId ? <a className="rl-link" href={detailHref("pod", a.podId)}>{a.podName ?? a.podId}</a> : a.podName],
          ["Env", a.env],
          ["Enabled", a.enabled == null ? "–" : a.enabled ? "Yes" : "No"],
          ["Global application", gae ? <a className="rl-link" href={detailHref("ge", gae.id)}>{gae.name}</a> : "–"],
          ["Sessions", mine.length.toLocaleString()],
          ["Path", a.executablePath],
          ["Version", a.version],
          ["Publisher", a.publisher]
        ]} />
      </section>
      <section className="ch-card">
        <div className="ch-card__head"><h3 className="ch-card__title">Entitlements</h3></div>
        {groups === undefined ? <Skeleton /> : (
          <ListTable id="ed.app.ents" rows={groups ?? []} rowKey={(r) => r.sid} initialSort={{ key: "name" }} csvName="app-entitlements"
            cols={[{ key: "name", label: "Group", value: (r) => r.name, render: (r) => <a className="rl-link" href={"#/environment/entitled-groups?group=" + encodeURIComponent(r.sid)}>{r.name}</a> },
              { key: "domain", label: "Domain", value: (r) => r.domain }, { key: "members", label: "Members", value: (r) => r.members, num: true, render: (r) => (r.members == null ? "—" : r.members.toLocaleString()) }]} />
        )}
      </section>
      <section className="ch-card">
        <div className="ch-card__head"><h3 className="ch-card__title">Current sessions</h3></div>
        {sessions === undefined ? <Skeleton /> : <ListTable id="ed.app.sessions" rows={mine} rowKey={(r) => r.id} cols={sessionCols} initialSort={{ key: "user" }} csvName="app-sessions" />}
      </section>
    </div>
  );
}

/** Pool, pod, env, state, OS, agent, host / datastore, assigned user with the current session, recent events. */
export function MachineDetailPage({ id }: { id: string }) {
  const pod = hashQuery().get("pod");
  const machines = useLoad(fetchMachines, "machines");
  const sessions = useLoad(() => fetchSessions(true), "sessions");
  const events = useLoad(() => fetchEvents(72), "events72");
  const m = pick((machines ?? undefined) as (MachineRow & Tagged & { datastore?: string })[] | undefined, id, pod);
  if (machines === undefined) return <Skeleton variant="page" />;
  if (!m) return <div className="hd-cp"><Head kind="machine" name={id} /><p className="muted">Not found</p></div>;
  const name = m.name ?? m.id;
  const ln = name.toLowerCase();
  const cur = (sessions ?? []).find((s) => (s.machineName ?? "").toLowerCase() === ln || (s.machineName ?? "").toLowerCase().split(".")[0] === ln);
  const evs = (events ?? []).filter((x: AuditEventRow) => (x.machineName ?? "").toLowerCase().split(".")[0] === ln).slice(0, 50);
  const user = m.userName ?? cur?.userName;
  return (
    <div className="hd-cp ed">
      <Head kind="machine" name={name} where={m.podName} />
      <section className="ch-card">
        <Fields rows={[
          ["Status", <><StatusIcon level={machineLevel(m.state)} /> {pretty(m.state)}</>],
          ["Pool", m.desktopPoolId ? <a className="rl-link" href={detailHref("pool", m.desktopPoolId)}>{m.poolName ?? m.desktopPoolId}</a> : m.poolName],
          ["Pod", m.podId ? <a className="rl-link" href={detailHref("pod", m.podId)}>{m.podName ?? m.podId}</a> : m.podName],
          ["Env", m.env],
          ["OS", m.operatingSystem],
          ["Agent version", m.agentVersion],
          ["Host", m.hostName],
          ["Datastore", m.datastore],
          ["Assigned user", user ? <a className="rl-link" href={userHref(user)}>{user}</a> : "–"],
          ["Current session", cur ? `${pretty(cur.sessionState)}${cur.protocol ? " · " + cur.protocol : ""}${cur.startTime ? " · " + cur.startTime : ""}` : "None"],
          ["Power", pretty(m.powerState)],
          ["Maintenance", m.inMaintenanceMode ? "Yes" : "No"]
        ]} />
      </section>
      <section className="ch-card">
        <div className="ch-card__head"><h3 className="ch-card__title">Recent events</h3></div>
        {events === undefined ? <Skeleton /> : (
          <ListTable id="ed.machine.events" rows={evs} rowKey={(r) => r.id ?? `${r.timeMs}${r.message}`} initialSort={{ key: "time", desc: true }} csvName="machine-events"
            cols={[{ key: "time", label: "Time", value: (r) => r.timeMs ?? r.time, render: (r) => r.time ?? "–" }, { key: "sev", label: "Severity", value: (r) => r.severity },
              { key: "type", label: "Event", value: (r) => r.eventType }, { key: "user", label: "User", value: (r) => r.userName, render: (r) => <UserCell r={r} href={r.userName ? userHref(r.userName) : null} /> },
              { key: "msg", label: "Message", value: (r) => r.message }]} />
        )}
      </section>
    </div>
  );
}
