import { useEffect, useMemo, useState } from "react";
import { api, fetchPersonEntitlements, type EntitlementRow } from "../api/client";
import { detailHref } from "../nav";
import { Skeleton } from "../components/Skeleton";
import { ListTable, type Col } from "../components/ListTable";
import { addEntitlement, removeEntitlement, useEntOptions, useHdCanEnd } from "../components/HelpdeskActions";
import { stripZone, tzFmt, zoneLabel } from "../utils/tz";

/** Help Desk › Account health. Read-only AD state for everyone with a Horizon session. Nothing here unlocks or resets. */
type AcctSession = { id?: string; machineName?: string; poolName?: string; podName?: string; sessionState?: string; protocol?: string; startTime?: string };
export type AcctUser = {
  sid: string; userName?: string; fullName?: string; sam?: string; mail?: string; upn?: string | null; enabled?: boolean; found?: boolean; status: string;
  locked?: boolean; disabled?: boolean; passwordExpired?: boolean; passwordNeverExpires?: boolean; passwordDaysLeft?: number | null;
  passwordExpiresUtc?: string | null; lastLogonUtc?: string | null; badPwdCount?: number | null;
  sessions: AcctSession[]; assignedMachines: { id?: string; name?: string; poolName?: string; state?: string }[]; lastSessionStart?: string | null;
};
type AcctHealth = { available: boolean; reason?: string | null; domain?: string | null; domainController?: string | null; generatedAtCt?: string | null;
  expiringDays: number; counts: Record<string, number>; users: AcctUser[] };

export const fetchAccountHealth = () => api<AcctHealth>("/api/helpdesk/account-health");

const CT = tzFmt({ month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit" });
const ct = (v?: string | null) => { if (!v) return "—"; const d = new Date(v); return isNaN(d.getTime()) ? v : CT.format(d) + " " + zoneLabel(); };
export const STATUS: Record<string, [string, string]> = {
  locked: ["Locked", "down"], disabled: ["Disabled", "down"], expired: ["Expired", "down"], expiring: ["Expiring", "warn"], ok: ["Healthy", "ok"], unknown: ["Not found in AD", "unknown"]
};
/** "2026-10-31 21:55[ CT]" -> "Oct 31, 9:55 PM CT". */
const ctStamp = (v: string) => {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::\d{2})?(?: ([A-Z]{2,4}))?/.exec(v);
  if (!m) return stripZone(v) + " " + zoneLabel();
  const h = +m[4], mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][+m[2] - 1];
  return `${mon} ${+m[3]}, ${h % 12 || 12}:${m[5]} ${h < 12 ? "AM" : "PM"} ${m[6] ?? zoneLabel()}`;
};
const userKey = (u?: string) => (u ?? "").split("\\").pop() ?? "";

/** Help Desk > Entitlements as a table (Name, Type, Scope, Granted, Pool/Farm, Status); desktops first. Add entitlement / Remove (direct grants only) with Help Desk actions. */
export function Ents({ u, onCount }: { u: AcctUser; onCount?: (n: number) => void }) {
  const [e, setE] = useState<EntitlementRow[] | null | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  const [pod, setPod] = useState<{ podId?: string | null; podName?: string | null }>({});
  const [n, setN] = useState(0);
  const act = useHdCanEnd() && /^S-1-/i.test(u.sid);
  const options = useEntOptions(act);
  useEffect(() => {
    const [domain, login] = (u.userName ?? "").includes("\\") ? (u.userName as string).split("\\") : [undefined, u.sam ?? u.userName];
    fetchPersonEntitlements({ id: u.sid, loginName: login, displayName: u.fullName, domain } as never)
      .then((r) => { const rows = r.rows ?? []; setE(rows); setPod({ podId: r.podId, podName: r.podName }); onCount?.(rows.length); })
      .catch((x) => { setE(null); setErr(x instanceof Error ? x.message : String(x)); });
  }, [u.sid, u.userName, n]); // eslint-disable-line react-hooks/exhaustive-deps
  if (e === undefined) return <Skeleton rows={2} />;
  if (e === null) return <p className="muted small">Entitlements could not be read: {err}</p>;
  const who = { id: u.sid, name: u.fullName || u.userName || u.sid };
  const again = (ok: boolean) => { if (ok) window.setTimeout(() => setN((x) => x + 1), 1500); };
  const href = (r: EntitlementRow) => (r.poolId ? detailHref(r.poolKind === "farm" ? "farm" : "pool", r.poolId) : null);
  const cols: Col<EntitlementRow>[] = [
    { key: "name", label: "Name", value: (r) => r.name, render: (r) => { const h = href(r); return h ? <a className="rl-link" href={h}>{r.name}</a> : r.name; } },
    { key: "type", label: "Type", value: (r) => r.type },
    { key: "scope", label: "Scope", value: (r) => r.scope },
    { key: "granted", label: "Granted", value: (r) => r.granted, render: (r) => <span title={r.granted}>{r.granted}</span> },
    { key: "pool", label: "Pool / Farm", value: (r) => r.pool, render: (r) => r.pool ?? "–" },
    { key: "status", label: "Status", value: (r) => (r.enabled == null ? null : r.enabled ? "Enabled" : "Disabled"),
      render: (r) => (r.enabled == null ? "–" : <span className={`es-pill ${r.enabled ? "is-ok" : "is-off"}`}>{r.enabled ? "Enabled" : "Disabled"}</span>) },
    { key: "open", label: "Open", value: (r) => (href(r) ? "Open" : null), render: (r) => { const h = href(r); return h ? <a className="rl-link" href={h}>Open pool</a> : "–"; } },
    ...(act ? [{ key: "remove", label: "", width: 90, value: () => null, render: (r: EntitlementRow) => (r.direct && r.kind
      ? <button type="button" className="btn btn--ghost btn--xs" onClick={(ev) => { ev.stopPropagation(); void removeEntitlement(who, { kind: r.kind, id: r.id, name: r.name }, pod).then(again); }}>Remove</button>
      : null) } as Col<EntitlementRow>] : [])
  ];
  return <ListTable id="hdk.u.ents" rows={e} cols={cols} rowKey={(r) => r.type + r.id} initialSort={{ key: "type", desc: true }} csvName="entitlements" rowHref={href} empty="No entitlements."
    tools={act ? <button type="button" className="btn btn--sm" disabled={!options.length} onClick={() => void addEntitlement(who, options).then(again)}>Add entitlement</button> : undefined} />;
}

export function HealthPill({ status }: { status?: string | null }) {
  const [l, v] = STATUS[status ?? "unknown"] ?? [status ?? "Unknown", "unknown"];
  return <span className={"sv-pill sv-pill--" + v}>{l}</span>;
}

const ORDER: Record<string, number> = { CONNECTED: 0, DISCONNECTED: 1 };
const current = (u: AcctUser) => [...u.sessions].sort((a, b) => (ORDER[a.sessionState ?? ""] ?? 9) - (ORDER[b.sessionState ?? ""] ?? 9))[0];
const st = (s?: string) => (s ? s.charAt(0) + s.slice(1).toLowerCase() : "—");

/** Help Desk › Users. One clean list with each user's AD account health (read-only; nothing unlocks or resets). Opens the user view. */
export function AccountHealth() {
  const [d, setD] = useState<AcctHealth | null | undefined>(undefined);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState<string | null>(null);
  const [q, setQ] = useState("");
  useEffect(() => { fetchAccountHealth().then(setD).catch((e) => { setD(null); setErr(e instanceof Error ? e.message : String(e)); }); }, []);
  const rows = useMemo(() => (d?.users ?? []).filter((u) => (!filter || u.status === filter)
    && (!q || `${u.fullName} ${u.userName} ${u.mail} ${u.upn} ${u.sessions.map((s) => `${s.machineName} ${s.poolName}`).join(" ")}`.toLowerCase().includes(q.toLowerCase()))), [d, filter, q]);
  if (d === undefined) return <Skeleton variant="page" />;
  if (d === null) return <div className="ah-empty"><b>Users can't be shown.</b><span>{err}</span></div>;
  const k = d.counts ?? {};
  const tiles: [string, string, string][] = [["ok", "Healthy", "ok"], ["locked", "Locked", "down"], ["disabled", "Disabled", "down"], ["expired", "Password expired", "down"], ["expiring", `Expiring ≤ ${d.expiringDays} days`, "warn"]];
  const cols: Col<AcctUser>[] = [
    { key: "name", label: "Name", value: (u) => u.fullName || u.userName,
      render: (u) => <span className="ah-name"><a className="rl-link" href={"#/helpdesk/user/" + encodeURIComponent(userKey(u.userName))}>{u.fullName || u.userName}</a><small className="muted">{u.upn || u.mail || u.userName}</small></span> },
    { key: "health", label: "Account health", value: (u) => STATUS[u.status]?.[0] ?? u.status, render: (u) => <HealthPill status={u.status} /> },
    { key: "session", label: "Current session", value: (u) => { const s = current(u); return s ? `${st(s.sessionState)} ${s.machineName ?? ""}` : null; },
      render: (u) => { const s = current(u); return s ? <span><span className={"sv-pill sv-pill--" + (s.sessionState === "CONNECTED" ? "ok" : "warn")}>{st(s.sessionState)}</span> <a className="rl-link" href={"#/helpdesk/session/" + encodeURIComponent(s.id ?? "")}>{s.machineName ?? "—"}</a>{u.sessions.length > 1 ? <small className="muted"> +{u.sessions.length - 1}</small> : null}</span> : "—"; } },
    { key: "pool", label: "Pool", value: (u) => current(u)?.poolName ?? null },
    { key: "logon", label: "Last logon", value: (u) => u.lastLogonUtc ?? null, render: (u) => ct(u.lastLogonUtc) },
    { key: "pwd", label: "Password", value: (u) => u.passwordDaysLeft ?? null, secondary: true,
      render: (u) => (u.passwordNeverExpires ? "Never expires" : u.passwordDaysLeft != null ? (u.passwordDaysLeft < 0 ? "Expired" : `${u.passwordDaysLeft} days left`) : "—") },
    { key: "pod", label: "Pod", value: (u) => current(u)?.podName ?? null, secondary: true }
  ];
  return (
    <div className="ah">
      <div className="ah-head">
        <span className="muted small">{[d.domain && `Domain ${d.domain}`, d.domainController && `DC ${d.domainController}`, d.generatedAtCt && `Updated ${ctStamp(d.generatedAtCt)}`].filter(Boolean).join(" · ")}</span>
        <input className="ah-q" type="search" placeholder="Search name, UPN, machine or pool" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search users" />
      </div>
      <section className="ah-kpis">
        {tiles.map(([key, label, lvl]) => (
          <button type="button" key={key} className={"ah-kpi ah-kpi--" + lvl + (filter === key ? " is-on" : "") + (!(k[key] ?? 0) ? " is-zero" : "")} onClick={() => setFilter(filter === key ? null : key)} aria-pressed={filter === key}>
            <span className="ah-kpi__n">{d.available ? k[key] ?? 0 : "—"}</span><span className="ah-kpi__l">{label}</span>
          </button>
        ))}
      </section>
      {!d.available ? <div className="ah-err" role="alert" title={d.reason || undefined}>{d.reason || "AD read failed"}</div> : null}
      {!d.users.length ? <div className="ah-empty"><b>No active sessions</b></div>
        : <ListTable id="hdk.users" rows={rows} cols={cols} rowKey={(u) => u.sid} initialSort={{ key: "name" }} csvName="users" rowHref={(u) => "#/helpdesk/user/" + encodeURIComponent(userKey(u.userName))} empty="No users match this filter." />}
    </div>
  );
}
