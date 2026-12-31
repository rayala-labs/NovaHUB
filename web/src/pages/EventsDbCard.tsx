import { useEffect, useState, type FormEvent } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { api, createEnvironment, fetchEnvironments } from "../api/client";
import { Skeleton } from "../components/Skeleton";
import { useCan } from "../appAuthContext";
import { useEnvList } from "../scope";

/** Settings › Monitored components › Events DB (SELECT-only connections per pod) and Push targets. */
type Test = { ok: boolean; utc: number; message: string | null; atCt?: string | null };
type Run = { lastEventId: number | null; pendingEvents: number; pendingSessions: number; openSessions: number;
  lastRun: { atMs: number; atCt?: string | null; ok: boolean; error: string | null; held: boolean } | null };
export type EvConn = { id: number; pod: string; environment: string; site: string; server: string; database: string; prefix: string; keyPrefix: string;
  defaultZone: string; writerZones: Record<string, string>; credentialSetId: number | null; credentialSetName: string | null; enabled: boolean;
  updatedCt?: string | null; updatedBy?: string | null; test: Test | null; run: Run | null };
export type EvView = { connections: EvConn[]; credentialSets: { id: number; name: string }[]; sites: string[]; timeZoneLabel: string };
type TargetDoc = { name: string; label?: string; type: string; url: string; enabled: boolean; auth: Record<string, string>; timeoutSeconds: number; retries: number;
  backoffSeconds: number[]; queueMax: number; queueMaxAgeHours: number; checkNowSeconds: number; sections: Record<string, string> };
type PodState = { environment: string; site: string; status: string | null; sections: string[]; atCt?: string | null };
type PushTarget = { name: string; label: string; type: string; url: string; enabled: boolean; auth: Record<string, string>; authLabel: string; doc: TargetDoc;
  queueDepth: number; queueMax: number; queueMaxAgeHours: number; oldestQueuedCt: string | null; queueFull: string | null;
  lastOkCt: string | null; lastResult: string | null; lastError: string | null; lastErrorCt: string | null; sent: number; rejected: number;
  pods: Record<string, PodState>; checkNow: { ok: boolean; error: string | null; answered?: number; total?: number; atCt?: string | null } | null;
  updatedCt: string | null; updatedBy: string | null };
type PushView = { hubInstance: string; targets: PushTarget[]; invalid: { name: string; error: string }[];
  credentialSets: { id: number; name: string; hasPassword: boolean }[];
  defaults: { urls: Record<string, string>; entraAuth: Record<string, string>; sections: Record<string, string> };
  sections: string[]; cadences: string[]; watermarked: string[];
  lastBuild: { atCt?: string | null; pods?: number; skippedPods?: string[]; events?: number; sessions?: number; error?: string | null;
    fullTargets?: string[]; eventsHeldBy?: string[] } | null };
type Check = { name: string; ok: boolean; detail?: string; steps: { step: string; ok: boolean; status: number | null; error: string | null }[] };

const J = (method: string, body?: unknown) => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const n = (v: number | null | undefined) => (v == null ? "—" : v.toLocaleString());

export function EventsDbCard() {
  const can = useCan();
  const write = can("monitoring.components.write");
  const envs = useEnvList();
  const [v, setV] = useState<EvView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [form, setForm] = useState<Partial<EvConn> | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const load = () => api<EvView>("/api/app/events-db").then((r) => { setV(r); setErr(null); }).catch((e: Error) => setErr(e.message));
  useEffect(() => { void load(); void fetchEnvironments().catch(() => undefined); }, []);
  const test = (r: EvConn) => { setBusy(r.id); api(`/api/app/events-db/${r.id}/test`, J("POST")).then(load).catch((e: Error) => setErr(e.message)).finally(() => setBusy(null)); };
  const remove = async (r: EvConn) => { if (await confirmDialog(`Delete the Events DB connection for ${r.pod}?`)) void api(`/api/app/events-db/${r.id}`, J("DELETE")).then(load).catch((e: Error) => setErr(e.message)); };
  if (!v) return err ? <div className="card error" role="alert">{err}</div> : <div className="card"><Skeleton rows={4} /></div>;
  return (
    <div className="card">
        <div className="mon-head"><h3 style={{ margin: 0 }}>Events DB</h3>
          <span>{write ? <button type="button" className="btn btn--sm" onClick={() => setForm({ environment: envs[0] ?? "", enabled: false, writerZones: {}, defaultZone: "America/New_York" })}>Add connection</button> : null}</span></div>
        {err ? <div className="error banner" role="alert">{err}</div> : null}
        <div className="table-wrap"><table className="data-table ev-t">
          <thead><tr><th>Pod</th><th>Env</th><th>Site</th><th>Server</th><th>Database · prefix</th><th>Credential set</th><th>Enabled</th><th>Last read</th><th>Test</th><th /></tr></thead>
          <tbody>{v.connections.map((r) => <tr key={r.id}>
            <td className="ev-cut" title={`${r.pod} · ${r.keyPrefix}`}><b>{r.pod}</b></td>
            <td>{r.environment || "—"}</td>
            <td>{cap(r.site)}</td>
            <td className="ev-host" title={r.server}>{r.server}</td>
            <td>{r.database} · {r.prefix}</td>
            <td className="ev-cut" title={r.credentialSetName ?? undefined}>{r.credentialSetName ?? "Hub account"}</td>
            <td>{r.enabled ? "Yes" : "No"}</td>
            <td title={[r.run?.lastRun?.atCt, r.run?.lastRun?.error, r.run?.lastEventId != null && `EventID ${r.run.lastEventId}`,
              r.run && `Pending ${n(r.run.pendingEvents)} events · ${n(r.run.pendingSessions)} sessions`].filter(Boolean).join(" · ") || undefined}>
              {r.run?.lastRun ? <span className={"sv-pill sv-pill--" + (r.run.lastRun.ok ? (r.run.lastRun.held ? "warn" : "ok") : "down")}>{r.run.lastRun.ok ? (r.run.lastRun.held ? "Held" : "OK") : "Failed"}</span> : "—"}</td>
            <td title={[r.test?.atCt, r.test?.message].filter(Boolean).join(" · ") || undefined}>
              {r.test ? <span className={"sv-pill sv-pill--" + (r.test.ok ? "ok" : "down")}>{r.test.ok ? "OK" : "Failed"}</span> : "—"}</td>
            <td>{write ? <span className="ev-actions">
              <button type="button" className="btn btn--ghost btn--sm" disabled={busy === r.id} onClick={() => test(r)}>{busy === r.id ? "Testing…" : "Test"}</button>
              <button type="button" className="btn btn--ghost btn--sm" onClick={() => setForm(r)}>Edit</button></span> : null}</td>
          </tr>)}</tbody>
        </table></div>
        {form ? <EvForm r={form} sets={v.credentialSets} sites={v.sites} envs={envs} onClose={() => setForm(null)} onSaved={() => { setForm(null); void load(); void fetchEnvironments().catch(() => undefined); }}
          onDelete={form.id ? () => { remove(form as EvConn); setForm(null); } : undefined} /> : null}
    </div>
  );
}

type Zone = { node: string; zone: string };

function EvForm({ r, sets, sites, envs, onClose, onSaved, onDelete }: { r: Partial<EvConn>; sets: EvView["credentialSets"]; sites: string[]; envs: string[]; onClose: () => void; onSaved: () => void;
  onDelete?: () => void }) {
  const [f, setF] = useState({ pod: r.pod ?? "", environment: r.environment ?? envs[0] ?? "", site: r.site ?? sites[0] ?? "", server: r.server ?? "", database: r.database ?? "",
    prefix: r.prefix ?? "", keyPrefix: r.keyPrefix ?? "", defaultZone: r.defaultZone ?? "America/New_York", enabled: r.enabled ?? false,
    credentialSetId: r.credentialSetId == null ? "" : String(r.credentialSetId) });
  const [zones, setZones] = useState<Zone[]>(Object.entries(r.writerZones ?? {}).map(([node, zone]) => ({ node, zone })));
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [newEnv, setNewEnv] = useState(!envs.length && !(r.environment ?? ""));
  const [envName, setEnvName] = useState("");
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const body = () => ({ ...f, id: r.id, credentialSetId: f.credentialSetId === "" ? null : Number(f.credentialSetId),
    writerZones: Object.fromEntries(zones.filter((z) => z.node.trim()).map((z) => [z.node.trim(), z.zone.trim()])) });
  const submit = (e: FormEvent) => {
    e.preventDefault(); setBusy(true);
    api(r.id ? `/api/app/events-db/${r.id}` : "/api/app/events-db", J(r.id ? "PUT" : "POST", body())).then(onSaved)
      .catch((x: Error) => setMsg({ ok: false, text: x.message })).finally(() => setBusy(false));
  };
  const test = () => {
    setBusy(true); setMsg(null);
    api<{ ok: boolean; message: string }>("/api/app/events-db/test", J("POST", body())).then((t) => setMsg({ ok: t.ok, text: t.message }))
      .catch((x: Error) => setMsg({ ok: false, text: x.message })).finally(() => setBusy(false));
  };
  const addEnv = async () => {
    const res = await createEnvironment(envName);
    const nEnv = (res as { name?: string }).name ?? envName.trim();
    setF({ ...f, environment: nEnv }); setNewEnv(false); setEnvName("");
  };
  const zone = (i: number, k: keyof Zone, val: string) => setZones(zones.map((z, j) => (j === i ? { ...z, [k]: val } : z)));
  const title = r.id ? "Edit Events DB connection" : "Add Events DB connection";
  const envOpts = [...new Set([...envs, f.environment].filter(Boolean))];
  return (
    <div className="mon-modal cp-modal ev-modal" role="dialog" aria-label={title}>
      <h3>{title}</h3>
      <form className="cp-form" onSubmit={submit}>
        <label>Pod<input value={f.pod} onChange={set("pod")} required maxLength={80} /></label>
        <label>Environment{newEnv ? (
          <span className="mon-env-new">
            <input value={envName} autoFocus maxLength={40} aria-label="New environment" placeholder="Environment name" onChange={(e) => setEnvName(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void addEnv(); } }} />
            <button type="button" className="btn btn--ghost btn--sm" disabled={!envName.trim()} onClick={() => void addEnv()}>Add</button>
            {envOpts.length ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => { setNewEnv(false); setEnvName(""); }}>Cancel</button> : null}
          </span>
        ) : (
          <select value={f.environment} onChange={(e) => (e.target.value === "\u0000new" ? setNewEnv(true) : setF({ ...f, environment: e.target.value }))} required>
            {!f.environment ? <option value="">Select…</option> : null}
            {envOpts.map((x) => <option key={x} value={x}>{x}</option>)}
            <option value={"\u0000new"}>New…</option>
          </select>
        )}</label>
        <label>Site<select value={f.site} onChange={set("site")}>{sites.map((s) => <option key={s} value={s}>{cap(s)}</option>)}</select></label>
        <label>SQL server<input value={f.server} onChange={set("server")} required /></label>
        <label>Database<input value={f.database} onChange={set("database")} required /></label>
        <label>Table prefix<input value={f.prefix} onChange={set("prefix")} required maxLength={8} /></label>
        <label>Session key prefix<input value={f.keyPrefix} onChange={set("keyPrefix")} required /></label>
        <label>Default time zone<input value={f.defaultZone} onChange={set("defaultZone")} required /></label>
        <label>Credential set<select value={f.credentialSetId} onChange={set("credentialSetId")}>
          <option value="">Hub account</option>{sets.map((s) => <option key={s.id} value={String(s.id)}>{s.name}</option>)}</select></label>
        <label className="cp-check"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Enabled</label>
        <fieldset className="ev-zones"><legend>Writer time zones</legend>
          {zones.map((z, i) => <div key={i} className="ev-zone">
            <input aria-label="Connection Server" placeholder="Connection Server" value={z.node} onChange={(e) => zone(i, "node", e.target.value)} />
            <input aria-label="Time zone" placeholder="Time zone" value={z.zone} onChange={(e) => zone(i, "zone", e.target.value)} />
            <button type="button" className="btn btn--ghost btn--sm" aria-label="Remove" onClick={() => setZones(zones.filter((_, j) => j !== i))}>Remove</button></div>)}
          <button type="button" className="btn btn--ghost btn--sm" onClick={() => setZones([...zones, { node: "", zone: f.defaultZone }])}>Add writer</button>
        </fieldset>
        {msg ? <p className={msg.ok ? "ev-ok" : "error"} role="status">{msg.text}</p> : null}
        <span className="cp-actions">
          <button type="submit" className="btn btn--sm btn--primary" disabled={busy}>Save</button>
          <button type="button" className="btn btn--ghost btn--sm" disabled={busy} onClick={test}>Test connection</button>
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
          {onDelete ? <button type="button" className="btn btn--ghost btn--sm ev-del" disabled={busy} onClick={onDelete}>Delete</button> : null}
        </span>
      </form>
    </div>
  );
}

const SECTION: Record<string, string> = { alarms: "Alarms", infrastructure: "Infrastructure", capacity: "Capacity", sessions: "Sessions", uag_stats: "UAG",
  logon_clients: "Logon clients", events: "Events", user_sessions: "User sessions", licenses: "Licenses", inventory: "Inventory", ad_groups: "AD groups" };
const CADENCE: Record<string, string> = { poll: "Every poll", hourly: "Hourly", daily: "Daily", off: "Off" };
const PUSH: Record<string, string> = { bearer: "Bearer token", entra: "Entra certificate" };
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32);
const tname = (t: PushTarget) => encodeURIComponent(t.name);

export function PushTargetsCard() {
  const can = useCan();
  const write = can("monitoring.components.write");
  const [v, setV] = useState<PushView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [check, setCheck] = useState<Check | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [form, setForm] = useState<PushTarget | "new" | null>(null);
  const load = () => api<PushView>("/api/app/push-targets").then((r) => { setV(r); setErr(null); }).catch((e: Error) => setErr(e.message));
  useEffect(() => { void load(); }, []);
  const act = (t: PushTarget, what: string, path: string, body?: unknown) => {
    setBusy(t.name + what); setCheck(null);
    return api<Check>(`/api/app/push-targets/${tname(t)}/${path}`, J("POST", body ?? {}))
      .then((r) => { if (path === "check") setCheck(r); return load(); }).catch((e: Error) => setErr(e.message)).finally(() => setBusy(null));
  };
  if (!v) return err ? <div className="card error" role="alert">{err}</div> : <div className="card"><Skeleton rows={2} /></div>;
  const b = v.lastBuild;
  return (
    <div className="card">
      <div className="mon-head"><h3 style={{ margin: 0 }}>Push targets</h3>
        <span className="ev-actions">{write ? <button type="button" className="btn btn--sm" onClick={() => setForm("new")}>Add target</button> : null}
          <button type="button" className="btn btn--ghost btn--sm" onClick={() => void load()}>Refresh</button></span></div>
      {(() => { const line = [b?.atCt && `Last snapshot ${b.atCt}`, b?.pods != null && `${b.pods} pods`,
        b?.events != null && `${b.events} events`, b?.sessions != null && `${b.sessions} sessions`,
        b?.skippedPods?.length ? `No site: ${b.skippedPods.join(", ")}` : null,
        b?.eventsHeldBy?.length ? `Events held: ${b.eventsHeldBy.join(", ")}` : null].filter(Boolean).join(" · ");
        return line ? <p className="small muted">{line}</p> : null; })()}
      {v.targets.filter((t) => t.queueFull).map((t) => <div key={t.name} className="error banner" role="alert"><b>{t.label || t.name}</b> · {t.queueFull}</div>)}
      {v.invalid.map((x) => <div key={x.name} className="error banner" role="alert"><b>{x.name}</b> · {x.error}</div>)}
      {err ? <div className="error banner" role="alert">{err}</div> : null}
      <div className="table-wrap"><table className="data-table ev-t ev-pt">
        <thead><tr><th>Name</th><th>Push</th><th>URL</th><th>Token</th><th>Enabled</th><th>Last OK</th><th>Last error</th><th>Queue</th><th>Pods</th><th>Check now</th><th /></tr></thead>
        <tbody>{v.targets.length ? v.targets.map((t) => {
          const pods = Object.entries(t.pods);
          return <tr key={t.name}>
            <td className="ev-cut" title={[t.label || t.name, t.updatedCt, t.updatedBy].filter(Boolean).join(" · ")}><b>{t.label || t.name}</b></td>
            <td>{PUSH[t.type] ?? t.type}</td>
            <td className="ev-host" title={t.url}>{t.url}</td>
            <td className="ev-cut" title={t.authLabel || undefined}>{t.authLabel || "—"}</td>
            <td>{t.enabled ? "Yes" : "No"}</td>
            <td title={[t.lastResult, `${n(t.sent)} sent`, t.rejected ? `${n(t.rejected)} rejected` : null].filter(Boolean).join(" · ")}>{t.lastOkCt ?? "—"}</td>
            <td className="ev-host" title={t.lastError ? `${t.lastErrorCt ?? ""} ${t.lastError}` : undefined}>{t.lastError ?? "—"}</td>
            <td title={[t.oldestQueuedCt && `Oldest ${t.oldestQueuedCt}`, `Max ${t.queueMax} · ${t.queueMaxAgeHours} h`].filter(Boolean).join(" · ")}>
              {t.queueFull ? <span className="sv-pill sv-pill--down">Full</span> : null} {t.queueDepth} / {t.queueMax}</td>
            <td title={pods.map(([p, s]) => `${p} · ${s.status ?? "—"} · ${s.atCt ?? ""}`).join("\n") || undefined}>{pods.length || "—"}</td>
            <td title={[t.checkNow?.atCt, t.checkNow?.error, t.checkNow?.total != null && `${t.checkNow.total} answered`].filter(Boolean).join(" · ") || undefined}>
              {t.type !== "vdi-isBearer" || !t.doc.checkNowSeconds ? "Off" : t.checkNow
                ? <span className={"sv-pill sv-pill--" + (t.checkNow.ok ? "ok" : "down")}>{t.checkNow.ok ? "OK" : "Failed"}</span> : "—"}</td>
            <td>{write ? <span className="ev-actions">
              <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => void act(t, "c", "check")}>{busy === t.name + "c" ? "Testing…" : "Test"}</button>
              <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null || !t.queueDepth} onClick={() => void act(t, "d", "drain")}>{busy === t.name + "d" ? "Sending…" : "Send"}</button>
              <button type="button" className="btn btn--ghost btn--sm" onClick={() => setForm(t)}>Edit</button></span> : null}</td>
          </tr>;
        }) : <tr><td colSpan={11} className="muted">None</td></tr>}</tbody>
      </table></div>
      {check ? <div className={"ev-result " + (check.ok ? "ev-result--ok" : "ev-result--bad")} role="status">
        <div className="ev-result__h"><b>{v.targets.find((t) => t.name === check.name)?.label || check.name}</b>
          <span className={"sv-pill sv-pill--" + (check.ok ? "ok" : "down")}>{check.ok ? "OK" : "Failed"}</span></div>
        <p>{check.detail || (check.ok ? "OK" : "Failed")}</p>
        <ul>{check.steps.map((s) => <li key={s.step}><span className={"sv-pill sv-pill--" + (s.ok ? "ok" : "down")}>{s.ok ? "OK" : "Failed"}</span>
          <span>{s.step}{s.status ? ` ${s.status}` : ""}{s.error ? ` — ${s.error}` : ""}</span></li>)}</ul>
      </div> : null}
      {form ? <PushForm t={form === "new" ? null : form} v={v} onClose={() => setForm(null)} onSaved={() => { setForm(null); void load(); }} onCheck={setCheck} /> : null}
    </div>
  );
}

function PushForm({ t, v, onClose, onSaved, onCheck }: { t: PushTarget | null; v: PushView; onClose: () => void; onSaved: () => void; onCheck: (c: Check) => void }) {
  const d = t?.doc;
  const ref0 = d?.auth.ref ?? "";
  const [f, setF] = useState({ name: d?.label || t?.label || "", type: d?.type ?? "vdi-isBearer", url: d?.url ?? "", enabled: d?.enabled ?? false,
    src: ref0.startsWith("env:") ? "env" : "set", setId: ref0.startsWith("set:") ? ref0.slice(4) : "", env: ref0.startsWith("env:") ? ref0.slice(4) : "",
    tenantId: d?.auth.tenantId ?? "", clientId: d?.auth.clientId ?? "", scope: d?.auth.scope ?? "", certThumbprint: d?.auth.certThumbprint ?? "",
    certStore: d?.auth.certStore ?? "LocalMachine", timeoutSeconds: String(d?.timeoutSeconds ?? 30), retries: String(d?.retries ?? 3),
    queueMax: String(d?.queueMax ?? 500), queueMaxAgeHours: String(d?.queueMaxAgeHours ?? 24), checkNowSeconds: String(d?.checkNowSeconds ?? 30) });
  const [sec, setSec] = useState<Record<string, string>>({ ...v.defaults.sections, ...(d?.sections ?? {}) });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const isBearer = f.type === "vdi-isBearer";
  const ea = v.defaults.entraAuth;
  const body = () => ({ name: t ? t.name : slug(f.name), label: f.name.trim(), type: f.type, url: f.url.trim() || undefined, enabled: f.enabled, sections: sec,
    auth: isBearer ? (f.src === "env" ? (f.env.trim() ? { method: "bearer", ref: `env:${f.env.trim()}` } : { method: "bearer" })
      : (f.setId ? { method: "bearer", ref: `set:${f.setId}` } : { method: "bearer" }))
      : { method: "entra_cert", tenantId: f.tenantId.trim() || undefined, clientId: f.clientId.trim() || undefined, scope: f.scope.trim() || undefined,
        certThumbprint: f.certThumbprint.trim() || undefined, certStore: f.certStore },
    timeoutSeconds: Number(f.timeoutSeconds), retries: Number(f.retries), queueMax: Number(f.queueMax), queueMaxAgeHours: Number(f.queueMaxAgeHours),
    ...(isBearer ? { checkNowSeconds: Number(f.checkNowSeconds) } : {}) });
  const fail = (x: Error) => setMsg({ ok: false, text: x.message });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const confirmEntra = !isBearer && f.enabled && !d?.enabled;
    if (confirmEntra && !await confirmDialog(`Turn on the push for ${f.name || "this target"}?`)) return;
    setBusy(true); setMsg(null);
    api(t ? `/api/app/push-targets/${tname(t)}` : "/api/app/push-targets", J(t ? "PUT" : "POST", { ...body(), ...(confirmEntra ? { confirmEntra: true } : {}) }))
      .then(onSaved).catch(fail).finally(() => setBusy(false));
  };
  const testPost = () => {
    if (!t) return;
    setBusy(true); setMsg(null);
    api<Check>(`/api/app/push-targets/${tname(t)}/check`, J("POST", { post: true })).then((c) => { onCheck(c); setMsg({ ok: c.ok, text: c.ok ? "OK" : "Failed" }); })
      .catch(fail).finally(() => setBusy(false));
  };
  const clear = async () => {
    if (!t || !await confirmDialog(`Delete the ${t.queueDepth} queued snapshots for ${t.name}?`)) return;
    setBusy(true);
    api<{ cleared: number }>(`/api/app/push-targets/${tname(t)}/clear`, J("POST", {})).then((r) => setMsg({ ok: true, text: `${r.cleared} deleted` }))
      .catch(fail).finally(() => setBusy(false));
  };
  const remove = async () => {
    if (!t || !await confirmDialog(`Delete push target ${t.name}?`)) return;
    api(`/api/app/push-targets/${tname(t)}`, J("DELETE")).then(onSaved).catch(fail);
  };
  const title = t ? `Edit push target ${t.name}` : "Add push target";
  return (
    <div className="mon-modal cp-modal ev-modal" role="dialog" aria-label={title}>
      <h3>{title}</h3>
      <form className="cp-form" onSubmit={submit}>
        <label>Name<input value={f.name} onChange={set("name")} required maxLength={64} /></label>
        <label>Push<select value={f.type} onChange={set("type")} disabled={!!t}><option value="vdi-isBearer">Bearer token</option><option value="entra">Entra certificate</option></select></label>
        <label className="ev-wide">URL<input value={f.url} onChange={set("url")} placeholder={v.defaults.urls[f.type] ?? "https://"} /></label>
        {isBearer ? <>
          <label>Token source<select value={f.src} onChange={set("src")}><option value="set">Credential set</option><option value="env">Environment variable</option></select></label>
          {f.src === "set"
            ? <label>Credential set<select value={f.setId} onChange={set("setId")} required={f.enabled}><option value="" />
                {v.credentialSets.map((s) => <option key={s.id} value={String(s.id)}>{s.name}{s.hasPassword ? "" : " (no token)"}</option>)}</select></label>
            : <label>Variable<input value={f.env} onChange={set("env")} required={f.enabled} pattern="[A-Za-z_][A-Za-z0-9_]*" maxLength={64} /></label>}
        </> : <>
          <label>Tenant id<input value={f.tenantId} onChange={set("tenantId")} placeholder={ea.tenantId} /></label>
          <label>Client id<input value={f.clientId} onChange={set("clientId")} placeholder={ea.clientId} /></label>
          <label>Scope<input value={f.scope} onChange={set("scope")} placeholder={ea.scope} /></label>
          <label>Certificate thumbprint<input value={f.certThumbprint} onChange={set("certThumbprint")} maxLength={40} /></label>
          <label>Certificate store<select value={f.certStore} onChange={set("certStore")}><option>LocalMachine</option><option>CurrentUser</option></select></label>
        </>}
        <label>Timeout (s)<input type="number" min={1} max={120} value={f.timeoutSeconds} onChange={set("timeoutSeconds")} /></label>
        <label>Retries<input type="number" min={0} max={10} value={f.retries} onChange={set("retries")} /></label>
        <label>Queue max entries<input type="number" min={1} max={5000} value={f.queueMax} onChange={set("queueMax")} /></label>
        <label>Queue max age (h)<input type="number" min={1} max={168} value={f.queueMaxAgeHours} onChange={set("queueMaxAgeHours")} /></label>
        {isBearer ? <label>Check now (s, 0 off)<input type="number" min={0} max={3600} value={f.checkNowSeconds} onChange={set("checkNowSeconds")} /></label> : null}
        <label className="cp-check"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Enabled</label>
        <fieldset className="ev-zones ev-secs"><legend>Sections</legend>
          {v.sections.map((s) => <label key={s}>{SECTION[s] ?? s}<select value={sec[s] ?? "off"} onChange={(e) => setSec({ ...sec, [s]: e.target.value })}>
            {v.cadences.filter((c) => !v.watermarked.includes(s) || c === "poll" || c === "off").map((c) => <option key={c} value={c}>{CADENCE[c] ?? c}</option>)}
          </select></label>)}
        </fieldset>
        {msg ? <p className={msg.ok ? "ev-ok" : "error"} role="status">{msg.text}</p> : null}
        <span className="cp-actions">
          <button type="submit" className="btn btn--sm btn--primary" disabled={busy}>Save</button>
          {t ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy} onClick={testPost}>Test POST</button> : null}
          {t ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy || !t.queueDepth} onClick={clear}>Clear queue</button> : null}
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
          {t ? <button type="button" className="btn btn--ghost btn--sm ev-del" disabled={busy} onClick={remove}>Delete</button> : null}
        </span>
      </form>
    </div>
  );
}