import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  hdActions, hdAdUnlock, hdAssign, hdDeleteTemplate, hdEndProcess, hdEntitlement, hdFixStuck, hdFslogixCheck, hdFslogixClose, hdLock, hdMachine, hdRds,
  hdSaveTemplate, hdSession, hdStatus, hdTemplates, hdUnassign, hdUnlock, searchGroups, searchPeople,
  type HdEntKind, type HdFslogix, type HdLogRow, type HdPrincipal, type HdResult, type HdStatus, type HdTarget, type HdTemplate, type HdVhd
} from "../api/client";
import { useCan } from "../appAuthContext";
import { useRuntimeCapability } from "../runtimeContext";
import { useEntities, useReachData } from "../utils/reachData";
import type { Person } from "../types";
import { confirmDialog } from "./ConfirmHost";
import { ListTable, StatusIcon, type Col } from "./ListTable";
import { Skeleton } from "./Skeleton";

/* Help Desk actions with the signed-in admin's own Horizon login. The password goes to the Hub once (Unlock) and on to Horizon;
   only Horizon's tokens are kept, in the Hub's memory, for this sign-in. 15 minutes without an action locks again. Every action is logged. */

type Pod = { podId?: string | null; podName?: string | null };
type Result = { title: string; res?: HdResult; steps?: { label: string; ok: boolean; error?: string | null; verified?: string | null }[]; fixed?: boolean; error?: string };
type Dlg =
  | { kind: "unlock"; done: (ok: boolean) => void }
  | { kind: "message"; count: number; done: (v: { message: string; severity: string } | null) => void }
  | { kind: "result"; r: Result }
  | { kind: "pick"; title: string; groups: boolean; done: (v: HdPrincipal[] | null) => void }
  | { kind: "ent"; options: EntOption[]; done: (v: EntOption | null) => void };
export type EntOption = { kind: HdEntKind; id: string; name: string; podId?: string | null; podName?: string | null };

let status: HdStatus | null = null;
const subs = new Set<(s: HdStatus | null) => void>();
const setStatus = (s: HdStatus | null) => { status = s; subs.forEach((f) => f(s)); };
let loading: Promise<HdStatus | null> | null = null;
export function refreshHdStatus() {
  loading ??= hdStatus().then((s) => { setStatus(s); return s; }).catch(() => null).finally(() => { loading = null; });
  return loading;
}

export function useHdStatus() {
  const [s, setS] = useState<HdStatus | null>(status);
  useEffect(() => {
    subs.add(setS);
    if (!status) void refreshHdStatus();
    const t = window.setInterval(() => { if (status?.unlocked) void refreshHdStatus(); }, 60_000);
    return () => { subs.delete(setS); window.clearInterval(t); };
  }, []);
  return s;
}

let show: ((d: Dlg | null) => void) | null = null;
const open = (d: Dlg) => show?.(d);

function unlockDialog(): Promise<boolean> {
  return new Promise((done) => (show ? open({ kind: "unlock", done }) : done(false)));
}

async function ensureUnlocked() {
  const s = status ?? (await refreshHdStatus());
  return s?.unlocked ? true : unlockDialog();
}

/** Unlock if needed, run, and re-unlock once when Horizon's login lapsed (409 locked). Errors show in the result dialog. */
async function act<T>(title: string, fn: () => Promise<T>): Promise<T | null> {
  if (!(await ensureUnlocked())) return null;
  for (let i = 0; i < 2; i++) {
    try {
      const r = await fn();
      void refreshHdStatus();
      return r;
    } catch (e) {
      const x = e as Error & { status?: number; body?: { locked?: boolean } };
      if (x.status === 409 && x.body?.locked && i === 0) {
        setStatus(status ? { ...status, unlocked: false } : status);
        if (await unlockDialog()) continue;
        return null;
      }
      open({ kind: "result", r: { title, error: x.message } });
      return null;
    }
  }
  return null;
}

function showResult(title: string, res: HdResult | null) {
  if (res) open({ kind: "result", r: { title, res } });
}

/** Mounted once next to ConfirmHost. */
export function HelpdeskHost() {
  const [d, setD] = useState<Dlg | null>(null);
  useEffect(() => { show = setD; return () => { show = null; }; }, []);
  if (!d) return null;
  if (d.kind === "unlock") return <UnlockDlg done={(ok) => { setD(null); d.done(ok); }} />;
  if (d.kind === "message") return <MessageDlg count={d.count} done={(v) => { setD(null); d.done(v); }} />;
  if (d.kind === "pick") return <PickDlg title={d.title} groups={d.groups} done={(v) => { setD(null); d.done(v); }} />;
  if (d.kind === "ent") return <EntDlg options={d.options} done={(v) => { setD(null); d.done(v); }} />;
  return <ResultDlg r={d.r} close={() => setD(null)} />;
}

const pickPrincipals = (title: string, groups: boolean) => new Promise<HdPrincipal[] | null>((done) => (show ? open({ kind: "pick", title, groups, done }) : done(null)));

type Hit = { id: string; name: string; sub: string; group: boolean };
function PickDlg({ title, groups, done }: { title: string; groups: boolean; done: (v: HdPrincipal[] | null) => void }) {
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<Hit[]>([]);
  const [sel, setSel] = useState<Hit[]>([]);
  const [busy, setBusy] = useState(false);
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => { ref.current?.focus(); }, []);
  useEffect(() => {
    const t = q.trim();
    if (t.length < 2) { setHits([]); return; }
    let live = true;
    const h = window.setTimeout(() => {
      setBusy(true);
      const none: Person[] = [];
      Promise.all([searchPeople(t, 15).catch(() => none), groups ? searchGroups(t, 15).catch(() => none) : Promise.resolve(none)])
        .then(([p, g]) => live && setHits([...p, ...g.map((x) => ({ ...x, group: true }))].filter((x) => /^S-1-/i.test(x.id)).map((x) => ({
          id: x.id, name: x.displayName || x.name || x.loginName || x.id, sub: [x.domain && x.loginName ? `${x.domain}\\${x.loginName}` : x.loginName, x.group ? "Group" : null].filter(Boolean).join(" · "), group: !!x.group
        }))))
        .finally(() => live && setBusy(false));
    }, 300);
    return () => { live = false; window.clearTimeout(h); };
  }, [q, groups]);
  const has = (id: string) => sel.some((s) => s.id === id);
  return (
    <Scrim close={() => done(null)} label={title}>
      <h3 className="hub-dlg__title">{title}</h3>
      <label className="hd-dlg__field"><span>{groups ? "User or group" : "User"}</span>
        <input ref={ref} className="hub-dlg__input" type="search" value={q} onChange={(e) => setQ(e.target.value)} />
      </label>
      <ul className="hd-pick">
        {busy && !hits.length ? <li className="muted small">Searching…</li> : null}
        {hits.map((h) => (
          <li key={h.id}><button type="button" className={"hd-pick__row" + (has(h.id) ? " is-on" : "")} aria-pressed={has(h.id)}
            onClick={() => setSel(has(h.id) ? sel.filter((s) => s.id !== h.id) : [...sel, h])}>
            <b>{h.name}</b><small className="muted">{h.sub}</small></button></li>
        ))}
      </ul>
      {sel.length ? <p className="hd-pick__sel">{sel.map((s) => s.name).join(", ")}</p> : null}
      <div className="hub-dlg__foot">
        <button type="button" className="btn btn--ghost btn--sm" onClick={() => done(null)}>Cancel</button>
        <button type="button" className="btn btn--sm btn--primary" disabled={!sel.length} onClick={() => done(sel.map((s) => ({ id: s.id, name: s.name })))}>Select{sel.length > 1 ? ` (${sel.length})` : ""}</button>
      </div>
    </Scrim>
  );
}

const ENT_KINDS: [HdEntKind, string][] = [["desktop", "Desktop pool"], ["application", "Application"], ["global-desktop", "Global desktop"], ["global-application", "Global application"]];
function EntDlg({ options, done }: { options: EntOption[]; done: (v: EntOption | null) => void }) {
  const kinds = ENT_KINDS.filter(([k]) => options.some((o) => o.kind === k));
  const [kind, setKind] = useState<HdEntKind>(kinds[0]?.[0] ?? "desktop");
  const [q, setQ] = useState("");
  const [id, setId] = useState("");
  const list = options.filter((o) => o.kind === kind && (!q || `${o.name} ${o.podName ?? ""}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => a.name.localeCompare(b.name));
  const pick = list.find((o) => o.id + "|" + (o.podId ?? "") === id);
  return (
    <Scrim close={() => done(null)} label="Add entitlement">
      <h3 className="hub-dlg__title">Add entitlement</h3>
      <label className="hd-dlg__field"><span>Type</span>
        <select className="hub-dlg__input" value={kind} onChange={(e) => { setKind(e.target.value as HdEntKind); setId(""); }}>
          {kinds.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
      </label>
      <label className="hd-dlg__field"><span>Filter</span>
        <input className="hub-dlg__input" type="search" value={q} onChange={(e) => setQ(e.target.value)} />
      </label>
      <label className="hd-dlg__field"><span>Name</span>
        <select className="hub-dlg__input hd-dlg__list" size={8} value={id} onChange={(e) => setId(e.target.value)}>
          {list.map((o) => <option key={o.id + "|" + (o.podId ?? "")} value={o.id + "|" + (o.podId ?? "")}>{o.name}{o.podName ? ` · ${o.podName}` : ""}</option>)}
        </select>
      </label>
      <div className="hub-dlg__foot">
        <button type="button" className="btn btn--ghost btn--sm" onClick={() => done(null)}>Cancel</button>
        <button type="button" className="btn btn--sm btn--primary" disabled={!pick} onClick={() => done(pick ?? null)}>Next</button>
      </div>
    </Scrim>
  );
}

function Scrim({ children, close, label }: { children: ReactNode; close: () => void; label: string }) {
  return (
    <div className="hub-dlg__scrim" onMouseDown={close}>
      <div className="hub-dlg hd-dlg" role="dialog" aria-modal="true" aria-label={label} onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => { if (e.key === "Escape") { e.preventDefault(); close(); } }}>
        {children}
      </div>
    </div>
  );
}

function UnlockDlg({ done }: { done: (ok: boolean) => void }) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [pods, setPods] = useState<HdStatus["pods"]>([]);
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => { ref.current?.focus(); }, []);
  const s = status;
  const go = async () => {
    if (!pw || busy) return;
    setBusy(true); setErr(null);
    try {
      const r = await hdUnlock(pw);
      setPw("");
      setStatus(r);
      done(true);
    } catch (e) {
      const x = e as Error & { body?: { pods?: HdStatus["pods"] } };
      setPw(""); setErr(x.message); setPods(x.body?.pods ?? []);
      ref.current?.focus();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Scrim close={() => done(false)} label="Unlock Help Desk actions">
      <h3 className="hub-dlg__title">Unlock Help Desk actions</h3>
      <dl className="hub-dlg__rows">
        <div><dt>Horizon login</dt><dd>{s?.user ?? "—"}</dd></div>
        <div><dt>Locks after</dt><dd>{s?.idleMinutes ?? 15} min idle</dd></div>
      </dl>
      <form onSubmit={(e) => { e.preventDefault(); void go(); }}>
        <label className="hd-dlg__field"><span>Password</span>
          <input ref={ref} className="hub-dlg__input" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} disabled={busy} />
        </label>
        {err ? <p className="hd-dlg__err" role="alert">{err}</p> : null}
        {pods.length ? <ul className="hd-dlg__pods">{pods.map((p) => <li key={p.host}><StatusIcon level={p.ok ? "ok" : "down"} /> {p.podName ?? p.host}{p.error ? ` · ${p.error}` : ""}</li>)}</ul> : null}
        <div className="hub-dlg__foot">
          <button type="button" className="btn btn--ghost btn--sm" onClick={() => done(false)}>Cancel</button>
          <button type="submit" className="btn btn--sm btn--primary" disabled={!pw || busy}>{busy ? "Unlocking…" : "Unlock"}</button>
        </div>
      </form>
    </Scrim>
  );
}

const SEVERITIES = [["INFO", "Info"], ["WARNING", "Warning"], ["ERROR", "Error"]] as const;

function MessageDlg({ count, done }: { count: number; done: (v: { message: string; severity: string } | null) => void }) {
  const [tpl, setTpl] = useState<HdTemplate[]>([]);
  const [msg, setMsg] = useState("");
  const [sev, setSev] = useState("INFO");
  const ref = useRef<HTMLTextAreaElement>(null);
  useEffect(() => { ref.current?.focus(); hdTemplates().then((r) => setTpl(r.templates)).catch(() => setTpl([])); }, []);
  return (
    <Scrim close={() => done(null)} label="Send message">
      <h3 className="hub-dlg__title">Send message · {count} session{count === 1 ? "" : "s"}</h3>
      {tpl.length ? (
        <label className="hd-dlg__field"><span>Template</span>
          <select className="hub-dlg__input" value="" onChange={(e) => { const t = tpl.find((x) => String(x.id) === e.target.value); if (t) { setMsg(t.text); setSev(t.severity); } }}>
            <option value="">—</option>
            {tpl.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
          </select>
        </label>
      ) : null}
      <label className="hd-dlg__field"><span>Message</span>
        <textarea ref={ref} className="hub-dlg__input hd-dlg__text" rows={4} maxLength={1000} value={msg} onChange={(e) => setMsg(e.target.value)} />
      </label>
      <label className="hd-dlg__field"><span>Severity</span>
        <select className="hub-dlg__input" value={sev} onChange={(e) => setSev(e.target.value)}>
          {SEVERITIES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
      </label>
      <div className="hub-dlg__foot">
        <button type="button" className="btn btn--ghost btn--sm" onClick={() => done(null)}>Cancel</button>
        <button type="button" className="btn btn--sm btn--primary" disabled={!msg.trim()} onClick={() => done({ message: msg.trim(), severity: sev })}>Send</button>
      </div>
    </Scrim>
  );
}

function ResultDlg({ r, close }: { r: Result; close: () => void }) {
  const ref = useRef<HTMLButtonElement>(null);
  useEffect(() => { ref.current?.focus(); }, []);
  const rows = r.res?.results ?? [];
  return (
    <Scrim close={close} label={r.title}>
      <h3 className="hub-dlg__title">{r.title}{r.res ? ` · ${r.res.ok} of ${r.res.requested} ok` : r.steps ? (r.fixed ? " · Fixed" : " · Not fixed") : ""}</h3>
      {r.error ? <p className="hd-dlg__err" role="alert">{r.error}</p> : null}
      {rows.length ? (
        <table className="hd-dlg__table"><thead><tr><th></th><th>Target</th><th>Result</th><th>Verified</th></tr></thead>
          <tbody>{rows.map((x) => <tr key={x.id}><td><StatusIcon level={x.ok ? "ok" : "down"} /></td><td>{x.name ?? x.id}</td><td>{x.ok ? "Sent" : x.error ?? "Failed"}</td><td>{x.verified ?? "—"}</td></tr>)}</tbody>
        </table>
      ) : null}
      {r.steps?.length ? (
        <table className="hd-dlg__table"><thead><tr><th></th><th>Step</th><th>Result</th><th>Verified</th></tr></thead>
          <tbody>{r.steps.map((x) => <tr key={x.label}><td><StatusIcon level={x.ok ? "ok" : "down"} /></td><td>{x.label}</td><td>{x.ok ? "Sent" : x.error ?? "Failed"}</td><td>{x.verified ?? "—"}</td></tr>)}</tbody>
        </table>
      ) : null}
      <div className="hub-dlg__foot"><button ref={ref} type="button" className="btn btn--sm btn--primary" onClick={close}>Close</button></div>
    </Scrim>
  );
}

// ------------------------------------------------------------------ action bars
function useActions() {
  const can = useCan();
  const s = useHdStatus();
  return { show: can("helpdesk.actions") && !!s?.enabled && !!s?.domainAccount, s };
}

function LockChip({ s }: { s: HdStatus | null }) {
  if (!s?.unlocked) return <span className="hd-lock hd-lock--off">Locked</span>;
  return (
    <span className="hd-lock">
      <span title={s.pods.map((p) => p.podName ?? p.host).join(", ")}>Unlocked · {s.user} · {Math.ceil((s.secondsLeft ?? 0) / 60)} min</span>
      <button type="button" className="btn btn--ghost btn--xs" onClick={() => void hdLock().then(() => refreshHdStatus())}>Lock</button>
    </span>
  );
}

const SESSION_VERBS: { id: string; label: string; danger?: boolean }[] = [
  { id: "disconnect", label: "Disconnect" }, { id: "logoff", label: "Log off" }, { id: "logoff-forced", label: "Force log off", danger: true },
  { id: "reset", label: "Reset VM", danger: true }, { id: "restart", label: "Restart VM", danger: true }
];

export type HdSessionRow = Pod & { id: string; userName?: string | null; machineName?: string | null; poolName?: string | null; desktopName?: string | null; sessionState?: string | null };
const target = (s: HdSessionRow): HdTarget => ({ id: s.id, user: s.userName, machine: s.machineName, pool: s.desktopName ?? s.poolName });

export function SessionActions({ s, onDone }: { s: HdSessionRow; onDone?: () => void }) {
  const { show: ok, s: st } = useActions();
  const [busy, setBusy] = useState(false);
  if (!ok) return null;
  const rows: [string, string][] = [["User", s.userName ?? "—"], ["Machine", s.machineName ?? "—"], ["Pod", s.podName ?? "—"]];
  const run = async (fn: () => Promise<void>) => { setBusy(true); try { await fn(); onDone?.(); } finally { setBusy(false); } };
  const verb = (v: (typeof SESSION_VERBS)[number]) => run(async () => {
    if (!(await confirmDialog({ title: `${v.label}?`, rows, ok: v.label, danger: v.danger }))) return;
    showResult(v.label, await act(v.label, () => hdSession(v.id, s.podId, s.podName, [target(s)])));
  });
  const message = () => run(async () => {
    const m = await new Promise<{ message: string; severity: string } | null>((done) => open({ kind: "message", count: 1, done }));
    if (m) showResult("Send message", await act("Send message", () => hdSession("send-message", s.podId, s.podName, [target(s)], m)));
  });
  const fix = () => run(async () => {
    if (!(await confirmDialog({ title: "Fix stuck session?", rows: [...rows, ["Steps", "Disconnect → Force log off → Reset VM"]], ok: "Fix", danger: true }))) return;
    const r = await act("Fix stuck session", () => hdFixStuck(s.podId, s.podName, target(s)));
    if (r) open({ kind: "result", r: { title: "Fix stuck session", steps: r.steps, fixed: r.fixed } });
  });
  return (
    <div className="hd-bar" role="toolbar" aria-label="Session actions">
      <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void message()}>Send message</button>
      {SESSION_VERBS.map((v) => <button key={v.id} type="button" className={"btn btn--sm" + (v.danger ? " btn--danger" : "")} disabled={busy} onClick={() => void verb(v)}>{v.label}</button>)}
      <button type="button" className="btn btn--sm btn--danger" disabled={busy} onClick={() => void fix()}>Fix stuck session</button>
      <LockChip s={st} />
    </div>
  );
}

const MACHINE_VERBS: { id: string; label: string; danger?: boolean }[] = [
  { id: "restart", label: "Restart", danger: true }, { id: "reset", label: "Reset", danger: true }, { id: "recover", label: "Recover", danger: true },
  { id: "rebuild", label: "Rebuild", danger: true }
];

export type HdMachine = Pod & { id: string; name?: string | null; poolName?: string | null; userName?: string | null; inMaintenanceMode?: boolean | null };

export async function runMachineVerb(verb: string, label: string, machines: HdMachine[]) {
  const byPod = new Map<string, HdMachine[]>();
  for (const m of machines) byPod.set(m.podId ?? "", [...(byPod.get(m.podId ?? "") ?? []), m]);
  const all: HdResult = { verb, label, requested: 0, ok: 0, results: [] };
  for (const list of byPod.values()) {
    const r = await act(label, () => hdMachine(verb, list[0].podId, list[0].podName, list.map((m) => ({ id: m.id, name: m.name, machine: m.name, pool: m.poolName, user: m.userName }))));
    if (!r) return all.requested ? all : null;
    all.requested += r.requested; all.ok += r.ok; all.results.push(...r.results);
  }
  showResult(label, all);
  return all;
}

export function MachineActions({ m, users, dedicated, onDone }: { m: HdMachine; users?: { id: string; name?: string | null }[] | null; dedicated?: boolean; onDone?: () => void }) {
  const { show: ok, s: st } = useActions();
  const [busy, setBusy] = useState(false);
  if (!ok) return null;
  const rows: [string, string][] = [["Machine", m.name ?? m.id], ["Pool", m.poolName ?? "—"], ["User", m.userName ?? "—"], ["Pod", m.podName ?? "—"]];
  const run = async (fn: () => Promise<void>) => { setBusy(true); try { await fn(); onDone?.(); } finally { setBusy(false); } };
  const verb = (id: string, label: string, danger = true) => run(async () => {
    if (await confirmDialog({ title: `${label}?`, rows, ok: label, danger })) await runMachineVerb(id, label, [m]);
  });
  const unassign = (u: { id: string; name?: string | null }) => run(async () => {
    if (!(await confirmDialog({ title: "Unassign user?", rows: [["User", u.name ?? u.id], ...rows.filter(([k]) => k !== "User")], ok: "Unassign", danger: true }))) return;
    showResult("Unassign user", await act("Unassign user", () => hdUnassign(m.podId, m.podName, { id: m.id, name: m.name, pool: m.poolName }, [u])));
  });
  const assign = () => run(async () => {
    const who = await pickPrincipals("Assign user", false);
    if (!who?.length) return;
    if (!(await confirmDialog({ title: "Assign user?", rows: [["User", who.map((u) => u.name ?? u.id).join(", ")], ...rows.filter(([k]) => k !== "User")], ok: "Assign" }))) return;
    showResult("Assign user", await act("Assign user", () => hdAssign(m.podId, m.podName, { id: m.id, name: m.name, pool: m.poolName }, who)));
  });
  return (
    <div className="hd-bar" role="toolbar" aria-label="Machine actions">
      {MACHINE_VERBS.map((v) => <button key={v.id} type="button" className="btn btn--sm btn--danger" disabled={busy} onClick={() => void verb(v.id, v.label)}>{v.label}</button>)}
      {m.inMaintenanceMode
        ? <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void verb("exit-maintenance-mode", "Exit maintenance", false)}>Exit maintenance</button>
        : <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void verb("enter-maintenance-mode", "Enter maintenance")}>Enter maintenance</button>}
      {dedicated && !(users ?? []).length ? <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void assign()}>Assign user</button> : null}
      {(users ?? []).map((u) => <button key={u.id} type="button" className="btn btn--sm btn--danger" disabled={busy} onClick={() => void unassign(u)}>Unassign {u.name ?? "user"}</button>)}
      <LockChip s={st} />
    </div>
  );
}

/** End process button for a Horizon-read process row. */
export function EndProcess({ p, ctx }: { p: { processId: number; name?: string; createTime?: number | null }; ctx: Pod & { sessionId: string; user?: string | null; machine?: string | null } }) {
  const { show: ok } = useActions();
  const [busy, setBusy] = useState(false);
  if (!ok || !p.name) return null;
  const go = async () => {
    if (!(await confirmDialog({ title: "End process?", rows: [["Process", `${p.name} (${p.processId})`], ["User", ctx.user ?? "—"], ["Machine", ctx.machine ?? "—"]], ok: "End", danger: true }))) return;
    setBusy(true);
    try {
      showResult("End process", await act("End process", () => hdEndProcess({ ...ctx, processId: p.processId, createTime: p.createTime, name: p.name! })));
    } finally {
      setBusy(false);
    }
  };
  return <button type="button" className="btn btn--ghost btn--xs" disabled={busy} onClick={() => void go()}>End</button>;
}

export function useHdCanEnd() {
  return useActions().show;
}

// ------------------------------------------------------------------ entitlements, RDS hosts, AD unlock, FSLogix
const ENT_LABEL = Object.fromEntries(ENT_KINDS) as Record<HdEntKind, string>;

/** Add entitlement: pick a resource, then confirm. Returns true when Horizon took it. */
export async function addEntitlement(who: HdPrincipal, options: EntOption[]) {
  const o = await new Promise<EntOption | null>((done) => (show ? open({ kind: "ent", options, done }) : done(null)));
  if (!o) return false;
  if (!(await confirmDialog({ title: "Add entitlement?", rows: [["User", who.name ?? who.id], [ENT_LABEL[o.kind], o.name], ["Pod", o.podName ?? "—"]], ok: "Add" }))) return false;
  const r = await act("Add entitlement", () => hdEntitlement("add", o.podId, o.podName, o.kind, { id: o.id, name: o.name }, [who]));
  showResult("Add entitlement", r);
  return !!r?.ok;
}

export async function removeEntitlement(who: HdPrincipal, e: { kind?: string; id: string; name: string }, pod: Pod) {
  const kind = e.kind as HdEntKind;
  if (!ENT_LABEL[kind]) return false;
  if (!(await confirmDialog({ title: "Remove entitlement?", rows: [["User", who.name ?? who.id], [ENT_LABEL[kind], e.name], ["Pod", pod.podName ?? "—"]], ok: "Remove", danger: true }))) return false;
  const r = await act("Remove entitlement", () => hdEntitlement("remove", pod.podId, pod.podName, kind, { id: e.id, name: e.name }, [who]));
  showResult("Remove entitlement", r);
  return !!r?.ok;
}

/** Desktop pools, applications and global entitlements from the last poll (no Connection Server call). */
export function useEntOptions(on: boolean): EntOption[] {
  const { data } = useReachData(on ? { capacity: true, global: true } : {});
  const e = useEntities(data);
  return useMemo(() => {
    if (!on) return [];
    const podOf = new Map(e.pods.map((p) => [p.name.toLowerCase(), p.id]));
    return [
      ...e.pools.map((p) => ({ kind: "desktop" as const, id: p.id, name: p.name, podId: p.podId, podName: p.podName })),
      ...e.appPools.map((p) => ({ kind: "application" as const, id: p.id, name: p.name, podId: p.podId, podName: p.podName })),
      ...e.ge.map((g) => {
        const pn = g.podNames?.[0] ?? null;
        return { kind: (/app/i.test(g.kind) ? "global-application" : "global-desktop") as HdEntKind, id: g.id, name: g.name, podId: pn ? podOf.get(pn.toLowerCase()) ?? null : null, podName: pn };
      })
    ];
  }, [on, e]);
}

export type HdRdsHost = Pod & { id: string; name: string; farm?: string | null; enabled?: boolean | null };
export function RdsActions({ h, onDone }: { h: HdRdsHost; onDone?: () => void }) {
  const { show: ok, s: st } = useActions();
  const [busy, setBusy] = useState(false);
  if (!ok) return null;
  const go = async (op: "enable" | "disable") => {
    const label = op === "enable" ? "Enable host" : "Disable host";
    if (!(await confirmDialog({ title: `${label}?`, rows: [["RDS host", h.name], ["Farm", h.farm ?? "—"], ["Pod", h.podName ?? "—"]], ok: label, danger: op === "disable" }))) return;
    setBusy(true);
    try {
      showResult(label, await act(label, () => hdRds(op, h.podId, h.podName, [{ id: h.id, name: h.name, farm: h.farm }])));
      onDone?.();
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="hd-bar" role="toolbar" aria-label="RDS host actions">
      {h.enabled === false
        ? <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void go("enable")}>Enable host</button>
        : <button type="button" className="btn btn--sm btn--danger" disabled={busy} onClick={() => void go("disable")}>Disable host</button>}
      <LockChip s={st} />
    </div>
  );
}

export function AdUnlockButton({ sid, user, domain, onDone }: { sid: string; user: string; domain?: string | null; onDone?: () => void }) {
  const { show: ok } = useActions();
  const capability = useRuntimeCapability("helpdesk.adUnlock");
  const [busy, setBusy] = useState(false);
  if (!ok || !capability.available || !/^S-1-/i.test(sid)) return null;
  const go = async () => {
    if (!(await confirmDialog({ title: "Unlock AD account?", rows: [["User", user], ["Domain", domain ?? "—"]], ok: "Unlock" }))) return;
    setBusy(true);
    try {
      showResult("Unlock AD account", await act("Unlock AD account", () => hdAdUnlock(sid, user, domain)));
      onDone?.();
    } finally {
      setBusy(false);
    }
  };
  return <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void go()}>Unlock AD account</button>;
}

const gb = (n: number) => (n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GB` : `${Math.round(n / (1 << 20))} MB`);
const sameMachine = (a?: string | null, b?: string | null) => {
  const x = (a ?? "").toLowerCase().split(".")[0], y = (b ?? "").toLowerCase().split(".")[0];
  return !!x && x === y;
};

/** FSLogix profile: the user's VHD(X) files read as the admin; a locked one shows who holds it, Log off for a Horizon session on that
 *  machine, Close handle as the last resort. */
export function FslogixPanel({ sam, sid, user, sessions }: { sam: string; sid?: string | null; user: string; sessions: HdSessionRow[] }) {
  const { show: ok, s: st } = useActions();
  const profileCapability = useRuntimeCapability("helpdesk.fslogixProfile");
  const closeCapability = useRuntimeCapability("helpdesk.smbCloseHandle");
  const [d, setD] = useState<HdFslogix | null>(null);
  const [busy, setBusy] = useState(false);
  if (!ok || !profileCapability.available) return null;
  const check = async () => {
    setBusy(true);
    try { setD(await act("Check profile", () => hdFslogixCheck(sam, sid, sessions.length > 0))); } finally { setBusy(false); }
  };
  const holder = (v: HdVhd) => sessions.find((s) => v.clients.some((c) => sameMachine(s.machineName, c.host)));
  const logoff = async (v: HdVhd, s: HdSessionRow) => {
    if (!(await confirmDialog({ title: "Log off?", rows: [["User", s.userName ?? user], ["Machine", s.machineName ?? "—"], ["Profile", v.name]], ok: "Log off", danger: true }))) return;
    setBusy(true);
    try {
      showResult("Log off", await act("Log off", () => hdSession("logoff", s.podId, s.podName, [target(s)])));
      await check();
    } finally { setBusy(false); }
  };
  const close = async (v: HdVhd) => {
    const held = v.clients.map((c) => c.host ?? c.client).join(", ") || "—";
    if (!(await confirmDialog({ title: "Close file handle?", rows: [["Profile", v.path], ["Held by", held], ["Handles", String(v.handles.length)]], ok: "Close handle", danger: true }))) return;
    setBusy(true);
    try {
      showResult("Close profile handle", await act("Close profile handle", () => hdFslogixClose(v.path, user)));
      await check();
    } finally { setBusy(false); }
  };
  const cols: Col<HdVhd>[] = [
    { key: "st", label: "", width: 36, value: (v) => (v.locked ? "locked" : "ok"), render: (v) => <StatusIcon level={v.locked ? "down" : "ok"} /> },
    { key: "name", label: "File", value: (v) => v.name, render: (v) => <span title={v.path}>{v.name}</span> },
    { key: "size", label: "Size", value: (v) => v.length, render: (v) => gb(v.length), num: true },
    { key: "write", label: "Last write", value: (v) => v.lastWrite },
    { key: "locked", label: "Locked", value: (v) => (v.locked ? "Yes" : "No") },
    { key: "held", label: "Held by", value: (v) => v.clients.map((c) => c.host ?? c.client).join(", ") || (v.error ?? (v.locked ? "—" : null)) },
    { key: "act", label: "", width: 200, value: () => null, render: (v) => {
      if (!v.locked) return null;
      const s = holder(v);
      return <span className="hd-row-btns">
        {s ? <button type="button" className="btn btn--ghost btn--xs" disabled={busy} onClick={() => void logoff(v, s)}>Log off {s.machineName}</button> : null}
        {closeCapability.available
          ? <button type="button" className="btn btn--ghost btn--xs" disabled={busy} onClick={() => void close(v)}>Close handle</button>
          : null}
      </span>;
    } }
  ];
  return (
    <>
      <div className="hd-bar" role="toolbar" aria-label="FSLogix profile">
        <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void check()}>{d ? "Check again" : "Check profile"}</button>
        {d?.path ? <span className="muted small" title={d.path}>{d.path}</span> : null}
        <LockChip s={st} />
      </div>
      {d ? (d.vhds.length ? <ListTable id="hdk.u.fslogix" rows={d.vhds} cols={cols} rowKey={(v) => v.path} initialSort={{ key: "name" }} csvName={"fslogix-" + sam} />
        : <p className="muted small">{d.message || "No profile container found."}</p>) : null}
    </>
  );
}

// ------------------------------------------------------------------ action log
const RESULT_LVL: Record<string, "ok" | "down" | "warn"> = { ok: "ok", failed: "down" };

export function ActionLog({ user, machine, hours = 168, id = "hdk.actions", compact }: { user?: string | null; machine?: string | null; hours?: number; id?: string; compact?: boolean }) {
  const [rows, setRows] = useState<HdLogRow[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    let live = true;
    hdActions({ hours, user, machine }).then((r) => live && setRows(r.rows)).catch((e) => live && setErr(e instanceof Error ? e.message : String(e)));
    return () => { live = false; };
  }, [hours, user, machine, n]);
  const cols = useMemo<Col<HdLogRow>[]>(() => [
    { key: "st", label: "", width: 36, value: (r) => r.result, render: (r) => <StatusIcon level={RESULT_LVL[r.result] ?? "warn"} /> },
    { key: "time", label: "Time", value: (r) => r.at_utc, render: (r) => r.atCt },
    { key: "action", label: "Action", value: (r) => r.label },
    { key: "result", label: "Result", value: (r) => (r.result === "ok" ? "Sent" : r.error ?? "Failed") },
    { key: "verified", label: "Verified", value: (r) => r.verified ?? null },
    ...(compact && user ? [] : [{ key: "user", label: "User", value: (r: HdLogRow) => r.user_name ?? null } as Col<HdLogRow>]),
    ...(compact && machine ? [] : [{ key: "machine", label: "Machine", value: (r: HdLogRow) => r.machine ?? null } as Col<HdLogRow>]),
    { key: "target", label: "Target", value: (r) => r.target_name ?? r.target_id, secondary: true },
    { key: "pod", label: "Pod", value: (r) => r.pod_name ?? null },
    { key: "by", label: "By", value: (r) => r.actor },
    { key: "ms", label: "ms", value: (r) => r.ms ?? null, num: true, secondary: true },
    { key: "detail", label: "Detail", value: (r) => r.detail ?? null, secondary: true }
  ], [compact, user, machine]);
  if (err) return <div className="error banner">{err}</div>;
  if (!rows) return <Skeleton rows={4} />;
  return <ListTable id={id} rows={rows} cols={cols} rowKey={(r) => String(r.id)} initialSort={{ key: "time", desc: true }} csvName="helpdesk-actions"
    empty={`No Help Desk actions in ${hours >= 48 ? Math.round(hours / 24) + " days" : hours + " hours"}.`}
    tools={<button type="button" className="btn btn--ghost btn--sm" onClick={() => setN((x) => x + 1)}>Refresh</button>} />;
}

// ------------------------------------------------------------------ message templates (settings.write)
export function TemplatesEditor() {
  const can = useCan();
  const edit = can("settings.write");
  const [tpl, setTpl] = useState<HdTemplate[] | null>(null);
  const [draft, setDraft] = useState<Partial<HdTemplate> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { hdTemplates().then((r) => setTpl(r.templates)).catch((e) => setErr(String(e?.message ?? e))); }, []);
  const save = () => draft && hdSaveTemplate(draft).then((r) => { setTpl(r.templates); setDraft(null); setErr(null); }).catch((e) => setErr(e.message));
  const del = async (t: HdTemplate) => {
    if (await confirmDialog({ title: "Delete template?", rows: [["Template", t.label]] })) hdDeleteTemplate(t.id).then((r) => setTpl(r.templates)).catch((e) => setErr(e.message));
  };
  const cols: Col<HdTemplate>[] = [
    { key: "label", label: "Template", value: (t) => t.label },
    { key: "sev", label: "Severity", value: (t) => SEVERITIES.find(([k]) => k === t.severity)?.[1] ?? t.severity },
    { key: "text", label: "Message", value: (t) => t.text },
    ...(edit ? [{ key: "act", label: "", width: 120, value: () => null, render: (t: HdTemplate) => <span className="hd-row-btns">
      <button type="button" className="btn btn--ghost btn--xs" onClick={() => setDraft(t)}>Edit</button>
      <button type="button" className="btn btn--ghost btn--xs" onClick={() => void del(t)}>Delete</button></span> } as Col<HdTemplate>] : [])
  ];
  if (!tpl) return err ? <div className="error banner">{err}</div> : <Skeleton rows={3} />;
  return (
    <>
      {err ? <div className="error banner">{err}</div> : null}
      {draft ? (
        <div className="hd-tpl-form">
          <input className="hub-dlg__input" aria-label="Template" placeholder="Template" value={draft.label ?? ""} onChange={(e) => setDraft({ ...draft, label: e.target.value })} />
          <select className="hub-dlg__input" aria-label="Severity" value={draft.severity ?? "INFO"} onChange={(e) => setDraft({ ...draft, severity: e.target.value })}>
            {SEVERITIES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
          <input className="hub-dlg__input hd-tpl-form__text" aria-label="Message" placeholder="Message" maxLength={1000} value={draft.text ?? ""} onChange={(e) => setDraft({ ...draft, text: e.target.value })} />
          <button type="button" className="btn btn--sm btn--primary" disabled={!draft.label?.trim() || !draft.text?.trim()} onClick={() => void save()}>Save</button>
          <button type="button" className="btn btn--ghost btn--sm" onClick={() => setDraft(null)}>Cancel</button>
        </div>
      ) : null}
      <ListTable id="hdk.templates" rows={tpl} cols={cols} rowKey={(t) => String(t.id)} initialSort={{ key: "label" }} csvName="message-templates" empty="No templates."
        tools={edit && !draft ? <button type="button" className="btn btn--sm" onClick={() => setDraft({ severity: "INFO" })}>Add template</button> : undefined} />
    </>
  );
}
