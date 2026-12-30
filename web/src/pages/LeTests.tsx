import { Fragment, useCallback, useEffect, useState, type FormEvent } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { api } from "../api/client";
import { CertLock } from "./ComponentDialog";
import { Skeleton } from "../components/Skeleton";
import { useCan } from "../appAuthContext";
import { hashFor } from "../nav";
import { poll, same } from "../utils/poll";
import { userZone, wallToEpoch, zoned } from "../utils/tz";
import { usePageActions } from "../utils/pageActions";
/** Monitoring > LVSI is the test workspace. Monitoring > Configuration > LVSI is the connection, the check and accounts. */
type Session = { id: string; createdCt: string | null; endCt: string | null; loginState: string | null; sessionState: string | null; loginSec: number | null;
  durationSec: number | null; error: string | null; errorTitle: string | null; outcome: string; source: string | null; launcher: string | null; terminal: boolean; monitoring: string | null };
type Sched = { id: number; runAtCt: string; state: string; result: string | null };
type TrendDay = { day: string; pass: number; slow: number; fail: number; loginSec: number | null };
type LeTest = { id: string; name: string | null; statusPageName: string | null; statusPageComponentId: string | null; targetId?: string | null; statusPageSend: boolean; enabled: boolean | null;
  intervalMin: number | null; scheduleType: string | null; sessionsPerRun: number | null; timeSlotsMode: string | null; pendingDisable: boolean; status: string | null;
  statusDetail: string | null; statusPageStatus: string | null; statusPageSentCt: string | null; lastSyncCt: string | null; lastError: string | null; inFlight: boolean;
  kind: "continuous" | "load"; statusPageMode: string; durationMin: number | null; resources: Res; sessions: Session[]; trend?: TrendDay[]; runs: LoadRun[]; schedules: Sched[]; lastOutcome: string | null; lastCt: string | null };
type Res = { accountGroups?: { name: string | null; members: { username: string; domain: string; enabled: boolean; inUse: boolean }[] }[];
  launcherGroups?: { name: string | null; members: { name: string; online: boolean; sessions: number | null; version: string | null }[] }[] };
type LoadRun = { id: string; counter: number | null; createdCt: string | null; endCt: string | null; state: string | null; result: string | null; outcome: string; loginOk: number | null;
  loginTotal: number | null; engineOk: number | null; engineTotal: number | null; appOk: number | null; appTotal: number | null; euxScore: number | null; vsiMax: number | null;
  source: string | null; monitoring: string | null };
type CatItem = { id: string; name: string | null; kind: "continuous" | "load" | "application"; enabled: boolean | null; state: string | null; scheduleType: string | null;
  intervalMin: number | null; sessions: number | null; durationMin: number | null; monitored: boolean; supported: boolean };
type Acct = { username: string; domain: string; enabled: boolean; inUse: boolean; groups: string[]; usedBy: string[]; source?: string };
type LeTarget = { id: string; name: string; baseUrl: string; tokenRef: string; tokenLabel?: string | null; certSha256: string; caBundle?: string };
type LeSettings = { enabled: boolean; baseUrl: string; tokenRef: string; tokenLabel: string | null; certSha256: string; pollSeconds: number; targets?: LeTarget[] };
type LeView = { settings: LeSettings; tests: LeTest[]; page: string | null; sending: boolean; credentialSets: { id: number; name: string; hasPassword: boolean }[] };
type Check = { ok: boolean; steps: { step: string; ok: boolean; detail?: string; error?: string; note?: string | null }[] };
type Slots = { mode: string; timeSlots: boolean[] };
type AskOption = { label: string; danger?: boolean; disabled?: boolean; go: () => void };
type Ask = { title: string; note?: string; ok: string; danger?: boolean; go?: () => void; options?: AskOption[] };

const J = (method: string, body?: unknown) => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
const ST: Record<string, [string, string]> = { ok: ["OK", "spill-ok"], warning: ["Warning", "spill-warn"], down: ["Down", "spill-bad"], infra: ["Test rig", "spill-warn"],
  unknown: ["Unknown", "spill-none"], disabled: ["Off", "spill-none"] };
const OUT: Record<string, [string, string]> = { pass: ["Pass", "spill-ok"], slow: ["Slow", "spill-warn"], fail: ["Fail", "spill-bad"], aborted: ["Aborted", "spill-none"],
  infra: ["Test rig", "spill-warn"], running: ["Running", "spill-none"] };
const Monitoring: Record<string, string> = { operational: "Operational", degraded_performance: "Degraded", partial_outage: "Partial outage", major_outage: "Major outage" };
const SRC: Record<string, string> = { hub_kick: "Hub run now", hub_schedule: "Hub one-off", le_schedule: "LVSI schedule" };
const SCH: Record<string, string> = { pending: "Pending", running: "Running", done: "Done", cancelled: "Cancelled", skipped_already_enabled: "Skipped",
  needs_attention: "Needs attention" };
const secs = (v: number | null) => (v == null ? "—" : `${Math.round(v)} s`);
const txt = (v: string | null | undefined) => (v && v !== "undefined" && v !== "null" ? v : "—");
const SLOT: Record<string, string> = { alwaysOn: "Always on", daily: "Daily", weekly: "Weekly" };
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const KIND: Record<string, string> = { continuous: "Continuous", load: "Load", application: "Application" };
const CONF_HREF = hashFor({ page: "monitoring", tab: "connection" }) + "?view=le";

type Run = <T>(key: string, p: () => Promise<T>, ok: string) => Promise<T | null>;

function useLe() {
  const [v, setV] = useState<LeView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => { if (!msg) return; const t = window.setTimeout(() => setMsg(null), 3000); return () => window.clearTimeout(t); }, [msg]);
  const load = useCallback(() => api<LeView>("/api/app/le").then((r) => { setV((p) => same(p, r)); setErr(null); setTick((n) => n + 1); }).catch((e: Error) => setErr(e.message)), []);
  useEffect(() => { void load(); return poll(() => void load(), 60000); }, [load]);
  const run = async <T,>(key: string, p: () => Promise<T>, ok: string) => {
    setBusy(key); setErr(null); setMsg(null);
    try {
      const r = await p();
      if (r && typeof r === "object" && "view" in (r as object)) setV((r as unknown as { view: LeView }).view);
      else if (r && typeof r === "object" && "tests" in (r as object) && "settings" in (r as object)) setV(r as unknown as LeView);
      setTick((n) => n + 1);
      setMsg(ok);
      return r;
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)); return null; } finally { setBusy(null); }
  };
  return { v, err, msg, busy, tick, run };
}

function Notices({ msg, err }: { msg: string | null; err: string | null }) {
  return <>
    {msg ? <div className="set-toast" role="status">{msg}</div> : null}
    {err ? <div className="error banner" role="alert">{err}</div> : null}
  </>;
}

function statusOf(t: LeTest, polling: boolean): [string, string] {
  if (!polling && !t.status) return ["Not read", "spill-none"];
  return ST[t.status ?? "unknown"] ?? ST.unknown;
}

/** Monitoring > Configuration > LVSI: connection, connection check, accounts. */
export function LeConfig() {
  const write = useCan()("settings.write");
  const { v, err, msg, busy, run } = useLe();
  if (!v) return err ? <div className="card error" role="alert">{err}</div> : <div className="card"><Skeleton rows={4} /></div>;
  return <>
    <Notices msg={msg} err={err} />
    <LeSettingsCard v={v} write={write} busy={busy} run={run} />
    {write ? <AccountsCard /> : null}
  </>;
}

/** Monitoring > LVSI: followed tests, results, payloads, logs, schedule. */
export function LeBoard() {
  const write = useCan()("settings.write");
  const { v, err, msg, busy, tick, run } = useLe();
  const [sel, setSel] = useState<string | null>(null);
  const [add, setAdd] = useState(false);
  usePageActions({
    onRefresh: write ? () => { void run("sync", () => api("/api/app/le/sync", J("POST")), "Read."); } : undefined,
    links: [
      { label: "LVSI configuration", url: CONF_HREF },
    ],
  });
  if (!v) return err ? <div className="card error" role="alert">{err}</div> : <div className="card"><Skeleton rows={5} /></div>;
  const cur = v.tests.find((t) => t.id === sel) ?? v.tests[0] ?? null;
  return <>
    <Notices msg={msg} err={err} />
    <section className="card set-card le-card" aria-label="LVSI tests">
      <div className="mon-head"><h3 className="set-card__title" style={{ margin: 0 }}>Tests</h3>
        <span className="ev-actions">
          {v.settings.enabled ? <span className="spill spill-ok"><i />Polling</span>
            : <a className="spill spill-warn" href={CONF_HREF}><i />Poll off</a>}
          <span className={"spill " + (v.sending ? "spill-ok" : "spill-none")}><i />{v.sending ? "Publishing" : "Staged"}</span>
          {v.page ? <span className="spill spill-none"><i />{v.page}</span> : null}
          {write ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => void run("sync", () => api("/api/app/le/sync", J("POST")), "Read.")}>{busy === "sync" ? "Reading…" : "Refresh"}</button> : null}
          {write ? <button type="button" className="btn btn--sm" onClick={() => setAdd(true)}>Add</button> : null}
        </span></div>
      {v.tests.length && cur ? <div className="le-board">
        <nav className="le-nav" aria-label="Tests">{v.tests.map((t) => {
          const st = statusOf(t, v.settings.enabled);
          const o = t.lastOutcome ? OUT[t.lastOutcome] ?? [t.lastOutcome, "spill-none"] : null;
          const host = (v.settings.targets ?? []).find((x) => x.id === t.targetId)?.name;
          return <button key={t.id} type="button" className={"le-nav__item" + (t.id === cur.id ? " le-nav__item--on" : "")} aria-current={t.id === cur.id ? "true" : undefined} onClick={() => setSel(t.id)}>
            <span className="le-nav__name" title={t.name ?? t.id}>{t.name ?? t.id}{(v.settings.targets ?? []).length > 1 && host ? <span className="muted"> · {host}</span> : null}</span>
            <span className="le-nav__meta"><span className={"spill " + st[1]}><i />{st[0]}</span>{o ? <span className={"spill " + o[1]}><i />{o[0]}</span> : null}</span>
          </button>;
        })}</nav>
        <LeTestCard key={cur.id} t={cur} v={v} write={write} busy={busy} run={run} tick={tick} />
      </div> : <p className="muted">None</p>}
    </section>
    {add ? <AddDialog v={v} run={run} busy={busy} onClose={() => setAdd(false)} /> : null}
  </>;
}

const blankTarget = (): LeTarget => ({ id: "", name: "", baseUrl: "", tokenRef: "", certSha256: "" });
function rowsOf(s: LeSettings): LeTarget[] {
  if (s.targets && s.targets.length) return s.targets.map((t) => ({ ...t }));
  if (s.baseUrl || s.tokenRef || s.certSha256) return [{ id: "primary", name: "LVSI", baseUrl: s.baseUrl, tokenRef: s.tokenRef, certSha256: s.certSha256 }];
  return [blankTarget()];
}

function LeSettingsCard({ v, write, busy, run }: { v: LeView; write: boolean; busy: string | null; run: Run }) {
  const s = v.settings;
  const [rows, setRows] = useState<LeTarget[]>(() => rowsOf(s));
  const [poll, setPoll] = useState(s.pollSeconds);
  const [on, setOn] = useState(s.enabled);
  const [check, setCheck] = useState<Check | null>(null);
  useEffect(() => { setRows(rowsOf(s)); setPoll(s.pollSeconds); setOn(s.enabled); }, [s]);
  const setRow = (i: number, p: Partial<LeTarget>) => setRows((xs) => xs.map((x, n) => (n === i ? { ...x, ...p } : x)));
  const save = (e?: FormEvent) => {
    e?.preventDefault();
    const saved = new Map((s.targets ?? []).map((t) => [t.id, t]));
    const targets = rows.map((r) => {
      const url = r.baseUrl.trim();
      const prev = saved.get(r.id);
      const same = !!prev && prev.baseUrl === url;
      return { id: r.id, name: r.name, baseUrl: url, tokenRef: r.tokenRef, certSha256: same ? prev.certSha256 : "", caBundle: same ? (r.caBundle || "") : "" };
    });
    const first = targets.find((r) => r.baseUrl) ?? targets[0];
    void run("save", () => api("/api/app/le/settings", J("PUT", {
      enabled: on, pollSeconds: Number(poll), targets,
      baseUrl: first?.baseUrl ?? "", tokenRef: first?.tokenRef ?? "", certSha256: first?.certSha256 ?? "",
    })), "Saved.");
  };
  const doCheck = () => void run("check", () => api<Check>("/api/app/le/check", J("POST")), "Checked.").then((r) => r && setCheck(r));
  return <section className="card set-card le-card" aria-label="LVSI">
    <div className="mon-head"><h3 className="set-card__title" style={{ margin: 0 }}>LVSI</h3>
      <span className="ev-actions">
        <span className={"spill " + (s.enabled ? "spill-ok" : "spill-none")}><i />{s.enabled ? "Polling" : "Off"}</span>
        {check ? <span className={"spill " + (check.ok ? "spill-ok" : "spill-bad")}><i />{check.ok ? "Connected" : "Failed"}</span> : null}
        {write ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null || rows.length >= 8} onClick={() => setRows((xs) => [...xs, blankTarget()])}>Add</button> : null}
        {write ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={doCheck}>{busy === "check" ? "Testing…" : "Test"}</button> : null}
      </span></div>
    <form className="le-form" onSubmit={save}>
      {rows.map((r, i) => {
        const known = r.tokenRef && !r.tokenRef.startsWith("set:") ? r.tokenLabel ?? s.tokenLabel ?? r.tokenRef : null;
        const prev = (s.targets ?? []).find((t) => t.id === r.id);
        const trusted = !!r.certSha256 && !!prev && prev.baseUrl === r.baseUrl.trim();
        return <div className="le-target" key={r.id || "new-" + i}>
          <label>Name<input value={r.name} disabled={!write} onChange={(e) => setRow(i, { name: e.target.value })} /></label>
          <label>URL<input value={r.baseUrl} disabled={!write} placeholder="https://" onChange={(e) => setRow(i, { baseUrl: e.target.value })} /></label>
          <label>Token<select value={r.tokenRef} disabled={!write} onChange={(e) => setRow(i, { tokenRef: e.target.value })}>
            <option value="">—</option>
            {v.credentialSets.map((x) => <option key={x.id} value={"set:" + x.id}>{x.name}{x.hasPassword ? "" : " (empty)"}</option>)}
            {known ? <option value={r.tokenRef}>{known}</option> : null}
          </select></label>
          {trusted || (write && rows.length > 1) ? <div className="le-target__cert">
            {trusted ? <span className="mon-trust__state"><CertLock /> Trusted</span> : <span />}
            {write && rows.length > 1 ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => setRows((xs) => xs.filter((_, n) => n !== i))}>Remove</button> : null}
          </div> : null}
        </div>;
      })}
      {write ? <div className="le-wide le-row">
        <label>Poll (s)<input type="number" min={30} max={3600} value={poll} onChange={(e) => setPoll(Number(e.target.value))} /></label>
        <label className="set-switch"><input type="checkbox" role="switch" aria-label="Poll LVSI" checked={on} onChange={(e) => setOn(e.target.checked)} />
          <span className="set-switch__track" aria-hidden="true"><span /></span><span className="set-field__label">Poll LVSI</span></label>
        <button type="submit" className="btn btn--sm btn--primary" disabled={busy !== null}>Save</button></div> : null}
    </form>
    {check ? <ul className="le-check">{check.steps.map((x) => <li key={x.step}>
      <span className={"spill " + (x.ok ? "spill-ok" : "spill-bad")}><i />{x.ok ? "OK" : "Failed"}</span>
      <span><b>{x.step}</b> {x.note ?? x.detail ?? x.error ?? ""}</span></li>)}</ul> : null}
  </section>;
}

function AddDialog({ v, run, busy, onClose }: { v: LeView; run: Run; busy: string | null; onClose: () => void }) {
  const targets = (v.settings.targets ?? []).filter((t) => t.baseUrl);
  const [target, setTarget] = useState(targets[0]?.id ?? "");
  const [items, setItems] = useState<CatItem[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [wait, setWait] = useState(true);
  const read = useCallback(() => {
    setWait(true); setErr(null);
    const q = target ? "?target=" + encodeURIComponent(target) : "";
    api<{ tests: CatItem[] }>("/api/app/le/catalog" + q).then((r) => setItems(r.tests)).catch((e: Error) => setErr(e.message)).finally(() => setWait(false));
  }, [target]);
  useEffect(() => { read(); }, [read]);
  const followed = new Set(v.tests.map((t) => t.id));
  const add = (x: CatItem) => void run("a" + x.id, () => api("/api/app/le/tests", J("POST", { id: x.id, statusPageName: x.name, targetId: target || undefined })), "Added.").then((r) => r && setItems((p) => p && p.map((y) => (y.id === x.id ? { ...y, monitored: true } : y))));
  return <div className="mon-scrim" onMouseDown={onClose}>
    <div className="mon-modal" role="dialog" aria-modal="true" aria-label="Add test" onMouseDown={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === "Escape") onClose(); }}>
      <div className="mon-head"><h3>Add test</h3>
        <span className="ev-actions">
          {targets.length > 1 ? <label className="le-row">LVSI<select value={target} onChange={(e) => setTarget(e.target.value)}>{targets.map((t) => <option key={t.id} value={t.id}>{t.name || t.baseUrl}</option>)}</select></label> : null}
          <button type="button" className="btn btn--ghost btn--sm" disabled={wait || !v.settings.baseUrl} onClick={read}>{wait ? "Reading…" : "Refresh"}</button>
          <button type="button" className="btn btn--sm" autoFocus onClick={onClose}>Close</button>
        </span></div>
      {err ? <div className="error banner" role="alert">{err}</div> : null}
      {items ? <div className="table-wrap le-scroll le-scroll--tall"><table className="data-table le-t">
        <thead><tr><th>Test</th><th>Type</th><th>State</th><th>Schedule</th><th /></tr></thead>
        <tbody>{items.length ? items.map((x) => <tr key={x.id} title={x.id}>
          <td className="le-cut">{x.name ?? x.id}</td><td>{KIND[x.kind]}</td>
          <td>{x.kind === "continuous" ? (x.enabled ? "On" : "Off") : txt(x.state)}</td>
          <td>{x.kind === "continuous" ? `${x.scheduleType ?? "—"}${x.intervalMin ? ` · ${x.intervalMin} min` : ""}` : x.durationMin ? `${x.durationMin} min` : "—"}</td>
          <td>{x.monitored || followed.has(x.id) ? <span className="spill spill-ok"><i />Followed</span>
            : x.supported ? <button type="button" className="btn btn--sm" disabled={busy !== null} onClick={() => add(x)}>Add</button> : <span className="muted">—</span>}</td></tr>)
          : <tr><td colSpan={5} className="muted">None</td></tr>}</tbody></table></div> : null}
    </div>
  </div>;
}

function AccountsCard() {
  const [rows, setRows] = useState<Acct[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [wait, setWait] = useState(false);
  const [all, setAll] = useState(false);
  const read = useCallback(() => { setWait(true); setErr(null); api<{ accounts: Acct[] }>("/api/app/le/accounts").then((r) => setRows(r.accounts)).catch((e: Error) => setErr(e.message)).finally(() => setWait(false)); }, []);
  useEffect(() => { read(); }, [read]);
  const shown = rows ? rows.filter((a) => all || a.usedBy.length > 0 || a.inUse) : [];
  const multi = !!rows && new Set(rows.map((a) => a.source).filter(Boolean)).size > 1;
  return <section className="card set-card le-card" aria-label="LVSI accounts">
    <div className="mon-head"><h3 className="set-card__title" style={{ margin: 0 }}>Accounts</h3>
      <span className="ev-actions">
        {rows ? <><span className="spill spill-none"><i />{rows.length}</span><span className="spill spill-ok"><i />{rows.filter((a) => a.enabled).length} enabled</span>
          <span className="spill spill-warn"><i />{rows.filter((a) => a.inUse).length} in use</span>
          <label className="set-switch"><input type="checkbox" role="switch" aria-label="All accounts" checked={all} onChange={(e) => setAll(e.target.checked)} />
            <span className="set-switch__track" aria-hidden="true"><span /></span><span className="set-field__label">All</span></label></> : null}
        <button type="button" className="btn btn--ghost btn--sm" disabled={wait} onClick={read}>{wait ? "Reading…" : "Refresh"}</button></span></div>
    {err ? <div className="error banner" role="alert">{err}</div> : null}
    {rows ? <div className="table-wrap le-scroll"><table className="data-table le-t">
      <thead><tr>{multi ? <th>LVSI</th> : null}<th>Account</th><th>Domain</th><th>Enabled</th><th>In use</th><th>Groups</th><th>Used by</th></tr></thead>
      <tbody>{shown.length ? shown.map((a) => <tr key={(a.source || "") + "\\" + a.domain + "\\" + a.username}>{multi ? <td>{a.source}</td> : null}<td>{a.username}</td><td>{a.domain}</td>
        <td><span className={"spill " + (a.enabled ? "spill-ok" : "spill-none")}><i />{a.enabled ? "Yes" : "No"}</span></td>
        <td><span className={"spill " + (a.inUse ? "spill-warn" : "spill-none")}><i />{a.inUse ? "Yes" : "No"}</span></td>
        <td className="le-cut" title={a.groups.join(", ")}>{a.groups.join(", ") || "—"}</td><td className="le-cut" title={a.usedBy.join(", ")}>{a.usedBy.join(", ") || "—"}</td></tr>)
        : <tr><td colSpan={multi ? 7 : 6} className="muted">None</td></tr>}</tbody></table></div> : null}
  </section>;
}

const TABS: [string, string][] = [["results", "Results"], ["payload", "Payload"], ["log", "Log"], ["schedule", "Schedule"], ["accounts", "Accounts"]];

function Confirm({ ask, onNo }: { ask: Ask; onNo: () => void }) {
  return <div className="mon-scrim" onMouseDown={onNo}>
    <div className="mon-modal mon-confirm" role="dialog" aria-modal="true" aria-label={ask.title} onMouseDown={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === "Escape") onNo(); }}>
      <h3>{ask.title}</h3>
      {ask.note ? <p className="small">{ask.note}</p> : null}
      <span className="cp-actions">
        {ask.options ? ask.options.map((o) => (
          <button key={o.label} type="button" disabled={o.disabled} className={"btn btn--sm" + (o.danger ? " btn--danger" : "")} onClick={() => { onNo(); o.go(); }}>{o.label}</button>
        )) : <button type="button" className={"btn btn--sm" + (ask.danger ? " btn--danger" : "")} onClick={() => { onNo(); ask.go?.(); }}>{ask.ok}</button>}
        <button type="button" className="btn btn--sm" autoFocus onClick={onNo}>Cancel</button>
      </span>
    </div>
  </div>;
}

function LeTestCard({ t, v, write, busy, run, tick }: { t: LeTest; v: LeView; write: boolean; busy: string | null; run: Run; tick: number }) {
  const [tab, setTab] = useState("results");
  const [ask, setAsk] = useState<Ask | null>(null);
  const b = (k: string) => busy === t.id + k;
  const post = (k: string, path: string, body: unknown, ok: string) => run(t.id + k, () => api(`/api/app/le/tests/${t.id}/${path}`, J("POST", body)), ok);
  const load = t.kind === "load";
  const st = statusOf(t, v.settings.enabled);
  const sched = load ? `${t.durationMin ? t.durationMin + " min" : "—"} · ${t.sessionsPerRun ?? "—"} users`
    : t.scheduleType ? `${t.scheduleType}${t.intervalMin ? ` · ${t.intervalMin} min` : ""} · ${t.sessionsPerRun ?? "—"}` : "—";
  return <div className="le-detail" aria-label={t.name ?? t.id}>
    <div className="mon-head le-detail__bar"><h3 className="set-card__title le-title" style={{ margin: 0 }} title={t.id}>{t.name ?? t.id}</h3>
      <span className="ev-actions">
        <span className={"spill " + st[1]}><i />{st[0]}</span>
        {write ? <button type="button" className="btn btn--sm" disabled={busy !== null || t.inFlight || !v.settings.enabled} onClick={() => setAsk({ title: "Run now", note: load ? undefined : "LVSI schedule turns on.", ok: "Run", go: () => void post("k", "kick", {}, "Started.") })}>{b("k") ? "Starting…" : "Run now"}</button> : null}
      </span></div>
    {write ? <div className="le-ops">
      {load ? null : <span className={"spill " + (t.enabled ? "spill-warn" : "spill-none")}><i />{t.enabled == null ? "—" : t.enabled ? "Schedule on" : "Schedule off"}</span>}
      {t.pendingDisable ? <span className="spill spill-warn"><i />After session</span> : null}
      {t.inFlight ? <span className="spill spill-warn"><i />{load ? "Running" : "Session"}</span> : null}
      {load ? null : t.enabled ? <>
        <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => setAsk({ title: "Disable", ok: "Disable", options: [
          { label: "After session", disabled: t.pendingDisable, go: () => void post("d", "disable", { mode: "after_session" }, t.inFlight ? "After this session." : "Disabled.") },
          { label: "Disable now", danger: true, go: () => void post("n", "disable", { mode: "now", confirm: true }, "Disabled.") }
        ] })}>{b("d") || b("n") ? "…" : "Disable"}</button>
      </> : <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => setAsk({ title: "Enable schedule", ok: "Enable", go: () => void post("e", "enable", {}, "Enabled.") })}>{b("e") ? "…" : "Enable"}</button>}
      <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => setAsk({ title: "Remove from Hub", ok: "Remove", danger: true, go: () => void run(t.id + "x", () => api(`/api/app/le/tests/${t.id}`, J("DELETE")), "Removed.") })}>Remove</button>
    </div> : null}
    <dl className="le-facts">
      <div><dt>{load ? "Run" : "Schedule"}</dt><dd>{sched}</dd></div>
      {load ? null : <div><dt>Time slots</dt><dd>{SLOT[t.timeSlotsMode ?? ""] ?? t.timeSlotsMode ?? "—"}</dd></div>}
      <div className="le-facts__wide"><dt>Detail</dt><dd>{t.statusDetail ?? "—"}</dd></div>
      <div><dt>Monitoring</dt><dd>{t.statusPageStatus ? Monitoring[t.statusPageStatus] ?? t.statusPageStatus : "—"}{t.statusPageSentCt ? ` · ${t.statusPageSentCt}` : ""}</dd></div>
      <div><dt>Last read</dt><dd title={t.lastError ?? undefined}>{t.lastSyncCt ?? "—"}{t.lastError ? " · error" : ""}</dd></div>
    </dl>
    <div className="hd-tabs hd-tabs--sub le-tabs" role="tablist">{TABS.map(([id, label]) => <button key={id} type="button" role="tab" aria-selected={tab === id}
      className={"hd-tabs__tab" + (tab === id ? " hd-tabs__tab--active" : "")} onClick={() => setTab(id)}>{label}</button>)}</div>
    {tab === "results" ? (load ? <RunsTable t={t} /> : <><Trend t={t} /><SessionsTable t={t} /></>) : null}
    {tab === "payload" ? <PayloadTab t={t} write={write} busy={busy} run={run} tick={tick} /> : null}
    {tab === "log" ? <LogTab t={t} tick={tick} /> : null}
    {tab === "schedule" ? <ScheduleTab t={t} v={v} write={write} busy={busy} run={run} /> : null}
    {tab === "accounts" ? <Resources r={t.resources} /> : null}
    {ask ? <Confirm ask={ask} onNo={() => setAsk(null)} /> : null}
  </div>;
}

function SessionsTable({ t }: { t: LeTest }) {
  return <div className="table-wrap"><table className="data-table le-t">
    <thead><tr><th>Started</th><th>Result</th><th>Login</th><th>Total</th><th>Error</th><th>Launcher</th><th>Source</th><th>Monitoring</th></tr></thead>
    <tbody>{t.sessions.length ? t.sessions.map((s) => { const o = OUT[s.outcome] ?? [s.outcome, "spill-none"];
      return <tr key={s.id} title={`${s.id} · login ${txt(s.loginState)} · session ${txt(s.sessionState)}${s.terminal && s.endCt ? " · ended " + s.endCt : ""}`}>
      <td>{s.createdCt ?? "—"}</td><td><span className={"spill " + o[1]}><i />{o[0]}</span></td>
      <td>{secs(s.loginSec)}</td><td>{secs(s.durationSec)}</td>
      <td className="le-cut" title={s.errorTitle ?? s.error ?? undefined}>{s.error ?? "—"}</td><td className="le-cut">{s.launcher ?? "—"}</td>
      <td>{SRC[s.source ?? ""] ?? s.source ?? "—"}</td><td>{s.monitoring && s.monitoring !== "none" ? s.monitoring : "—"}</td></tr>; })
      : <tr><td colSpan={8} className="muted">None</td></tr>}</tbody>
  </table></div>;
}

function RunsTable({ t }: { t: LeTest }) {
  return <div className="table-wrap"><table className="data-table le-t">
    <thead><tr><th>Run</th><th>Started</th><th>Result</th><th>Logins</th><th>Engines</th><th>Apps</th><th>EUX</th><th>VSImax</th><th>Source</th><th>Monitoring</th></tr></thead>
    <tbody>{t.runs.length ? t.runs.map((x) => { const o = OUT[x.outcome] ?? [x.outcome, "spill-none"];
      return <tr key={x.id} title={x.id + (x.outcome !== "running" && x.endCt ? " · ended " + x.endCt : "")}>
      <td>{x.counter ?? "—"}</td><td>{x.createdCt ?? "—"}</td><td><span className={"spill " + o[1]}><i />{o[0]}</span></td>
      <td>{frac(x.loginOk, x.loginTotal)}</td><td>{frac(x.engineOk, x.engineTotal)}</td><td>{frac(x.appOk, x.appTotal)}</td>
      <td>{x.euxScore == null ? "—" : x.euxScore.toFixed(1)}</td><td>{x.vsiMax ?? "—"}</td><td>{SRC[x.source ?? ""] ?? x.source ?? "—"}</td><td>{x.monitoring && x.monitoring !== "none" ? x.monitoring : "—"}</td></tr>; })
      : <tr><td colSpan={10} className="muted">None</td></tr>}</tbody>
  </table></div>;
}

type Comp = { id: string; name: string; group: string | null; status: string | null; lvsiTest: string | null };
type Preview = { body: unknown; kind?: string; wouldSend?: boolean; reason?: string | null };
type LogItem = { id: number; atCt: string; kind: string; text: string; data: { body?: unknown; status?: string; reason?: string | null } | null };
const LOGK: Record<string, [string, string]> = { read: ["Read", "spill-none"], error: ["Error", "spill-bad"], state: ["State", "spill-warn"], result: ["Result", "spill-ok"],
  monitoring: ["Monitoring", "spill-warn"], action: ["Action", "spill-none"] };

function PayloadTab({ t, write, busy, run, tick }: { t: LeTest; write: boolean; busy: string | null; run: Run; tick: number }) {
  const [comps, setComps] = useState<Comp[] | null>(null);
  const [cname, setCname] = useState(t.statusPageName ?? "");
  const [comp, setComp] = useState(t.statusPageComponentId ?? "");
  const [pv, setPv] = useState<Preview | null>(null);
  const [hist, setHist] = useState<LogItem[]>([]);
  const [open, setOpen] = useState<number | null>(null);
  useEffect(() => { setComp(t.statusPageComponentId ?? ""); setCname(t.statusPageName ?? ""); }, [t.statusPageComponentId, t.statusPageName]);
  useEffect(() => {
    api<Preview>(`/api/app/le/tests/${t.id}/payload`).then(setPv).catch(() => setPv(null));
    api<{ items: LogItem[] }>(`/api/app/le/tests/${t.id}/log?kind=monitoring`).then((r) => setHist(r.items)).catch(() => setHist([]));
  }, [t.id, tick]);
  const readComps = (refresh = false) => api<{ items: Comp[]; error: string | null }>("/api/app/le/mon-components" + (refresh ? "?refresh=1" : ""))
    .then((r) => setComps(r.items)).catch(() => setComps(null));
  useEffect(() => { if (write) void readComps(); }, [write]);
  const save = (patch: Record<string, unknown>, ok = "Saved.") => void run(t.id + "c", () => api(`/api/app/le/tests/${t.id}`, J("PUT", patch)), ok);
  const added = !!t.statusPageComponentId;
  const idOk = /^[A-Za-z0-9_-]{4,64}$/.test(comp.trim());
  // Once added the Name and ID are fixed: Remove, then add again.
  const remove = async () => { if (await confirmDialog(`Remove ${t.statusPageName ?? "this tile"} from this test? Monitoring sending stops.`)) save({ statusPageSend: false, statusPageComponentId: null, statusPageName: null, statusPageGroupId: null, statusPageFailStatus: null }, "Removed."); };
  const live = comps?.find((x) => x.id === (t.statusPageComponentId ?? ""));
  return <div className="le-tab">
    <div className="le-row le-monitoring">
      {!added && comps && comps.length ? <label>Component<select value="" disabled={!write} onChange={(e) => { const c = comps.find((x) => x.id === e.target.value); if (c) { setComp(c.id); setCname(c.name); } }}>
        <option value="">—</option>
        {comps.filter((c) => !c.lvsiTest).map((c) => <option key={c.id} value={c.id}>{(c.group ? c.group + " / " : "") + c.name}{c.status ? ` · ${Monitoring[c.status] ?? c.status}` : ""}</option>)}
      </select></label> : null}
      <label>Name<input value={added ? t.statusPageName ?? "" : cname} disabled={!write || added} onChange={(e) => setCname(e.target.value)} /></label>
      <label>ID<input value={added ? t.statusPageComponentId ?? "" : comp} disabled={!write || added} onChange={(e) => setComp(e.target.value.trim())} /></label>
      {write ? added ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={remove}>Remove</button>
        : <button type="button" className="btn btn--sm btn--primary" disabled={busy !== null || !cname.trim() || !idOk} onClick={() => save({ statusPageName: cname.trim(), statusPageComponentId: comp.trim() }, "Added.")}>Add</button> : null}
      <label className="set-switch"><input type="checkbox" role="switch" aria-label={"Send " + (t.name ?? t.id)} checked={t.statusPageSend} disabled={!write || !t.statusPageComponentId}
        onChange={(e) => save({ statusPageSend: e.target.checked })} /><span className="set-switch__track" aria-hidden="true"><span /></span>
        <span className="set-field__label">Send</span></label>
      <label>Send on<select value={t.statusPageMode} disabled={!write} onChange={(e) => save({ statusPageMode: e.target.value })}>
        <option value="every">Every result</option><option value="pass_only">Pass only</option></select></label>
      {write && !added && comps && comps.length ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => void readComps(true)}>Reload</button> : null}
    </div>
    <dl className="le-facts">
      <div><dt>In Monitoring</dt><dd>{live?.status ? Monitoring[live.status] ?? live.status : "—"}</dd></div>
    </dl>
    <div className="le-split">
      <div><h4 className="le-h">Next {pv ? <span className={"spill " + (pv.wouldSend ? "spill-ok" : "spill-none")}><i />{pv.wouldSend ? "Sends" : "Held"}</span> : null}</h4>
        {pv?.body ? <pre className="le-json">{JSON.stringify(pv.body, null, 2)}</pre> : null}
        {pv?.reason ? <div className="small">{pv.reason}</div> : null}</div>
      <div><h4 className="le-h">Sent · {hist.length}</h4>
        <div className="table-wrap le-scroll"><table className="data-table le-t"><thead><tr><th>When</th><th>Result</th><th /></tr></thead>
          <tbody>{hist.length ? hist.map((x) => <Fragment key={x.id}><tr><td>{x.atCt}</td><td className="le-cut le-wide-cut" title={x.text}>{x.text}</td>
            <td>{x.data?.body ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setOpen(open === x.id ? null : x.id)}>{open === x.id ? "Hide" : "Body"}</button> : null}</td></tr>
            {open === x.id ? <tr><td colSpan={3}><pre className="le-json">{JSON.stringify(x.data?.body, null, 2)}</pre></td></tr> : null}</Fragment>)
            : <tr><td colSpan={3} className="muted">None</td></tr>}</tbody></table></div></div>
    </div>
  </div>;
}

function LogTab({ t, tick }: { t: LeTest; tick: number }) {
  const [kind, setKind] = useState("");
  const [items, setItems] = useState<LogItem[] | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  useEffect(() => { api<{ items: LogItem[] }>(`/api/app/le/tests/${t.id}/log` + (kind ? "?kind=" + kind : "")).then((r) => setItems(r.items)).catch(() => setItems([])); }, [t.id, kind, tick]);
  return <div className="le-tab">
    <div className="le-row"><label>Kind<select value={kind} onChange={(e) => setKind(e.target.value)}><option value="">All</option>
      {Object.entries(LOGK).map(([k, [l]]) => <option key={k} value={k}>{l}</option>)}</select></label></div>
    <div className="table-wrap le-scroll le-scroll--tall"><table className="data-table le-t"><thead><tr><th>When</th><th>Kind</th><th>Entry</th><th /></tr></thead>
      <tbody>{items && items.length ? items.map((x) => { const k0 = LOGK[x.kind] ?? [x.kind, "spill-none"];
        const k: [string, string] = x.kind === "result" && /^FAIL/.test(x.text) ? ["Result", "spill-bad"] : x.kind === "result" && /^(ABORTED|Session|Run)/.test(x.text) ? ["Result", "spill-none"]
          : x.kind === "monitoring" && /^(accepted|staged)/.test(x.text) ? ["Monitoring", x.text.startsWith("accepted") ? "spill-ok" : "spill-warn"] : x.kind === "monitoring" && /^rejected/.test(x.text) ? ["Monitoring", "spill-bad"] : k0; return <Fragment key={x.id}><tr><td>{x.atCt}</td><td><span className={"spill " + k[1]}><i />{k[0]}</span></td>
        <td className="le-cut le-wide-cut" title={x.text}>{x.text}</td>
        <td>{x.data?.body ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setOpen(open === x.id ? null : x.id)}>{open === x.id ? "Hide" : "Body"}</button> : null}</td></tr>
        {open === x.id ? <tr><td colSpan={4}><pre className="le-json">{JSON.stringify(x.data?.body, null, 2)}</pre></td></tr> : null}</Fragment>; })
        : <tr><td colSpan={4} className="muted">{items ? "None" : "…"}</td></tr>}</tbody></table></div>
  </div>;
}

function ScheduleTab({ t, v, write, busy, run }: { t: LeTest; v: LeView; write: boolean; busy: string | null; run: Run }) {
  const [at, setAt] = useState("");
  const [slots, setSlots] = useState<Slots | null>(null);
  const b = (k: string) => busy === t.id + k;
  const addOne = () => {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(at);
    if (!m) return;
    const ms = wallToEpoch(+m[1], +m[2], +m[3], +m[4], +m[5], 0, userZone());
    void run(t.id + "o", () => api("/api/app/le/schedules", J("POST", { testId: t.id, runAtMs: ms })), "Added.").then((r) => r && setAt(""));
  };
  const loadSlots = () => void run(t.id + "s", () => api<Slots>(`/api/app/le/tests/${t.id}/schedule`), "Read.").then((r) => r && setSlots({ mode: r.mode, timeSlots: r.timeSlots ?? [] }));
  return <div className="le-tab">
    <h4 className="le-h">One-off</h4>
    {write ? <div className="le-row"><label>{zoned("Start")}<input type="datetime-local" value={at} onChange={(e) => setAt(e.target.value)} /></label>
      <button type="button" className="btn btn--sm" disabled={!at || busy !== null || !v.settings.enabled} onClick={addOne}>Add</button></div> : null}
    <div className="table-wrap"><table className="data-table le-t"><thead><tr><th>Start</th><th>State</th><th>Result</th><th /></tr></thead>
      <tbody>{t.schedules.length ? t.schedules.map((x) => <tr key={x.id}><td>{x.runAtCt}</td><td>{SCH[x.state] ?? x.state}</td><td className="le-cut le-wide-cut" title={x.result ?? undefined}>{x.result ?? "—"}</td>
        <td>{write && x.state === "pending" ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => void run(t.id + "o", () => api(`/api/app/le/schedules/${x.id}`, J("DELETE")), "Cancelled.")}>Cancel</button> : null}</td></tr>)
        : <tr><td colSpan={4} className="muted">None</td></tr>}</tbody></table></div>
    {t.kind === "load" ? null : <><h4 className="le-h">Time slots <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={loadSlots}>{b("s") ? "Reading…" : slots ? "Reload" : "Show"}</button></h4>
      {slots ? <SlotGrid s={slots} write={write} onSave={(mode, ts) => void run(t.id + "s", () => api(`/api/app/le/tests/${t.id}/schedule`, J("PUT", { mode, timeSlots: ts })), "Saved.").then((r) => r && setSlots({ mode, timeSlots: ts }))} /> : null}</>}
  </div>;
}

const frac = (a: number | null, b: number | null) => (b == null ? "—" : `${a ?? 0}/${b}`);

function Resources({ r }: { r: Res }) {
  const ag = r.accountGroups ?? [];
  const lg = r.launcherGroups ?? [];
  const acc = ag.flatMap((g) => g.members);
  const lm = lg.flatMap((g) => g.members);
  if (!acc.length && !lm.length) return <p className="muted">None</p>;
  return <div className="le-split">
    <div><h4 className="le-h">Accounts · {acc.length}</h4>
      <div className="table-wrap le-scroll"><table className="data-table le-t"><thead><tr><th>Group</th><th>Account</th><th>Enabled</th><th>In use</th></tr></thead>
        <tbody>{ag.flatMap((g) => g.members.map((a) => <tr key={(g.name ?? "") + a.domain + a.username}><td className="le-cut">{g.name ?? "—"}</td><td>{a.domain}\{a.username}</td>
          <td><span className={"spill " + (a.enabled ? "spill-ok" : "spill-none")}><i />{a.enabled ? "Yes" : "No"}</span></td>
          <td><span className={"spill " + (a.inUse ? "spill-warn" : "spill-none")}><i />{a.inUse ? "Yes" : "No"}</span></td></tr>))}</tbody></table></div></div>
    <div><h4 className="le-h">Launchers · {lm.length}</h4>
      <div className="table-wrap le-scroll"><table className="data-table le-t"><thead><tr><th>Group</th><th>Launcher</th><th>Online</th><th>Version</th></tr></thead>
        <tbody>{lg.flatMap((g) => g.members.map((x) => <tr key={(g.name ?? "") + x.name}><td className="le-cut">{g.name ?? "—"}</td><td>{x.name}</td>
          <td><span className={"spill " + (x.online ? "spill-ok" : "spill-bad")}><i />{x.online ? "Online" : "Offline"}</span></td><td>{x.version ?? "—"}</td></tr>))}</tbody></table></div></div>
  </div>;
}

function SlotGrid({ s, write, onSave }: { s: Slots; write: boolean; onSave: (mode: string, ts: boolean[]) => void }) {
  const [mode, setMode] = useState(s.mode);
  const size = mode === "weekly" ? 672 : mode === "daily" ? 96 : 0;
  const [ts, setTs] = useState<boolean[]>(() => (s.timeSlots.length === size ? s.timeSlots : Array(size).fill(false)));
  useEffect(() => { setTs((p) => (p.length === size ? p : s.mode === mode && s.timeSlots.length === size ? s.timeSlots : Array(size).fill(false))); }, [size, mode, s]);
  const rows = mode === "weekly" ? 7 : mode === "daily" ? 1 : 0;
  const flip = (i: number) => write && setTs((p) => p.map((x, j) => (j === i ? !x : x)));
  return <div className="le-slots">
    <div className="le-row"><label>Mode<select value={mode} disabled={!write} onChange={(e) => setMode(e.target.value)}>
      <option value="alwaysOn">Always on</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></label>
      {write ? <button type="button" className="btn btn--sm btn--primary" onClick={() => onSave(mode, mode === "alwaysOn" ? [] : ts)}>Save</button> : null}
      <span className="small muted">{ts.filter(Boolean).length} × 15 min</span></div>
    {rows ? <div className="le-grid" role="grid" aria-label="Time slots">
      <div className="le-grid__row"><span /><span className="le-grid__hrs">{Array.from({ length: 24 }, (_, h) => <span key={h}>{String(h).padStart(2, "0")}</span>)}</span></div>
      {Array.from({ length: rows }, (_, r) => <div key={r} className="le-grid__row"><span className="le-grid__day">{mode === "weekly" ? DAYS[r] : "Day"}</span>
        <span className="le-grid__cells">{Array.from({ length: 96 }, (_, c) => { const i = r * 96 + c; return <button key={c} type="button" role="gridcell" aria-pressed={!!ts[i]}
          aria-label={`${mode === "weekly" ? DAYS[r] + " " : ""}${String(Math.floor(c / 4)).padStart(2, "0")}:${String((c % 4) * 15).padStart(2, "0")}`}
          className={"le-cell" + (ts[i] ? " le-cell--on" : "")} onClick={() => flip(i)} />; })}</span></div>)}
    </div> : null}
  </div>;
}

const DAY_COLORS = { pass: "#2E8B57", slow: "#E0A030", fail: "#D04A4A", login: "#4A7BD0" };

function DayBars({ title, days, series, unit = "" }: { title: string; days: string[]; series: { label: string; color: string; values: number[] }[]; unit?: string }) {
  const tot = days.map((_, i) => series.reduce((a, s) => a + (s.values[i] ?? 0), 0));
  const max = Math.max(1, ...tot);
  const top = Math.round(max * 10) / 10;
  return (
    <div className="ch-card le-days">
      <div className="ch-card__head le-days__head">
        <h3 className="ch-card__title">{title}</h3>
        <span className="le-days__key">{series.map((s) => <span key={s.label}><i style={{ background: s.color }} />{s.label}</span>)}</span>
      </div>
      <div className="le-days__body">
        <div className="le-days__y" aria-hidden="true"><span>{top}{unit}</span><span>0</span></div>
        <div className="le-days__plot">
          {days.map((d, i) => (
            <div key={d} className="le-days__col" title={`${d}: ${series.map((s) => `${s.label} ${s.values[i] ?? 0}${unit}`).join(", ")}`}>
              <div className="le-days__stack">{series.map((s) => (s.values[i] ? <span key={s.label} style={{ height: `${(s.values[i] / max) * 100}%`, background: s.color }} /> : null))}</div>
              <span className="le-days__x">{d.slice(3)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function Trend({ t }: { t: LeTest }) {
  const d = t.trend ?? [];
  if (!d.some((x) => x.pass + x.slow + x.fail)) return null;
  const days = d.map((x) => x.day);
  return (
    <div className="rl-charts le-trend">
      <DayBars title="Results (14 days)" days={days} series={[
        { label: "Pass", color: DAY_COLORS.pass, values: d.map((x) => x.pass) },
        { label: "Slow", color: DAY_COLORS.slow, values: d.map((x) => x.slow) },
        { label: "Fail", color: DAY_COLORS.fail, values: d.map((x) => x.fail) }]} />
      <DayBars title="Avg login (14 days)" unit=" s" days={days} series={[{ label: "Avg login", color: DAY_COLORS.login, values: d.map((x) => x.loginSec ?? 0) }]} />
    </div>
  );
}