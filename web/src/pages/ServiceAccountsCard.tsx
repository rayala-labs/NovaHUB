import { useEffect, useState, type FormEvent } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { api } from "../api/client";
import { Skeleton } from "../components/Skeleton";
import { useCan } from "../appAuthContext";

/** Settings › Monitored components › Service accounts. Read-only AD health; per-account alerts default off. */
type Row = { id: number; account: string; name: string; purpose?: string; owner?: string; warnDays: number; found: boolean | null; status: string; level: string; reasons?: string[];
  locked?: boolean; enabled?: boolean; passwordDaysLeft?: number | null; pwdLastSetCt?: string | null; passwordExpiresCt?: string | null; lastLogonCt?: string | null; sendToStatusPage: boolean };
type SvcView = { atCt: string | null; ok: boolean; error: string | null; dc?: string | null; rows: Row[]; counts: Record<string, number>; status: string | null; statusPageTile: boolean; timeZoneLabel: string };
const J = (method: string, body?: unknown) => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
const LV: Record<string, string> = { ok: "ok", warn: "warn", down: "down", unknown: "unknown" };
export const fetchSvcAccounts = () => api<SvcView>("/api/reach/svc-accounts");

export function ServiceAccountsCard() {
  const can = useCan();
  const write = can("monitoring.components.write");
  const [v, setV] = useState<SvcView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [form, setForm] = useState<Partial<Row> | null>(null);
  useEffect(() => { fetchSvcAccounts().then(setV).catch((e: Error) => setErr(e.message)); }, []);
  const act = (p: Promise<SvcView>) => p.then((r) => { setV(r); setErr(null); setForm(null); }).catch((e: Error) => setErr(e.message));
  const toggle = (r: Row, on: boolean) => api("/api/reach/notify/settings", J("PUT", { nodes: { [`svcacct|${r.account}`]: on } })).then(() => fetchSvcAccounts().then(setV)).catch((e: Error) => setErr(e.message));
  if (!v) return err ? <div className="card error" role="alert">{err}</div> : <div className="card"><Skeleton rows={4} /></div>;
  return (
    <div className="card">
      <div className="mon-head"><h3 style={{ margin: 0 }}>Service accounts</h3>
        <span>{write ? <><button type="button" className="btn btn--ghost btn--sm" onClick={() => void act(api("/api/reach/svc-accounts/refresh", J("POST")))}>Refresh</button> <button type="button" className="btn btn--sm" onClick={() => setForm({ warnDays: 14 })}>Add account</button></> : null}</span></div>
      <p className="small muted">{[v.dc && `Read from ${v.dc}`, v.atCt && `Updated ${v.atCt}`].filter(Boolean).join(" · ")}</p>
      {err ? <div className="error banner" role="alert">{err}</div> : null}
      {!v.ok && v.error ? <p className="rr-reason"><b>Active Directory could not be read.</b> {v.error}</p> : null}
      <div className="table-wrap"><table className="data-table sa-t">
        <thead><tr><th>Account</th><th>Owner</th><th>Health</th><th>Locked</th><th>Enabled</th><th>Password expires</th><th>Last logon</th><th>Alert</th><th /></tr></thead>
        <tbody>{v.rows.map((r) => <tr key={r.id}>
          <td title={[r.account, r.purpose].filter(Boolean).join(" · ")}><b>{r.name}</b></td>
          <td>{r.owner ?? "–"}</td>
          <td><span className={"sv-pill sv-pill--" + (LV[r.level] ?? "unknown")} title={r.reasons?.length ? r.reasons.join("; ") : undefined}>{r.status}</span></td>
          <td>{r.locked == null ? "—" : r.locked ? "Yes" : "No"}</td><td>{r.enabled == null ? "—" : r.enabled ? "Yes" : "No"}</td>
          <td title={r.passwordDaysLeft != null ? `${r.passwordDaysLeft} days (warn at ${r.warnDays})` : undefined}>{r.passwordExpiresCt ?? "Never"}</td>
          <td>{r.lastLogonCt ?? "—"}</td>
          <td><input type="checkbox" aria-label={"Alert for " + r.account} disabled={!can("settings.write")} checked={r.sendToStatusPage} onChange={(e) => void toggle(r, e.target.checked)} /></td>
          <td>{write ? <><button type="button" className="btn btn--ghost btn--sm" onClick={() => setForm(r)}>Edit</button> <button type="button" className="btn btn--ghost btn--sm" onClick={async () => { if (await confirmDialog(`Stop monitoring ${r.account}?`)) void act(api(`/api/reach/svc-accounts/${r.id}`, J("DELETE"))); }}>Delete</button></> : null}</td>
        </tr>)}</tbody>
      </table></div>
      {form ? <SvcForm r={form} onClose={() => setForm(null)} onSave={(b) => void act(api(form.id ? `/api/reach/svc-accounts/${form.id}` : "/api/reach/svc-accounts", J(form.id ? "PUT" : "POST", b)))} /> : null}
    </div>
  );
}

function SvcForm({ r, onClose, onSave }: { r: Partial<Row>; onClose: () => void; onSave: (b: Record<string, unknown>) => void }) {
  const [account, setAccount] = useState(r.account ?? "");
  const [name, setName] = useState(r.name ?? "");
  const [purpose, setPurpose] = useState(r.purpose ?? "");
  const [owner, setOwner] = useState(r.owner ?? "");
  const [warn, setWarn] = useState(String(r.warnDays ?? 14));
  const submit = (e: FormEvent) => { e.preventDefault(); onSave({ account, name, purpose, owner, warnDays: Number(warn) }); };
  return (
    <div className="mon-modal cp-modal" role="dialog" aria-label={r.id ? "Edit service account" : "Add service account"}>
      <h3>{r.id ? "Edit service account" : "Add service account"}</h3>
      <form className="cp-form" onSubmit={submit}>
        <label>Account<input value={account} onChange={(e) => setAccount(e.target.value)} required /></label>
        <label>Display name<input value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label>Purpose<input value={purpose} onChange={(e) => setPurpose(e.target.value)} /></label>
        <label>Owner<input value={owner} onChange={(e) => setOwner(e.target.value)} /></label>
        <label>Warn days<input type="number" min={1} max={365} value={warn} onChange={(e) => setWarn(e.target.value)} /></label>
        <span className="cp-actions">
          <button type="submit" className="btn btn--sm btn--primary">Save</button>
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
        </span>
      </form>
    </div>
  );
}
