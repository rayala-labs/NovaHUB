import { useEffect, useState } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import "../styles/session.css";
import { fetchLicensing, saveLicensing, fetchNotifications, fetchScreenConnectSettings, saveScreenConnectSettings } from "../api/client";
import type { ScreenConnectSettings } from "../api/client";
import type { HdSwitch, NotifyView } from "../api/client";
import { hdSetSwitch, hdSwitch } from "../api/client";
import { refreshHdStatus } from "../components/HelpdeskActions";
import { api, fetchCpa, fetchAdConnectivity, fetchSharesSettings, resetSharesSettings, saveSharesSettings } from "../api/client";
import type { AdConnectivity, CpaFederation } from "../types";
import { AlarmThresholdsCard } from "./AlarmThresholdsCard";
import { AlarmChecksCard } from "./AlarmChecksCard";
import { MonitoredComponentsCard } from "./MonitoredComponentsCard";
import { AccessControlCard } from "./AccessControlCard";
import { NotificationsCard } from "./NotificationsCard";
import { ServiceAccountsCard } from "./ServiceAccountsCard";
import { EventsDbCard, PushTargetsCard } from "./EventsDbCard";
import { DellOmeCard } from "./DellOmeCard";
import { VCenterReadCard } from "./VCenterReadCard";
import { NutanixReadCard } from "./NutanixReadCard";
import { AlarmSettings } from "./AlarmSettings";
import { useCan } from "../appAuthContext";
import { BackupRestorePage } from "./BackupRestorePage";
import { CertificateCard } from "./CertificateCard";
import { HaCard } from "./HaCard";
import { IgnoredItemsPage } from "../components/Ignore";
import { ActivitySettingsCard } from "./UserActivity";
import { Skeleton } from "../components/Skeleton";
import { RelayCard } from "./RelayCard";

/** Settings tabs. General holds the component tables, federation pods, integrations, Monitoring and file shares. */
export type SettingsSection = "access" | "alarms" | "horizon" | "uag" | "components" | "thresholds" | "notifications" | "monitoring" | "backup" | "import" | "certificate" | "ha" | "general";

/** `sub` is the second-row tab (Access: users, roles…; Components: uag, vcenter, cs, credentials). */
export function SettingsPage({ section = "general", sub }: { section?: SettingsSection; sub?: string }) {
  if (section === "access") return <AccessControlCard section={sub} />;
  if (section === "alarms" && sub === "ignored") return <IgnoredItemsPage />;
  if (section === "alarms") return <AlarmSettings sub={sub} />;
  // Horizon and UAG are the first two sub tabs of the components list, filtered by kind.
  if (section === "horizon" || section === "uag" || section === "components") {
    const view = section === "horizon" ? "cs" : section === "uag" ? "uag" : !sub || sub === "all" ? "cs" : sub;
    if (view === "svcaccounts") return <ServiceAccountsCard />;
    if (view === "eventsdb") return <EventsDbCard />;
    if (view === "dellome") return <DellOmeCard />;
    if (view === "push") return <PushTargetsCard />;
    if (view === "relays") return <RelayCard />;
    if (view === "vcenter") return (<><VCenterReadCard /><MonitoredComponentsCard key={view} view={view} /></>);
    if (view === "nutanix") return (<><NutanixReadCard /><MonitoredComponentsCard key={view} view={view} /></>);
    return <MonitoredComponentsCard key={view} view={view} />;
  }
  if (section === "thresholds")
    return (
      <>
        <AlarmThresholdsCard />
        <AlarmChecksCard />
      </>
    );
  if (section === "notifications" || section === "monitoring") return <NotificationsCard sub={sub} />;
  if (section === "backup" || section === "import") return <BackupRestorePage sub={section === "import" ? "reach" : sub} />;
  if (section === "certificate") return <CertificateCard />;
  if (section === "ha") return <HaCard />;
  return <GeneralSettings />;
}

type ShareVals = Record<string, string | string[]>;
/** shares.json (backing store) as labeled fields, grouped by product. */
const SHARE_GROUPS: { title: string; fields: [string, string, boolean?][] }[] = [
  { title: "FSLogix", fields: [["fsLogixContainerRoots", "Container roots", true], ["fsLogixFolderPattern", "Folder pattern"], ["fsLogixSharedLogRoot", "Shared log root"],
    ["fsLogixConfigRoot", "Config root"], ["fsLogixConfigAppRulesSubdir", "App rules subfolder"], ["fsLogixConfigRedirectionSubdir", "Redirection subfolder"]] },
  { title: "DEM", fields: [["demProfileShareRoots", "Profile share roots", true], ["demProfileFolderPattern", "Folder pattern"], ["demSharedLogSubdir", "Logs subfolder"],
    ["demConfigRoot", "Config root"], ["demConfigAppsSubdir", "General subfolder"], ["demConfigFlexSubdir", "FlexRepository subfolder"]] }
];

function GeneralSettings() {
  const can = useCan();
  const canWrite = can("settings.write");
  const [shares, setShares] = useState<ShareVals | null>(null);
  const [cpaInfo, setCpaInfo] = useState<CpaFederation | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errs, setErrs] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [adConn, setAdConn] = useState<AdConnectivity | null>(null);
  const [adConnBusy, setAdConnBusy] = useState(false);

  const loadShares = async () => setShares({ ...((await fetchSharesSettings()).effective ?? {}) });
  useEffect(() => {
    void (async () => {
      try { await loadShares(); } catch (err) { setError(err instanceof Error ? err.message : "Failed to load settings"); }
      try { setCpaInfo(await fetchCpa()); } catch { /* not signed in */ }
      try { setAdConn(await fetchAdConnectivity()); } catch { /* sign-in required */ }
    })();
  }, []);

  const setF = (k: string, v: string | string[]) => setShares((s) => ({ ...(s ?? {}), [k]: v }));
  async function saveShares() {
    if (!shares) return;
    setBusy(true); setError(null); setMsg(null); setErrs([]);
    try {
      const body: ShareVals = {};
      for (const g of SHARE_GROUPS) for (const [k, , list] of g.fields) body[k] = list ? ((shares[k] as string[]) ?? []).map((x) => x.trim()).filter(Boolean) : String(shares[k] ?? "").trim();
      await saveSharesSettings(body);
      setMsg("File shares saved.");
      await loadShares();
    } catch (err) {
      const e = err as Error & { body?: { errors?: string[] } };
      setErrs(e.body?.errors ?? []);
      setError(e instanceof Error ? e.message : "Save failed");
    } finally { setBusy(false); }
  }
  async function resetShares() {
    if (!await confirmDialog("Reset file shares to defaults?")) return;
    setBusy(true);
    try { await resetSharesSettings(); await loadShares(); setMsg("File shares reset."); }
    catch (err) { setError(err instanceof Error ? err.message : "Reset failed"); }
    finally { setBusy(false); }
  }

  const remotePods = (cpaInfo?.pods ?? []).filter((p) => !p.localPod);
  const adShort = (d?: string | null) => (d ?? "").split(".")[0].toUpperCase() || "—";

  return (
    <div className="panel settings-page">
      {error ? <div className="error banner">{error}{errs.length ? `: ${errs.join(" ")}` : ""}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}

      {remotePods.length ? (
        <section className="card design-b-card st-card">
          <h3 className="st-card__title">Federation</h3>
          <table className="data-table st-fed">
            <thead><tr><th>Pod</th><th>Broker</th><th>Read</th></tr></thead>
            <tbody>
              {remotePods.map((p) => (
                <tr key={p.id}>
                  <td>{p.name ?? p.id}</td>
                  <td className="muted">{p.brokerUrl ?? "—"}</td>
                  <td><span className={`pill${p.authError ? " pill--error" : p.authState === "authed" ? " pill--ok" : ""}`}>{p.authError ? "Can't read" : p.authState === "authed" ? "OK" : "Not read"}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}

      <div className="st-trio">
      <section className="card design-b-card st-card">
        <h3 className="st-card__title">Integrations</h3>
        <p className="st-row">
          <span className="muted small">Active Directory</span>
          <span className="small" title={adConn ? [adConn.domain, adConn.domainController, adConn.healthy ? null : adConn.error ?? adConn.detail].filter(Boolean).join(" · ") : undefined}>
            {adConn && !adConn.domain ? <span className="muted">Not configured</span> : adConn ? <><span className={`pill${adConn.healthy ? " pill--ok" : " pill--error"}`}>{adConn.healthy ? "Healthy" : "Unhealthy"}</span> {adShort(adConn.domain)}</> : <span className="muted">Not checked</span>}
          </span>
          <button type="button" className="btn btn--ghost btn--sm" disabled={adConnBusy} onClick={() => void (async () => { setAdConnBusy(true); try { setAdConn(await fetchAdConnectivity()); } catch (err) { setError(err instanceof Error ? err.message : "AD check failed"); } finally { setAdConnBusy(false); } })()}>
            {adConnBusy ? "Checking…" : "Check"}
          </button>
        </p>
        <LicensedCcuRow canWrite={canWrite} onMsg={setMsg} onError={setError} />
        <HelpdeskSwitchRow onError={setError} />
        <ScreenConnectRow canWrite={canWrite} onMsg={setMsg} onError={setError} />
      </section>

      {canWrite ? <MonitoringSummaryCard /> : null}

      {can("users.export") ? <ActivitySettingsCard onError={setError} /> : null}
      </div>

      <section className="card design-b-card st-card">
        <div className="st-card__head"><h3 className="st-card__title">File shares</h3>
          {canWrite ? <span className="st-card__actions">
            <button type="button" className="btn btn--ghost btn--sm" disabled={busy || !shares} onClick={() => void resetShares()}>Reset to defaults</button>
            <button type="button" className="btn btn--primary btn--sm" disabled={busy || !shares} onClick={() => void saveShares()}>Save</button>
          </span> : null}
        </div>
        {!shares ? <Skeleton rows={3} /> : (
          <div className="st-shares">
            {SHARE_GROUPS.map((g) => (
              <fieldset key={g.title} className="st-shares__grp">
                <legend>{g.title}</legend>
                {g.fields.map(([k, label, list]) => list ? (
                  <ListField key={k} label={label} values={(shares[k] as string[]) ?? []} disabled={!canWrite} onChange={(v) => setF(k, v)} />
                ) : (
                  <label key={k} className="st-field"><span className="st-field__l">{label}</span>
                    <input className="input" value={String(shares[k] ?? "")} disabled={!canWrite} onChange={(e) => setF(k, e.target.value)} /></label>
                ))}
              </fieldset>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

/** A list of UNC roots, one input per root. */
function ListField({ label, values, disabled, onChange }: { label: string; values: string[]; disabled: boolean; onChange: (v: string[]) => void }) {
  const rows = values.length ? values : [""];
  return (
    <div className="st-field st-field--list"><span className="st-field__l">{label}</span>
      <div className="st-list-in">
        {rows.map((v, i) => (
          <div key={i} className="st-list-in__row">
            <input className="input" aria-label={`${label} ${i + 1}`} value={v} disabled={disabled} onChange={(e) => onChange(rows.map((x, j) => (j === i ? e.target.value : x)))} />
            {!disabled && rows.length > 1 ? <button type="button" className="btn btn--ghost btn--xs" onClick={() => onChange(rows.filter((_, j) => j !== i))}>Remove</button> : null}
          </div>
        ))}
        {!disabled ? <button type="button" className="btn btn--ghost btn--xs st-list-in__add" onClick={() => onChange([...rows, ""])}>Add root</button> : null}
      </div>
    </div>
  );
}

/** Monitoring alerting toggle plus a link to the monitoring page. */
function MonitoringSummaryCard() {
  const [v, setV] = useState<NotifyView | null>(null);
  const [e, setE] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { fetchNotifications().then(setV, (x: Error) => setE(x.message)); }, []);
  async function toggle(on: boolean) {
    if (on && !await confirmDialog("Enable alerting? Enabled components will send Teams notifications.")) return;
    setBusy(true); setE(null);
    try { await api("/api/reach/notify/settings", { method: "PUT", body: JSON.stringify({ sending: on }) }); setV(await fetchNotifications()); }
    catch (x) { setE(x instanceof Error ? x.message : String(x)); }
    finally { setBusy(false); }
  }
  return (
    <section className="card design-b-card st-card">
      <h3 className="st-card__title">Monitoring</h3>
      {e ? <p className="small error">{e}</p> : null}
      {!v ? (e ? null : <Skeleton rows={3} />) : (
        <p className="st-row">
          <span className="muted small">Alerting</span>
          <label className="st-check"><input type="checkbox" role="switch" aria-label="Enable alerting" checked={!!v.sending} disabled={busy} onChange={(x) => void toggle(x.target.checked)} /> {v.sending ? "Enabled" : "Disabled"}</label>
          <a className="btn btn--ghost btn--sm" href="#/monitoring">Open Monitoring</a>
        </p>
      )}
    </section>
  );
}

/** Help Desk actions on / off. Only a local Administrator can change it (enforced server-side); turning it off locks every admin. */
function HelpdeskSwitchRow({ onError }: { onError: (m: string | null) => void }) {
  const [v, setV] = useState<HdSwitch | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { hdSwitch().then(setV, () => undefined); }, []);
  if (!v) return null;
  async function toggle(on: boolean) {
    if (!await confirmDialog(on ? "Turn on Help Desk actions? Admins with helpdesk.actions can unlock with their own login." : "Turn off Help Desk actions? Every unlocked admin is locked.")) return;
    setBusy(true); onError(null);
    try { setV(await hdSetSwitch(on)); void refreshHdStatus(); }
    catch (x) { onError(x instanceof Error ? x.message : String(x)); }
    finally { setBusy(false); }
  }
  const tip = v.source === "hub" && v.changedBy ? `${v.enabled ? "Turned on" : "Turned off"} by ${v.changedBy}${v.changedCt ? ` · ${v.changedCt}` : ""}` : "Server config";
  return (
    <p className="st-row">
      <span className="muted small">Help Desk actions</span>
      <label className="st-check" title={tip}><input type="checkbox" role="switch" aria-label="Help Desk actions" checked={v.enabled} disabled={busy || !v.canChange}
        onChange={(x) => void toggle(x.target.checked)} /> {v.enabled ? "Enabled" : "Disabled"}</label>
      {v.canChange ? null : <span className="muted small">Local admin</span>}
    </p>
  );
}

/** ScreenConnect host URL + session group (machine-name links). Admins sign in to ScreenConnect itself (SAML); Hub keeps no ScreenConnect login. */
function ScreenConnectRow({ canWrite, onMsg, onError }: { canWrite: boolean; onMsg: (m: string | null) => void; onError: (m: string | null) => void }) {
  const [v, setV] = useState<ScreenConnectSettings | null>(null);
  const [edit, setEdit] = useState<{ on: boolean; url: string; group: string } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { fetchScreenConnectSettings().then(setV, () => undefined); }, []);
  const host = (u: string) => u.replace(/^https:\/\//i, "");
  async function save() {
    if (!edit) return;
    setBusy(true); onError(null);
    try {
      const r = await saveScreenConnectSettings({ enabled: edit.on, baseUrl: edit.url.trim(), group: edit.group.trim() });
      setV(r); setEdit(null);
      onMsg(r.enabled ? `ScreenConnect on · ${host(r.baseUrl)}` : "ScreenConnect off.");
    } catch (x) { onError(x instanceof Error ? x.message : String(x)); }
    finally { setBusy(false); }
  }
  return (
    <>
      <p className="st-row">
        <span className="muted small">ScreenConnect</span>
        <span className="small sc-set__val" title={v?.baseUrl || undefined}>
          {v ? <><span className={`pill${v.enabled ? " pill--ok" : ""}`}>{v.enabled ? "On" : "Off"}</span> {v.baseUrl ? host(v.baseUrl) : ""}</> : <span className="muted">—</span>}
        </span>
        {canWrite && v && !edit ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setEdit({ on: v.enabled || !v.baseUrl, url: v.baseUrl, group: v.group })}>Edit</button> : null}
      </p>
      {edit ? (
        <div className="sc-set">
          <label>URL<input className="input" aria-label="ScreenConnect URL" placeholder="https://" value={edit.url} onChange={(x) => setEdit({ ...edit, url: x.target.value })} /></label>
          <label>Session group<input className="input" aria-label="Session group" value={edit.group} onChange={(x) => setEdit({ ...edit, group: x.target.value })} /></label>
          <label className="st-check"><input type="checkbox" role="switch" checked={edit.on} onChange={(x) => setEdit({ ...edit, on: x.target.checked })} /> {edit.on ? "On" : "Off"}</label>
          <span className="sc-set__btns">
            <button type="button" className="btn btn--primary btn--sm" disabled={busy} onClick={() => void save()}>Save</button>
            <button type="button" className="btn btn--ghost btn--sm" disabled={busy} onClick={() => setEdit(null)}>Cancel</button>
          </span>
        </div>
      ) : null}
    </>
  );
}

/** Licensed CCU (blank by default). Horizon doesn't report the purchased quantity; License Usage shows % used and headroom against this. */
function LicensedCcuRow({ canWrite, onMsg, onError }: { canWrite: boolean; onMsg: (m: string | null) => void; onError: (m: string | null) => void }) {
  const [v, setV] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { fetchLicensing().then((r) => setV(r.licensedCcu ? String(r.licensedCcu) : ""), () => undefined); }, []);
  const bad = v.trim() !== "" && !/^[1-9][0-9]{0,7}$/.test(v.trim());
  async function save() {
    setBusy(true);
    onError(null);
    try {
      const r = await saveLicensing(v.trim() ? Number(v.trim()) : null);
      onMsg(r.licensedCcu ? `Licensed CCU set to ${r.licensedCcu.toLocaleString()}.` : "Licensed CCU cleared.");
    } catch (err) {
      onError(err instanceof Error ? err.message : "Save failed");
    } finally {
      setBusy(false);
    }
  }
  return (
    <p className="st-row">
      <span className="muted small">Licensed CCU</span>
      <input className="input" style={{ width: 140 }} inputMode="numeric" aria-label="Licensed concurrent users" placeholder="Not set" value={v} disabled={!canWrite}
        onChange={(e) => setV(e.target.value)} aria-invalid={bad} />
      {canWrite ? <button type="button" className="btn btn--primary btn--sm" disabled={busy || bad} onClick={() => void save()}>Save</button> : null}
    </p>
  );
}
