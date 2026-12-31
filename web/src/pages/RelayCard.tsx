import { useEffect, useMemo, useState } from "react";
import {
  api, approveRelay, createRelayEnrollment, deleteRelay, fetchMonitoredComponents, fetchRelayInstallerInfo, fetchRelays,
  revokeRelay, saveRelayAssignment,
  type RelayView,
} from "../api/client";
import type { MonitoredComponentsResponse } from "../api/reachTypes";
import { confirmDialog } from "../components/ConfirmHost";
import { ctStamp } from "../utils/ct";
import type { EvView } from "./EventsDbCard";

const PROFILE_LABEL: Record<string, string> = {
  horizon: "Horizon", uag: "UAG", vcenter: "vCenter", "dell-ome": "Dell OME", "events-db": "Events DB",
};
const message = (e: unknown) => e instanceof Error ? e.message : "Relay request failed.";

export function RelayCard() {
  const [view, setView] = useState<RelayView>();
  const [components, setComponents] = useState<MonitoredComponentsResponse>();
  const [eventsDb, setEventsDb] = useState<EvView>();
  const [installer, setInstaller] = useState<{ available: boolean; package?: { name: string; bytes: number; sha256: string; version: string; signed: boolean } | null }>();
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [environment, setEnvironment] = useState("");
  const [code, setCode] = useState<{ value: string; expires: number; command: string }>();
  const [routeScope, setRouteScope] = useState("");
  const [routeProfile, setRouteProfile] = useState("horizon");
  const [routeRelay, setRouteRelay] = useState("");

  const load = async () => {
    const [r, c, e] = await Promise.all([fetchRelays(), fetchMonitoredComponents(), api<EvView>("/api/app/events-db")]);
    setView(r); setComponents(c); setEventsDb(e);
    if (r.canManage) void fetchRelayInstallerInfo().then(setInstaller).catch(() => undefined);
  };
  useEffect(() => { void load().catch((e) => setError(message(e))); }, []);
  const run = async (fn: () => Promise<unknown>, done: string) => {
    setBusy(true); setError(undefined);
    try { await fn(); await load(); setNotice(done); }
    catch (e) { setError(message(e)); }
    finally { setBusy(false); }
  };
  const envs = components?.environments?.map((x) => x.name) ?? [];
  const eligible = useMemo(() => (components?.components ?? []).filter((c) => ["uag", "vcenter"].includes(c.kind)), [components]);
  const eventSources = (eventsDb?.connections ?? []).filter((x) => x.enabled && x.credentialSetId != null);
  const activeRelays = (view?.relays ?? []).filter((x) => x.status === "active" && x.capabilities.includes(routeProfile)
    && (routeProfile !== "events-db" || /^1\.(?:[1-9]|\d{2,})\.\d+/.test(x.version ?? "") || /^(?:[2-9]|\d{2,})\.\d+\.\d+/.test(x.version ?? "")));
  const assignmentName = (a: NonNullable<RelayView["assignments"]>[number]) => {
    const relay = view?.relays.find((x) => x.id === a.relay_id)?.name ?? a.relay_id;
    const target = a.component_id != null
      ? (a.profile === "events-db"
        ? eventSources.find((x) => x.id === a.component_id)?.pod ?? `Events DB ${a.component_id}`
        : eligible.find((c) => c.id === a.component_id)?.name ?? `Component ${a.component_id}`)
      : a.environment;
    return { relay, target };
  };
  return (
    <div className="panel settings-page relay-page">
      {error ? <div className="error banner">{error}</div> : null}
      {notice ? <div className="banner banner--info">{notice}</div> : null}
      {code ? <div className="banner banner--warn"><strong>Enrollment code</strong> <code>{code.value}</code> <span className="muted">Expires {ctStamp(new Date(code.expires).toISOString())}</span>
        <div><strong>Command</strong> <span className="muted">Relay server, elevated prompt</span><br /><code>{code.command}</code></div></div> : null}

      <section className="card design-b-card st-card">
        <div className="st-card__head"><h3 className="st-card__title">Relays</h3>
          {view?.canManage && installer ? installer.available && installer.package ? <span className="st-card__actions">
            <span className="muted small" title={`SHA-256 ${installer.package.sha256}`}>{installer.package.version}{installer.package.signed ? "" : " · Unsigned"}</span>
            <a className="btn btn--primary btn--sm" href="/api/relay/installer" download>Download installer</a>
          </span> : <span className="muted small">Installer not included</span> : null}
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Name</th><th>Environment</th><th>Status</th><th>Machine</th><th>Version</th><th>Last seen</th><th>Queue</th>{view?.canManage ? <th /> : null}</tr></thead>
            <tbody>{(view?.relays ?? []).map((r) => <tr key={r.id}>
              <td>{r.name}<span className="muted small"> · {r.mode}</span></td>
              <td>{r.environment ?? "All"}</td>
              <td><span className={`pill${r.status === "active" ? " pill--ok" : r.status === "revoked" ? " pill--error" : " pill--warn"}`}>{r.status}</span></td>
              <td>{r.machine ?? "–"}</td><td>{r.version ?? "–"}</td>
              <td>{r.lastSeenUtc ? ctStamp(new Date(r.lastSeenUtc).toISOString()) : "–"}</td><td>{r.queueDepth}</td>
              {view?.canManage ? <td><span className="st-card__actions">
                {r.status === "pending" ? <button className="btn btn--primary btn--sm" disabled={busy} onClick={() => void run(() => approveRelay(r.id), `${r.name} approved.`)}>Approve</button> : null}
                {r.status !== "revoked" ? <button className="btn btn--ghost btn--sm" disabled={busy} onClick={async () => {
                  if (await confirmDialog(`Revoke Relay ${r.name}? Queued jobs will stop.`)) void run(() => revokeRelay(r.id), `${r.name} revoked.`);
                }}>Revoke</button> : <button className="btn btn--danger btn--sm" disabled={busy} onClick={async () => {
                  if (await confirmDialog(`Delete revoked Relay ${r.name}?`)) void run(() => deleteRelay(r.id), `${r.name} deleted.`);
                }}>Delete</button>}
              </span></td> : null}
            </tr>)}
            {!view?.relays.length ? <tr><td colSpan={8} className="muted">No Relays</td></tr> : null}</tbody>
          </table>
        </div>
      </section>

      {view?.canManage ? <section className="card design-b-card st-card">
        <h3 className="st-card__title">New enrollment</h3>
        <div className="relay-form">
          <label className="st-field"><span className="st-field__l">Name</span><input className="input" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} /></label>
          <label className="st-field"><span className="st-field__l">Environment</span><select className="input" value={environment} onChange={(e) => setEnvironment(e.target.value)}>{envs.map((x) => <option key={x}>{x}</option>)}</select></label>
          <button type="button" className="btn btn--primary" disabled={busy || !name.trim()} onClick={() => void run(async () => {
            const x = await createRelayEnrollment({ name: name.trim(), mode: "outbound", environment });
            setCode({ value: x.code, expires: x.expiresUtc,
              command: `"C:\\Program Files\\NovaHubRelay\\NovaHubRelay.cmd" enroll --hub ${window.location.origin}${x.hubSha256 ? ` --hub-sha256 ${x.hubSha256}` : ""}` }); setName("");
          }, "Enrollment created.")}>Create code</button>
        </div>
      </section> : null}

      <section className="card design-b-card st-card">
        <h3 className="st-card__title">Collection routes</h3>
        {view?.canManage ? <div className="relay-form relay-form--route">
          <label className="st-field"><span className="st-field__l">Collected item</span><select className="input" value={routeScope} onChange={(e) => {
            const value = e.target.value; setRouteScope(value); setRouteRelay("");
            if (value.startsWith("component:")) {
              const component = eligible.find((x) => x.id === Number(value.split(":")[1]));
              setRouteProfile(component?.kind === "uag" ? "uag" : "vcenter");
            } else if (value.startsWith("events:")) {
              setRouteProfile("events-db");
            }
          }}>
            {envs.map((x) => <option key={`env:${x}`} value={`env:${x}`}>{x} environment</option>)}
            {eligible.map((x) => <option key={`component:${x.id}`} value={`component:${x.id}`}>{x.name}</option>)}
            {eventSources.map((x) => <option key={`events:${x.id}`} value={`events:${x.id}`}>{x.pod} Events DB</option>)}
          </select></label>
          <label className="st-field"><span className="st-field__l">Profile</span><select className="input" value={routeProfile}
            disabled={routeScope.startsWith("component:") || routeScope.startsWith("events:")} onChange={(e) => { setRouteProfile(e.target.value); setRouteRelay(""); }}>
            <option value="horizon">Horizon</option><option value="uag">UAG</option><option value="vcenter">vCenter</option>
            <option value="dell-ome">Dell OME</option>
            <option value="events-db">Events DB</option>
          </select></label>
          <label className="st-field"><span className="st-field__l">Collected by</span><select className="input" value={routeRelay} onChange={(e) => setRouteRelay(e.target.value)}>
            <option value="">Direct Hub</option>
            {activeRelays.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
          </select></label>
          <button type="button" className="btn btn--primary" disabled={busy} onClick={() => void run(() => {
            const [kind, value] = routeScope.split(":", 2);
            return saveRelayAssignment({ relayId: routeRelay, profile: routeProfile,
              ...(kind === "component" || kind === "events" ? { componentId: Number(value) } : { environment: value }) });
          }, "Collection route saved.")}>Save</button>
        </div> : null}
        <div className="table-wrap"><table className="data-table">
          <thead><tr><th>Collected item</th><th>Profile</th><th>Collected by</th><th>Updated by</th></tr></thead>
          <tbody>{(view?.assignments ?? []).map((a) => { const n = assignmentName(a); return <tr key={a.id}><td>{n.target ?? "–"}</td><td>{PROFILE_LABEL[a.profile] ?? a.profile}</td><td>{n.relay}</td><td>{a.updated_by}</td></tr>; })}
          {!view?.assignments.length ? <tr><td colSpan={4} className="muted">Direct Hub collection</td></tr> : null}</tbody>
        </table></div>
      </section>
    </div>
  );
}
