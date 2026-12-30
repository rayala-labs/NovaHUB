import { useEffect, useState } from "react";
import { api } from "../api/client";
import { stamp } from "../utils/tz";
import { mb } from "../utils/size";
import { useCan } from "../appAuthContext";
import { useRuntimeCapability } from "../runtimeContext";
import "../styles/certificate.css";

/** Settings › High availability (Administrator). Active / standby pair, page-diff sync, manual Promote. */
export type HaReplica = {
  complete?: boolean; syncedAt?: number; activeNode?: string; activeVersion?: string; bytes?: number; ms?: number;
  files?: number; lastError?: string;
};
export type HaStatus = {
  enabled: boolean; role: "single" | "active" | "standby" | "decommissioned"; nodeName: string;
  decommissioned?: { utc?: string; by?: string } | null; removedPeer?: { node?: string; utc?: string } | null; peerUrl: string; peerThumbprint: string;
  thisThumbprint: string; pairKeySet: boolean; syncSeconds: number; epoch: number; version: string; replica: HaReplica;
  peerSeen: { node?: string; at?: number }; conflict: string; lastPromote: { state?: string; appliedUtc?: string; from?: string } | null;
  service: boolean; restart?: string;
};

type Ask = { text: string; label: string; path: string; body: Record<string, unknown>; promote?: boolean; down?: boolean };
const ROLE_LABEL = { single: "HA off", active: "Active", standby: "Standby", decommissioned: "Decommissioned" } as const;
const msg = (e: unknown, d: string) => (e instanceof Error ? e.message : d);
const age = (s?: number) => {
  if (!s) return "—";
  const d = Math.max(0, Math.round(Date.now() / 1000 - s));
  return d < 90 ? `${d} s ago` : d < 5400 ? `${Math.round(d / 60)} min ago` : `${Math.round(d / 3600)} h ago`;
};

export function HaCard({ standbyShell = false }: { standbyShell?: boolean }) {
  const capability = useRuntimeCapability("ha.configure");
  const [s, setS] = useState<HaStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({ enabled: false, role: "active", nodeName: "", peerUrl: "", syncSeconds: 60, pairKey: "" });
  const [peerCert, setPeerCert] = useState<{ pem: string; thumbprint: string } | null>(null);
  const [ask, setAsk] = useState<Ask | null>(null);
  const [decomOld, setDecomOld] = useState(false);

  async function load() {
    try {
      const v = await api<HaStatus>("/api/settings/ha");
      setS(v);
      setForm((f) => ({ ...f, enabled: v.enabled, role: v.role === "standby" ? "standby" : "active", nodeName: v.nodeName, peerUrl: v.peerUrl, syncSeconds: v.syncSeconds, pairKey: "" }));
      setError(null);
    } catch (e) {
      setError(msg(e, "Failed to load"));
    }
  }
  useEffect(() => {
    if (!capability.available) return;
    void load();
    const t = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(t);
  }, [capability.available]);

  async function run(label: string, fn: () => Promise<unknown>, again?: Ask) {
    setBusy(true); setNote(null); setError(null);
    try {
      const r = await fn();
      const restart = (r as { restart?: string } | undefined)?.restart;
      setNote(restart === "restarting" ? `${label}: restarting service` : restart === "manual" ? `${label}: restart the service` : `${label}: done`);
      await load();
    } catch (e) {
      const body = (e as { body?: { needConfirm?: boolean } }).body;
      if (body?.needConfirm && again) {
        setAsk({ ...again, text: msg(e, "Other node not answering"), label: `${again.label} anyway`, body: { ...again.body, confirmPeerDown: true }, down: true });
      } else {
        setError(msg(e, `${label} failed`));
      }
    } finally {
      setBusy(false);
    }
  }

  const post = (path: string, b: object = {}) => api<Record<string, unknown>>(path, { method: "POST", body: JSON.stringify(b) });
  const go = (a: Ask) => {
    setAsk(null);
    const b = a.promote ? { ...a.body, decommissionOld: decomOld } : a.body;
    void run(a.label, () => post(a.path, b), a.down ? undefined : a);
  };
  const save = () => run("Save", () => api<HaStatus>("/api/settings/ha", {
    method: "PUT",
    body: JSON.stringify({ ...form, pairKey: form.pairKey || undefined, ...(peerCert ? { peerCertPem: peerCert.pem } : {}) })
  }).then((r) => { setPeerCert(null); return r; }));
  const getCert = () => run("Get certificate", async () => {
    const r = await post("/api/settings/ha/peer-cert", { peerUrl: form.peerUrl });
    setPeerCert(r as { pem: string; thumbprint: string });
    return r;
  });

  if (!capability.available) {
    return (
      <div className="panel settings-page">
        <div className="card design-b-card cert-card">
          <h3 style={{ marginTop: 0 }}>High availability</h3>
          <div className="muted">{capability.reason}</div>
        </div>
      </div>
    );
  }

  if (!s) {
    return (
      <div className="panel settings-page">
        <div className="card design-b-card cert-card">
          <h3 style={{ marginTop: 0 }}>High availability</h3>
          <div className={error ? "error banner" : "muted"}>{error ?? "Loading…"}</div>
        </div>
      </div>
    );
  }

  const rep = s.replica ?? {};
  const pill = s.role === "active" ? "cert-pill--ok" : s.role === "standby" ? "cert-pill--warn" : s.role === "decommissioned" ? "cert-pill--error" : "";
  const locked = s.enabled;
  return (
    <div className="panel settings-page">
      <div className="card design-b-card cert-card">
        <div className="cert-card__head">
          <h3>High availability{standbyShell ? ` · ${s.nodeName}` : ""}</h3>
          <div style={{ display: "inline-flex", gap: 6 }}>
            {s.enabled ? <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void run("Test", () => post("/api/settings/ha/test"))}>Test peer</button> : null}
            {s.role === "standby" ? (
              <>
                <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void run("Sync", () => post("/api/settings/ha/sync-now"))}>Sync now</button>
                <button type="button" className="btn btn--sm btn--primary" disabled={busy}
                  onClick={() => { setDecomOld(false); setAsk({ text: "Make this node active", label: "Promote", path: "/api/settings/ha/promote", body: {}, promote: true }); }}>Promote</button>
                <button type="button" className="btn btn--sm" disabled={busy}
                  onClick={() => setAsk({ text: "Remove this node from the pair · saved credentials deleted", label: "Decommission", path: "/api/settings/ha/decommission", body: { confirm: true } })}>Decommission</button>
              </>
            ) : null}
            {s.role === "active" ? (
              <>
                <button type="button" className="btn btn--sm" disabled={busy}
                  onClick={() => setAsk({ text: "Stop polling on this node", label: "Make standby", path: "/api/settings/ha/make-standby", body: { confirm: true } })}>Make standby</button>
                <button type="button" className="btn btn--sm" disabled={busy}
                  onClick={() => setAsk({ text: `Decommission ${s.peerSeen?.node || s.peerUrl || "the other node"} · HA off here`, label: "Remove other node", path: "/api/settings/ha/remove-peer", body: { confirm: true } })}>Remove other node</button>
              </>
            ) : null}
          </div>
        </div>
        {error ? <div className="error banner">{error}</div> : null}
        {note ? <div className="muted">{note}</div> : null}
        {s.conflict ? <div className="error banner">{s.conflict}</div> : null}
        {ask ? (
          <div className="error banner" style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span>{ask.text}</span>
            {ask.promote ? (
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <input type="checkbox" checked={decomOld} onChange={(e) => setDecomOld(e.target.checked)} />Decommission old primary
              </label>
            ) : null}
            <button type="button" className="btn btn--sm btn--primary" disabled={busy} onClick={() => go(ask)}>{ask.label}</button>
            <button type="button" className="btn btn--sm" onClick={() => setAsk(null)}>Cancel</button>
          </div>
        ) : null}

        <dl className="cert-dl" aria-label="High availability status">
          <dt>This node</dt>
          <dd>{s.nodeName}<span className={`cert-pill ${pill}`}>{ROLE_LABEL[s.role]}</span><span className="muted">epoch {s.epoch} · {s.version}</span></dd>
          <dt>Peer</dt>
          <dd>{s.peerUrl || "—"}</dd>
          <dt>Peer thumbprint</dt>
          <dd className="cert-mono">{s.peerThumbprint || "—"}</dd>
          <dt>This node thumbprint</dt>
          <dd className="cert-mono">{s.thisThumbprint || "—"}</dd>
          <dt>Pair key</dt>
          <dd>{s.pairKeySet ? <span className="cert-pill cert-pill--ok">Set</span> : <span className="cert-pill cert-pill--warn">Not set</span>}</dd>
          {s.decommissioned ? (
            <>
              <dt>Decommissioned</dt>
              <dd>{s.decommissioned.utc ? stamp(Date.parse(s.decommissioned.utc)) : "—"} · {s.decommissioned.by || "—"}</dd>
              <dt>Remove from server</dt>
              <dd className="cert-mono">Setup.cmd -Uninstall -RemoveData</dd>
            </>
          ) : null}
          {s.removedPeer?.node || s.removedPeer?.utc ? (
            <>
              <dt>Removed node</dt>
              <dd>{s.removedPeer.node || "—"} · {s.removedPeer.utc ? stamp(Date.parse(s.removedPeer.utc)) : "—"}</dd>
            </>
          ) : null}
          {s.role === "standby" ? (
            <>
              <dt>Last sync</dt>
              <dd>
                {rep.syncedAt ? `${stamp(rep.syncedAt * 1000)} (${age(rep.syncedAt)})` : "—"}
                {rep.complete ? <span className="cert-pill cert-pill--ok">Complete</span> : <span className="cert-pill cert-pill--warn">Incomplete</span>}
              </dd>
              <dt>Copied from</dt>
              <dd>{rep.activeNode ? `${rep.activeNode} · ${rep.activeVersion}` : "—"}</dd>
              <dt>Last transfer</dt>
              <dd>{rep.bytes != null ? `${mb(rep.bytes)} · ${rep.ms ?? 0} ms · ${rep.files ?? 0} files` : "—"}</dd>
              {rep.lastError ? (<><dt>Last error</dt><dd className="error">{rep.lastError}</dd></>) : null}
            </>
          ) : null}
          {s.role === "active" ? (
            <>
              <dt>Standby last seen</dt>
              <dd>{s.peerSeen?.at ? `${s.peerSeen.node || "peer"} · ${age(s.peerSeen.at)}` : "—"}</dd>
            </>
          ) : null}
          {s.lastPromote ? (<><dt>Last promote</dt><dd>{s.lastPromote.state} · from {s.lastPromote.from || "—"}</dd></>) : null}
        </dl>
      </div>

      <div className="card design-b-card cert-card" style={{ marginTop: 12 }}>
          <div className="cert-card__head">
            <h3>Settings</h3>
            <button type="button" className="btn btn--sm btn--primary" disabled={busy} onClick={() => void save()}>Save</button>
          </div>
          <dl className="cert-dl" aria-label="High availability settings">
            <dt>Enabled</dt>
            <dd><input type="checkbox" aria-label="Enabled" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /></dd>
            <dt>Role</dt>
            <dd>
              <select className="input" aria-label="Role" value={form.role} disabled={locked} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                <option value="active">Active</option>
                <option value="standby">Standby</option>
              </select>
            </dd>
            <dt>Node name</dt>
            <dd><input className="input" aria-label="Node name" value={form.nodeName} maxLength={40} onChange={(e) => setForm({ ...form, nodeName: e.target.value })} /></dd>
            <dt>Peer URL</dt>
            <dd>
              <input className="input" aria-label="Peer URL" placeholder="https://server:9443" style={{ width: 300 }} value={form.peerUrl}
                onChange={(e) => { setForm({ ...form, peerUrl: e.target.value }); setPeerCert(null); }} />
              <button type="button" className="btn btn--sm" disabled={busy || !form.peerUrl} onClick={() => void getCert()}>Get certificate</button>
            </dd>
            {peerCert ? (
              <>
                <dt>Peer thumbprint (new)</dt>
                <dd className="cert-mono">{peerCert.thumbprint}<span className="cert-pill cert-pill--warn">Trusted on Save</span></dd>
              </>
            ) : null}
            <dt>Pair key</dt>
            <dd><input className="input" type="password" aria-label="Pair key" autoComplete="new-password" placeholder={s.pairKeySet ? "Set (unchanged)" : "20+ characters"}
              style={{ width: 300 }} value={form.pairKey} onChange={(e) => setForm({ ...form, pairKey: e.target.value })} /></dd>
            <dt>Sync every (s)</dt>
            <dd><input className="input" type="number" aria-label="Sync every seconds" min={30} max={3600} style={{ width: 90 }} value={form.syncSeconds}
              onChange={(e) => setForm({ ...form, syncSeconds: Number(e.target.value) || 60 })} /></dd>
          </dl>
        </div>
    </div>
  );
}

type StandbyInfo = { role?: string; node: string; activeNode: string; activeUrl: string; syncedAt?: number | null; complete?: boolean | null };

/** Full-width standby / decommissioned banner (sign-in screen and after sign-in). */
export function StandbyBanner({ info, role }: { info?: StandbyInfo | null; role?: string }) {
  const href = info?.activeUrl && /^https:\/\//i.test(info.activeUrl) ? info.activeUrl : "";
  if ((info?.role ?? role) === "decommissioned") {
    return (
      <div className="ha-standby-banner ha-standby-banner--decom" role="alert">
        <strong>DECOMMISSIONED</strong>
        <span>{info?.node ? `${info.node} · ` : ""}not in a pair · no polling</span>
        <span>Setup.cmd -Uninstall -RemoveData</span>
      </div>
    );
  }
  return (
    <div className="ha-standby-banner" role="alert">
      <strong>STANDBY MODE</strong>
      <span>{info?.node ? `${info.node} · ` : ""}not serving users · no polling</span>
      {href ? <a href={href}>Active: {info?.activeNode || href}</a> : null}
      {info?.syncedAt ? <span>Last sync {age(info.syncedAt)}</span> : null}
    </div>
  );
}

/** What a standby or decommissioned node shows after sign-in (every other API answers 503 there). */
export function StandbyPage({ onSignOut, name }: { onSignOut: () => void; name: string }) {
  const can = useCan();
  const [info, setInfo] = useState<StandbyInfo | null>(null);
  useEffect(() => {
    const load = () => void api<StandbyInfo>("/api/about/ha").then(setInfo).catch(() => undefined);
    load();
    const t = window.setInterval(load, 30000);
    return () => window.clearInterval(t);
  }, []);
  return (
    <>
      <StandbyBanner info={info} />
      <div className="app-standby" style={{ maxWidth: 1100, margin: "16px auto", padding: "0 16px" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}>Nova Hub · {info?.role === "decommissioned" ? "Decommissioned" : "Standby"}</h2>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
            <span className="muted">{name}</span>
            <button type="button" className="btn btn--sm" onClick={onSignOut}>Sign out</button>
          </span>
        </div>
        {can("users.manage") ? <HaCard standbyShell /> : null}
      </div>
    </>
  );
}
