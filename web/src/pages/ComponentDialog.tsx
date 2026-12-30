import { useEffect, useState, type ReactNode } from "react";
import { createEnvironment, fetchComponentCertificate, trustComponentCertificate, untrustComponentCertificate } from "../api/client";
import type { ComponentCertificate, ComponentKind, CredentialSet, MonitoredComponent, OnboardedPod } from "../api/reachTypes";

/** One Add/Edit dialog for every monitored component type (Connection Servers, UAGs, vCenters, Prism Central): same fields in the same order, same
 * validation, same Test banner (with View & trust on certificate failures). Anything type-specific comes from KIND_CFG, not from a
 * separate form. */
export const KIND_CFG: Record<ComponentKind, { label: string; short: string; plural: string; defaultPort: number; placeholder: string; podOptional: boolean; podHint: string }> = {
  cs: { label: "Connection Server", short: "CS", plural: "Connection Servers", defaultPort: 443, placeholder: "cs01.example.com", podOptional: true,
    podHint: "Pod (optional)" },
  uag: { label: "UAG", short: "UAG", plural: "UAGs", defaultPort: 9443, placeholder: "uag01.example.com", podOptional: false, podHint: "Pod" },
  vcenter: { label: "vCenter", short: "vCenter", plural: "vCenters", defaultPort: 443, placeholder: "vc01.example.com", podOptional: false,
    podHint: "Pod" },
  nutanix: { label: "Prism Central", short: "Prism", plural: "Prism Central", defaultPort: 9440, placeholder: "prism01.example.com", podOptional: true,
    podHint: "Pod (optional)" }
};

/** Account choice: "" none, "own" a username/password on this row, or a credential set id. */
export type Draft = {
  id?: number; kind: ComponentKind; name: string; host: string; port: string; pod: string; env: string; account: string; username: string; password: string; enabled: boolean; caBundle: string;
  test?: string | null; testOk?: boolean | null; pinned?: MonitoredComponent["pinned"]; certState?: MonitoredComponent["certState"];
};

/** A TLS failure the user can fix by trusting the certificate the server presents. */
export const isCertProblem = (msg?: string | null) => !!msg && /^Certificate (not trusted|changed)/.test(msg);

/** Closed lock, same green as the status dot. Shown when this server's certificate is trusted. */
export function CertLock() {
  return (
    <span className="mon-lock" role="img" aria-label="Trusted certificate" title="Trusted certificate">
      <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true">
        <path fill="currentColor" d="M8 1.2a3.1 3.1 0 0 0-3.1 3.1V6H3.6A1.6 1.6 0 0 0 2 7.6v5.2A1.6 1.6 0 0 0 3.6 14.4h8.8a1.6 1.6 0 0 0 1.6-1.6V7.6A1.6 1.6 0 0 0 12.4 6H11.1V4.3A3.1 3.1 0 0 0 8 1.2zm0 1.5c.9 0 1.6.7 1.6 1.6V6H6.4V4.3c0-.9.7-1.6 1.6-1.6z" />
      </svg>
    </span>
  );
}

/** Status cell shared by every component table: dot + label, lock when a certificate is trusted, View & trust on failures. */
export function ComponentStatus({ c, state, canEdit, onTrust }: {
  c: MonitoredComponent; state: { level: "ok" | "bad" | "na"; label: string; title?: string }; canEdit: boolean; onTrust: (c: MonitoredComponent) => void;
}) {
  const cert = state.level !== "bad" ? null : c.certState === "changed" ? "Certificate changed" : c.certState === "untrusted" ? "Certificate not trusted" : null;
  return (
    <span className="mon-status" title={state.title}>
      <span className={"mon-dot mon-dot--" + (cert ? "bad" : state.level)} />
      {cert ?? state.label}
      {c.pinned ? <CertLock /> : null}
      {cert && canEdit ? <button type="button" className="btn btn--ghost btn--xs mon-status__trust" onClick={() => onTrust(c)}>View &amp; trust</button> : null}
    </span>
  );
}

/** Test result banner shared by the dialog (and anything else that shows a component Test). */
export function TestBanner({ ok, message, onTrust }: { ok?: boolean | null; message?: string | null; onTrust?: () => void }) {
  if (!message) return null;
  const cert = !ok && isCertProblem(message);
  return (
    <div className={`mon-dlg__test ${ok ? "is-ok" : "is-bad"}`} role="status">
      <span>{ok ? "✓" : "✕"} {message}</span>
      {cert && onTrust ? <button type="button" className="btn btn--ghost btn--sm" onClick={onTrust}>View &amp; trust</button> : null}
    </div>
  );
}

/** Connection Server Environment: any saved name, or New… (saved, then selected). */
function EnvSelect({ value, envs, onChange }: { value: string; envs: string[]; onChange: (env: string) => void }) {
  const [adding, setAdding] = useState(!envs.length && !value);
  const [name, setName] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const names = envs.some((n) => n.toLowerCase() === value.toLowerCase()) || !value ? envs : [...envs, value];
  async function add() {
    try {
      const r = await createEnvironment(name);
      const n = (r as { name?: string }).name ?? name.trim();
      setAdding(false); setName(""); setErr(null); onChange(n);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Couldn't add");
    }
  }
  if (adding) {
    return (
      <span className="mon-env-new">
        <input className="input" value={name} autoFocus maxLength={40} aria-label="New environment" placeholder="Environment name" onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void add(); } if (e.key === "Escape" && names.length) setAdding(false); }} />
        <button type="button" className="btn btn--ghost btn--sm" disabled={!name.trim()} onClick={() => void add()}>Add</button>
        {names.length ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => { setAdding(false); setErr(null); }}>Cancel</button> : null}
        {err ? <span className="mon-dlg__warn small">{err}</span> : null}
      </span>
    );
  }
  return (
    <select className="input" value={value} onChange={(e) => (e.target.value === "\u0000new" ? setAdding(true) : onChange(e.target.value))}>
      {!value ? <option value="">Select…</option> : null}
      {names.map((n) => <option key={n} value={n}>{n}</option>)}
      <option value={"\u0000new"}>New…</option>
    </select>
  );
}

export function ComponentDialog({ draft, setDraft, pods, sets, passwordsSupported, busy, onSave, onClose, onTrust, onUntrust, extra, envs = [] }: {
  draft: Draft; setDraft: (d: Draft) => void; pods: OnboardedPod[]; sets: CredentialSet[]; passwordsSupported: boolean; busy: string | null;
  onSave: (test: boolean) => void; onClose: () => void; onTrust: () => void; onUntrust: () => void; extra?: ReactNode; envs?: string[];
}) {
  const cfg = KIND_CFG[draft.kind];
  const known = pods.some((p) => p.name === draft.pod);
  const podEnv = pods.find((p) => p.name === draft.pod)?.env;
  // A Connection Server or Prism Central keeps the Environment picked on its form; other components follow their pod.
  const pickPod = (name: string) => setDraft({ ...draft, pod: name, env: cfg.podOptional ? draft.env : pods.find((p) => p.name === name)?.env ?? draft.env });
  return (
    <div className="mon-dlg__scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="mon-dlg" role="dialog" aria-modal="true" aria-labelledby="mon-dlg-title" data-kind={draft.kind}>
        <header className="mon-dlg__head">
          <h3 id="mon-dlg-title">{draft.id ? `Edit ${draft.name}` : `Add ${cfg.label}`}</h3>
          <button type="button" className="btn btn--ghost btn--sm" aria-label="Close" onClick={onClose}>✕</button>
        </header>
        <div className="mon-form__grid">
          <label className="mon-dlg__wide">
            <span className="muted small">Name / FQDN</span>
            <input className="input" value={draft.host} autoFocus onChange={(e) => setDraft({ ...draft, host: e.target.value })} placeholder={cfg.placeholder} />
          </label>
          <label>
            <span className="muted small">Port</span>
            <input className="input" inputMode="numeric" value={draft.port} onChange={(e) => setDraft({ ...draft, port: e.target.value })} placeholder={String(cfg.defaultPort)} />
          </label>
          <label>
            <span className="muted small">Display name</span>
            <input className="input" value={draft.name} maxLength={80} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder="From the FQDN" />
          </label>
          <label title={cfg.podHint}>
            <span className="muted small">Pod{cfg.podOptional ? " (optional)" : ""}</span>
            {pods.length ? (
              <select className="input" value={draft.pod} onChange={(e) => pickPod(e.target.value)}>
                <option value="" disabled={!cfg.podOptional}>{draft.kind === "cs" ? "From this Connection Server" : cfg.podOptional ? "None" : "Pick a pod…"}</option>
                {pods.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
                {draft.pod && !known ? <option value={draft.pod}>{draft.pod} (not an onboarded pod)</option> : null}
              </select>
            ) : (
              <input className="input" value={draft.pod} maxLength={80} onChange={(e) => setDraft({ ...draft, pod: e.target.value })} placeholder="No pods onboarded yet" />
            )}
          </label>
          <label>
            <span className="muted small">Environment</span>
            {cfg.podOptional && !draft.id ? (
              <EnvSelect value={draft.env} envs={envs} onChange={(env) => setDraft({ ...draft, env })} />
            ) : (
              <input className="input" value={cfg.podOptional ? draft.env || "–" : draft.pod ? podEnv ?? draft.env : "–"} readOnly aria-readonly="true" tabIndex={-1}
                title={draft.id ? "Set when the component was added" : "Follows its pod"} />
            )}
          </label>
          {draft.pod && pods.length && !known ? <p className="mon-dlg__wide mon-dlg__warn small">{draft.pod} isn't an onboarded pod. Pick one from the list.</p> : null}
          <label className="mon-dlg__wide">
            <span className="muted small">Credential set</span>
            <select className="input" value={draft.account} onChange={(e) => setDraft({ ...draft, account: e.target.value })}>
              <option value="">None</option>
              {sets.filter((s) => s.kind !== "apikey").map((s) => <option key={s.id} value={String(s.id)}>{s.name}</option>)}
              <option value="own">This component only…</option>
            </select>
          </label>
          {draft.account === "own" ? (
            <>
              <label>
                <span className="muted small">Username</span>
                <input className="input" value={draft.username} autoComplete="off" onChange={(e) => setDraft({ ...draft, username: e.target.value })} />
              </label>
              <label>
                <span className="muted small">Password{draft.id ? " (blank = keep)" : ""}</span>
                <input className="input" type="password" autoComplete="new-password" value={draft.password} disabled={!passwordsSupported} onChange={(e) => setDraft({ ...draft, password: e.target.value })} />
              </label>
            </>
          ) : null}
          <label className="mon-dlg__wide">
            <span className="muted small">CA bundle (server PEM path, optional)</span>
            <input className="input" value={draft.caBundle} maxLength={260} onChange={(e) => setDraft({ ...draft, caBundle: e.target.value })} placeholder="Blank = Windows certificate store" />
          </label>
          <label className="mon-form__check">
            <input type="checkbox" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} /> Monitor
          </label>
          <div className="mon-dlg__wide mon-trust">
            <span className="muted small">Trust certificate</span>
            {draft.certState === "changed" || draft.certState === "untrusted" ? (
              <p className="mon-dlg__warn small">
                {draft.certState === "changed"
                  ? "Certificate changed: the server now presents a different certificate. Connections fail until you trust the new one."
                  : "Certificate not trusted: the last test failed certificate verification."}
              </p>
            ) : null}
            {draft.pinned ? (
              <div className="mon-trust__row">
                <span className="mon-trust__state"><CertLock /> Trusted</span>
                <span className="muted small">{[draft.pinned.by, draft.pinned.atCt].filter(Boolean).join(" · ")}</span>
                <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} onClick={onTrust}>{draft.certState === "changed" ? "View & re-trust" : "View"}</button>
                <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} onClick={onUntrust}>Remove trust</button>
              </div>
            ) : (
              <div className="mon-trust__row">
                <span className="muted small">{draft.id ? "System store or CA bundle" : "Save to view the certificate"}</span>
                {draft.id ? <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} onClick={onTrust}>{draft.certState === "untrusted" ? "View & trust" : "View certificate"}</button> : null}
              </div>
            )}
          </div>
          {extra}
        </div>
        <TestBanner ok={draft.testOk} message={draft.test} onTrust={draft.id ? onTrust : undefined} />
        <footer className="mon-dlg__foot">
          <button type="button" className="btn btn--ghost" disabled={!!busy} title="Saves, then one read-only GET" onClick={() => onSave(true)}>
            {busy === "save" ? "Testing…" : "Test connection"}
          </button>
          <span className="hd-topbar__spacer" />
          <button type="button" className="btn btn--ghost" disabled={!!busy} onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn--primary" disabled={!!busy} onClick={() => onSave(false)}>
            {busy === "save" ? "Saving…" : draft.id ? "Save" : "Add"}
          </button>
        </footer>
      </div>
    </div>
  );
}

/** Shows the certificate a component presents and, on confirm, pins exactly that SHA-256 (audited on the server). */
export function TrustDialog({ id, name, onClose, onChanged }: { id: number; name: string; onClose: () => void; onChanged: (c: MonitoredComponent, msg: string) => void }) {
  const [cert, setCert] = useState<ComponentCertificate | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ack, setAck] = useState(false);
  useEffect(() => {
    fetchComponentCertificate(id).then(setCert).catch((e) => setError(e instanceof Error ? e.message : "Couldn't read the certificate"));
  }, [id]);
  async function act(f: () => Promise<MonitoredComponent>, msg: string) {
    setBusy(true);
    try {
      onChanged(await f(), msg);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed");
    } finally {
      setBusy(false);
    }
  }
  const row = (k: string, v: ReactNode) => (<><dt>{k}</dt><dd>{v}</dd></>);
  return (
    <div className="mon-dlg__scrim mon-dlg__scrim--top" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="mon-dlg mon-dlg--trust" role="dialog" aria-modal="true" aria-labelledby="mon-trust-title">
        <header className="mon-dlg__head">
          <h3 id="mon-trust-title">Trust certificate · {name}</h3>
          <button type="button" className="btn btn--ghost btn--sm" aria-label="Close" onClick={onClose}>✕</button>
        </header>
        {error ? <div className="error banner">{error}</div> : null}
        {!cert && !error ? <p className="muted">Reading the certificate…</p> : null}
        {cert ? (
          <>
            {cert.changed ? <div className="banner banner--warn">Certificate changed: this is not the certificate trusted before. Connections fail until you trust it again.</div> : null}
            {cert.trusted ? <div className="banner banner--info"><span className="mon-trust__state"><CertLock /> Trusted</span></div> : null}
            <dl className="mon-cert">
              {row("Host", `${cert.host}:${cert.port}`)}
              {row("Subject", cert.subject || "–")}
              {row("Issuer", `${cert.issuer || "–"}${cert.selfSigned ? " (self-signed)" : ""}`)}
              {row("SANs", cert.sans.length ? cert.sans.join(", ") : "–")}
              {row("Valid", `${cert.notBeforeCt ?? "–"} → ${cert.notAfterCt ?? "–"}`)}
              {row("SHA-256", <code className="mon-cert__fp">{cert.sha256Display}</code>)}
              {row("CA check", cert.verifyError ?? "Passed")}
            </dl>
            <p className="muted small">Trusting pins exactly this certificate for {cert.host} only: connections accept this SHA-256 and nothing else, and fail with
              "Certificate changed" if the server presents another one. A CA bundle on the component is the alternative. Your name and the time are recorded in the audit log.</p>
            {!cert.trusted ? <label className="mon-form__check"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I checked the fingerprint with the server owner</label> : null}
          </>
        ) : null}
        <footer className="mon-dlg__foot">
          <span className="hd-topbar__spacer" />
          <button type="button" className="btn btn--ghost" disabled={busy} onClick={onClose}>Cancel</button>
          {cert?.pinnedSha256 ? <button type="button" className="btn btn--ghost" disabled={busy} onClick={() => void act(() => untrustComponentCertificate(id), `${name}: trust removed.`)}>Remove trust</button> : null}
          {cert && !cert.trusted ? (
            <button type="button" className="btn btn--primary" disabled={busy || !ack} onClick={() => void act(() => trustComponentCertificate(id, cert.sha256), `${name}: certificate trusted.`)}>
              {busy ? "Saving…" : "Trust this certificate"}
            </button>
          ) : null}
        </footer>
      </div>
    </div>
  );
}
