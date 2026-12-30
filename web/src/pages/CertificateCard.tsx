import { useEffect, useRef, useState } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { ViewTabs } from "../components/Sidebar";
import { applyTls, checkTls, fetchTls, fetchTlsStore } from "../api/client";
import type { TlsCert, TlsChangeStatus, TlsCheck, TlsChoice, TlsView } from "../api/client";
import { useAppUser } from "../appAuthContext";
import { useRuntimeCapability } from "../runtimeContext";
import "../styles/certificate.css";

/** Settings › Certificate. View the HTTPS certificate and change it (local Administrator only; server-enforced). */
const DONE = new Set(["applied", "rolledBack", "failed"]);
const STATE_LABEL: Record<string, string> = {
  queued: "Queued", applying: "Applying", restarting: "Restarting", applied: "Applied", rolledBack: "Rolled back", failed: "Failed"
};
const fmtDate = (s?: string) => (s ? new Date(s).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—");
const fmtTime = (s?: string) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—");
const cn = (dn: string) => /(?:^|,\s*)CN=([^,]+)/.exec(dn)?.[1] ?? dn;
const sans = (c: TlsCert) => (c.sans.length ? c.sans.map((s) => s.replace(/^(DNS|IP):/, "")).join(", ") : "—");
const msg = (e: unknown, d: string) => (e instanceof Error ? e.message : d);

export function CertificateCard() {
  const me = useAppUser();
  const changeCapability = useRuntimeCapability("certificate.change");
  const [view, setView] = useState<TlsView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const allowed = !!me?.canManageCertificate;

  async function load() {
    try {
      setView(await fetchTls());
      setError(null);
    } catch (e) {
      setError(msg(e, "Failed to load"));
    }
  }
  useEffect(() => {
    if (allowed) void load();
  }, [allowed]);

  if (!allowed)
    return (
      <div className="panel settings-page">
        <div className="card design-b-card cert-card">
          <h3 style={{ marginTop: 0 }}>Certificate</h3>
          <div className="muted">Local administrator only</div>
        </div>
      </div>
    );

  const c = view?.certificate;
  const st = view?.status;
  return (
    <div className="panel settings-page">
      <div className="card design-b-card cert-card">
        <div className="cert-card__head">
          <h3>Certificate</h3>
          <button type="button" className="btn btn--sm" onClick={() => setOpen(true)}
            disabled={!view || !changeCapability.available} title={changeCapability.reason}>
            Change certificate
          </button>
        </div>
        {error ? <div className="error banner">{error}</div> : null}
        {view?.error ? <div className="error banner">{view.error}</div> : null}
        {view && !view.https ? <div className="muted">HTTP (no certificate)</div> : null}
        {c ? (
          <dl className="cert-dl" aria-label="Current certificate">
            <dt>Subject</dt>
            <dd>{c.subject}</dd>
            <dt>Alternative names</dt>
            <dd>{sans(c)}</dd>
            <dt>Issuer</dt>
            <dd>{c.issuer}</dd>
            <dt>Self-signed</dt>
            <dd>
              {c.selfSigned ? <span className="cert-pill cert-pill--warn">Yes</span> : <span className="cert-pill cert-pill--ok">No</span>}
            </dd>
            <dt>Valid from</dt>
            <dd>{fmtDate(c.notBefore)}</dd>
            <dt>Expires</dt>
            <dd>
              {fmtDate(c.notAfter)}
              {c.daysLeft !== undefined ? (
                <span className={`cert-pill ${c.daysLeft <= 7 ? "cert-pill--error" : c.daysLeft <= 30 ? "cert-pill--warn" : "cert-pill--ok" /* same bands as every other certificate */}`}>
                  {c.daysLeft < 0 ? "Expired" : `${c.daysLeft} days`}
                </span>
              ) : null}
            </dd>
            <dt>Thumbprint</dt>
            <dd className="cert-mono">{c.thumbprint}</dd>
            {st ? (
              <>
                <dt>Last change</dt>
                <dd>
                  <StatusPill s={st} /> {fmtTime(st.updatedAt || st.requestedAt)}
                  {st.requestedBy ? ` · ${st.requestedBy}` : ""}
                </dd>
              </>
            ) : null}
          </dl>
        ) : null}
      </div>
      {open && view && changeCapability.available ? (
        <ChangeCertificateDialog
          hosts={view.hosts}
          current={c?.thumbprint}
          onClose={() => {
            setOpen(false);
            void load();
          }}
        />
      ) : null}
    </div>
  );
}

function StatusPill({ s }: { s: TlsChangeStatus }) {
  const lvl = s.state === "applied" ? "ok" : s.state === "failed" ? "error" : "warn";
  return <span className={`cert-pill cert-pill--${lvl}`}>{STATE_LABEL[s.state] ?? s.state}</span>;
}

type Tab = "store" | "pfx";
export function ChangeCertificateDialog({ hosts, current, onClose }: { hosts: TlsView["hosts"]; current?: string; onClose: () => void }) {
  const [tab, setTab] = useState<Tab>("store");
  const [store, setStore] = useState<TlsCert[] | null>(null);
  const [pick, setPick] = useState("");
  const [file, setFile] = useState<{ name: string; data: string } | null>(null);
  const [password, setPassword] = useState("");
  const [result, setResult] = useState<{ certificate: TlsCert; checks: TlsCheck[]; canApply: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<TlsChangeStatus | null>(null);
  const timer = useRef<number | null>(null);

  useEffect(() => {
    fetchTlsStore()
      .then((r) => setStore(r.certificates))
      .catch((e) => setError(msg(e, "Failed to load")));
    return () => {
      if (timer.current) window.clearTimeout(timer.current);
    };
  }, []);

  const reset = () => {
    setResult(null);
    setError(null);
  };
  const choice = (): TlsChoice | null =>
    tab === "store" ? (pick ? { source: "store", thumbprint: pick } : null) : file ? { source: "pfx", pfx: file.data, password } : null;

  async function check() {
    const ch = choice();
    if (!ch) return;
    setBusy(true);
    reset();
    try {
      setResult(await checkTls(ch));
    } catch (e) {
      setError(msg(e, "Check failed"));
    } finally {
      setBusy(false);
    }
  }

  function poll(until: number) {
    timer.current = window.setTimeout(async () => {
      try {
        const v = await fetchTls();
        if (v.status) setStatus(v.status);
        if (v.status && DONE.has(v.status.state)) return;
      } catch {
        /* the service is restarting */
      }
      if (Date.now() < until) poll(until);
      else setError("No result after 2 minutes. Check Settings › Access control › Audit log.");
    }, 2000);
  }

  async function apply() {
    const ch = choice();
    if (!ch || !result?.canApply) return;
    if (!await confirmDialog(`Use ${cn(result.certificate.subject)} and restart Nova Hub?`)) return;
    setBusy(true);
    setError(null);
    try {
      const r = await applyTls(ch);
      setStatus(r.status);
      setPassword("");
      poll(Date.now() + 120_000);
    } catch (e) {
      setError(msg(e, "Change failed"));
    } finally {
      setBusy(false);
    }
  }

  function onFile(f: File | undefined) {
    reset();
    if (!f) return setFile(null);
    const rd = new FileReader();
    rd.onload = () => setFile({ name: f.name, data: String(rd.result) });
    rd.readAsDataURL(f);
  }

  const running = !!status && !DONE.has(status.state);
  const finished = !!status && DONE.has(status.state);
  const ready = !!choice() && !busy && !status;

  return (
    <div className="rl-dialog" role="dialog" aria-modal="true" aria-label="Change certificate">
      <div className="rl-dialog__box cert-dlg">
        <div className="cert-card__head">
          <h3>Change certificate</h3>
          <span className="muted small cert-hosts">{[...new Set([hosts.fqdn || hosts.host, hosts.address].filter(Boolean).map((h) => String(h).toLowerCase()))].join(" · ")}</span>
        </div>
        <ViewTabs small label="Certificate source" active={tab} onPick={(t) => { setTab(t as Tab); reset(); }}
          tabs={(["store", "pfx"] as Tab[]).map((t) => ({ id: t, label: t === "store" ? "This server" : "PFX file", disabled: !!status }))} />
        {error ? <div className="error banner">{error}</div> : null}
        {tab === "store" ? (
          <div className="cert-table-wrap">
            <table className="cert-table" aria-label="Certificates in Local Computer › Personal">
              <thead>
                <tr>
                  <th aria-label="Select" />
                  <th>Subject</th>
                  <th>Issuer</th>
                  <th>Expires</th>
                  <th>Thumbprint</th>
                </tr>
              </thead>
              <tbody>
                {store === null ? (
                  <tr><td colSpan={5} className="muted">Loading…</td></tr>
                ) : store.length === 0 ? (
                  <tr><td colSpan={5} className="muted">No server certificates with a private key</td></tr>
                ) : (
                  store.map((s) => (
                    <tr key={s.thumbprint} className={pick === s.thumbprint ? "cert-row--on" : ""}
                      onClick={() => { if (!status) { setPick(s.thumbprint); reset(); } }}>
                      <td>
                        <input type="radio" name="cert-pick" aria-label={cn(s.subject)} checked={pick === s.thumbprint} disabled={!!status}
                          onChange={() => { setPick(s.thumbprint); reset(); }} />
                      </td>
                      <td>{cn(s.subject)}{s.thumbprint === current ? <span className="cert-pill">Current</span> : null}</td>
                      <td>{cn(s.issuer)}</td>
                      <td>{fmtDate(s.notAfter)}</td>
                      <td className="cert-mono">{s.thumbprint}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="cert-pfx">
            <label>
              <span>PFX file</span>
              <input type="file" accept=".pfx,.p12,application/x-pkcs12" disabled={!!status} onChange={(e) => onFile(e.target.files?.[0])} />
            </label>
            <label>
              <span>Password</span>
              <input className="input" type="password" autoComplete="new-password" value={password} disabled={!!status}
                onChange={(e) => { setPassword(e.target.value); reset(); }} />
            </label>
          </div>
        )}
        {result ? (
          <ul className="cert-checks" aria-label="Checks">
            {result.checks.map((k) => (
              <li key={k.id} className={`cert-check cert-check--${k.level}`}>
                <span className={`cert-pill cert-pill--${k.level}`}>{k.level === "ok" ? "OK" : k.level === "warn" ? "Warning" : "Error"}</span>
                <span className="cert-check__label">{k.label}</span>
                <span className="cert-check__detail">{k.detail}</span>
              </li>
            ))}
          </ul>
        ) : null}
        {status ? (
          <div className="cert-status" aria-live="polite">
            <StatusPill s={status} />
            <span>{status.message || (running ? "…" : "")}</span>
          </div>
        ) : null}
        <div className="cert-actions">
          {!status ? (
            <>
              <button type="button" className="btn btn--ghost btn--sm" disabled={!ready} onClick={() => void check()}>Check</button>
              <button type="button" className="btn btn--sm" disabled={!ready || !result?.canApply} onClick={() => void apply()}>Apply</button>
            </>
          ) : null}
          <button type="button" className="btn btn--ghost btn--sm" disabled={running && !finished} onClick={onClose}>
            {finished ? "Close" : "Cancel"}
          </button>
        </div>
      </div>
    </div>
  );
}
