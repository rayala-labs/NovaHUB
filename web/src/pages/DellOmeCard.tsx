import { useEffect, useState, type ReactNode } from "react";
import { api, createEnvironment, fetchEnvironments } from "../api/client";
import { Skeleton } from "../components/Skeleton";
import { useCan } from "../appAuthContext";
import { useEnvList } from "../scope";
import { CertLock, TestBanner } from "./ComponentDialog";

type SetRow = { id: number; name: string; hasPassword: boolean };
type Pin = { sha256: string; subject?: string; by?: string; at?: string } | null;
type Ome = {
  id?: string; name: string; env: string; enabled: boolean; baseUrl: string; credentialSetId: number | null;
  readIntervalSeconds: number; timeoutSeconds: number; lastError?: string | null; lastReadAt?: string | null; devices?: number;
  credentialSetName?: string | null; pin?: Pin; certState?: "pinned" | "changed" | "untrusted" | null;
};
type View = { omes: Ome[]; credentialSets: SetRow[] };
type Draft = Ome & { testOk?: boolean | null; test?: string | null };
type TestResult = { ok: boolean; message: string; servers: number | null };
type Cert = {
  id: string; name: string; host: string; port: number; subject: string; issuer: string; sans: string[]; notBeforeCt?: string | null; notAfterCt?: string | null;
  sha256: string; sha256Display: string; selfSigned: boolean; verifyError?: string | null; trusted: boolean; changed: boolean; pinnedSha256?: string | null;
};

const blank = (env = ""): Draft => ({ name: "", env, enabled: false, baseUrl: "", credentialSetId: null, readIntervalSeconds: 240, timeoutSeconds: 30 });
const J = (body: unknown) => ({ method: "PUT", body: JSON.stringify(body) });
const enc = encodeURIComponent;
const msgOf = (e: unknown) => (e instanceof Error ? e.message : "Failed");

/** The saved fields only: the browser never sends a pin, a read result or a password. */
const toRow = (o: Ome) => ({
  id: o.id, name: o.name, env: o.env, enabled: o.enabled, baseUrl: o.baseUrl, credentialSetId: o.credentialSetId,
  readIntervalSeconds: o.readIntervalSeconds, timeoutSeconds: o.timeoutSeconds,
});

function statusOf(o: Ome): { level: "ok" | "bad" | "na"; label: string } {
  if (!o.enabled) return { level: "na", label: "Off" };
  if (o.certState === "untrusted") return { level: "bad", label: "Certificate not trusted" };
  if (o.certState === "changed") return { level: "bad", label: "Certificate changed" };
  if (o.lastError) return { level: "bad", label: "Not reachable" };
  if (o.lastReadAt) return { level: "ok", label: "Connected" };
  return { level: "na", label: "No read yet" };
}

/** Settings > Monitored components > Dell OME. Environments are user-defined (same list as Horizon). */
export function DellOmeCard() {
  const can = useCan();
  const write = can("monitoring.components.write");
  const envs = useEnvList();
  const [v, setV] = useState<View | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [dialogErr, setDialogErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [trustFor, setTrustFor] = useState<{ id: string; name: string } | null>(null);

  const load = () => api<View>("/api/app/dell-ome").then(setV).catch((e: unknown) => setErr(msgOf(e)));
  useEffect(() => { void load(); void fetchEnvironments().catch(() => undefined); }, []);

  if (!v) return err ? <div className="card muted small">{err}</div> : <Skeleton variant="card" />;

  async function persist(next: ReturnType<typeof toRow>[], done: () => void) {
    setBusy("save");
    setDialogErr(null);
    try {
      const r = await api<{ omes: Ome[] }>("/api/app/dell-ome", J({ omes: next }));
      setV((x) => (x ? { ...x, omes: r.omes } : x));
      done();
    } catch (e) {
      setDialogErr(msgOf(e));
    } finally {
      setBusy(null);
    }
  }

  function saveDraft() {
    if (!draft || !v) return;
    const cur = v.omes.map(toRow);
    const row = toRow(draft);
    const next = draft.id ? cur.map((o) => (o.id === draft.id ? row : o)) : [...cur, row];
    void persist(next, () => setDraft(null));
  }

  function removeDraft() {
    if (!draft || !v) return;
    void persist(v.omes.map(toRow).filter((o) => o.id !== draft.id), () => setDraft(null));
  }

  async function testDraft() {
    if (!draft) return;
    const d = draft;
    setBusy("test");
    try {
      const r = await api<TestResult>("/api/app/dell-ome/test", { method: "POST", body: JSON.stringify(toRow(d)) });
      setDraft((x) => (x ? { ...x, testOk: r.ok, test: r.message } : x));
    } catch (e) {
      setDraft((x) => (x ? { ...x, testOk: false, test: msgOf(e) } : x));
    } finally {
      setBusy(null);
      void load();
    }
  }

  const openTrust = (o: Ome) => setTrustFor({ id: o.id ?? "", name: o.name });

  return (
    <div className="card mon-compact">
      <div className="mon-compact__head">
        <h3 className="st-card__title" style={{ margin: 0 }}>Dell OME</h3>
        {write ? <button type="button" className="btn btn--primary btn--sm" disabled={!!busy} onClick={() => { setDialogErr(null); setDraft(blank(envs[0] ?? "")); }}>+ Add</button> : null}
      </div>
      {err ? <div className="error banner">{err}</div> : null}
      {v.omes.length ? (
        <div className="table-wrap">
          <table className="data-table mon-components">
            <colgroup>
              <col style={{ width: "22%" }} />
              <col style={{ width: "96px" }} />
              <col style={{ width: "30%" }} />
              <col />
              <col style={{ width: "84px" }} />
              {write ? <col style={{ width: "76px" }} /> : null}
            </colgroup>
            <thead>
              <tr>
                <th style={{ width: "22%" }}>Name</th>
                <th style={{ width: "96px" }}>Env</th>
                <th style={{ width: "30%" }}>Address</th>
                <th style={{ width: "auto" }}>Status</th>
                <th style={{ width: "84px" }}>Servers</th>
                {write ? <th style={{ width: "76px" }} /> : null}
              </tr>
            </thead>
            <tbody>
              {v.omes.map((o) => {
                const st = statusOf(o);
                const cert = o.certState === "untrusted" || o.certState === "changed";
                const tip = [o.credentialSetName ? `Credential set ${o.credentialSetName}` : null, o.lastReadAt ? `Last read ${o.lastReadAt}` : null, o.lastError].filter(Boolean).join(" · ");
                return (
                  <tr key={o.id ?? o.name}>
                    <td className="mon-components__name" title={o.name}>{o.name}</td>
                    <td>{o.env}</td>
                    <td title={o.baseUrl}>{o.baseUrl || "–"}</td>
                    <td>
                      <span className="mon-status" title={tip || undefined}>
                        <span className={"mon-dot mon-dot--" + (cert ? "bad" : st.level)} />
                        {st.label}
                        {o.pin ? <CertLock /> : null}
                        {cert && write ? <button type="button" className="btn btn--ghost btn--xs mon-status__trust" onClick={() => openTrust(o)}>View &amp; trust</button> : null}
                      </span>
                    </td>
                    <td>{o.devices ?? 0}</td>
                    {write ? (
                      <td>
                        <div className="mon-components__actions">
                          <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} onClick={() => { setDialogErr(null); setDraft({ ...o }); }}>Edit</button>
                        </div>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="mon-empty">No Dell OME added.</div>
      )}

      {draft ? (
        <OmeDialog
          draft={draft}
          setDraft={setDraft}
          sets={v.credentialSets}
          envs={envs}
          busy={busy}
          error={dialogErr}
          onSave={saveDraft}
          onTest={() => void testDraft()}
          onRemove={removeDraft}
          onClose={() => setDraft(null)}
          onTrust={() => draft.id && setTrustFor({ id: draft.id, name: draft.name })}
        />
      ) : null}

      {trustFor ? (
        <OmeTrustDialog
          id={trustFor.id}
          name={trustFor.name}
          onClose={() => setTrustFor(null)}
          onChanged={(o) => {
            setTrustFor(null);
            setDraft((x) => (x && x.id === o.id ? { ...x, pin: o.pin ?? null, certState: o.certState ?? null, testOk: null, test: null } : x));
            void load();
          }}
        />
      ) : null}
    </div>
  );
}

function OmeDialog({ draft, setDraft, sets, envs, busy, error, onSave, onTest, onRemove, onClose, onTrust }: {
  draft: Draft; setDraft: (d: Draft | null) => void; sets: SetRow[]; envs: string[]; busy: string | null; error: string | null;
  onSave: () => void; onTest: () => void; onRemove: () => void; onClose: () => void; onTrust: () => void;
}) {
  const isNew = !draft.id;
  const set = (patch: Partial<Draft>) => setDraft({ ...draft, ...patch });
  const [newEnv, setNewEnv] = useState(!envs.length && !draft.env);
  const [envName, setEnvName] = useState("");
  const addEnv = async () => {
    const r = await createEnvironment(envName);
    const n = (r as { name?: string }).name ?? envName.trim();
    set({ env: n }); setNewEnv(false); setEnvName("");
  };
  return (
    <div className="mon-dlg__scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="mon-dlg" role="dialog" aria-modal="true" aria-labelledby="ome-dlg-title">
        <header className="mon-dlg__head">
          <h3 id="ome-dlg-title">{isNew ? "Add Dell OME" : `Edit ${draft.name}`}</h3>
          <button type="button" className="btn btn--ghost btn--sm" aria-label="Close" onClick={onClose}>✕</button>
        </header>
        <div className="mon-form__grid">
          <label className="mon-dlg__wide">
            <span className="muted small">Name</span>
            <input className="input" value={draft.name} maxLength={60} autoFocus onChange={(e) => set({ name: e.target.value })} />
          </label>
          <label>
            <span className="muted small">Environment</span>
            {newEnv ? (
              <span className="mon-env-new">
                <input className="input" value={envName} autoFocus maxLength={40} aria-label="New environment" placeholder="Environment name"
                  onChange={(e) => setEnvName(e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void addEnv(); } }} />
                <button type="button" className="btn btn--ghost btn--sm" disabled={!envName.trim()} onClick={() => void addEnv()}>Add</button>
                {envs.length || draft.env ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => { setNewEnv(false); setEnvName(""); }}>Cancel</button> : null}
              </span>
            ) : (
              <select className="input" value={draft.env} onChange={(e) => (e.target.value === "\u0000new" ? setNewEnv(true) : set({ env: e.target.value }))}>
                {!draft.env ? <option value="">Select…</option> : null}
                {[...new Set([...envs, draft.env].filter(Boolean))].map((n) => <option key={n} value={n}>{n}</option>)}
                <option value={"\u0000new"}>New…</option>
              </select>
            )}
          </label>
          <label className="mon-form__check">
            <input type="checkbox" checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> Monitor
          </label>
          <label className="mon-dlg__wide">
            <span className="muted small">Address</span>
            <input className="input" value={draft.baseUrl} placeholder="https://ome.example.test" onChange={(e) => set({ baseUrl: e.target.value })} />
          </label>
          <label className="mon-dlg__wide">
            <span className="muted small">Credential set</span>
            <select className="input" value={draft.credentialSetId ?? ""} onChange={(e) => set({ credentialSetId: Number(e.target.value) || null })}>
              <option value="">None</option>
              {sets.map((s) => <option key={s.id} value={s.id}>{s.name}{s.hasPassword ? "" : " (empty)"}</option>)}
            </select>
          </label>
          <label>
            <span className="muted small">Interval (seconds)</span>
            <input className="input" type="number" min={60} max={3600} value={draft.readIntervalSeconds} onChange={(e) => set({ readIntervalSeconds: Number(e.target.value) })} />
          </label>
          <label>
            <span className="muted small">Timeout (seconds)</span>
            <input className="input" type="number" min={5} max={60} value={draft.timeoutSeconds} onChange={(e) => set({ timeoutSeconds: Number(e.target.value) })} />
          </label>
          <div className="mon-dlg__wide mon-trust">
            <span className="muted small">Trust certificate</span>
            {draft.pin ? (
              <div className="mon-trust__row">
                <span className="mon-trust__state"><CertLock /> Trusted</span>
                <span className="muted small">{[draft.pin.by, draft.pin.at].filter(Boolean).join(" · ")}</span>
                <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} onClick={onTrust}>{draft.certState === "changed" ? "View & re-trust" : "View"}</button>
              </div>
            ) : (
              <div className="mon-trust__row">
                <span className="muted small">{isNew ? "Not saved" : "Not trusted"}</span>
                {!isNew ? <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} onClick={onTrust}>{draft.certState === "untrusted" ? "View & trust" : "View certificate"}</button> : null}
              </div>
            )}
          </div>
        </div>
        <TestBanner ok={draft.testOk} message={draft.test} onTrust={!isNew ? onTrust : undefined} />
        {error ? <div className="error banner">{error}</div> : null}
        <footer className="mon-dlg__foot">
          <button type="button" className="btn btn--ghost" disabled={!!busy} onClick={onTest}>
            {busy === "test" ? "Testing…" : "Test connection"}
          </button>
          {!isNew ? <button type="button" className="btn btn--ghost" disabled={!!busy} onClick={onRemove}>Remove</button> : null}
          <span className="hd-topbar__spacer" />
          <button type="button" className="btn btn--ghost" disabled={!!busy} onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn--primary" disabled={!!busy} onClick={onSave}>
            {busy === "save" ? "Saving…" : isNew ? "Add" : "Save"}
          </button>
        </footer>
      </div>
    </div>
  );
}

/** View & trust for a Dell OME: shows the certificate it presents; trusting pins exactly that SHA-256 (audited on the server). */
function OmeTrustDialog({ id, name, onClose, onChanged }: { id: string; name: string; onClose: () => void; onChanged: (o: Ome) => void }) {
  const [cert, setCert] = useState<Cert | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ack, setAck] = useState(false);
  useEffect(() => {
    api<Cert>(`/api/app/dell-ome/certificate?id=${enc(id)}`).then(setCert).catch((e: unknown) => setError(msgOf(e)));
  }, [id]);
  async function act(run: () => Promise<Ome>) {
    setBusy(true);
    setError(null);
    try {
      onChanged(await run());
    } catch (e) {
      setError(msgOf(e));
    } finally {
      setBusy(false);
    }
  }
  const row = (k: string, val: ReactNode) => (<><dt>{k}</dt><dd>{val}</dd></>);
  return (
    <div className="mon-dlg__scrim mon-dlg__scrim--top" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="mon-dlg mon-dlg--trust" role="dialog" aria-modal="true" aria-labelledby="ome-trust-title">
        <header className="mon-dlg__head">
          <h3 id="ome-trust-title">Trust certificate · {name}</h3>
          <button type="button" className="btn btn--ghost btn--sm" aria-label="Close" onClick={onClose}>✕</button>
        </header>
        {error ? <div className="error banner">{error}</div> : null}
        {!cert && !error ? <p className="muted">Reading the certificate…</p> : null}
        {cert ? (
          <>
            {cert.changed ? <div className="banner banner--warn">Certificate changed: this is not the certificate trusted before.</div> : null}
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
            {!cert.trusted ? <label className="mon-form__check"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I checked the fingerprint with the server owner</label> : null}
          </>
        ) : null}
        <footer className="mon-dlg__foot">
          <span className="hd-topbar__spacer" />
          <button type="button" className="btn btn--ghost" disabled={busy} onClick={onClose}>Cancel</button>
          {cert?.pinnedSha256 ? (
            <button type="button" className="btn btn--ghost" disabled={busy} onClick={() => void act(() => api<Ome>(`/api/app/dell-ome/trust?id=${enc(id)}`, { method: "DELETE" }))}>Remove trust</button>
          ) : null}
          {cert && !cert.trusted ? (
            <button type="button" className="btn btn--primary" disabled={busy || !ack}
              onClick={() => void act(() => api<Ome>("/api/app/dell-ome/trust", { method: "POST", body: JSON.stringify({ id, sha256: cert.sha256 }) }))}>
              {busy ? "Saving…" : "Trust this certificate"}
            </button>
          ) : null}
        </footer>
      </div>
    </div>
  );
}
