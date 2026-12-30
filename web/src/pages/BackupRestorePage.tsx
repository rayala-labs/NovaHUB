import { useEffect, useState } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { backupDryRun, createSupportBundle, exportBackup, fetchBackupStatus, fetchRetention, purgeData, restoreBackup, uploadBackup } from "../api/client";
import { FileOrPath } from "../components/FileOrPath";
import type { BackupPlan, BackupSource, BackupStatus, PurgeResult, RetentionStatus } from "../api/client";
import "../styles/certificate.css";
import { fmtIso, stamp, userZone, wallToEpoch } from "../utils/tz";
import { useRuntimeCapability } from "../runtimeContext";

/** Settings › Backup & restore. Nova Hub export/import (move to a new server). */
export function BackupRestorePage(_: { sub?: string }) {
  return <HubBackup />;
}

const msg = (e: unknown, d: string) => (e instanceof Error ? e.message : d);
const when = (s?: string) => (s ? stamp(new Date(s).getTime()) : "");
const RESTART: Record<string, string> = { restarting: "Restarting the service", task: "Applying the certificate and restarting", manual: "Restart the service to apply" };

function HubBackup() {
  const migration = useRuntimeCapability("backup.credentials");
  const [st, setSt] = useState<BackupStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!migration.available) return;
    fetchBackupStatus().then(setSt, (e) => setError(msg(e, "Failed to load")));
  }, [migration.available]);
  const min = st?.minPassphrase ?? 12;
  const last = st?.last;
  return (
    <div className="panel settings-page">
      {error ? <div className="error banner">{error}</div> : null}
      {st?.pending ? <div className="banner warn">Restore pending · applies on the next service start</div> : null}
      {last ? (
        <div className={`banner ${last.state === "applied" ? "ok" : "error"}`}>
          {`Last restore ${last.state === "applied" ? "applied" : "failed"} ${when(last.appliedUtc)} · from ${last.sourceHost ?? "?"} (${last.appVersion ?? "?"})`}
          {last.state === "applied" ? ` · ${last.credentials ?? 0} credentials` : ` · ${last.error ?? ""}`}
        </div>
      ) : null}
      <div className="bk-grid">
        {migration.available ? (
          <>
            <ExportCard min={min} st={st} />
            <ImportCard min={min} st={st} ext={st?.extension ?? ".hubbackup"} />
          </>
        ) : (
          <div className="card design-b-card bk-card">
            <h3 className="bk-title">Backup migration</h3>
            <div className="muted">{migration.reason}</div>
          </div>
        )}
      </div>
      <RetentionCard />
      <SupportCard />
    </div>
  );
}

/** One zip for troubleshooting: logs, health, request timings, masked settings. No database contents or credentials. */
const BUNDLE_DAYS: [number, string][] = [[1, "1 day"], [3, "3 days"], [7, "7 days"], [14, "14 days"], [30, "30 days"]];
function SupportCard() {
  const [days, setDays] = useState(7);
  const [settings, setSettings] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ name: string; bytes: number; notes: number } | null>(null);
  async function go() {
    setBusy(true);
    setError(null);
    setDone(null);
    try { setDone(await createSupportBundle(days, settings)); } catch (e) { setError(msg(e, "Support bundle failed")); } finally { setBusy(false); }
  }
  return (
    <div className="card design-b-card bk-card rt-card">
      <div className="rt-head"><h3 className="bk-title">Support bundle</h3></div>
      <div className="rt-form">
        <label><span className="muted small">Logs</span>
          <select className="input" value={days} onChange={(e) => { setDays(Number(e.target.value)); setDone(null); }}>
            {BUNDLE_DAYS.map(([d, l]) => <option key={d} value={d}>{l}</option>)}
          </select></label>
        <label><span className="muted small">Settings</span>
          <select className="input" value={settings ? "yes" : "no"} onChange={(e) => { setSettings(e.target.value === "yes"); setDone(null); }}>
            <option value="yes">Included, secrets masked</option><option value="no">Not included</option>
          </select></label>
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      <div className="bk-foot">
        <span className="muted small bk-note">{busy ? "Creating…" : done ? `${done.name} · ${bytes(done.bytes)}${done.notes ? ` · ${done.notes} notes in errors.txt` : ""}` : ""}</span>
        <button type="button" className="btn btn--primary" disabled={busy} onClick={() => void go()}>Create bundle</button>
      </div>
    </div>
  );
}

function ExportCard({ min, st }: { min: number; st: BackupStatus | null }) {
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ name: string; sha256: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const ready = pw.length >= min && pw === pw2;
  async function go() {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      setDone(await exportBackup(pw, pw2));
      setPw("");
      setPw2("");
    } catch (e) {
      setError(msg(e, "Export failed"));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="card design-b-card bk-card">
      <h3 className="bk-title">Export</h3>
      <dl className="cert-dl bk-dl">
        <dt>Server</dt><dd>{st?.host ?? ""}</dd>
        <dt>Version</dt><dd>{st ? `${st.version} · schema ${st.schema}` : ""}</dd>
        <dt>Contents</dt><dd className="bk-contents">{["Database", "Settings", "Credentials", ...(st?.tls ? ["TLS certificate"] : [])].map((x) => <span key={x}>{x}</span>)}</dd>
      </dl>
      <div className="bk-fields">
        <label><span className="muted small">Passphrase</span>
          <input className="input" type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} /></label>
        <label><span className="muted small">Confirm passphrase</span>
          <input className={`input${pw2 && pw2 !== pw ? " is-required" : ""}`} type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} /></label>
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      <div className="bk-foot">
        <span className="muted small bk-note">{done ? `${done.name} · SHA256 ${done.sha256.slice(0, 16)}…` : `${min}+ characters`}</span>
        <button type="button" className="btn btn--primary" disabled={!ready || busy} onClick={() => void go()}>{busy ? "Exporting…" : "Export"}</button>
      </div>
    </div>
  );
}

function ImportCard({ min, st, ext }: { min: number; st: BackupStatus | null; ext: string }) {
  const [file, setFile] = useState<File | null>(null);
  const [path, setPath] = useState("");
  const [pw, setPw] = useState("");
  const [plan, setPlan] = useState<BackupPlan | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);
  const reset = () => { setPlan(null); setResult(null); };

  async function source(): Promise<BackupSource> {
    // The Hub deletes an upload after one dry run or import, so each action uploads the chosen file.
    if (!file) return { path: path.trim() };
    setBusy("Uploading…");
    return { file: (await uploadBackup(file)).file };
  }
  async function dry() {
    setError(null);
    reset();
    try {
      const src = await source();
      setBusy("Checking…");
      setPlan(await backupDryRun(src, pw));
    } catch (e) {
      setError(msg(e, "Dry run failed"));
    } finally {
      setBusy(null);
    }
  }
  async function run() {
    if (!plan) return;
    if (!await confirmDialog(`Replace this server's data with the backup from ${plan.sourceHost}? The current database is backed up first and the service restarts.`)) return;
    setError(null);
    try {
      const src = await source();
      setBusy("Importing…");
      const r = await restoreBackup(src, pw);
      setResult(RESTART[r.restart] ?? r.restart);
      setPw("");
      setPlan(null);
    } catch (e) {
      setError(msg(e, "Import failed"));
    } finally {
      setBusy(null);
    }
  }
  const has = !!file || !!path.trim();
  return (
    <div className="card design-b-card bk-card">
      <h3 className="bk-title">Import</h3>
      <div className="bk-fields">
        <div className="bk-wide"><FileOrPath file={file} path={path} accept={ext} placeholder={`D:\\Backups\\NovaHub${ext}`} disabled={!!busy}
          onFile={(f) => { setFile(f); reset(); }} onPath={(p) => { setPath(p); reset(); }} /></div>
        <label className="bk-wide"><span className="muted small">Passphrase</span>
          <input className="input" type="password" autoComplete="off" value={pw} onChange={(e) => { setPw(e.target.value); reset(); }} /></label>
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      {result ? <div className="banner ok">{result}</div> : null}
      <div className="bk-foot">
        <span className="muted small bk-note">{busy ?? (st ? `This server: ${st.version} · schema ${st.schema}` : "")}</span>
        <button type="button" className="btn" disabled={!has || pw.length < min || !!busy} onClick={() => void dry()}>Dry run</button>
        <button type="button" className="btn btn--primary" disabled={!plan || !!busy} onClick={() => void run()}>Import</button>
      </div>
      {plan ? <PlanView p={plan} /> : null}
    </div>
  );
}

function PlanView({ p }: { p: BackupPlan }) {
  const rows = p.tables.filter((t) => t.backup || t.current);
  return (
    <div className="bk-plan">
      <dl className="cert-dl bk-dl">
        <dt>From</dt><dd>{p.sourceHost}{p.createdUtc ? ` · ${when(p.createdUtc)}` : ""}{p.createdBy ? ` · ${p.createdBy}` : ""}</dd>
        <dt>Version</dt><dd>{`${p.appVersion} · schema ${p.schemaVersion} → ${p.thisVersion} · schema ${p.thisSchema}`}
          {p.migrate ? <span className="cert-pill cert-pill--warn">Migrates</span> : <span className="cert-pill cert-pill--ok">Same schema</span>}</dd>
        <dt>Credentials</dt><dd>{p.credentials}{p.unreadableCredentials ? <span className="cert-pill cert-pill--warn">{`${p.unreadableCredentials} not in backup`}</span> : null}</dd>
        <dt>Settings</dt><dd>{p.settings ? "Included" : "Not included"}</dd>
        <dt>Certificate</dt><dd>{p.tls ? (p.tlsSame ? "Same as this server" : "Included") : "Not included"}</dd>
        <dt>Replaced</dt><dd>{p.conflicts.length ? `${p.conflicts.length} tables with data on this server` : "None"}</dd>
      </dl>
      <div className="table-wrap bk-table"><table className="data-table">
        <thead><tr><th>Table</th><th className="num">Backup</th><th className="num">This server</th><th>Result</th></tr></thead>
        <tbody>
          {rows.map((t) => (
            <tr key={t.table}>
              <td>{t.table}</td><td className="num">{t.backup.toLocaleString()}</td><td className="num">{t.current.toLocaleString()}</td>
              <td>{!t.inBackup ? "Removed" : t.current ? "Replaced" : "Added"}</td>
            </tr>
          ))}
        </tbody>
      </table></div>
    </div>
  );
}

const bytes = (n: number) => (n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(1)} GB` : n >= 1024 ** 2 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
// Dates in the display zone (the one formatter), never a second zone in a label
const day = (s: string | null) => (!s ? "–" : s.length > 10 ? fmtIso(s).slice(0, 10) : s.slice(0, 10));
const zoneMidnight = (d: string) => { const [y, m, dd] = d.split("-").map(Number); return new Date(wallToEpoch(y, m, dd, 0, 0, 0, userZone())).toISOString(); };

/** Data retention. Everything is kept; older rows go only through this manual purge (dry run, confirm, automatic Hub
 *  database backup first, admin only, audited). */
function RetentionCard() {
  const [st, setSt] = useState<RetentionStatus | null>(null);
  const [set, setSet] = useState("");
  const [mode, setMode] = useState<"days" | "before">("days");
  const [days, setDays] = useState("730");
  const [before, setBefore] = useState("");
  const [plan, setPlan] = useState<PurgeResult | null>(null);
  const [done, setDone] = useState<PurgeResult | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = () => fetchRetention().then((s) => { setSt(s); setSet((v) => v || s.sets.find((x) => x.rows)?.key || s.sets[0]?.key || ""); }, (e) => setError(msg(e, "Failed to load")));
  useEffect(() => { void load(); }, []);
  const cut = () => (mode === "days" ? { days: Number(days) } : { before: zoneMidnight(before) });
  const valid = !!set && (mode === "days" ? Number(days) >= 1 : /^\d{4}-\d{2}-\d{2}$/.test(before));
  const reset = () => { setPlan(null); setDone(null); setError(null); };
  async function dry() {
    reset();
    setBusy("Counting…");
    try { setPlan(await purgeData(set, cut(), true)); } catch (e) { setError(msg(e, "Dry run failed")); } finally { setBusy(null); }
  }
  async function run() {
    if (!plan || !plan.rows) return;
    if (!await confirmDialog(`Delete ${plan.rows.toLocaleString()} rows of ${plan.label} older than ${day(plan.cutoffUtc)}? The Hub database is backed up first. This can't be undone here.`)) return;
    setBusy("Backing up and purging…");
    setError(null);
    try { setDone(await purgeData(set, cut(), false)); setPlan(null); await load(); } catch (e) { setError(msg(e, "Purge failed")); } finally { setBusy(null); }
  }
  return (
    <div className="card design-b-card bk-card rt-card">
      <div className="rt-head">
        <h3 className="bk-title">Data retention</h3>
      </div>
      <div className="rt-grid">
        <div className="rt-stat rt-stat--db"><span className="rt-label">Database</span><span className="rt-val">{st ? bytes(st.dbBytes) : "…"}</span><span className="rt-sub muted">alarms.db</span></div>
        {(st?.sets ?? []).map((x) => (
          <button type="button" key={x.key} className={`rt-stat${x.key === set ? " is-on" : ""}`} onClick={() => { setSet(x.key); reset(); }} title={`Purge ${x.label}`}>
            <span className="rt-label">{x.label}</span>
            <span className="rt-val">{x.rows.toLocaleString()}</span>
            <span className="rt-sub muted">{x.rows ? `${day(x.oldestUtc)} → ${day(x.newestUtc)}` : "empty"}</span>
          </button>
        ))}
      </div>
      <div className="rt-form">
        <label><span className="muted small">Data set</span>
          <select className="input" value={set} onChange={(e) => { setSet(e.target.value); reset(); }}>
            {(st?.sets ?? []).map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
          </select></label>
        <label><span className="muted small">Purge older than</span>
          <span className="rt-cut">
            <select className="input" value={mode} onChange={(e) => { setMode(e.target.value as "days" | "before"); reset(); }}>
              <option value="days">N days</option><option value="before">Date</option>
            </select>
            {mode === "days"
              ? <input className="input rt-num" type="number" min={1} value={days} onChange={(e) => { setDays(e.target.value); reset(); }} />
              : <input className="input" type="date" value={before} onChange={(e) => { setBefore(e.target.value); reset(); }} />}
          </span></label>
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      {done ? <div className="banner ok">{`${done.label}: ${done.rows.toLocaleString()} rows purged${done.backup ? ` · backup ${done.backup}` : ""}`}</div> : null}
      <div className="bk-foot">
        <span className="muted small bk-note">{busy ?? (plan ? `${plan.rows.toLocaleString()} rows older than ${day(plan.cutoffUtc)}` : "")}</span>
        <button type="button" className="btn" disabled={!valid || !!busy} onClick={() => void dry()}>Dry run</button>
        <button type="button" className="btn btn--danger" disabled={!plan || !plan.rows || !!busy} onClick={() => void run()}>Purge</button>
      </div>
    </div>
  );
}
