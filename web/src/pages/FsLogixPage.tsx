import { useCallback, useEffect, useState } from "react";
import { diagnoseFsLogixOpenFiles, fetchFsLogixRedirections, fetchFsLogixShare, fetchHousekeepingSummary } from "../api/client";
import { ListTable, type Col } from "../components/ListTable";
import { ViewTabs } from "../components/Sidebar";
import type { HousekeepingSummary } from "../types";
import { usePageActions } from "../utils/pageActions";
import { fmtIso } from "../utils/tz";
import { HousekeepingTable, ShareTable, type Entry } from "./ShareViews";
import { useRuntimeCapability } from "../runtimeContext";

type Frx = { name: string; path: string; isActive?: boolean; activeLabel?: string; excludeCount?: number; includeCount?: number; excludeCommonFolders?: string | null;
  lastWrite?: string; excludes?: { path: string; copy: string }[] };
type Handle = { clientUserName?: string; clientComputerName?: string; clientIp?: string; accessMode?: string; path?: string };

const FRX_COLS: Col<Frx>[] = [
  { key: "file", label: "File", value: (r) => r.name, render: (r) => <>{r.name}{r.isActive ? <span className="pill" style={{ marginLeft: 6 }}>LIVE</span> : null}</> },
  { key: "active", label: "Active", value: (r) => r.activeLabel ?? null },
  { key: "ex", label: "Excludes", value: (r) => r.excludeCount ?? null, num: true },
  { key: "in", label: "Includes", value: (r) => r.includeCount ?? null, num: true },
  { key: "common", label: "ExcludeCommonFolders", value: (r) => r.excludeCommonFolders ?? null },
  { key: "mod", label: "Modified", value: (r) => r.lastWrite ?? null, render: (r) => (r.lastWrite ? fmtIso(r.lastWrite) : "–") },
];
const HANDLE_COLS: Col<Handle & { i: number }>[] = [
  { key: "user", label: "User", value: (r) => r.clientUserName ?? null },
  { key: "pc", label: "Computer", value: (r) => r.clientComputerName ?? null },
  { key: "ip", label: "IP", value: (r) => r.clientIp ?? null },
  { key: "mode", label: "Access", value: (r) => r.accessMode ?? null },
  { key: "path", label: "Path", value: (r) => r.path ?? null },
];

export function FsLogixPage() {
  const browse = useRuntimeCapability("shares.smbBrowse");
  const diagnose = useRuntimeCapability("shares.smbDiagnose");
  const [mode, setMode] = useState<"configs" | "frx">("configs");
  const [data, setData] = useState<any>(null);
  const [frx, setFrx] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [diagPath, setDiagPath] = useState("");
  const [diag, setDiag] = useState<any>(null);
  const [hk, setHk] = useState<HousekeepingSummary | null>(null);
  const [hkBusy, setHkBusy] = useState(false);

  const load = useCallback(async () => {
    if (!browse.available) return;
    setBusy(true);
    setError(null);
    try {
      if (mode === "configs") setData(await fetchFsLogixShare());
      else setFrx(await fetchFsLogixRedirections());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load FSLogix share");
    } finally {
      setBusy(false);
    }
  }, [browse.available, mode]);

  useEffect(() => { void load(); }, [load]);
  usePageActions({ onRefresh: () => void load() });

  async function runOpenFiles() {
    if (!diagPath.trim()) return;
    setBusy(true);
    setError(null);
    try {
      setDiag(await diagnoseFsLogixOpenFiles(diagPath.trim()));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Open-files diagnose failed");
    } finally {
      setBusy(false);
    }
  }

  async function runHousekeeping() {
    setHkBusy(true);
    setError(null);
    try {
      setHk(await fetchHousekeepingSummary("fslogix", { annotateAd: true, maxFolders: 800 }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Housekeeping summary failed");
    } finally {
      setHkBusy(false);
    }
  }

  const entries: Entry[] = data?.entries ?? [];
  const frxRows: Frx[] = frx?.rows ?? [];
  const excludes = (frxRows.find((r) => r.isActive)?.excludes ?? frxRows[0]?.excludes ?? []).slice(0, 30);
  const hkBtn = browse.available
    ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => void runHousekeeping()} disabled={hkBusy}>{hkBusy ? "Scanning profiles…" : "Profile housekeeping"}</button>
    : null;

  return (
    <div className="rl fslogix-page">
      {!browse.available ? <div className="muted">{browse.reason}</div> : null}
      <ViewTabs label="FSLogix" active={mode} onPick={(m) => setMode(m as typeof mode)} tabs={[{ id: "configs", label: "Configs" }, { id: "frx", label: "FRX redirections" }]} />
      {error ? <div className="error banner">{error}</div> : null}
      {mode === "configs" ? (
        <>
          {data && !data.ok ? <div className="error banner">{data.error}</div> : null}
          <ShareTable id="fslogix.share" title="FSLogix share" root={data?.root} rows={entries} busy={busy} tools={hkBtn} />
        </>
      ) : (
        <>
          {frx && !frx.ok ? <div className="error banner">{frx.error}</div> : null}
          <section className="pr-table">
            <h3 className="pr-table__title">FRX redirections{frx?.path ? <span className="muted small pr-table__sub">{frx.path}</span> : null}</h3>
            <ListTable id="fslogix.frx" rows={frxRows} cols={FRX_COLS} rowKey={(r) => r.path} initialSort={{ key: "file" }} csvName="fslogix-frx" tools={hkBtn}
              empty={busy ? "Reading…" : "No redirections XML."} />
          </section>
          {excludes.length ? (
            <section className="pr-table">
              <h3 className="pr-table__title">Active excludes</h3>
              <ListTable id="fslogix.excludes" rows={excludes.map((e, i) => ({ ...e, i }))} rowKey={(r) => String(r.i)} initialSort={{ key: "path" }}
                cols={[{ key: "path", label: "Path", value: (r) => r.path }, { key: "copy", label: "Copy", value: (r) => r.copy }]} />
            </section>
          ) : null}
        </>
      )}
      {hk ? <HousekeepingTable id="fslogix.housekeeping" hk={hk} /> : null}
      {diagnose.available ? <section className="pr-table">
        <h3 className="pr-table__title">Diagnose VHD open files</h3>
        <div className="fsl-diag">
          <input className="input" placeholder="\\server\share\...\profile.vhdx" aria-label="VHD path" value={diagPath} onChange={(e) => setDiagPath(e.target.value)} />
          <button type="button" className="btn btn--primary btn--sm" disabled={busy || !diagPath.trim()} onClick={() => void runOpenFiles()}>Diagnose</button>
          {diag ? <span className="small"><span className="pill">{diag.status}</span> {diag.message}</span> : null}
        </div>
        {diag ? <ListTable id="fslogix.handles" rows={((diag.rows ?? []) as Handle[]).map((r, i) => ({ ...r, i }))} cols={HANDLE_COLS} rowKey={(r) => String(r.i)} empty="No handles." /> : null}
      </section> : null}
    </div>
  );
}
