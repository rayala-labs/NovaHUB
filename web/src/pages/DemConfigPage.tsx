import { useCallback, useEffect, useState } from "react";
import { fetchDemShare, fetchHousekeepingSummary } from "../api/client";
import type { HousekeepingSummary } from "../types";
import { usePageActions } from "../utils/pageActions";
import { HousekeepingTable, ShareTable, type Entry } from "./ShareViews";
import { useRuntimeCapability } from "../runtimeContext";

export function DemConfigPage() {
  const browse = useRuntimeCapability("shares.smbBrowse");
  const [data, setData] = useState<any>(null);
  const [hk, setHk] = useState<HousekeepingSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [hkBusy, setHkBusy] = useState(false);

  const load = useCallback(async () => {
    if (!browse.available) return;
    setBusy(true);
    setError(null);
    try {
      setData(await fetchDemShare());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load DEM share");
    } finally {
      setBusy(false);
    }
  }, [browse.available]);

  useEffect(() => { void load(); }, [load]);
  usePageActions({ onRefresh: () => void load() });

  async function runHousekeeping() {
    setHkBusy(true);
    setError(null);
    try {
      setHk(await fetchHousekeepingSummary("dem", { annotateAd: true, maxFolders: 800 }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Housekeeping summary failed");
    } finally {
      setHkBusy(false);
    }
  }

  const entries: Entry[] = data?.entries ?? [];
  const hkBtn = browse.available
    ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => void runHousekeeping()} disabled={hkBusy}>{hkBusy ? "Scanning profiles…" : "Profile housekeeping"}</button>
    : null;

  return (
    <div className="rl dem-page">
      {!browse.available ? <div className="muted">{browse.reason}</div> : null}
      {error ? <div className="error banner">{error}</div> : null}
      {data && !data.ok ? <div className="error banner">{data.error}</div> : null}
      <ShareTable id="dem.share" title="DEM share" root={data?.root} rows={entries} busy={busy} tools={hkBtn} />
      {hk ? <HousekeepingTable id="dem.housekeeping" hk={hk} /> : null}
    </div>
  );
}
