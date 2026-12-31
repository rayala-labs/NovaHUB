import { useEffect, useState } from "react";
import { isLiveScope, scopeOf } from "../utils/refreshScope";
export { isLiveScope, scopeOf };
import { manualRefresh, pageDataAt, pageGetPaths, resetPageGets } from "../api/client";

/** Page-header manual Refresh (next to ACTIONS). Re-reads this page's scope on the server (read-only, rate limited, logged as
 * MANUAL, nothing sent), then re-renders the page with the fresh data. */
export const REFRESHED_EVENT = "hhd:manual-refresh";

function age(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 10) return "just now";
  if (s < 60) return `${s} s ago`;
  const m = Math.round(s / 60);
  return m < 60 ? `${m} min ago` : `${Math.round(m / 60)} h ago`;
}

export function RefreshButton() {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const h = () => setHash(window.location.hash);
    window.addEventListener("hashchange", h);
    return () => window.removeEventListener("hashchange", h);
  }, []);
  return isLiveScope(scopeOf(hash)) ? <LiveRefresh /> : null;
}

function LiveRefresh() {
  const [now, setNow] = useState(Date.now());
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 5000);
    const nav = () => {
      resetPageGets();
      setMsg(null);
    };
    window.addEventListener("hashchange", nav);
    return () => {
      window.clearInterval(t);
      window.removeEventListener("hashchange", nav);
    };
  }, []);
  const at = pageDataAt();
  const run = async () => {
    if (busy) return;
    setBusy(true);
    setMsg(null);
    try {
      const r = await manualRefresh(scopeOf(window.location.hash), pageGetPaths());
      resetPageGets();
      window.dispatchEvent(new CustomEvent(REFRESHED_EVENT, { detail: r }));
      setMsg(r.failed.length ? `Refreshed; ${r.failed.length} read(s) failed` : null);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setNow(Date.now());
    }
  };
  const label = busy ? "Refreshing…" : at ? `Updated ${age(now - at)}` : "Updated —";
  return (
    <span className="hd-refresh">
      {msg ? <span className="hd-refresh__msg" role="status">{msg}</span> : null}
      <span className="hd-refresh__age" aria-live="polite">{label}</span>
      <button type="button" className="btn btn--ghost btn--sm hd-refresh__btn" onClick={run} disabled={busy} aria-label="Refresh" title="Refresh">
        <svg className={busy ? "hd-refresh__icon is-spin" : "hd-refresh__icon"} viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
          <path d="M20 12a8 8 0 1 1-2.34-5.66M20 4v5h-5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
    </span>
  );
}
