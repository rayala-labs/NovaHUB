/* Capacity Wall (Overview). The Critical Pools list as one usage strip per group, all on one screen for the ops wall:
   1H / 6H / 24H / 7D / 30D / custom range, full screen with the overall sessions, flash at the flash %. hub.db history + last poll only. */
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import { ListHead } from "../components/ListTable";
import { StatStrip } from "../components/StatStrip";
import { Skeleton } from "../components/Skeleton";
import { useEntities, useReachData } from "../utils/reachData";
import { useCan } from "../appAuthContext";
import { hashQuery } from "../nav";
import { EditList, pickRows, useCriticalConfig, type CriticalView, type PoolPick } from "./CriticalPoolsPage";
import { CriticalWall } from "./CriticalWall";

const RANGES = [{ h: 1, l: "1H" }, { h: 6, l: "6H" }, { h: 24, l: "24H" }, { h: 168, l: "7D" }, { h: 720, l: "30D" }, { h: 0, l: "Custom" }];
const REFRESH_MS = 60_000;
const n0 = (v: number | null | undefined) => (v == null ? "–" : v.toLocaleString());
const pc = (v: number | null | undefined) => (v == null ? "–" : `${v.toFixed(v >= 10 ? 0 : 1)}%`);
const localInput = (ms: number) => new Date(ms - new Date(ms).getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
/* `?wall=1` (wall screen) covers the whole window and survives reloads; `&range=` picks 1 / 6 / 24 / 168 / 720 hours. */
const isWall = () => hashQuery().get("wall") === "1";
const urlHours = () => { const h = Number(hashQuery().get("range")); return RANGES.some((r) => r.h === h && h > 0) ? h : 24; };
const setWall = (on: boolean) => {
  const base = window.location.hash.split("?")[0], p = hashQuery();
  if (on) p.set("wall", "1"); else p.delete("wall");
  const qs = p.toString();
  window.location.hash = base.replace(/^#/, "") + (qs ? "?" + qs : "");
};

export function CapacityWallPage() {
  const { data, reload } = useReachData({ global: true, capacity: true });
  const e = useEntities(data);
  const can = useCan();
  const [cfg, setCfg] = useCriticalConfig();
  const [hours, setHours] = useState(urlHours);
  const [wall, setWallState] = useState(isWall);
  const [custom, setCustom] = useState<{ from: number; to: number } | null>(null);
  const [draft, setDraft] = useState(() => ({ from: localInput(Date.now() - 24 * 3_600_000), to: localInput(Date.now()) }));
  const [full, setFull] = useState(false);
  const [tick, setTick] = useState(0);
  const hostRef = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<CriticalView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [edit, setEdit] = useState(false);
  const picked = useMemo(() => (cfg ? pickRows(e.ge, e.pools as unknown as PoolPick[], cfg) : []), [e.ge, e.pools, cfg]);
  const range = hours ? String(hours) : custom ? `${custom.from}-${custom.to}` : "";
  const q = picked.map((g) => g.id).join("|") + "#" + range + "#" + (cfg?.warn ?? "") + (cfg?.crit ?? "") + (cfg?.alarmPct ?? "") + (data.global ? "1" : "0") + "#" + tick;
  useEffect(() => {
    if (!cfg || !data.global || !range) return;
    let live = true;
    const p = new URLSearchParams({ ids: picked.map((g) => g.id).join("|"), names: picked.map((g) => g.name).join("|"), envs: picked.map((g) => g.env).join("|") });
    if (hours) p.set("hours", String(hours));
    else if (custom) { p.set("from", String(custom.from)); p.set("to", String(custom.to)); }
    api<CriticalView>("/api/reach/critical-pools?" + p.toString()).then((v) => { if (live) { setView(v); setError(null); } }).catch((x) => live && setError(x instanceof Error ? x.message : String(x)));
    return () => { live = false; };
  }, [q]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const id = window.setInterval(() => { if (!document.hidden) setTick((n) => n + 1); }, REFRESH_MS);
    return () => window.clearInterval(id);
  }, []);
  useEffect(() => {
    const on = () => setFull(!!hostRef.current && document.fullscreenElement === hostRef.current);
    document.addEventListener("fullscreenchange", on);
    return () => document.removeEventListener("fullscreenchange", on);
  }, []);
  useEffect(() => {
    const on = () => setWallState(isWall());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const toggleFull = () => {
    if (document.fullscreenElement) void document.exitFullscreen();
    else void hostRef.current?.requestFullscreen().catch((x) => setError(x instanceof Error ? x.message : String(x)));
  };
  const applyCustom = () => {
    const f = new Date(draft.from).getTime(), to = new Date(draft.to).getTime();
    if (!Number.isFinite(f) || !Number.isFinite(to) || to - f < 600_000) { setError("Custom range must be at least 10 minutes and end after it starts."); return; }
    if (to - f > 30 * 86_400_000) { setError("Custom range can be at most 30 days."); return; }
    setError(null); setCustom({ from: f, to });
  };
  const t = view?.totals;
  const lvl = (v: number | null | undefined) => (v == null || !view ? undefined : v >= view.crit ? "down" : v >= view.warn ? "warn" : "ok");
  const rangeSeg = (
    <div className="cp-seg" role="group" aria-label="Range">
      {RANGES.map((r) => <button key={r.h} type="button" className={hours === r.h ? "is-active" : ""} aria-pressed={hours === r.h} onClick={() => setHours(r.h)}>{r.l}</button>)}
    </div>
  );
  const customBar = hours === 0 ? (
    <div className="cp-custom">
      <label>From<input type="datetime-local" className="input" value={draft.from} onChange={(x) => setDraft({ ...draft, from: x.target.value })} /></label>
      <label>To<input type="datetime-local" className="input" value={draft.to} onChange={(x) => setDraft({ ...draft, to: x.target.value })} /></label>
      <button type="button" className="btn btn--primary btn--sm" onClick={applyCustom}>Apply</button>
    </div>
  ) : null;
  const fullBtn = <button type="button" className="btn btn--ghost btn--sm" aria-pressed={full} onClick={toggleFull}>{full ? "Exit full screen" : "Full screen"}</button>;
  const wallBtn = <button type="button" className="btn btn--ghost btn--sm" aria-pressed={wall} onClick={() => setWall(!wall)}>{wall ? "Exit wall screen" : "Wall screen"}</button>;
  return (
    <div className="rl cp">
      <ListHead title="Capacity Wall" onRefresh={() => { void reload(); setTick((n) => n + 1); }} />
      <div className="cp-head">
        <StatStrip stats={[
          { label: "Usage", value: pc(t?.usedPercent), level: lvl(t?.usedPercent) },
          { label: "Overall sessions", value: n0(t?.sessions) },
          { label: "Max VMs", value: n0(t?.maxVms) },
          { label: "Available VMs", value: n0(t?.available) },
          { label: "Above amber", value: t ? t.critical + t.warning : "–", level: t ? (t.critical ? "down" : t.warning ? "warn" : "ok") : undefined }
        ]} />
        <div className="cp-tools">
          {rangeSeg}
          {fullBtn}
          {wallBtn}
          {cfg?.canEdit || can("settings.write") ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setEdit(true)}>Edit list</button> : null}
        </div>
      </div>
      {!full ? customBar : null}
      {error ? <p className="ig-err" role="alert">{error}</p> : null}
      <div className={wall ? "cpw-host cpw-host--wall" : "cpw-host"} ref={hostRef}>
        {wall && error ? <p className="ig-err" role="alert">{error}</p> : null}
        {!view ? <Skeleton variant="page" /> : !view.rows.length ? <p className="rl-empty muted">No critical pools chosen</p> : (
          <CriticalWall v={view} now={Date.now()} full={full || wall} tools={<>{customBar}{rangeSeg}{fullBtn}{wall ? wallBtn : null}</>} />
        )}
      </div>
      {edit && cfg ? <EditList ge={e.ge} pools={e.pools as unknown as PoolPick[]} cfg={cfg} onSaved={setCfg} onClose={() => setEdit(false)} flash /> : null}
    </div>
  );
}
