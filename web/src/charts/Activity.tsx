import { zoned } from "../utils/tz";
import { useEffect, useMemo, useState } from "react";
import { fetchChanges, fetchHistory } from "../api/client";
import type { ChangeItem, ChangesResponse, HistorySeries } from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { changeMarkers } from "./changes";
import { Skeleton } from "../components/Skeleton";
import { poll } from "../utils/poll";
import { REFRESH_MS } from "../utils/reachData";
import { LineChart, sumSeries, type Series } from "./LineChart";
import { color, METRIC_COLOR, seriesColor } from "./palette";

/** metric suffix -> legend label, in legend order */
export type Metric = { key: string; label: string; line?: boolean; fillFrom?: string[]; step?: boolean };
export const POD_METRICS: Metric[] = [
  { key: "active", label: "Active" }, { key: "disconnected", label: "Disconnected" }, { key: "sessions", label: "Total" },
  { key: "problems", label: "Problem Machines", step: true }, { key: "alarms", label: "Alarms", step: true }
];

/**
 * Activity chart over /api/reach/history. Series named <kind>:<id>:<metric> are summed per metric across the ids kept
 * (ids = undefined keeps all). Metrics with no points are left out of the legend.
 */
const OVERLAY_KEY = "hd.web.activityChanges";

export function Activity({ prefix, metrics = POD_METRICS, ids, title = "Activity", initialHours = 4, height = 210, stacked, yLabel: yl, xLabel: xl, quiet }: {
  prefix: string; metrics?: Metric[]; ids?: string[]; title?: string; initialHours?: number; height?: number; stacked?: boolean; yLabel?: string; xLabel?: string;
  /** When every plotted value in the window is 0 (or nothing was recorded), show this one-line state instead of an empty axis. */
  quiet?: boolean;
}) {
  const can = useCan();
  const canChanges = can("alarms.read");
  const [hours, setHours] = useState(initialHours);
  // "Changes" overlay (image pushes, pool edits, maintenance, settings, alarms). Off by default; only fetched while on.
  const [overlay, setOverlay] = useState(() => localStorage.getItem(OVERLAY_KEY) === "1");
  const [changes, setChanges] = useState<ChangeItem[] | null>(null);
  const [maintenance, setMaintenance] = useState<ChangesResponse["maintenance"]>([]);
  useEffect(() => {
    if (!overlay || !canChanges) { setChanges(null); setMaintenance([]); return; }
    let live = true;
    const load = () => fetchChanges(Math.max(1, hours)).then((r) => {
      if (live) { setChanges(r.items); setMaintenance(r.maintenance ?? []); }
    }).catch(() => { if (live) { setChanges([]); setMaintenance([]); } });
    void load();
    const stop = poll(() => void load(), REFRESH_MS);
    return () => { live = false; stop(); };
  }, [overlay, canChanges, hours]);
  const flip = () => { const v = !overlay; setOverlay(v); localStorage.setItem(OVERLAY_KEY, v ? "1" : "0"); };
  const [raw, setRaw] = useState<HistorySeries[] | null>(null);
  useEffect(() => {
    let live = true;
    const load = () => fetchHistory({ prefix, hours }).then((r) => live && setRaw(r.series)).catch(() => live && setRaw((p) => p ?? []));
    setRaw(null);
    void load();
    const stop = poll(() => void load(), REFRESH_MS);
    return () => { live = false; stop(); };
  }, [prefix, hours]);
  const keep = ids ? new Set(ids) : null;
  const idKey = ids?.join("|");
  const series: Series[] = useMemo(() => {
    if (!raw) return [];
    const out: Series[] = metrics.map((m, i) => {
      const lists = raw.filter((s) => {
        const parts = s.name.split(":");
        if (parts[parts.length - 1] !== m.key || !s.name.startsWith(prefix)) return false;
        return !keep || keep.has(parts.slice(1, -1).join(":"));
      }).map((s) => s.points);
      return { key: m.key, label: m.label, color: METRIC_COLOR[m.key] ?? seriesColor(m.label) ?? color(i), points: lists.length ? sumSeries(lists) : [], line: m.line, step: m.step };
    });
    // A metric with fillFrom gets the sum of those series at the times before its own first sample (no gap at the start of the window).
    const byKey = new Map(out.map((s) => [s.key, s]));
    for (const m of metrics) {
      const s = byKey.get(m.key);
      if (!s || !m.fillFrom?.length) continue;
      const first = s.points.length ? s.points[0].t : Infinity;
      const parts = m.fillFrom.map((k) => byKey.get(k)?.points ?? []).filter((p) => p.length);
      if (!parts.length) continue;
      const early = sumSeries(parts.map((p) => p.filter((q) => q.t < first)));
      if (early.length) s.points = [...early, ...s.points];
    }
    return out.filter((s) => s.points.length);
  }, [raw, metrics, idKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const markers = useMemo(() => (changes ? changeMarkers(changes) : undefined), [changes]);
  const bands = useMemo(() => maintenance.map((m) => ({ from: m.start, to: m.end, label: `${m.change} · ${m.component}`, color: "#F6BB42" })), [maintenance]);
  if (!raw) return <div className="ch-card"><Skeleton variant="card" /></div>;
  const tools = canChanges ? (
    <button type="button" className={`ch-tool ch-tool--toggle${overlay ? " is-on" : ""}`} aria-pressed={overlay} onClick={flip}
      title={overlay ? "Hide changes and alarm markers" : "Show changes and alarm markers on this chart"}>
      Changes{overlay && changes ? ` (${changes.length})` : ""}
    </button>
  ) : undefined;
  if (quiet && !series.some((x) => x.points.some((q) => q.v > 0))) {
    const rng = [1, 4, 12, 24, 168].includes(hours) ? (hours === 168 ? "7 d" : `${hours} h`) : `${hours} h`;
    return (
      <div className="ch-card ch-card--quiet" role="status">
        <span className="ch-quiet__t">{title}</span>
        <span className="muted small">No activity in {rng}</span>
        {hours < 168 ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setHours(hours < 24 ? 24 : 168)}>Show {hours < 24 ? "24 h" : "7 d"}</button> : null}
      </div>
    );
  }
  // Y-axis label from what is plotted.
  const keys = metrics.map((m) => m.key);
  const SESS = ["active", "disconnected", "sessions", "blast", "pcoip", "tunnel"];
  const pct = keys.every((k) => ["cpu", "mem", "load", "free"].includes(k));
  const yLabel = yl ? yl : keys.every((k) => SESS.includes(k)) ? "Sessions" : pct ? "Percent" : keys.length === 1 && keys[0] === "alarms" ? "Alarms"
    : keys.length === 1 && keys[0] === "problems" ? "Machines" : "Count";
  return <LineChart title={title} series={series} hours={hours} onHours={setHours} height={height} markers={markers} bands={bands} tools={tools} yLabel={yLabel} unit={pct ? "%" : ""} yMax={pct ? 100 : undefined}
    stacked={stacked} xLabel={xl ?? (stacked ? zoned("Time") : undefined)} />;
}
