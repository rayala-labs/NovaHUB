import { useCallback, useEffect, useMemo, useState } from "react";
import { promptDialog } from "../components/ConfirmHost";
import { envOfPod } from "../scope";
import { poll } from "../utils/poll";
import { usePageActions } from "../utils/pageActions";
import { consoleUrl, type ActionLink } from "../components/ListTable";
import { acknowledgeAlarm, alarmSnapshotUrl, fetchAlarms, peek } from "../api/client";
import type { AlarmListResponse, AlarmRow, AlarmState, ReachLevel } from "../api/reachTypes";

const WORD: Record<ReachLevel, string> = { ok: "OK", warn: "Warn", down: "Down", unknown: "-" };
const REFRESH_MS = 60_000;

function levelPill(level?: ReachLevel | null): string {
  if (level === "ok") return "pill pill--ok";
  if (level === "warn") return "pill pill--warn";
  if (level === "down") return "pill pill--error";
  return "pill";
}

function matches(filter: string, a: AlarmRow): boolean {
  const f = filter.trim().toLowerCase();
  if (!f) return true;
  return [a.podName, a.category, a.objectName, a.message, a.code, a.ackBy].filter(Boolean).join(" ").toLowerCase().includes(f);
}

function PollerBanner({ data }: { data: AlarmListResponse }) {
  const p = data.poller;
  if (!p.enabled) {
    return (
      <div className="banner banner--info alarm-banner">
        <strong>Alarm poller is off.</strong> {p.reason ?? "No service credential."}
      </div>
    );
  }
  const err = p.state === "error" || p.lastRunOk === false;
  return (
    <div className={err ? "error banner alarm-banner" : "banner banner--info alarm-banner"}>
      <strong>Poller {p.state === "running" ? "reading Horizon now" : p.state === "waiting" ? "starting" : err ? "had errors" : "on"}.</strong>{" "}
      {p.servers} Connection Server{p.servers === 1 ? "" : "s"} every {Math.round(p.intervalSeconds / 60)} min as {p.account ?? "-"} (read-only).{" "}
      {p.lastRunCt ? <>Last poll {p.lastRunCt}{p.lastRunPods != null ? `, ${p.lastRunPods} Pod${p.lastRunPods === 1 ? "" : "s"}` : ""}. </> : null}
      {p.nextRunCt ? <>Next {p.nextRunCt}. </> : null}
      {err && (p.lastError || p.reason) ? <span className="cap-error">{p.lastError ?? p.reason}</span> : null}
    </div>
  );
}

/** Quick slices from the sidebar (#/alarms/active/<preset>): severity or a user Env name. */
export type AlarmPreset = string;
function inPreset(p: AlarmPreset | undefined, a: AlarmRow) {
  if (!p) return true;
  if (p === "down" || p === "warn") return a.level === p;
  const env = decodeURIComponent(p);
  const got = envOfPod(a.podName);
  if (env.toLowerCase() === "restricted") return got.toLowerCase() === "restricted";
  if (env.toLowerCase() === "standard") return got.toLowerCase() === "standard";
  return got.toLowerCase() === env.toLowerCase();
}

export function AlarmsPanel({ initialState = "open", preset }: { initialState?: AlarmState; preset?: AlarmPreset } = {}) {
  const [state, setState] = useState<AlarmState>(initialState);
  const [podId, setPodId] = useState("all");
  const [hours, setHours] = useState(168);
  const [filter, setFilter] = useState("");
  const [unackedOnly, setUnackedOnly] = useState(false);
  const [data, setData] = useState<AlarmListResponse | null>(() => peek(() => fetchAlarms({ state: initialState, pod: "all", hours: 168 })) ?? null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [acking, setAcking] = useState<number | null>(null);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      setData(await fetchAlarms({ state, pod: podId, hours }));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load alarms");
    } finally {
      setBusy(false);
    }
  }, [state, podId, hours]);

  useEffect(() => {
    void load();
    return poll(() => void load(), REFRESH_MS);
  }, [load]);

  const pods = useMemo(() => {
    const m = new Map<string, string>();
    for (const a of data?.alarms ?? []) m.set(a.podId, a.podName);
    if (podId !== "all" && !m.has(podId)) m.set(podId, podId);
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [data, podId]);

  const rows = useMemo(
    () => (data?.alarms ?? []).filter((a) => inPreset(preset, a) && matches(filter, a) && (!unackedOnly || (a.state === "open" && !a.ackBy))),
    [data, filter, unackedOnly, preset]
  );

  // Alarm sources -> their portal (CS / UAG / vCenter / ESXi named by host). Unknown targets get no link.
  const sourceLinks = useMemo(() => {
    const out: ActionLink[] = [];
    const seen = new Set<string>();
    for (const a of rows) {
      const k = (a.objectKind || "").toLowerCase();
      const host = (a.objectName || "").trim();
      const make = k === "cs" ? consoleUrl.cs : k === "uag" ? consoleUrl.uag : k === "vcenter" ? consoleUrl.vcenter : k === "esxi" ? consoleUrl.esxi : null;
      if (!make || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(host)) continue;
      const url = make(host);
      if (seen.has(url)) continue;
      seen.add(url);
      out.push({ label: host, url, group: "Alarm sources" });
      if (out.length >= 8) break;
    }
    return out;
  }, [rows]);
  usePageActions(sourceLinks.length ? { links: sourceLinks } : null);

  async function ack(a: AlarmRow) {
    const note = await promptDialog(`Acknowledge: ${a.message}\n\nOptional note (saved with your name):`, "");
    if (note === null) return;
    setAcking(a.id);
    try {
      const updated = await acknowledgeAlarm(a.id, note.trim() || undefined);
      setData((d) => (d ? { ...d, alarms: d.alarms.map((x) => (x.id === a.id ? updated : x)) } : d));
      setMsg(`Acknowledged ${a.objectName} (${a.category}).`);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Acknowledge failed");
    } finally {
      setAcking(null);
    }
  }

  const c = data?.counts;
  const th = data?.thresholds;
  const snapOpts = { state, pod: podId, hours };

  return (
    <div className="panel infra-page cap-panel alarm-panel">
      <div className="panel__toolbar">
        <h2 className="panel__title">Alarms</h2>
        {c ? (
          <span className="cap-totals small">
            <span className={c.down ? "pill pill--error" : "pill pill--ok"}>{c.down} down</span>
            <span className={c.warn ? "pill pill--warn" : "pill pill--ok"}>{c.warn} warn</span>
            <span className={c.unacknowledged ? "pill pill--warn" : "pill"} title="Open alarms nobody has acknowledged">
              {c.unacknowledged} not acknowledged
            </span>
            <span className="pill" title="Alarms that cleared in the last 24 hours">{c.clearedLast24h} cleared 24h</span>
          </span>
        ) : null}
        {data ? <span className="muted small">Updated {data.generatedAtCt}</span> : null}
        <div className="panel__actions">
          <select className="input cap-select" value={state} onChange={(e) => setState(e.target.value as AlarmState)} aria-label="State">
            <option value="open">Open</option>
            <option value="cleared">Cleared</option>
            <option value="all">Open + cleared</option>
          </select>
          {state !== "open" ? (
            <select className="input" value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Cleared window">
              <option value={24}>Last 24h</option>
              <option value={168}>Last 7 days</option>
              <option value={720}>Last 30 days</option>
              <option value={2160}>Last 90 days</option>
            </select>
          ) : null}
          <select className="input cap-select" value={podId} onChange={(e) => setPodId(e.target.value)} aria-label="Pod">
            <option value="all">All Pods</option>
            {pods.map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
          <input className="input" placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <label className="small cap-check">
            <input type="checkbox" checked={unackedOnly} onChange={(e) => setUnackedOnly(e.target.checked)} /> Not acknowledged
          </label>
          <a className="btn btn--ghost cap-btn" href={alarmSnapshotUrl("csv", snapOpts)} download>
            CSV
          </a>
          <a className="btn btn--ghost cap-btn" href={alarmSnapshotUrl("json", snapOpts)} download>
            JSON
          </a>
          <button type="button" className="btn btn--primary" onClick={() => void load()} disabled={busy}>
            {busy ? "Refreshing." : "Refresh"}
          </button>
        </div>
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}
      {data ? <PollerBanner data={data} /> : null}

      <div className="table-wrap">
        <table className="data-table cap-table">
          <thead>
            <tr>
              <th>Level</th>
              <th>Pod</th>
              <th>Type</th>
              <th>Object</th>
              <th>Alarm</th>
              <th>Started</th>
              <th>Last seen</th>
              {state !== "open" ? <th>Cleared</th> : null}
              <th>Duration</th>
              <th>Acknowledged</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className={a.state === "cleared" ? "alarm-row--cleared" : undefined}>
                <td>
                  <span className={a.state === "cleared" ? "pill" : levelPill(a.level)} title={a.peakLevel !== a.level ? `Peak: ${WORD[a.peakLevel]}` : undefined}>
                    {a.state === "cleared" ? "Cleared" : WORD[a.level]}
                  </span>
                </td>
                <td>{a.podName}</td>
                <td>{a.category}</td>
                <td title={a.objectId}>{a.objectName}</td>
                <td className="cap-usedby">{a.message}{a.maintenance?.length ? <span className="pill pill--warn"
                  title={a.maintenance.map((m) => `${m.change} · ${m.state}`).join(", ")}>Maintenance</span> : null}</td>
                <td>{a.firstSeenCt}</td>
                <td title={`Seen in ${a.seenCount} poll${a.seenCount === 1 ? "" : "s"}`}>{a.lastSeenCt}</td>
                {state !== "open" ? <td>{a.clearedCt ?? <span className="muted">-</span>}</td> : null}
                <td>{a.duration}</td>
                <td className="cap-usedby">
                  {a.ackBy ? (
                    <span title={a.ackNote ?? undefined}>
                      {a.ackBy}
                      <span className="muted small"> {a.ackCt}</span>
                      {a.ackNote ? <span className="muted small"> - {a.ackNote}</span> : null}
                    </span>
                  ) : (
                    <span className="muted">-</span>
                  )}
                </td>
                <td>
                  {a.state === "open" && !a.ackBy && data?.canAcknowledge ? (
                    <button type="button" className="btn btn--ghost cap-btn" disabled={acking === a.id} onClick={() => void ack(a)}>
                      {acking === a.id ? "Saving." : "Ack"}
                    </button>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length === 0 && !busy ? (
        <p className="small infra-empty">
          {state === "open" ? "No open alarms" : "No alarms"}
          {filter || unackedOnly ? " match the filter" : ""}.
        </p>
      ) : null}
      {data?.truncated ? <p className="muted small">First {data.alarms.length} alarms</p> : null}

      {th ? (
        <p className="muted small infra-foot">
          Times in {data?.timeZoneLabel}.
        </p>
      ) : null}
    </div>
  );
}
