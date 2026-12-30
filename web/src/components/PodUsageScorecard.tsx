import { useEffect, useRef, useState } from "react";
import { api, fetchPodUsageMonthly, peek } from "../api/client";
import type { MonthlyKpiRow, PodUsageMonthlyResponse, PodUsageMonthlyRow } from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { downloadText, toCsv } from "../charts/palette";
import { detailHref } from "../nav";
import { usePageActions } from "../utils/pageActions";
import { poll, same } from "../utils/poll";
import { REFRESH_MS, useEntities, useReachData } from "../utils/reachData";
import { stamp } from "../utils/tz";

const NUMBERS_KEY = "hh.vdiKpis.numbers";
const MIN_MONTHS = 6;
type PeakDetail = { sessions: number; machines: number; at?: number };
function DetStack({ d }: { d: PeakDetail }) {
  return (
    <span style={{ display: "inline-flex", flexDirection: "column", lineHeight: 1.2 }}>
      <span>{d.sessions.toLocaleString()}</span>
      <span className="muted" style={{ fontWeight: 400 }}>/ {d.machines.toLocaleString()}</span>
    </span>
  );
}

type SchedCfg = {
  enabled: boolean; cadence: "monthly" | "weekly" | "daily"; dayOfMonth: number; dayOfWeek: number;
  timeCt: string; webhookIds: string[]; target: number; lastSentCt: string | null; lastStatus: string | null;
};
type HookOpt = { id: string; name: string; enabled: boolean };
const DAYS_OF_WEEK = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

const PALETTE = ["#635bff", "#c86a2a", "var(--series-3)", "#0d9488", "#d97706", "#7c3aed"];

function fmtPct(v: number | null | undefined): string {
  if (v == null || Number.isNaN(v)) return "–";
  return `${Math.round(v)}%`;
}

function fmtDelta(d: number | null | undefined): string {
  if (d == null || Number.isNaN(d)) return "–";
  const sign = d > 0 ? "+" : "";
  return `${sign}${d.toFixed(1)}%`;
}

function TrendCell({ delta, actual, target }: { delta: number | null; actual: number | null; target: number }) {
  if (delta == null) return <span className="muted">–</span>;
  const over = actual != null && actual >= target;
  const up = delta > 0.05;
  const down = delta < -0.05;
  const color = over ? "#d93025" : up ? "#d97706" : down ? "#188038" : "#635bff";
  const arrow = up ? "▲" : down ? "▼" : "▬";
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 4, fontWeight: 600, whiteSpace: "nowrap" }}>
      <span style={{ color, fontSize: "var(--fs-xs)" }}>{arrow}</span>
      <span>{fmtDelta(delta)}</span>
    </span>
  );
}

/** 12-month VDI usage (% used per pod) KPI scorecard, shown on Overview › VDI KPIs. */
export function PodUsageScorecard({ podIds, defaultExpanded = false }: { podIds?: string[]; defaultExpanded?: boolean }) {
  const can = useCan();
  const canTeams = can("reach.settings.write") || can("settings.write");
  const [data, setData] = useState<PodUsageMonthlyResponse | null>(() => peek(() => fetchPodUsageMonthly(12, 95)) ?? null);
  const [err, setErr] = useState<string | null>(null);
  const [expanded, setExpandedRaw] = useState(() => defaultExpanded || localStorage.getItem(NUMBERS_KEY) === "1");
  const setExpanded = (f: (v: boolean) => boolean) => setExpandedRaw((v) => {
    const n = f(v);
    localStorage.setItem(NUMBERS_KEY, n ? "1" : "0");
    return n;
  });
  const [schedOpen, setSchedOpen] = useState(false);
  const [sched, setSched] = useState<SchedCfg | null>(null);
  const [hooks, setHooks] = useState<HookOpt[]>([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    const load = () => fetchPodUsageMonthly(12, 95)
      .then((r) => { if (live) { setErr(null); setData((p) => same(p, r)); } })
      .catch((e: Error) => { if (live) setErr(e?.message || "Failed to load VDI KPIs"); });
    void load();
    const stop = poll(() => void load(), REFRESH_MS * 2);
    return () => { live = false; stop(); };
  }, []);

  const loadSchedule = () => {
    if (!canTeams) return;
    api<{ schedule: SchedCfg; webhooks: HookOpt[] }>("/api/reach/pod-usage-monthly/schedule")
      .then((r) => { setSched(r.schedule); setHooks(r.webhooks); })
      .catch((e: Error) => setMsg(e.message));
  };

  const toggleSched = () => {
    const next = !schedOpen;
    setSchedOpen(next);
    if (next && !sched) loadSchedule();
  };

  const postTeams = () => {
    setBusy(true); setMsg(null);
    api<{ sent: number; total: number }>("/api/reach/pod-usage-monthly/post-teams", {
      method: "POST",
      body: JSON.stringify({ webhookIds: sched?.webhookIds?.length ? sched.webhookIds : undefined, target: sched?.target ?? 95 }),
    })
      .then((r) => { setMsg(`Teams: ${r.sent}/${r.total} accepted`); if (schedOpen) loadSchedule(); })
      .catch((e: Error) => setMsg(e.message))
      .finally(() => setBusy(false));
  };

  const saveSched = () => {
    if (!sched) return;
    setBusy(true); setMsg(null);
    api<{ schedule: SchedCfg }>("/api/reach/pod-usage-monthly/schedule", { method: "PUT", body: JSON.stringify(sched) })
      .then((r) => { setSched(r.schedule); setMsg("Schedule saved"); })
      .catch((e: Error) => setMsg(e.message))
      .finally(() => setBusy(false));
  };

  const allow = podIds && podIds.length ? new Set(podIds.map((x) => x.toLowerCase())) : null;
  const pods: PodUsageMonthlyRow[] = data
    ? (allow ? data.pods.filter((p) => allow.has(p.podId.toLowerCase())) : data.pods)
    : [];

  const exportCsv = () => {
    if (!data || !pods.length) return;
    const headers = ["Pod", "Env", "Month", "Peak used (%)", "Peak sessions", "Machines", "Peak at", "Target (%)"];
    const rows: (string | number)[][] = [];
    for (const p of pods) {
      data.months.forEach((m, i) => {
        const v = p.values[i];
        if (v == null) return;
        const d = p.details?.[i] ?? null;
        rows.push([p.name, p.env ?? "", m.label, v, d ? d.sessions : "", d ? d.machines : "", d?.at ? stamp(d.at) : "", `<${data.target}`]);
      });
    }
    downloadText("vdi-kpis-monthly.csv", toCsv(headers, rows));
  };
  const csvRef = useRef(exportCsv);
  csvRef.current = exportCsv;
  usePageActions(pods.length ? { exports: [{ label: "Export CSV (Pod Usage)", run: () => csvRef.current() }] } : null);

  if (err && !data) {
    return <section className="ch-card" aria-label="VDI Usage by Pod"><div className="ch-card__head"><h3 className="ch-card__title" style={{ margin: 0 }}>VDI Usage by Pod (% Used)</h3><span className="muted small">{err}</span></div></section>;
  }
  if (!data) {
    return <section className="ch-card" aria-label="VDI Usage by Pod"><div className="ch-card__head"><h3 className="ch-card__title" style={{ margin: 0 }}>VDI Usage by Pod (% Used)</h3><span className="muted small">Loading…</span></div></section>;
  }
  if (!pods.length) {
    return <section className="ch-card" aria-label="VDI Usage by Pod"><div className="ch-card__head"><h3 className="ch-card__title" style={{ margin: 0 }}>VDI Usage by Pod (% Used)</h3><span className="muted small">Waiting for pod data…</span></div></section>;
  }

  const months = data.months;
  const target = data.target;
  const k = data.kpis;
  const hasData = (i: number) => pods.some((p) => p.values[i] != null)
    || k?.peakSessions?.values[i] != null || k?.uniqueUsers?.values[i] != null
    || (k?.criticalAlarms?.values[i] ?? 0) > 0;
  const firstIdx = months.findIndex((_, i) => hasData(i));
  const start = firstIdx < 0 ? 0 : Math.min(firstIdx, Math.max(0, months.length - MIN_MONTHS));
  const vis = months.map((_, i) => i).filter((i) => i >= start);
  const monthMax = months.map((_, i) => {
    const vs = pods.map((p) => p.values[i]).filter((v): v is number => v != null);
    return vs.length ? Math.max(...vs) : null;
  });
  const nn = monthMax.filter((v): v is number => v != null);
  const actual = nn.length ? nn[nn.length - 1] : data.monthActual;
  const prev = nn.length >= 2 ? nn[nn.length - 2] : null;
  const delta = actual != null && prev != null ? Math.round((actual - prev) * 10) / 10 : data.monthDelta;

  return (
    <section className="ch-card" aria-label="VDI Usage by Pod">
      <header className="ch-card__head" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <h3 className="ch-card__title" style={{ margin: 0 }}>VDI Usage by Pod (% Used)</h3>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 10, flexWrap: "wrap", fontSize: "var(--fs-sm)" }}>
            {pods.map((p, idx) => (
              <span key={p.podId} style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                <span style={{ width: 10, height: 10, borderRadius: 2, background: PALETTE[idx % PALETTE.length], display: "inline-block" }} />
                <span>{p.name}</span>
              </span>
            ))}
          </div>
        </div>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {msg ? <span className="muted small">{msg}</span> : null}
          {canTeams ? (
            <>
              <button type="button" className="btn btn--sm btn--primary" disabled={busy} onClick={postTeams}>Post to Teams</button>
              <button type="button" className="btn btn--sm" disabled={busy} onClick={toggleSched}>{schedOpen ? "Close schedule" : "Schedule"}</button>
            </>
          ) : null}
          <button type="button" className="btn btn--sm" onClick={exportCsv}>Export CSV</button>
          <button type="button" className="btn btn--sm" onClick={() => setExpanded((v) => !v)}>
            {expanded ? "Hide numbers" : "Show numbers"}
          </button>
        </div>
      </header>

      {schedOpen && sched ? (
        <div style={{ padding: "10px 12px", borderBottom: "1px solid var(--border, #e5e7eb)", display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, fontSize: "var(--fs-sm)", background: "var(--surface-2, rgba(0,0,0,0.02))" }}>
          <label style={{ display: "inline-flex", alignItems: "center", gap: 5, fontWeight: 600 }}>
            <input type="checkbox" checked={sched.enabled} onChange={(e) => setSched({ ...sched, enabled: e.target.checked })} />
            Scheduled Teams post
          </label>
          <select className="input" aria-label="Cadence" value={sched.cadence} onChange={(e) => setSched({ ...sched, cadence: e.target.value as SchedCfg["cadence"] })}>
            <option value="monthly">Monthly</option>
            <option value="weekly">Weekly</option>
            <option value="daily">Daily</option>
          </select>
          {sched.cadence === "monthly" ? (
            <label style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              Day
              <input className="input" type="number" min={1} max={28} style={{ width: 58 }} value={sched.dayOfMonth}
                onChange={(e) => setSched({ ...sched, dayOfMonth: Number(e.target.value) || 1 })} />
            </label>
          ) : sched.cadence === "weekly" ? (
            <select className="input" aria-label="Day of week" value={sched.dayOfWeek} onChange={(e) => setSched({ ...sched, dayOfWeek: Number(e.target.value) })}>
              {DAYS_OF_WEEK.map((d, i) => <option key={d} value={i}>{d}</option>)}
            </select>
          ) : null}
          <label style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            Time
            <input className="input" type="time" value={sched.timeCt} onChange={(e) => setSched({ ...sched, timeCt: e.target.value })} />
          </label>
          <label style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            Target %
            <input className="input" type="number" min={1} max={100} style={{ width: 60 }} value={sched.target}
              onChange={(e) => setSched({ ...sched, target: Number(e.target.value) || 95 })} />
          </label>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {hooks.length ? hooks.map((h) => {
              const on = sched.webhookIds.includes(h.id);
              return (
                <label key={h.id} style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <input type="checkbox" checked={on} onChange={(e) => setSched({
                    ...sched,
                    webhookIds: e.target.checked ? [...sched.webhookIds, h.id] : sched.webhookIds.filter((x) => x !== h.id),
                  })} />
                  {h.name}
                </label>
              );
            }) : <span className="muted">No webhooks configured (Monitoring › Teams)</span>}
          </span>
          <button type="button" className="btn btn--sm btn--primary" disabled={busy} onClick={saveSched}>Save</button>
          {sched.lastSentCt ? <span className="muted">Last: {sched.lastSentCt} ({sched.lastStatus})</span> : null}
        </div>
      ) : null}

      <div style={{ overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "var(--fs-sm)", tableLayout: "fixed", minWidth: 320 + vis.length * 54 }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border, #e5e7eb)", color: "var(--muted, #6b7280)" }}>
              <th style={{ textAlign: "left", padding: "6px 8px", width: 140, fontWeight: 600 }}>KPI</th>
              {vis.map((mi) => (
                <th key={months[mi].key} style={{ textAlign: "center", padding: "6px 2px", fontWeight: 600, whiteSpace: "nowrap" }}>{months[mi].label}</th>
              ))}
              <th style={{ textAlign: "center", padding: "6px 4px", width: 54, fontWeight: 600 }}>Target</th>
              <th style={{ textAlign: "center", padding: "6px 4px", width: 64, fontWeight: 600 }}>Actual</th>
              <th style={{ textAlign: "center", padding: "6px 4px", width: 62, fontWeight: 600 }}>Delta</th>
            </tr>
          </thead>
          <tbody>
            <tr style={{ borderBottom: expanded ? "1px solid var(--border, #e5e7eb)" : "none" }}>
              <td style={{ padding: "8px", fontWeight: 600, verticalAlign: "middle" }}>
                <div>VDI Usage</div>
                <div className="muted" style={{ fontSize: "var(--fs-xs)", fontWeight: 400 }}>Monthly peak %</div>
              </td>
              {vis.map((mi) => {
                const m = months[mi];
                const barW = Math.max(vis.length > 9 ? 11 : 12, Math.min(26, Math.floor((vis.length > 9 ? 44 : 48) / Math.max(1, pods.length))));
                return (
                  <td key={m.key} style={{ padding: "6px 2px", verticalAlign: "bottom", textAlign: "center" }}>
                    <div style={{ display: "flex", alignItems: "flex-end", justifyContent: "center", gap: 2, height: 112, borderBottom: "1px solid var(--border, #d1d5db)", paddingBottom: 1 }}>
                      {pods.map((p, pi) => {
                        const v = p.values[mi];
                        if (v == null) return <div key={p.podId} style={{ width: barW, height: 1 }} />;
                        const h = Math.max(3, Math.round((Math.min(v, 100) / 100) * 88));
                        const det = p.details?.[mi];
                        const tip = `${p.name} · ${m.label}: ${v.toFixed(1)}%`
                          + (det ? ` = ${det.sessions.toLocaleString()} sessions / ${det.machines.toLocaleString()} machines` : "")
                          + (det?.at ? ` · peak ${stamp(det.at)}` : "");
                        const over = v >= target;
                        return (
                          <div key={p.podId} title={tip} style={{ display: "flex", flexDirection: "column", alignItems: "center", width: barW }}>
                            <span style={{ fontSize: "var(--fs-xs)", lineHeight: 1.1, marginBottom: 2, fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap", fontWeight: over ? 700 : 500, color: over ? "#d93025" : undefined }}>{Math.round(v)}</span>
                            <div style={{ width: "100%", height: h, background: PALETTE[pi % PALETTE.length], borderRadius: "2px 2px 0 0" }} />
                          </div>
                        );
                      })}
                    </div>
                  </td>
                );
              })}
              <td style={{ textAlign: "center", padding: "8px 6px", fontWeight: 600, background: "var(--surface-2, rgba(0,0,0,0.03))" }}>
                &lt;{target}%
              </td>
              <td style={{
                textAlign: "center",
                padding: "8px 6px",
                fontWeight: 700,
                background: "var(--surface-2, rgba(0,0,0,0.03))",
                color: actual != null && actual >= target ? "#d93025" : undefined,
              }}>
                {fmtPct(actual)}
              </td>
              <td style={{ textAlign: "center", padding: "8px 6px" }}>
                <TrendCell delta={delta} actual={actual} target={target} />
              </td>
            </tr>

            {expanded ? pods.map((p, pi) => {
              const dets = p.details ?? [];
              const lastDet = [...dets].reverse().find((x) => x != null) ?? null;
              return (
                <tr key={p.podId} style={{ borderBottom: "1px solid var(--border, #f0f0f0)" }}>
                  <td style={{ padding: "6px 8px", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                    <div>
                      <span style={{ width: 8, height: 8, borderRadius: 2, background: PALETTE[pi % PALETTE.length], display: "inline-block", marginRight: 6 }} />
                      <a className="rl-link" href={detailHref("pod", p.podId)}>{p.name}</a>
                    </div>
                    <div className="muted" style={{ fontSize: "var(--fs-xs)", fontWeight: 400, paddingLeft: 14 }}>Sessions / Machines</div>
                  </td>
                  {vis.map((mi) => {
                    const m = months[mi];
                    const v = p.values[mi];
                    const d = dets[mi];
                    return (
                      <td key={m.key} title={d ? `${p.name} · ${m.label}: ${d.sessions.toLocaleString()} sessions / ${d.machines.toLocaleString()} machines = ${v == null ? "–" : `${v.toFixed(1)}%`}${d.at ? ` · peak ${stamp(d.at)}` : ""}` : undefined} style={{
                        textAlign: "center",
                        padding: "6px 2px",
                        fontVariantNumeric: "tabular-nums",
                        fontSize: "var(--fs-xs)",
                        whiteSpace: "nowrap",
                        color: v != null && v >= target ? "#d93025" : undefined,
                        fontWeight: v != null && v >= target ? 600 : 400,
                      }}>
                        {d ? <DetStack d={d} /> : "–"}
                      </td>
                    );
                  })}
                  <td style={{ textAlign: "center", padding: "6px", background: "var(--surface-2, rgba(0,0,0,0.03))", fontSize: "var(--fs-xs)" }}>&lt;{target}%</td>
                  <td style={{
                    textAlign: "center",
                    padding: "6px",
                    fontWeight: 600,
                    fontSize: "var(--fs-xs)",
                    whiteSpace: "nowrap",
                    background: "var(--surface-2, rgba(0,0,0,0.03))",
                    color: p.latest != null && p.latest >= target ? "#d93025" : undefined,
                  }}>
                    {lastDet ? <DetStack d={lastDet} /> : fmtPct(p.latest)}
                  </td>
                  <td style={{ textAlign: "center", padding: "6px" }}>
                    <TrendCell delta={p.delta} actual={p.latest} target={target} />
                  </td>
                </tr>
              );
            }) : null}
            <SingleKpiRow label="Critical Alarms" sub="Monthly count" kpi={k?.criticalAlarms} months={months} vis={vis} color="#c86a2a" lowerIsBetter />
            <SingleKpiRow label="Peak Sessions" sub="All pods max" kpi={k?.peakSessions} months={months} vis={vis} color="#635bff" />
            <SingleKpiRow label="Unique Users" sub="Monthly distinct" kpi={k?.uniqueUsers} months={months} vis={vis} color="#0d9488" />
          </tbody>
        </table>
      </div>
    </section>
  );
}

function SingleKpiRow({ label, sub, kpi, months, vis, color, lowerIsBetter = false }: {
  label: string; sub: string; kpi?: MonthlyKpiRow; months: { key: string; label: string }[]; vis: number[]; color: string; lowerIsBetter?: boolean;
}) {
  if (!kpi || !vis.some((i) => kpi.values[i] != null)) return null;
  const maxVal = Math.max(1, ...vis.map((i) => kpi.values[i] ?? 0));
  const fmtN = (v: number | null | undefined) => (v == null ? "–" : Math.round(v).toLocaleString());
  const d = kpi.delta;
  const up = d != null && d > 0;
  const down = d != null && d < 0;
  const arrowColor = lowerIsBetter
    ? (up ? "#d93025" : down ? "#188038" : "#635bff")
    : (up ? "#188038" : down ? "#d97706" : "#635bff");
  return (
    <tr style={{ borderTop: "1px solid var(--border, #e5e7eb)" }}>
      <td style={{ padding: "8px", fontWeight: 600, verticalAlign: "middle" }}>
        <div>{label}</div>
        <div className="muted" style={{ fontSize: "var(--fs-xs)", fontWeight: 400 }}>{sub}</div>
      </td>
      {vis.map((mi) => {
        const m = months[mi];
        const v = kpi.values[mi];
        const h = v == null || v <= 0 ? 2 : Math.max(4, Math.round((v / maxVal) * 52));
        return (
          <td key={m.key} style={{ padding: "6px 2px", verticalAlign: "bottom", textAlign: "center" }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "flex-end", height: 68, borderBottom: "1px solid var(--border, #d1d5db)", paddingBottom: 1 }}>
              <span style={{ fontSize: "var(--fs-xs)", lineHeight: 1.1, marginBottom: 2, fontVariantNumeric: "tabular-nums" }}>{v == null ? "" : fmtN(v)}</span>
              {v != null && v > 0 ? <div style={{ width: 26, height: h, background: color, borderRadius: "2px 2px 0 0" }} title={`${label} · ${m.label}: ${fmtN(v)}`} /> : null}
            </div>
          </td>
        );
      })}
      <td style={{ textAlign: "center", padding: "8px 6px", fontWeight: 600, background: "var(--surface-2, rgba(0,0,0,0.03))" }}>
        {kpi.target != null ? fmtN(kpi.target) : "–"}
      </td>
      <td style={{
        textAlign: "center",
        padding: "8px 6px",
        fontWeight: 700,
        background: "var(--surface-2, rgba(0,0,0,0.03))",
        color: lowerIsBetter && kpi.target != null && kpi.actual != null && kpi.actual > kpi.target ? "#d93025" : undefined,
      }}>
        {fmtN(kpi.actual)}
      </td>
      <td style={{ textAlign: "center", padding: "8px 6px" }}>
        {d == null ? <span className="muted">–</span> : (
          <span style={{ display: "inline-flex", alignItems: "center", gap: 4, fontWeight: 600, whiteSpace: "nowrap" }}>
            <span style={{ color: arrowColor, fontSize: "var(--fs-xs)" }}>{up ? "▲" : down ? "▼" : "▬"}</span>
            <span>{d > 0 ? `+${Math.round(d).toLocaleString()}` : Math.round(d).toLocaleString()}</span>
          </span>
        )}
      </td>
    </tr>
  );
}

/** Overview › VDI KPIs page. */
export function TeamKpisPage() {
  const { data } = useReachData({ infra: true });
  const e = useEntities(data);
  const podIds = e.pods.map((p) => p.id);
  return <div className="hd-cp hd-rep"><PodUsageScorecard podIds={podIds} /></div>;
}
