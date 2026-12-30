import { useEffect, useMemo, useRef, useState } from "react";
import { fetchHistory, fetchReport } from "../api/client";
import type { HistorySeries } from "../api/reachTypes";
import { Bars } from "../charts/Bars";
import { LineChart, sumSeries, type Series } from "../charts/LineChart";
import { color } from "../charts/palette";
import { ListHead, ListTable, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { detailHref, type DetailKind } from "../nav";
import { useEntities, useReachData } from "../utils/reachData";
import { tzFmt, zoneLabel } from "../utils/tz";

const CT_FULL = tzFmt({ month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
const ct = (t: number | null | undefined) => (t ? `${CT_FULL.format(t)} ${zoneLabel()}` : "–");
const H = 3_600_000;
const metricOf = (name: string) => name.split(":").pop() ?? "";
const idOf = (name: string) => name.split(":").slice(1, -1).join(":");
const peakOf = (pts: { t: number; v: number }[]) => pts.reduce<{ t: number; v: number } | null>((b, p) => (!b || p.v > b.v ? p : b), null);
const avg = (pts: { v: number }[]) => (pts.length ? Math.round(pts.reduce((n, p) => n + p.v, 0) / pts.length) : null);

// ---------------------------------------------------------------- License Usage
type LicRow = { id: string; name: string; current: number; highest: number | null; highestT: number | null; edition?: string; usage?: string; expires?: string };
export function LicenseUsage() {
  const { data, reload } = useReachData({ infra: true });
  const e = useEntities(data);
  const [hist, setHist] = useState<HistorySeries[] | null>(null);
  const [lic, setLic] = useState<Record<string, any> | null>(null);
  const exportRef = useRef<(() => void) | null>(null);
  useEffect(() => {
    fetchHistory({ prefix: "pod:", hours: 24 * 30 }).then((r) => setHist(r.series), () => setHist([]));
    fetchReport("licence", 30).then(setLic, () => setLic(null));
  }, []);
  const rows: LicRow[] = e.pods.map((p) => {
    const s = hist?.find((x) => x.name === `pod:${p.id}:sessions`);
    const pk = s ? peakOf(s.points) : null;
    const l = (lic?.pods ?? []).find((x: any) => x.podId === p.id);
    return { id: p.id, name: p.name, current: p.sessions ?? 0, highest: pk ? Math.max(pk.v, p.sessions ?? 0) : null, highestT: pk?.t ?? null,
      edition: l?.edition, usage: l?.usageModel, expires: l?.expiresCt };
  });
  const cols: Col<LicRow>[] = [
    { key: "name", label: "Pod", value: (r) => r.name, render: (r) => <a className="rl-link" href={detailHref("pod", r.id)}>{r.name}</a> },
    { key: "cur", label: "Current", value: (r) => r.current, num: true },
    { key: "hi", label: "Highest (30d)", value: (r) => r.highest, num: true },
    { key: "hiT", label: "Highest at", value: (r) => ct(r.highestT) },
    { key: "ed", label: "Edition", value: (r) => r.edition },
    { key: "um", label: "Usage model", value: (r) => r.usage },
    { key: "ex", label: "Expires", value: (r) => r.expires }
  ];
  return (
    <div className="rl">
      <ListHead title="License Usage" onRefresh={() => void reload()} onExport={() => exportRef.current?.()} />
      <div className="rl-charts">
        <Bars title="Current" bars={rows.map((r) => ({ key: r.id, label: r.name, value: r.current, href: detailHref("pod", r.id) }))} />
        <Bars title="Highest" bars={rows.map((r) => ({ key: r.id, label: r.name, value: r.highest ?? 0, href: detailHref("pod", r.id) }))} />
      </div>
      {!data.infra ? <Skeleton rows={4} /> : <ListTable id="rep.license" rows={rows} cols={cols} rowKey={(r) => r.id} initialSort={{ key: "cur", desc: true }} csvName="license-usage" exportRef={exportRef} />}
    </div>
  );
}

// ---------------------------------------------------------------- Peak reports (Filter report dialog)
type Mode = "peak" | "uag" | "unique";
type Res = { kind: string; id: string; name: string; detail?: DetailKind };
type Req = { scope: "global" | "specific"; kind: string; id: string; start: number; end: number };
type PeakRow = { id: string; name: string; detail?: DetailKind; peak: number | null; peakT: number | null; average: number | null };
const TITLES: Record<Mode, string> = { peak: "Peak Usage", uag: "Peak UAG Usage", unique: "Peak Unique Users" };
const toLocalInput = (t: number) => {
  const d = new Date(t - new Date(t).getTimezoneOffset() * 60_000);
  return d.toISOString().slice(0, 16);
};

function FilterDialog({ mode, resources, initial, onRequest, onClose }: {
  mode: Mode; resources: Res[]; initial: Req; onRequest: (r: Req) => void; onClose?: () => void;
}) {
  const [r, setR] = useState<Req>(initial);
  const kinds = [...new Set(resources.map((x) => x.kind))];
  const list = resources.filter((x) => x.kind === r.kind);
  const bad = r.end <= r.start || (r.scope === "specific" && !r.id);
  return (
    <div className="rp-dlg" role="dialog" aria-label="Filter report">
      <div className="rp-dlg__head">Filter report</div>
      {mode !== "unique" ? (
        <div className="hd-seg" role="radiogroup" aria-label="Scope">
          {(["global", "specific"] as const).map((s) => (
            <button key={s} type="button" className={r.scope === s ? "is-active" : ""} aria-pressed={r.scope === s} onClick={() => setR({ ...r, scope: s })}>{s === "global" ? "Global" : "Specific component"}</button>
          ))}
        </div>
      ) : null}
      {r.scope === "specific" ? (
        <div className="rp-dlg__row">
          {kinds.length > 1 ? (
            <label>Type<select value={r.kind} onChange={(ev) => setR({ ...r, kind: ev.target.value, id: "" })}>{kinds.map((k) => <option key={k} value={k}>{k}</option>)}</select></label>
          ) : null}
          <label>Resource<select value={r.id} onChange={(ev) => setR({ ...r, id: ev.target.value })}>
            <option value="">Select…</option>{list.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
          </select></label>
        </div>
      ) : null}
      <div className="rp-dlg__row">
        <label>Start<input type="datetime-local" value={toLocalInput(r.start)} onChange={(ev) => ev.target.value && setR({ ...r, start: new Date(ev.target.value).getTime() })} /></label>
        <label>End<input type="datetime-local" value={toLocalInput(r.end)} onChange={(ev) => ev.target.value && setR({ ...r, end: new Date(ev.target.value).getTime() })} /></label>
      </div>
      <div className="rp-dlg__foot">
        {onClose ? <button type="button" className="btn btn--ghost" onClick={onClose}>Cancel</button> : null}
        <button type="button" className="btn btn--primary" disabled={bad} onClick={() => onRequest(r)}>Request</button>
      </div>
    </div>
  );
}

const KIND_LABEL: Record<string, string> = { pod: "Pod", pool: "Desktop Pool", farm: "Farm", cs: "Connection Server", uag: "UAG" };
export function PeakReport({ mode }: { mode: Mode }) {
  const { data } = useReachData({ infra: true, capacity: mode === "peak", uag: mode === "uag" });
  const e = useEntities(data);
  const resources: Res[] = useMemo(() => mode === "uag"
    ? e.uags.map((u) => ({ kind: "uag", id: u.host ?? u.name, name: u.name, detail: "uag" as DetailKind }))
    : [
      ...e.pods.map((p) => ({ kind: "pod", id: p.id, name: p.name, detail: "pod" as DetailKind })),
      ...e.pools.map((p) => ({ kind: "pool", id: p.id, name: p.name ?? p.id, detail: "pool" as DetailKind })),
      ...e.farms.map((f) => ({ kind: "farm", id: f.id, name: f.name ?? f.id, detail: "farm" as DetailKind })),
      ...e.cs.map((c) => ({ kind: "cs", id: c.name, name: c.name, detail: "cs" as DetailKind }))
    ], [e, mode]);
  const now = Date.now();
  const [req, setReq] = useState<Req | null>(null);
  const [dlg, setDlg] = useState(true);
  const [hist, setHist] = useState<HistorySeries[] | null>(null);
  const [daily, setDaily] = useState<Record<string, any> | null>(null);
  const exportRef = useRef<(() => void) | null>(null);
  useEffect(() => {
    if (!req) return;
    setHist(null);
    setDaily(null);
    const hours = Math.max(1, Math.min(24 * 30, Math.ceil((Date.now() - req.start) / H)));
    if (mode === "unique") {
      fetchReport("sessions", Math.max(1, Math.ceil(hours / 24))).then(setDaily, () => setDaily({ daily: [] }));
      return;
    }
    const kind = req.scope === "global" ? (mode === "uag" ? "uag" : "pod") : req.kind;
    const q = req.scope === "specific" ? { series: [`${kind}:${req.id}:sessions`], hours } : { prefix: `${kind}:`, hours };
    fetchHistory(q).then((r) => setHist(r.series.filter((s) => metricOf(s.name) === "sessions")), () => setHist([]));
  }, [req, mode]);

  const inRange = (pts: { t: number; v: number }[]) => (req ? pts.filter((p) => p.t >= req.start && p.t <= req.end) : []);
  const name = (kind: string, id: string) => resources.find((x) => x.kind === kind && x.id === id)?.name ?? id;
  let series: Series[] = [];
  let rows: PeakRow[] = [];
  if (req && mode === "unique" && daily) {
    const pts = (daily.daily ?? []).filter((d: any) => d.uniqueUsers != null).map((d: any) => ({ t: new Date(`${d.date}T12:00:00`).getTime(), v: d.uniqueUsers as number }));
    series = [{ key: "u", label: "Unique users", color: color(0), points: inRange(pts) }];
    rows = inRange(pts).map((p: { t: number; v: number }) => ({ id: String(p.t), name: CT_FULL.format(p.t).replace(/,.*$/, ""), peak: p.v, peakT: p.t, average: null }));
  } else if (req && hist) {
    const kind = req.scope === "global" ? (mode === "uag" ? "uag" : "pod") : req.kind;
    const total = sumSeries(hist.map((s) => inRange(s.points)));
    series = [{ key: "t", label: req.scope === "global" ? "Total" : name(kind, req.id), color: color(0), points: total }];
    rows = hist.map((s) => {
      const pts = inRange(s.points);
      const pk = peakOf(pts);
      const id = idOf(s.name);
      return { id, name: name(kind, id), detail: resources.find((x) => x.kind === kind && x.id === id)?.detail, peak: pk?.v ?? null, peakT: pk?.t ?? null, average: avg(pts) };
    });
  }
  const loading = req && (mode === "unique" ? !daily : !hist);
  const tracked = mode !== "unique" || !daily || daily.uniqueUsersTracked;
  const total = series[0]?.points ?? [];
  const pk = peakOf(total);
  const cols: Col<PeakRow>[] = mode === "unique"
    ? [{ key: "name", label: "Day", value: (r) => r.peakT, render: (r) => r.name }, { key: "peak", label: "Unique users", value: (r) => r.peak, num: true }]
    : [
      { key: "name", label: KIND_LABEL[req?.scope === "specific" ? req.kind : mode === "uag" ? "uag" : "pod"] ?? "Name", value: (r) => r.name,
        render: (r) => (r.detail ? <a className="rl-link" href={detailHref(r.detail, r.id)}>{r.name}</a> : r.name) },
      { key: "peak", label: "Peak", value: (r) => r.peak, num: true },
      { key: "peakT", label: "Peak at", value: (r) => (r.peakT ? CT_FULL.format(r.peakT) : "–") },
      { key: "avg", label: "Average", value: (r) => r.average, num: true }
    ];
  const initial: Req = req ?? { scope: "global", kind: mode === "uag" ? "uag" : "pod", id: "", start: now - 24 * H, end: now };
  const span = req ? (req.end - req.start) / H : 24;
  return (
    <div className="rl">
      <ListHead title={TITLES[mode]} onExport={req ? () => exportRef.current?.() : undefined}>
        <button type="button" className="btn btn--ghost btn--sm" onClick={() => setDlg(true)}>Filter report</button>
      </ListHead>
      {dlg ? <FilterDialog mode={mode} resources={resources} initial={initial} onClose={req ? () => setDlg(false) : undefined} onRequest={(r) => { setReq(r); setDlg(false); }} /> : null}
      {req ? (
        <div className="rp-sum muted small">
          {req.scope === "global" ? "Global" : `${KIND_LABEL[req.kind] ?? req.kind}: ${name(req.kind, req.id)}`} · {ct(req.start)} – {ct(req.end)}
          {pk ? <> · Peak <b className="rp-sum__v">{pk.v.toLocaleString()}</b> at {ct(pk.t)}</> : null}
        </div>
      ) : null}
      {!req ? null : loading ? <Skeleton rows={6} /> : !tracked ? (
        <div className="banner">TrackUniqueUsers is off.</div>
      ) : (
        <>
          <div className="rl-charts rl-charts--1"><LineChart title={TITLES[mode]} series={series} hours={span} now={req.end} height={200} empty="No history in this range." /></div>
          <ListTable id={`rep.${mode}`} rows={rows} cols={cols} rowKey={(r) => r.id} initialSort={{ key: "peak", desc: true }} csvName={mode === "uag" ? "peak-uag-usage" : mode === "unique" ? "peak-unique-users" : "peak-usage"} exportRef={exportRef} />
        </>
      )}
    </div>
  );
}
