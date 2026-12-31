import { useCallback, useEffect, useState } from "react";
import { fetchReachClients, fetchReachGlobalSessions, fetchReachLogon, fetchReachUag, fetchReachUagDetail } from "../api/client";
import type {
  ReachAvailability,
  ReachClientMix,
  ReachClientsResponse,
  ReachCount,
  ReachGlobalSessionsResponse,
  ReachLevel,
  ReachLogonResponse,
  ReachUagDetail,
  ReachUagResponse,
  ReachUagRow
} from "../api/reachTypes";
import { LogonTrends } from "./HistoryViews";
import { Donut, type Slice } from "../charts/Donut";
import { ListTable, type Col } from "../components/ListTable";
import { usePageActions } from "../utils/pageActions";

/** Clients & protocols, Logon, UAG, Global Entitlements. GET only. */
export type InsightsView = "clients" | "logon" | "uag" | "global";

const TITLES: Record<InsightsView, string> = {
  clients: "Clients & protocols",
  logon: "Logon breakdown",
  uag: "Unified Access Gateway",
  global: "Global Entitlement sessions"
};

const WORD: Record<ReachLevel, string> = { ok: "OK", warn: "Warn", down: "Down", unknown: "-" };

function pill(level?: ReachLevel | null): string {
  if (level === "ok") return "pill pill--ok";
  if (level === "warn") return "pill pill--warn";
  if (level === "down") return "pill pill--error";
  return "pill";
}

function noteClass(a: ReachAvailability): string {
  if (a === "error") return "infra-note infra-note--error";
  if (a === "not-permitted") return "infra-note infra-note--not-permitted";
  return "infra-note";
}

function dash(v?: string | number | null): string {
  return v == null || v === "" ? "-" : String(v);
}

function secs(v?: number | null): string {
  return v == null ? "-" : `${Math.round(v * 10) / 10}s`;
}

function NotConfigured({ what, missing }: { what: string; missing: string[] }) {
  return (
    <div className="infra-note insights-nc" role="status">
      <strong>{what}: not configured.</strong> Missing:
      <ul className="small">
        {missing.map((m) => (
          <li key={m}>{m}</li>
        ))}
      </ul>
    </div>
  );
}

const CLIENT_NAME: Record<string, string> = {
  WINDOWS: "Windows", MAC: "macOS", MACOS: "macOS", LINUX: "Linux", HTML5: "HTML Access", HTML_ACCESS: "HTML Access", BROWSER: "HTML Access",
  IOS: "iOS", ANDROID: "Android", CHROME: "ChromeOS", CHROMEOS: "ChromeOS", UNKNOWN: "Unknown"
};
function clientName(v?: string | null) {
  if (!v || v === "-") return "Unknown";
  const k = v.toUpperCase().replace(/[\s-]+/g, "_");
  return CLIENT_NAME[k] ?? v.replace(/_/g, " ").toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());
}
const STATE_COLOR: Record<string, string> = { CONNECTED: "#1f9d55", DISCONNECTED: "#d64545", IDLE: "#d4a106", PENDING: "#8a94a6" };
const PROTO_COLOR: Record<string, string> = { BLAST: "#5CCDE6", PCOIP: "#5B9BD5", RDP: "#B276D1" };

function slicesOf(rows: ReachCount[], kind: "state" | "protocol" | "client"): Slice[] {
  return rows.map((r) => ({
    key: r.key, label: kind === "client" ? clientName(r.key) : r.label || "Unknown", count: r.count,
    color: kind === "state" ? STATE_COLOR[r.key.toUpperCase()] : kind === "protocol" ? PROTO_COLOR[r.key.toUpperCase()] : undefined
  }));
}

/** Sessions by Gateway. Rows are grouped (UAGs first, then Connection Servers taking direct sessions), each with a
 * subtotal and sorted by sessions; every row has its bar, session count and % of all sessions. The name is always the host short
 * name with the pod underneath (IP in the tooltip); an address that matches nothing onboarded shows its reverse-DNS name + 'Not onboarded'. */
function GatewayBars({ rows, uags }: { rows: ReachCount[]; uags: ReachUagRow[] }) {
  const name = (r: ReachCount) => {
    if (/^direct$/i.test(r.key)) return r.label && !/^direct$/i.test(r.label) ? r.label : "Direct to Connection Server";
    if (r.label) return r.label.split(".")[0];
    const lk = r.key.toLowerCase();
    const hit = uags.find((u) => [u.host, u.name].some((x) => x && (x.toLowerCase() === lk || x.toLowerCase().split(".")[0] === lk.split(".")[0])));
    return (hit?.host || hit?.name || r.key).split(".")[0].toLowerCase();
  };
  const total = rows.reduce((n, r) => n + r.count, 0) || 1;
  const max = Math.max(1, ...rows.map((r) => r.count));
  const isCs = (r: ReachCount) => r.gwKind === "cs" || r.gwKind === "direct" || /^direct$/i.test(r.key);
  const groups = [
    { id: "uag", title: "UAGs", rows: rows.filter((r) => !isCs(r)) },
    { id: "cs", title: "Connection Servers (direct)", rows: rows.filter(isCs) }
  ].filter((g) => g.rows.length).map((g) => ({ ...g, rows: [...g.rows].sort((a, b) => b.count - a.count || name(a).localeCompare(name(b))), sum: g.rows.reduce((n, r) => n + r.count, 0) }));
  const pct = (n: number) => { const p = (100 * n) / total; return p > 0 && p < 1 ? "<1%" : `${Math.round(p)}%`; };
  return (
    <section className="ch-card cp-card" aria-label="Sessions by Gateway">
      <div className="ch-card__head"><h3 className="ch-card__title">Sessions by Gateway <span className="muted small">(sessions · % of all)</span></h3><span className="muted small">{rows.length} gateway{rows.length === 1 ? "" : "s"} · {rows.reduce((n, r) => n + r.count, 0).toLocaleString()} sessions</span></div>
      {groups.length ? groups.map((g) => (
        <div key={g.id} className="cp-gwg">
          <div className="cp-gwg__h"><span>{g.title}</span><span className="cp-gwg__sum" title={`Subtotal: ${g.sum.toLocaleString()} sessions`}>Subtotal <b>{g.sum.toLocaleString()}</b> <em>{pct(g.sum)}</em></span></div>
          <ol className="cp-gw2">
            {g.rows.map((r) => {
              const n = name(r);
              const tag = r.tag ?? (r.gwKind === "unmatched" || r.gwKind === "unknown" ? "Not onboarded" : null);
              return (
                <li key={r.key} title={`${n}${r.sub ? ` · ${r.sub}` : ""}${r.ip ? ` · ${r.ip}` : /^direct$/i.test(r.key) ? "" : ` · ${r.key}`}: ${r.count.toLocaleString()} sessions (${pct(r.count)})`}>
                  <span className="cp-gw2__n">
                    <span className="cp-gw2__nm">{n}{tag ? <span className="pill cp-gw2__tag">{tag}</span> : null}</span>
                    {r.sub ? <span className="cp-gw2__sub">{r.sub}</span> : null}
                  </span>
                  <span className="cp-gw__bar" aria-hidden="true"><i style={{ width: `${Math.max(2, (100 * r.count) / max)}%` }} /></span>
                  <b className="cp-gw2__v">{r.count.toLocaleString()}</b>
                  <em className="cp-gw2__p">{pct(r.count)}</em>
                </li>
              );
            })}
          </ol>
        </div>
      )) : <p className="muted small ch-empty">No sessions</p>}
    </section>
  );
}

type Version = ReachClientMix["versions"][number];
const VERSION_COLS: Col<Version>[] = [
  { key: "client", label: "Client", value: (v) => clientName(v.clientType) },
  { key: "ver", label: "Version", value: (v) => (v.version && v.version !== "-" ? v.version : "Unknown") },
  { key: "n", label: "Sessions", value: (v) => v.count, num: true },
  { key: "min", label: "Minimum", value: (v) => v.minVersion || "Not set" },
  { key: "st", label: "Status", value: (v) => (v.level === "unknown" ? "Unknown" : WORD[v.level]), render: (v) => <span className={pill(v.level)}>{v.level === "unknown" ? "Unknown" : WORD[v.level]}</span> },
];
type LogonPod = ReachLogonResponse["pods"][number];
const AVG_COLS: Col<LogonPod["averages"][number]>[] = [
  { key: "seg", label: "Segment", value: (a) => a.label },
  { key: "avg", label: "Average", value: (a) => a.averageSeconds ?? null, render: (a) => secs(a.averageSeconds), num: true },
  { key: "p90", label: "90th pct", value: (a) => a.p90Seconds ?? null, render: (a) => secs(a.p90Seconds), num: true },
  { key: "n", label: "Samples", value: (a) => a.samples, num: true },
];
const slowest = (r: LogonPod["rows"][number]) => r.segments.filter((s) => s.seconds != null).sort((a, b) => (b.seconds ?? 0) - (a.seconds ?? 0)).slice(0, 3)
  .map((s) => `${s.label} ${secs(s.seconds)}`).join(" · ") || "-";
const logonCols = (tz: string): Col<LogonPod["rows"][number] & { i: number }>[] => [
  { key: "t", label: `Time (${tz})`, value: (r) => r.timeCt ?? null },
  { key: "user", label: "User", value: (r) => r.user ?? null },
  { key: "total", label: "Total", value: (r) => r.totalSeconds ?? null, render: (r) => secs(r.totalSeconds), num: true },
  { key: "st", label: "Status", value: (r) => WORD[r.level], render: (r) => <span className={pill(r.level)}>{WORD[r.level]}</span> },
  { key: "slow", label: "Slowest segments", value: slowest },
];

function MixView({ mix, uags }: { mix: ReachClientMix; uags: ReachUagRow[] }) {
  return (
    <>
      <div className="cp-grid cp-grid--3">
        <Donut title="Protocol" slices={slicesOf(mix.protocols, "protocol")} size={120} />
        <Donut title="Client type" slices={slicesOf(mix.clientTypes, "client")} size={120} />
        <Donut title="Session state" slices={slicesOf(mix.states, "state")} size={120} />
      </div>
      <div className="cp-grid cp-grid--1"><GatewayBars rows={mix.gateways} uags={uags} /></div>
      <section className="pr-table">
        <h3 className="pr-table__title">
          Client versions{mix.outdatedClients ? <span className="pill pill--warn pr-table__sub">{mix.outdatedClients} below minimum</span> : null}
        </h3>
        <ListTable id="clients.versions" rows={mix.versions} cols={VERSION_COLS} rowKey={(v) => `${v.clientType}|${v.version}`} initialSort={{ key: "n", desc: true }}
          csvName="client-versions" empty="No client version data reported for these sessions" />
      </section>
    </>
  );
}

function ClientsView({ data }: { data: ReachClientsResponse }) {
  const [podId, setPodId] = useState("all");
  const [uags, setUags] = useState<ReachUagRow[]>([]);
  useEffect(() => {
    let live = true;
    fetchReachUag().then((r) => live && setUags(r.appliances ?? [])).catch(() => undefined);
    return () => { live = false; };
  }, []);
  const pod = data.pods.find((p) => p.podId === podId);
  const mix = podId === "all" ? data.total : pod?.mix;
  return (
    <>
      <div className="panel__actions insights-bar cp-bar">
        <select className="input cap-select" value={podId} onChange={(e) => setPodId(e.target.value)} aria-label="Pod">
          <option value="all">All Pods ({data.total.sessions} sessions)</option>
          {data.pods.map((p) => (
            <option key={p.podId} value={p.podId}>
              {p.podName}
              {p.availability === "not-connected" ? " (not connected)" : p.mix ? ` (${p.mix.sessions})` : ""}
            </option>
          ))}
        </select>
      </div>
      <ul className="cap-notes small">
        {data.pods
          .filter((p) => p.availability !== "ok" || p.note)
          .map((p) => (
            <li key={p.podId} className={noteClass(p.availability)}>
              <strong>{p.podName}</strong>: {p.note ?? "Not available."}
            </li>
          ))}
      </ul>
      {mix ? <MixView mix={mix} uags={uags} /> : <p className="small infra-empty">No session data for this Pod.</p>}
    </>
  );
}

function LogonView({ data }: { data: ReachLogonResponse }) {
  if (!data.configured) return <NotConfigured what="The logon breakdown (Timing Profiler)" missing={data.missing} />;
  return (
    <>
      {data.pods.map((p) => (
        <section key={p.podId} className="insights-pod">
          <h3 className="cap-h">
            {p.podName} <span className={pill(p.level)}>{WORD[p.level]}</span>
            <span className="muted infra-count"> {p.rows.length} logons</span>
          </h3>
          {p.note ? <p className={`small ${noteClass(p.availability)}`}>{p.note}</p> : null}
          {p.averages.some((a) => a.samples > 0) ? (
            <ListTable id="logon.avg" rows={p.averages.filter((a) => a.samples > 0)} cols={AVG_COLS} rowKey={(a) => a.key} initialSort={{ key: "avg", desc: true }}
              csvName={`logon-segments-${p.podName}`} />
          ) : null}
          {p.rows.length ? (
            <ListTable id="logon.rows" rows={p.rows.map((r, i) => ({ ...r, i }))} cols={logonCols(data.timeZoneLabel)} rowKey={(r) => `${r.sessionId ?? ""}|${r.i}`}
              initialSort={{ key: "t", desc: true }} csvName={`logons-${p.podName}`} />
          ) : null}
        </section>
      ))}
      <p className="muted small infra-foot">
        Warn at {data.warnSeconds}s, Down at {data.downSeconds}s total logon. Last {data.lookbackHours} h. Times in {data.timeZoneLabel}.
      </p>
    </>
  );
}

const SERVICE_ORDER = ["horizon", "blast", "pcoip", "tunnel", "udp-tunnel"];

function UagServices({ row }: { row: ReachUagRow }) {
  const services = [...(row.services ?? [])].sort((a, b) => SERVICE_ORDER.indexOf(a.key) - SERVICE_ORDER.indexOf(b.key));
  if (!services.length) return <span className="muted">-</span>;
  return (
    <span className="uag-services">
      {services.map((s) => (
        <span key={s.key} className={pill(s.level)} title={[s.statusLabel, s.reason].filter(Boolean).join(": ")}>
          {s.label}
          {s.sessions != null && s.key !== "horizon" ? ` ${s.sessions}` : ""}
        </span>
      ))}
    </span>
  );
}

function FieldList({ title, fields }: { title: string; fields: { label: string; value: string }[] }) {
  return (
    <section className="uag-detail__group">
      <h4>{title}</h4>
      <dl className="kv">
        {fields.map((f) => (
          <div key={f.label} className="kv__row">
            <dt>{f.label}</dt>
            <dd className={f.value === "Not reported" || f.value === "Not enabled" ? "muted" : undefined}>{f.value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

function UagDetailPanel({ host, onClose }: { host: string; onClose: () => void }) {
  const [detail, setDetail] = useState<ReachUagDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setDetail(null);
    setError(null);
    fetchReachUagDetail(host)
      .then((d) => live && setDetail(d))
      .catch((e) => live && setError(e instanceof Error ? e.message : "Couldn't read the UAG settings"));
    return () => {
      live = false;
    };
  }, [host]);
  return (
    <div className="card uag-detail" role="region" aria-label={`UAG details for ${host}`}>
      <div className="uag-detail__head">
        <h3 style={{ margin: 0 }}>
          {detail?.appliance.name ?? host} {detail ? <span className={pill(detail.appliance.level)}>{WORD[detail.appliance.level]}</span> : null}
        </h3>
        <button type="button" className="btn btn--ghost" onClick={onClose}>
          Close
        </button>
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      {!detail && !error ? <p className="muted small">Reading the UAG admin API…</p> : null}
      {detail ? (
        <>
          <p className="small" style={{ margin: "4px 0 8px" }}>
            <UagServices row={detail.appliance} />
          </p>
          <div className="uag-detail__grid">
            <FieldList title="System" fields={detail.system} />
            <FieldList title="Horizon settings" fields={detail.horizon} />
          </div>
          {detail.note ? <p className="muted small">{detail.note}</p> : null}
          <p className="muted small infra-foot">
            Read {detail.generatedAtCt}. {detail.sourceNote ?? ""}
          </p>
        </>
      ) : null}
    </div>
  );
}

function UagView({ data }: { data: ReachUagResponse }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <>
      {!data.configured ? <NotConfigured what="UAG health" missing={data.missing} /> : null}
      {data.appliances.length ? (
        <div className="table-wrap">
          <table className="data-table cap-table">
            <thead>
              <tr>
                <th>UAG</th>
                <th>Pod</th>
                <th>Env</th>
                <th>Status</th>
                <th>Health</th>
                <th>Edge services</th>
                <th className="num">Sessions</th>
                <th className="num">Authenticated</th>
                <th>Note</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.appliances.map((a) => (
                <tr key={a.host ?? a.name}>
                  <td title={a.host ?? undefined}>{a.name}</td>
                  <td>{dash(a.pod ?? a.site)}</td>
                  <td>{a.env === "Restricted" ? <span className="infra-chip infra-chip--warn">Restricted</span> : dash(a.env)}</td>
                  <td title={a.statusReason ?? undefined}>{a.availability === "not-configured" ? "Not configured" : dash(a.status)}</td>
                  <td>
                    <span className={pill(a.level)}>{WORD[a.level]}</span>
                  </td>
                  <td className="small">
                    <UagServices row={a} />
                  </td>
                  <td className="num">{dash(a.sessions)}</td>
                  <td className="num">{dash(a.authenticatedSessions)}</td>
                  <td className="small muted">{a.statusReason ?? a.note ?? ""}</td>
                  <td>
                    {a.host && a.availability !== "not-configured" ? (
                      <button type="button" className="btn btn--ghost btn--sm" onClick={() => setOpen(open === a.host ? null : a.host!)}>
                        {open === a.host ? "Hide" : "Details"}
                      </button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {open ? <UagDetailPanel host={open} onClose={() => setOpen(null)} /> : null}
      <p className="muted small infra-foot">
        Times in {data.timeZoneLabel}.
      </p>
    </>
  );
}

function GlobalView({ data }: { data: ReachGlobalSessionsResponse }) {
  return (
    <>
      {!data.restrictedConfigured ? <NotConfigured what="Restricted federation view" missing={data.missing} /> : null}
      {data.federations.map((f) => (
        <section key={f.key} className="insights-pod">
          <h3 className="cap-h">
            {f.label} {f.restricted ? <span className="infra-chip infra-chip--warn">Restricted</span> : null} <span className={pill(f.level)}>{WORD[f.level]}</span>
            <span className="muted infra-count">
              {" "}
              {f.sessions} sessions{f.sessionsWithoutEntitlement ? `, ${f.sessionsWithoutEntitlement} not on a Global Entitlement` : ""}
            </span>
          </h3>
          {f.note ? <p className={`small ${noteClass(f.availability)}`}>{f.note}</p> : null}
          {f.pods.length ? (
            <p className="small muted">
              {f.pods.map((p) => `${p.podName}: ${p.availability === "ok" ? `${p.sessions} sessions` : p.note ?? p.availability}`).join(" · ")}
            </p>
          ) : null}
          {f.entitlements.length ? (
            <div className="table-wrap">
              <table className="data-table cap-table">
                <thead>
                  <tr>
                    <th>Global Entitlement</th>
                    <th>Type</th>
                    <th className="num">Sessions</th>
                    <th className="num">Connected</th>
                    <th className="num">Disconnected</th>
                    <th>By Pod</th>
                    <th>Protocols</th>
                  </tr>
                </thead>
                <tbody>
                  {f.entitlements.map((e) => (
                    <tr key={e.id}>
                      <td title={e.id}>{e.name}</td>
                      <td>{e.kind === "application" ? "Application" : "Desktop"}</td>
                      <td className="num">{e.sessions}</td>
                      <td className="num">{e.connected}</td>
                      <td className="num">{e.disconnected}</td>
                      <td className="small">{e.byPod.map((p) => `${p.podName} ${p.sessions}`).join(" · ") || "-"}</td>
                      <td className="small">{e.protocols.map((p) => `${p.label} ${p.count}`).join(" · ") || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : f.availability === "ok" ? (
            <p className="small infra-empty">No Global Entitlements.</p>
          ) : null}
        </section>
      ))}
    </>
  );
}

type Loaded = {
  clients?: ReachClientsResponse;
  logon?: ReachLogonResponse;
  uag?: ReachUagResponse;
  global?: ReachGlobalSessionsResponse;
};

export function ReachInsightsPanel({ view }: { view: InsightsView }) {
  const [data, setData] = useState<Loaded>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (v: InsightsView) => {
    setBusy(true);
    setError(null);
    try {
      if (v === "clients") {
        const r = await fetchReachClients();
        setData((d) => ({ ...d, clients: r }));
      } else if (v === "logon") {
        const r = await fetchReachLogon();
        setData((d) => ({ ...d, logon: r }));
      } else if (v === "uag") {
        const r = await fetchReachUag();
        setData((d) => ({ ...d, uag: r }));
      } else {
        const r = await fetchReachGlobalSessions();
        setData((d) => ({ ...d, global: r }));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to load ${TITLES[v]}`);
    } finally {
      setBusy(false);
    }
  }, []);

  const current = data[view];
  useEffect(() => {
    if (!current) void load(view);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  usePageActions({ onRefresh: () => void load(view) });

  return (
    <div className="panel infra-page cap-panel">
      {error ? <div className="error banner">{error}</div> : null}
      {!current && busy ? <p className="small muted">Loading.</p> : null}
      {view === "clients" && data.clients ? <ClientsView data={data.clients} /> : null}
      {view === "logon" && data.logon?.configured ? <LogonTrends embedded /> : null}
      {view === "logon" && data.logon ? <LogonView data={data.logon} /> : null}
      {view === "uag" && data.uag ? <UagView data={data.uag} /> : null}
      {view === "global" && data.global ? <GlobalView data={data.global} /> : null}
    </div>
  );
}
