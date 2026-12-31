import { CriticalFlag } from "./CriticalPoolsPage";
import { usePodSessions } from "../hooks/usePodSessions";
import { MachinesTab } from "./MachinesTab";
import { sessionCols } from "./HelpdeskPage";
import { sessionHref } from "../utils/sessionLinks";
import type React from "react";
import { Suspense, useEffect, useMemo, useState } from "react";
import { Skeleton } from "../components/Skeleton";
import { fetchAlarms, fetchComponent, fetchGeLocalPools, fetchHistory, fetchImageChanges, fetchReachGlobalSessions, fetchReachUagDetail, peek } from "../api/client";
import type {
  AlarmRow,
  ComponentDetail,
  ComponentMembers,
  GeLocalPool,
  GeLocalPoolsResponse,
  ReachImageChange,
  HistorySeries,
  InfraTreeResponse,
  PodHealthReason,
  ReachField,
  ReachGeRow,
  ReachLevel,
  ReachUagDetail
} from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { safeExternalUrl } from "../utils/externalUrl";
import { PageTabs, type Badge } from "../components/Sidebar";
import { StatStrip, type Stat } from "../components/StatStrip";
import { ListTable, StatusIcon, type Col } from "../components/ListTable";
import { ServiceHealthCard } from "../components/ServiceHealth";
import { ServiceOverview, groupsFromRows, type SvoTile } from "../components/ServiceOverview";
import { upCount } from "../utils/serviceRows.ts";
import { LineChart, sumSeries, type Series } from "../charts/LineChart";
import { seriesColor } from "../charts/palette";
import { Activity as ActivityChart, type Metric } from "../charts/Activity";
import { DETAIL_KINDS, clusterHref, detailHref, detailTabs, findItem, hashFor, hashWith, healthHref, resolveTab, type DetailKind } from "../nav";
import { useEntities, useReachData } from "../utils/reachData";
import { RdsActions, useHdCanEnd } from "../components/HelpdeskActions";
import type { SessionRow } from "../types";
import { lazyPage } from "../utils/lazyPage";
import { PageActionsMenu } from "../components/PageActionsMenu";
import { usePageActions } from "../utils/pageActions";
import "../styles/session.css";
const EntitlementsTab = lazyPage(() => import("./DirectoryPage"), (m) => m.EntitlementsTab);
import { stamp, zoneLabel, zoned } from "../utils/tz";
import { geDetail } from "../lib/geDetail";
import { detailSessions, sessionCounts, sessionsFor } from "../lib/sessionMatch";

// These tabs load their own chunk the first time they open.
const loadHistoryViews = () => import("./HistoryViews");
const LogonTrends = lazyPage(loadHistoryViews, (m) => m.LogonTrends);
const ForecastView = lazyPage(loadHistoryViews, (m) => m.ForecastView);

type Props = { kind: DetailKind; id: string; tab?: string; tree: InfraTreeResponse | null };

const levelWord = (l?: ReachLevel | null) => (l === "ok" ? "Healthy" : l === "warn" ? "Warning" : l === "down" ? "Critical" : "No data");
const lv = (l?: ReachLevel | null): Stat["level"] => (l === "ok" || l === "warn" || l === "down" ? l : l === "unknown" ? "unknown" : undefined);
const pill = (l?: ReachLevel | null) => (l === "down" ? "pill--error" : l === "warn" ? "pill--warn" : l === "ok" ? "pill--ok" : "");

/** The GE's local pools (desktop pools, or application pools on farms) on every pod, with a totals row. */
function GeLocalPools({ ge }: { ge: ReachGeRow }) {
  const [r, setR] = useState<GeLocalPoolsResponse | null>(null);
  const [changes, setChanges] = useState<ReachImageChange[]>([]);
  const [err, setErr] = useState<string | null>(null);
  const app = /app/i.test(ge.kind);
  useEffect(() => {
    let live = true;
    setChanges([]);
    fetchGeLocalPools(ge.id, app ? "application" : "desktop", ge.poolIds).then((x) => {
      if (!live) return;
      setR(x);
      if (!app) void fetchImageChanges(x.rows.map((p) => p.id)).then((v) => live && setChanges(v.rows)).catch(() => undefined);
    }).catch((e: Error) => live && setErr(e.message || "Couldn't read the local pools."));
    return () => { live = false; };
  }, [ge.id, app, ge.poolIds]);
  if (err) return <div className="card muted small" role="status">{err}</div>;
  if (!r) return <Skeleton variant="card" />;
  const t = r.totals;
  const n = (v: number | null | undefined) => (v == null ? "–" : v.toLocaleString());
  const p = (v: number | null | undefined) => (v == null ? "–" : `${v}%`);
  const cols: { k: string; label: string; num?: boolean; wrap?: boolean; v: (x: GeLocalPool) => React.ReactNode; tot?: React.ReactNode }[] = [
    { k: "name", label: app ? "Pool / farm" : "Pool", v: (x) => <><StatusIcon level={x.level} /> <a className="rl-link" href={detailHref(x.kind, x.id)} title={x.name}>{x.name}</a></>, tot: <><StatusIcon level={t.level} /> <b>Total</b></> },
    { k: "pod", label: "Pod", v: (x) => <a className="rl-link" href={detailHref("pod", x.podId)}>{x.pod}</a>, tot: `${t.pods} pods` },
    { k: "env", label: "Env", v: (x) => x.env ?? "–", tot: r.envs.join(" / ") || "–" },
    { k: "type", label: "Type", wrap: true, v: (x) => x.type ?? "–" },
    { k: "state", label: "State", wrap: true, v: (x) => x.state ?? "–" },
    { k: "image", label: "Image", wrap: true, v: (x) => {
      const current = x.image?.snapshot ?? x.image?.snapshotId ?? x.image?.parentVm ?? x.image?.parentVmId;
      const pending = x.pendingImage?.snapshot ?? x.pendingImage?.snapshotId;
      return <span title={[x.image?.parentVm, current, pending && `Pending: ${pending}`].filter(Boolean).join(" · ") || undefined}>
        {current ?? "–"}{x.imageDrift ? <span className="pill pill--warn">Drift</span> : null}{pending && pending !== current ? ` → ${pending}` : ""}
      </span>;
    }, tot: r.imageDrift ? `${r.imageVariants} variants` : r.imageVariants === 1 ? "Aligned" : "–" },
    { k: "machines", label: app ? "Hosts" : "Configured", num: true, v: (x) => n(x.machines), tot: n(t.machines) },
    { k: "available", label: "Available", num: true, v: (x) => n(x.available), tot: n(t.available) },
    { k: "inUse", label: app ? "Sessions" : "In use", num: true, v: (x) => n(x.inUse), tot: n(t.inUse) },
    { k: "used", label: "% used", num: true, v: (x) => p(x.usedPercent), tot: p(t.usedPercent) },
    { k: "conn", label: "Conn. / disc.", num: true, v: (x) => `${n(x.connected)} / ${n(x.disconnected)}`, tot: `${n(t.connected)} / ${n(t.disconnected)}` },
    { k: "prob", label: "Problem", num: true, v: (x) => n(x.problemMachines), tot: n(t.problemMachines) },
    { k: "max", label: "Max / spare", num: true, v: (x) => (x.maxMachines == null && x.spareMachines == null ? "–" : `${n(x.maxMachines)} / ${n(x.spareMachines)}`), tot: `${n(t.maxMachines)} / ${n(t.spareMachines)}` },
    { k: "health", label: "Health", v: (x) => <span className="gelp__h" title={x.health.join("; ") || undefined}>{x.health.join("; ") || "OK"}</span> }
  ];
  const delta = (x: ReachImageChange, metric: string, suffix = "") => {
    const k = x.kpis24h?.[metric];
    return !k || (k.before == null && k.after == null) ? "–" : `${k.before ?? "–"} → ${k.after ?? "–"}${suffix}`;
  };
  return (<>
    <section className="ch-card gelp" aria-label="Local Pools">
      <header className="ch-card__head"><h3 className="ch-card__title">Local Pools</h3>{r.updatedCt ? <span className="muted small">{r.updatedCt}</span> : null}</header>
      {r.rows.length === 0 ? <p className="muted small">No local pools</p> : (
        <div className="gelp__wrap">
          <table className="gelp__t">
            <thead><tr>{cols.map((c) => <th key={c.k} className={c.num ? "num" : undefined} scope="col">{c.label}</th>)}</tr></thead>
            <tbody>{r.rows.map((x) => <tr key={x.podId + (x.poolId ?? x.id)}>{cols.map((c) => <td key={c.k} className={c.num ? "num" : c.wrap ? "gelp__wr" : undefined}>{c.v(x)}</td>)}</tr>)}</tbody>
            <tfoot><tr>{cols.map((c) => <td key={c.k} className={c.num ? "num" : undefined}>{c.tot ?? ""}</td>)}</tr></tfoot>
          </table>
        </div>
      )}
    </section>
    {!app && changes.length ? <section className="ch-card gelp" aria-label="Image changes">
      <header className="ch-card__head"><h3 className="ch-card__title">Image changes · 30 days</h3></header>
      <div className="gelp__wrap"><table className="gelp__t">
        <thead><tr><th>Changed</th><th>Pool</th><th>Pod</th><th>Snapshot</th><th>Sessions · 24h</th><th>Free · 24h</th></tr></thead>
        <tbody>{changes.map((x) => <tr key={x.id}><td>{x.changed ?? stamp(x.changedMs)}</td><td>{x.poolName ?? x.poolId}</td><td>{x.podName ?? x.podId ?? "–"}</td>
          <td>{x.beforeSnapshotId ?? "–"} → {x.afterSnapshotId ?? "–"}</td><td>{delta(x, "sessions")}</td><td>{delta(x, "free", "%")}</td></tr>)}</tbody>
      </table></div>
    </section> : null}
  </>);
}

/**
 * Component page: title, horizontal tabs, an Overview card beside Activity (4 Hours), then collapsible key/value sections.
 * Reads the last poll, stored history and the alarm list. Opening a page never calls Horizon.
 */
/** The display name for a GUID from the health tree the sidebar already has, so a title never shows a bare id. */
export function treeName(tree: InfraTreeResponse | null, id: string): { name: string; pod?: string | null } | null {
  const want = id.toLowerCase();
  for (const e of tree?.envs ?? []) for (const t of e.types) for (const it of t.items) if (it.id.toLowerCase() === want || it.name.toLowerCase() === want) return { name: it.name, pod: it.pod };
  return null;
}

/** Enable / Disable an RDS host (Help Desk actions); farm, pod and state from the last poll. */
function RdsBar({ id, name }: { id: string; name: string }) {
  const on = useHdCanEnd();
  const { data, reload } = useReachData(on ? { capacity: true } : {});
  const h = useEntities(data).rds.find((r) => r.id.toLowerCase() === id.toLowerCase());
  if (!on || !h) return null;
  return <RdsActions h={{ id: h.id, name: h.name || name, farm: h.farm, enabled: h.enabled, podId: h.podId, podName: h.podName }} onDone={() => window.setTimeout(() => void reload(), 3000)} />;
}

export function ComponentPage({ kind, id, tab, tree }: Props) {
  const can = useCan();
  const meta = DETAIL_KINDS[kind];
  const parent = findItem(meta.parent);
  const canSessions = can("helpdesk.read");
  const tabs = detailTabs(kind, canSessions, can);
  const want = resolveTab(kind, tab) ?? "summary";
  const active = tabs.some((t) => t.id === want) ? want : "summary";
  const [d, setD] = useState<ComponentDetail | null>(() => (kind === "ge" ? null : peek(() => fetchComponent(kind, id)) ?? null));
  const [error, setError] = useState<string | null>(null);
  const [geRow, setGeRow] = useState<ReachGeRow | null>(null);

  useEffect(() => {
    let stop = false;
    setD(kind === "ge" ? null : peek(() => fetchComponent(kind, id)) ?? null);
    setError(null);
    const load =
      kind === "ge"
        ? fetchReachGlobalSessions().then((r) => {
            for (const f of r.federations)
              for (const g of f.entitlements) if (g.id.toLowerCase() === id.toLowerCase() || g.name.toLowerCase() === id.toLowerCase()) { if (!stop) setGeRow(g); return geDetail(f, g, r.generatedAtCt ?? null); }
            throw new Error("This Global Entitlement has no sessions in the last read.");
          })
        : fetchComponent(kind, id);
    load.then((x) => !stop && setD(x)).catch((e: Error) => !stop && setError(e.message && !/^Request failed \(\d+\)$/.test(e.message) ? e.message : "Details for this component couldn't be read. Try again after the next poll."));
    return () => {
      stop = true;
    };
  }, [kind, id]);

  const fromTree = treeName(tree, id);
  const name = d?.name && d.name !== id ? d.name : fromTree?.name ?? d?.name ?? id;
  // An internal GUID under the title is noise; it stays in the name's tooltip.
  const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
  const secondary = name.toLowerCase() !== id.toLowerCase() && !guid ? id : null;
  const where = d?.pod || d?.env ? [d?.pod, d?.env && !(d?.pod ?? "").toLowerCase().replace(/[^a-z]/g, "").endsWith(d.env.toLowerCase().replace(/[^a-z]/g, "")) ? d.env : null].filter(Boolean).join(" · ") : fromTree?.pod ?? null;
  const pageLinks = [
    ...(d?.links ?? []).map((l) => ({ label: l.label, url: l.url, group: "Open in" })),
    ...((kind === "pool" || kind === "ge") && d ? [{ label: "Usage report", url: hashWith({ page: "reports", tab: "pool" }, { t: `${kind}:${d.id}` }) }] : [])
  ];
  usePageActions(pageLinks.length ? { links: pageLinks } : null);
  useEffect(() => {
    document.title = `${name} · ${meta.label}`;
  }, [name, meta.label]);
  return (
    <div className="hd-cp">
      <div className="hd-cp__head">
        <h1 className="hd-page-head__title hd-cp__title">
          <StatusIcon level={lv(d?.level) ?? "unknown"} title={levelWord(d?.level)} />
          <span className="hd-cp__kind">{meta.label}:</span> <span className="hd-cp__name" title={guid && name !== id ? `${name} · ${id}` : name ?? undefined}>{kind === "uag" && typeof name === "string" && /^[a-z]/i.test(name) && name.includes(".") ? name.split(".")[0] : name}</span>
          {where && where !== name ? <span className="hd-cp__where">{where}</span> : null}
          {parent ? <a className="hd-cp__back" href={hashFor({ page: meta.parent, tab: meta.parentTab })}>All {meta.label}s</a> : null}
        </h1>
        <div className="hd-page-head__slot">{kind === "ge" && typeof name === "string" ? <CriticalFlag id={id} name={name} /> : null}<PageActionsMenu /></div>
      </div>
      {secondary ? <div className="hd-cp__id muted small" title="Identifier">{secondary}</div> : null}
      <PageTabs label={`${meta.label} views`} tabs={tabs} active={active} badges={issueBadge(d)} hrefFor={(t) => detailHref(kind, id, t === "summary" ? undefined : t)} />
      {error ? (
        <div className="card muted small" role="status">{error}</div>
      ) : !d ? (
        <Skeleton variant="card" />
      ) : active === "summary" ? (
        <>
          {d.detailError ? <div className="card muted small" role="status">{d.detailError}</div> : null}
          {kind === "rds" ? <RdsBar id={d.id} name={typeof name === "string" ? name : d.id} /> : null}
          <Summary d={d} kind={kind} />
        </>
      ) : active === "localpools" && kind === "ge" ? (
        geRow ? <GeLocalPools ge={geRow} /> : <Skeleton variant="card" />
      ) : active === "machines" && (kind === "pool" || kind === "farm") ? (
        <MachinesTab kind={kind} id={d.id} />
      ) : active === "entitlements" && (kind === "pool" || kind === "farm" || kind === "ge") ? (
        <Suspense fallback={<Skeleton variant="card" />}><EntitlementsTab kind={kind} id={d.id} /></Suspense>
      ) : active === "members" ? (
        <Members m={d.members} podId={d.podId} />
      ) : active === "services" ? (
        kind === "uag" ? <UagTables host={d.id} which="edge" /> : kind === "cs" ? <CsServices d={d} /> : <ServiceHealthCard title="Services" rows={d.serviceHealth ?? []} secondaryLabel="Detail" />
      ) : active === "sessions" ? (
        <Sessions d={d} />
      ) : active === "activity" ? (
        <Activity prefix={d.historyPrefix} name={name} />
      ) : active === "logon" ? (
        <Suspense fallback={<Skeleton variant="card" />}><LogonTrends pool={d.id} embedded /></Suspense>
      ) : active === "forecast" && (kind === "pool" || kind === "vcenter") ? (
        <Suspense fallback={<Skeleton variant="card" />}><ForecastView kind={kind} id={d.id} /></Suspense>
      ) : active === "alarms" ? (
        <Alarms d={d} />
      ) : active === "issues" && kind === "esxi" ? (
        <Issues d={d} />
      ) : active === "firmware" && kind === "esxi" ? (
        <Firmware d={d} />
      ) : (
        <Config d={d} kind={kind} />
      )}
    </div>
  );
}

const metricsFor = (kind: DetailKind): Metric[] =>
  kind === "esxi" ? [{ key: "vms", label: "VMs" }]
    : kind === "datastore" ? [{ key: "free", label: "Free %" }]
    : kind === "rds" ? [{ key: "sessions", label: "Sessions" }, { key: "load", label: "Load %" }]
    : kind === "uag" ? [{ key: "sessions", label: "Sessions" }]
    : [{ key: "sessions", label: "Sessions" }, { key: "problems", label: "Problem Machines" }, { key: "alarms", label: "Alarms" }];

/** Per-poll vCenter activity by type (Horizon machine states by vCenter), stacked. */
const VC_ACT_METRICS: Metric[] = [{ key: "act_prov", label: "Provisioning" }, { key: "act_power", label: "Power" }, { key: "act_image", label: "Push image" }, { key: "act_error", label: "Errors" }];

/** Every detail page with sessions gets the same Session trend beside Overview (1h / 4h / 24h / 7d). */
const SESSION_KINDS = new Set<DetailKind>(["pod", "pool", "farm", "ge", "rds", "cs", "uag"]);
const SESSION_METRICS: Metric[] = [{ key: "active", label: "Active/Connected" }, { key: "disconnected", label: "Disconnected" }, { key: "sessions", label: "Total" }];
/** A Connection Server's trend is its connections, peak and tunnel (monitor connection-servers). */
const CS_METRICS: Metric[] = [{ key: "sessions", label: "Connections", line: true }, { key: "peak", label: "Peak", line: true }, { key: "tunnel", label: "Tunnel", line: true }];
/** A gateway's trend is per protocol (monitor/gateways or the UAG admin API), not active / disconnected. */
// Every protocol is a line; Total before its first sample is Blast + PCoIP (a Tunnel session also carries one of those).
const UAG_METRICS: Metric[] = [{ key: "sessions", label: "Total", line: true, fillFrom: ["blast", "pcoip"] }, { key: "blast", label: "Blast", line: true }, { key: "pcoip", label: "PCoIP", line: true }, { key: "tunnel", label: "Tunnel", line: true }];

function issueBadge(d: ComponentDetail | null): Partial<Record<string, Badge>> {
  const rows = (d?.serviceHealth ?? []).filter((s) => (s.key.startsWith("sensor:") || s.key === "ome") && s.level && s.level !== "ok");
  if (!rows.length) return {};
  return { issues: { count: rows.length, level: rows.some((s) => s.level === "down") ? "down" : "warn" } };
}

function Issues({ d }: { d: ComponentDetail }) {
  const sensors = (d.serviceHealth ?? []).filter((s) => s.key.startsWith("sensor:") && s.level && s.level !== "ok");
  const ome = (d.serviceHealth ?? []).find((s) => s.key === "ome" && s.level && s.level !== "ok");
  const count = (d.serviceHealth ?? []).find((s) => s.key === "hw-count");
  return (
    <section className="ch-card" aria-label="Issues">
      <header className="ch-card__head">
        <h3 className="ch-card__title">Issues</h3>
        {count ? <span>{count.label} {count.status}</span> : null}
      </header>
      <table className="data-table">
        <thead><tr><th>Sensor</th><th>State</th><th>Type</th><th>Reading</th></tr></thead>
        <tbody>
          {ome ? <tr><td>Dell OME</td><td><StatusIcon level={ome.level} /> {ome.status}</td><td>–</td><td>{ome.reason || "–"}</td></tr> : null}
          {sensors.map((s) => (
            <tr key={s.key}>
              <td>{s.label}</td>
              <td><StatusIcon level={s.level} /> {s.status}</td>
              <td>{s.secondary || "–"}</td>
              <td>{s.reason || "–"}</td>
            </tr>
          ))}
          {!sensors.length && !ome ? <tr><td colSpan={4}>No sensor problems</td></tr> : null}
        </tbody>
      </table>
    </section>
  );
}

function Summary({ d, kind }: { d: ComponentDetail; kind: DetailKind }) {
  const rows = [
    { label: "Health", value: levelWord(d.level), level: lv(d.level) },
    ...d.overview.map((o) => ({ label: o.label, value: o.sub ? `${o.value} (${o.sub})` : String(o.value), level: lv(o.level), hint: o.hint ?? undefined })),
    { label: "Open alarms", value: String(d.openAlarms), level: d.openAlarms ? "warn" : null },
    { label: "Updated", value: d.updatedCt ? (/\s[A-Z]{2,4}$/.test(d.updatedCt) ? d.updatedCt : `${d.updatedCt} ${zoneLabel()}`) : kind === "uag" ? "Gateway monitor" : "Waiting for the first poll", level: null }
  ];
  const issues = d.health.filter((h) => h.level !== "ok");
  return (
    <>
      <div className={d.historyPrefix ? "cp-top" : "cp-top cp-top--solo"}>
        <section className="ch-card cp-ov" aria-label="Overview">
          <header className="ch-card__head"><h3 className="ch-card__title">Overview</h3></header>
          <table className="cp-ov__t">
            <colgroup><col className="cp-ov__c1" /><col /></colgroup>
            <tbody>
              {rows.map((r) => (
                <tr key={r.label}>
                  <th scope="row">{r.label}</th>
                  <td title={"hint" in r && r.hint ? r.hint : typeof r.value === "string" ? r.value : undefined}>
                    {r.level ? <StatusIcon level={r.level} /> : null} {r.label === "Cluster" && kind === "esxi" && d.podId && r.value && r.value !== "–"
                      ? <a className="rl-link" href={detailHref("cluster", `${d.podId}|${r.value}`)}>{r.value}</a>
                      : r.label === "Health" && d.healthReasons?.length ? <HealthWhy word={r.value} reasons={d.healthReasons} />
                      : r.value}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {d.links.length ? (
            <p className="cp-ov__links">
              {d.links.map((l) => {
                const url = safeExternalUrl(l.url);
                return url ? <a key={url} href={url} target="_blank" rel="noopener noreferrer" className="hd-cp__link">{l.label} ↗</a> : null;
              })}
            </p>
          ) : null}
        </section>
        {d.historyPrefix ? (
          SESSION_KINDS.has(kind) ? (
            <ActivityChart prefix={d.historyPrefix} metrics={kind === "uag" ? UAG_METRICS : kind === "cs" ? CS_METRICS : SESSION_METRICS} title={kind === "cs" ? "Connection trend" : "Session trend"} initialHours={kind === "cs" ? 24 : 4} height={220} xLabel={zoned("Time")} />
          ) : (
            kind === "vcenter" ? (
              d.activitySource ? <ActivityChart prefix={d.historyPrefix} metrics={VC_ACT_METRICS} title="Activity" height={220} stacked yLabel="Machines" quiet />
                : <div className="ch-card cp-nostate"><h3 className="ch-card__title">Activity</h3><p className="ch-empty muted">No vCenter credential</p></div>
            ) : <ActivityChart prefix={d.historyPrefix} metrics={metricsFor(kind)} title={kind === "datastore" ? "Free space" : kind === "esxi" ? "VMs" : "Activity"} initialHours={kind === "esxi" ? 24 : 4} height={220} xLabel={zoned("Time")} yLabel={kind === "esxi" ? "VMs" : undefined} />
          )
        ) : null}
      </div>
      <Section title="Health Checks">
        <ul className="hd-checks">
          {(issues.length ? issues : d.health).slice(0, 12).map((h, i) => {
            const href = kind === "pod" ? healthHref(h.code) : null;
            return (
              <li key={i}>
                <StatusIcon level={lv(h.level) ?? "unknown"} />{" "}
                {href ? <a className="hd-checks__txt rl-link" href={href} title={h.label}>{h.label}</a>
                  : <span className="hd-checks__txt" title={h.label}>{h.label}</span>}
              </li>
            );
          })}
          {!d.health.length ? <li className="muted">No checks in the last poll.</li> : null}
        </ul>
      </Section>
      {d.metrics ? <HostMetrics d={d} /> : null}
      {(d.tables ?? []).map((t) => (
        <Section key={t.title} title={t.title}><Members m={t} /></Section>
      ))}
      {d.config.map((c) => (
        <FieldTable key={c.title} title={c.title} rows={c.rows} />
      ))}
    </>
  );
}

/** Pod Health word plus the failing Health rules, each linked to its component list. */
function HealthWhy({ word, reasons }: { word: string; reasons: PodHealthReason[] }) {
  return (
    <>
      {word}:{" "}
      {reasons.slice(0, 3).map((x, i) => {
        const href = healthHref(x.code);
        const txt = `${x.label}: ${x.summary || x.statusLabel}`;
        return (
          <span key={x.label}>
            {i ? "; " : null}
            {href ? <a className="rl-link" href={href}>{txt}</a> : txt}
          </span>
        );
      })}
    </>
  );
}

/** CPU and memory tiles (sustained amber / red from Settings > Alarms) with a 24h / 7d trend. */
function HostMetrics({ d }: { d: ComponentDetail }) {
  const m = d.metrics!;
  const tile = (label: string, v: number | null, lvl: string | null | undefined) => {
    const level = v == null ? "na" : lvl === "down" || lvl === "critical" ? "down" : lvl === "warn" ? "warn" : "ok";
    return (
      <div className={`sv-tile sv-tile--${level}`}>
        <div className="sv-tile__label">{label}</div>
        <div className="sv-tile__value">{v == null ? "—" : <>{Math.round(v)}<small> %</small></>}</div>
      </div>
    );
  };
  const has = m.cpuPercent != null || m.memoryPercent != null;
  if (!has) return null; // No empty "—" tiles when Horizon does not report CPU/memory
  return (
    <Section title="CPU and memory">
      <div className="cp-metrics">
        {tile("CPU", m.cpuPercent, m.cpuLevel)}
        {tile("Memory", m.memoryPercent, m.memoryLevel)}
      </div>
      {d.historyPrefix ? <ActivityChart prefix={d.historyPrefix} metrics={[{ key: "cpu", label: "CPU %" }, { key: "mem", label: "Memory %" }]} title="CPU and memory" initialHours={24} height={200} yLabel="Percent" xLabel={zoned("Time")} /> : null}
    </Section>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <details className="cp-sec" open>
      <summary className="cp-sec__head">{title}</summary>
      <div className="cp-sec__body">{children}</div>
    </details>
  );
}

function Firmware({ d }: { d: ComponentDetail }) {
  const ome = d.ome;
  const hw = (d.serviceHealth ?? []).find((r) => r.key === "hw");
  const horizon = d.overview.find((s) => s.label === "Status");
  if (!ome || ome.state === "off") return <div className="card muted small">Off</div>;
  if (ome.state === "unread") return <div className="card muted small">{ome.error || "Not read yet"}</div>;
  if (ome.state === "unmatched") return <div className="card muted small">{ome.error || "No Dell OME server for this host"}</div>;
  const facts = [
    ["Service tag", ome.serviceTag], ["Model", ome.model], ["Power", ome.power], ["Connection", ome.connection],
    ["iDRAC", ome.idracAddress], ["OME", ome.source], ["Read", ome.ageMin != null ? `${ome.ageMin} min ago` : null]
  ].filter((x) => x[1] != null && x[1] !== "");
  return (
    <>
      <div className="panel">
        <table className="data-table">
          <thead><tr><th>Source</th><th>Health</th></tr></thead>
          <tbody>
            <tr><td>Horizon</td><td>{horizon?.value ?? "—"}</td></tr>
            <tr><td>vCenter</td><td>{hw?.status ?? "Not read"}</td></tr>
            <tr><td>Dell OME</td><td><StatusIcon level={lv(ome.level) ?? "unknown"} /> {ome.status ?? "—"}</td></tr>
          </tbody>
        </table>
      </div>
      {facts.length ? (
        <div className="panel">
          <table className="data-table">
            <tbody>{facts.map(([k, v]) => {
              const url = k === "iDRAC" ? safeExternalUrl(ome.idracUrl) : null;
              return <tr key={k}><th scope="row">{k}</th><td>{url ? <a href={url} target="_blank" rel="noopener noreferrer">{v} ↗</a> : v}</td></tr>;
            })}</tbody>
          </table>
        </div>
      ) : null}
      {ome.firmwareError ? <div className="card muted small">{ome.firmwareError}</div> : null}
      {!ome.firmware.length ? <div className="card muted small">No firmware inventory</div> : (
        <div className="panel">
          <table className="data-table">
            <thead><tr><th aria-label="Health" /><th>Component</th><th>Version</th><th>Installed</th></tr></thead>
            <tbody>
              {ome.firmware.map((f) => (
                <tr key={f.name + f.version}>
                  <td><span className={`hd-tree__dot hd-tree__dot--${lv(f.level) ?? "unknown"}`} role="img" aria-label={levelWord(f.level)} /></td>
                  <td>{f.name}</td><td>{f.version}</td><td>{f.installed ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

type HostHw = {
  id?: string; name: string;
  metrics?: { cpuCores?: number | null; memoryGb?: number | null; maintenance?: boolean | null };
  hardware?: {
    version?: string | null; build?: string | null; vendor?: string | null; model?: string | null;
    connection?: string | null; power?: string | null; maintenance?: boolean | null; uptimeDays?: number | null;
    managementIp?: string | null; sensors?: { level?: string }[];
  };
};

type MemberRow = ComponentMembers["rows"][number] & { host?: HostHw };

function Members({ m, podId }: { m: ComponentMembers | null; podId?: string | null }) {
  const { data } = useReachData({ infra: true });
  const e = useEntities(data);
  const rows = useMemo(() => {
    if (!m) return [];
    const hosts = e.esxi as HostHw[];
    return m.rows.map((r) => ({
      ...r,
      host: r.kind === "esxi" ? hosts.find((h) => (r.id && (h.id === r.id || h.name === r.id)) || h.name === r.cells[0]) : undefined,
    }));
  }, [m, e.esxi]);
  const cols = useMemo(() => {
    if (!m) return [];
    const cell = (r: MemberRow, i: number) => (r.cells[i] == null || r.cells[i] === "" ? "" : String(r.cells[i]));
    const hw = (r: MemberRow) => r.host?.hardware;
    const base: Col<MemberRow>[] = [
      { key: "status", label: "", width: 36, value: (r) => r.level ?? "", render: (r) => (r.level ? <StatusIcon level={r.level} /> : null) },
      ...m.columns.map((label, i): Col<MemberRow> => ({
        key: "c" + i, label, num: /%|vms|cpu|mem|session|load|peak|tunnel|connection/i.test(label),
        value: (r) => cell(r, i),
        render: (r) => {
          const c = cell(r, i) || "–";
          const hh = i === 0 && r.kind === "health" ? healthHref(r.id) : null;
          if (hh) return <a className="rl-link" href={hh}>{c}</a>;
          if (i === 0 && r.kind && DETAIL_KINDS[r.kind as DetailKind] && (r.id || c !== "–"))
            return <a className="rl-link" href={detailHref(r.kind as DetailKind, r.id || c)}>{c}</a>;
          if (label === "Cluster" && podId && c !== "–") return <a className="rl-link" href={clusterHref(podId, c)}>{c}</a>;
          return c;
        },
      })),
    ];
    if (!m.rows.some((r) => r.kind === "esxi")) return base;
    const text = (v: unknown) => (v == null || v === "" ? "" : String(v));
    const extra: Col<MemberRow>[] = [
      { key: "version", label: "Version", secondary: true, value: (r) => text(hw(r)?.version) },
      { key: "build", label: "Build", secondary: true, value: (r) => text(hw(r)?.build) },
      { key: "cores", label: "Cores", num: true, secondary: true, value: (r) => r.host?.metrics?.cpuCores ?? null },
      { key: "ram", label: "RAM (GB)", num: true, secondary: true, value: (r) => r.host?.metrics?.memoryGb ?? null },
      { key: "vendor", label: "Vendor", secondary: true, value: (r) => text(hw(r)?.vendor) },
      { key: "model", label: "Model", secondary: true, value: (r) => text(hw(r)?.model) },
      { key: "connection", label: "Connection", secondary: true, value: (r) => text(hw(r)?.connection) },
      { key: "power", label: "Power", secondary: true, value: (r) => text(hw(r)?.power) },
      { key: "maint", label: "Maintenance", secondary: true, value: (r) => (hw(r)?.maintenance == null && r.host?.metrics?.maintenance == null ? "" : (hw(r)?.maintenance || r.host?.metrics?.maintenance ? "Yes" : "No")) },
      { key: "uptime", label: "Uptime (days)", num: true, secondary: true, value: (r) => hw(r)?.uptimeDays ?? null },
      { key: "ip", label: "Management IP", secondary: true, value: (r) => text(hw(r)?.managementIp) },
      { key: "sensors", label: "Sensors", num: true, secondary: true,
        value: (r) => (hw(r)?.sensors ?? []).filter((s) => s.level === "warn" || s.level === "down").length,
        render: (r) => { const all = hw(r)?.sensors?.length ?? 0; const n = (hw(r)?.sensors ?? []).filter((s) => s.level === "warn" || s.level === "down").length; return all ? `${n} of ${all}` : "–"; } },
    ];
    return [...base, ...extra];
  }, [m, podId]);
  if (!m || !m.rows.length) return <div className="card muted small">{m?.note ?? "Nothing to list."}</div>;
  return (
    <>
      <ListTable id={"cp.members." + m.title} rows={rows} cols={cols} rowKey={(r) => (r.id || r.cells[0] || "") + (r.cells[1] || "")}
        initialSort={{ key: "c0" }} csvName={m.title} empty="Nothing to list."
        rowHref={(r) => r.kind === "health" ? healthHref(r.id) : (r.kind && DETAIL_KINDS[r.kind as DetailKind] && (r.id || r.cells[0]) ? detailHref(r.kind as DetailKind, r.id || String(r.cells[0])) : null)} />
      {m.truncated ? <p className="muted small">Showing the first {m.rows.length}.</p> : null}
      {m.note ? <p className="muted small">{m.note}</p> : null}
    </>
  );
}

const SESSION_COLS = sessionCols();

function Sessions({ d }: { d: ComponentDetail }) {
  // Per-pod sessions (poll cache, then a live read through each pod's acting primary).
  const { data, refreshing, error } = usePodSessions(d.kind === "pod" ? [d.id] : []);
  const rows = data?.sessions ?? null;
  // One matcher (lib/sessionMatch) for every kind; a GE matches by its local pools because Horizon sessions carry no GE id.
  const mine = useMemo(() => (rows ? sessionsFor(rows, d) : []), [rows, d]);
  const failed = (data?.pods ?? []).filter((p) => p.state === "timeout" || p.state === "error" || p.state === "none");
  if (!rows) return error ? <div className="card muted small">{error}</div> : <div className="card muted small">Loading sessions…</div>;
  if (!mine.length && failed.length && !data?.pods.some((p) => p.state === "ok" || p.state === "cache")) return <div className="card muted small">Sessions unavailable: {failed.map((p) => p.podName).join(", ")}</div>;
  const c = sessionCounts(mine);
  const shown = detailSessions(d.overview);
  const label = DETAIL_KINDS[d.kind as DetailKind]?.label ?? "component";
  const unread = failed.map((p) => (p.detail ? `${p.podName} (${p.detail})` : p.podName)).join(", ");
  const blocked = !mine.length && failed.length > 0;
  return (
    <>
      <StatStrip
        stats={blocked ? [
          { label: "Sessions", value: shown != null ? shown.toLocaleString() : "—" },
          { label: "Connected", value: "—" },
          { label: "Disconnected", value: "—" },
          { label: "Not read", value: failed.map((p) => p.podName).join(", ") }
        ] : [
          { label: "Sessions", value: c.sessions.toLocaleString() },
          { label: "Connected", value: c.connected.toLocaleString() },
          { label: "Disconnected", value: c.disconnected.toLocaleString() },
          ...(refreshing ? [{ label: "Refreshing", value: "…" }] : data?.mode === "cache" ? [{ label: "Source", value: "Last poll" }] : [])
        ]}
      />
      {blocked ? <div className="card" role="status">Not read: {unread}</div> : mine.length ? (
        <ListTable id={"cp.sessions." + d.kind} rows={mine} cols={SESSION_COLS} rowKey={(r: SessionRow) => r.id} initialSort={{ key: "user" }} csvName="sessions" rowHref={sessionHref} />
      ) : (
        <div className="card muted small">No sessions on this {label} right now.</div>
      )}
    </>
  );
}

/** The Activity tab. One titled card per thing measured (Sessions, Problem machines, Open alarms, ...), each with a y-axis label, a
 * legend when it has more than one series, CT hover values and the range picker in its header. Up/down history is drawn as down
 * events (bars), not a thin 0/1 line. */
type ActGroup = { title: string; yLabel: string; unit?: string; yMax?: number; keys: [string, string][]; invert?: boolean; stacked?: boolean };
const ACT_GROUPS: ActGroup[] = [
  { title: "Sessions", yLabel: "Sessions", keys: [["sessions", "Total"], ["active", "Active"], ["disconnected", "Disconnected"]] },
  { title: "Sessions by protocol", yLabel: "Sessions", keys: [["blast", "Blast"], ["pcoip", "PCoIP"], ["tunnel", "Tunnel"]] },
  { title: "vCenter activity", yLabel: "Machines", keys: [["act_prov", "Provisioning"], ["act_power", "Power"], ["act_image", "Push image"], ["act_error", "Errors"]], stacked: true },
  { title: "Appliance", yLabel: "%", unit: "%", yMax: 100, keys: [["app_cpu", "CPU"], ["app_mem", "Memory"], ["app_storage", "Storage max"]] },
  { title: "Problem machines", yLabel: "Machines", keys: [["problems", "Problem machines"]] },
  { title: "Machines", yLabel: "Machines", keys: [["machines", "Machines"]] },
  { title: "Open alarms", yLabel: "Alarms", keys: [["alarms", "Open alarms"]] },
  { title: "Health score", yLabel: "Score", yMax: 100, keys: [["score", "Health score"]] },
  { title: "Down events", yLabel: "Down polls", keys: [["up", "Down"]], invert: true },
  { title: "Session limit", yLabel: "Sessions", keys: [["session_limit", "Session limit"]] },
  { title: "Load", yLabel: "Load %", unit: "%", yMax: 100, keys: [["load", "Load"]] },
  { title: "Free space", yLabel: "Free %", unit: "%", yMax: 100, keys: [["free", "Free"]] },
  { title: "Storage used", yLabel: "Used %", unit: "%", yMax: 100, keys: [["storage", "Storage used"]] },
  { title: "CPU and memory", yLabel: "%", unit: "%", yMax: 100, keys: [["cpu", "CPU"], ["mem", "Memory"]] }
];
const ACT_KNOWN = new Set(ACT_GROUPS.flatMap((g) => g.keys.map((k) => k[0])));

function Activity({ prefix, name }: { prefix?: string | null; name: string }) {
  const [hours, setHours] = useState(24);
  const [series, setSeries] = useState<HistorySeries[] | null>(null);
  useEffect(() => {
    if (!prefix) return;
    let stop = false;
    setSeries(null);
    fetchHistory({ prefix, hours })
      .then((r) => !stop && setSeries(r.series))
      .catch(() => !stop && setSeries([]));
    return () => {
      stop = true;
    };
  }, [prefix, hours]);
  const rows = (series ?? []).filter((s) => !s.name.includes(":proto:") && s.points.length > 0);
  const by = (k: string) => {
    const l = rows.filter((s) => s.name.split(":").pop() === k).map((s) => s.points);
    return l.length ? sumSeries(l) : [];
  };
  const keepEmpty = (g: ActGroup) => (prefix || "").startsWith("uag:") && g.title === "CPU and memory";
  const cards = ACT_GROUPS.map((g) => ({
    g,
    series: g.keys.map(([k, label]): Series => {
      const p = by(k);
      return { key: k, label, color: seriesColor(k), points: g.invert ? p.map((q) => ({ t: q.t, v: q.v >= 1 ? 0 : 1 })) : p };
    }).filter((s) => s.points.length || keepEmpty(g))
  })).filter((c) => c.series.length);
  const other = rows.filter((s) => !ACT_KNOWN.has(s.name.split(":").pop()!));
  if (!series) return <Skeleton variant="card" />;
  if (!cards.length && !other.length) return <div className="card muted small">No history for {name} yet.</div>;
  return (
    <div className="cp-act">
      {cards.map(({ g, series: ss }) => (
        <LineChart key={g.title} title={g.title} series={ss} hours={hours} onHours={setHours} height={170} unit={g.unit} yMax={g.yMax} yLabel={g.yLabel}
          bars={g.invert} stacked={g.stacked} xLabel={g.stacked ? zoned("Time") : undefined} empty={g.invert ? "No down polls in this range." : undefined} />
      ))}
      {other.map((s) => {
        const k = s.name.split(":").pop()!;
        const nm = k.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
        return <LineChart key={s.name} title={nm} series={[{ key: k, label: nm, points: s.points }]} hours={hours} onHours={setHours} height={150} yLabel="Value" />;
      })}
    </div>
  );
}

function Alarms({ d }: { d: ComponentDetail }) {
  const [cleared, setCleared] = useState(false);
  const [rows, setRows] = useState<AlarmRow[] | null>(null);
  useEffect(() => {
    let stop = false;
    const keys = [d.id, d.name].map((x) => x.toLowerCase());
    fetchAlarms({ state: cleared ? "all" : "open", hours: 168, object: d.id })
      .then((r) => !stop && setRows(r.alarms.filter((a) => keys.includes(a.objectId.toLowerCase()) || keys.includes(a.objectName.toLowerCase()))))
      .catch(() => !stop && setRows([]));
    return () => {
      stop = true;
    };
  }, [d, cleared]);
  return (
    <>
      <label className="hd-toggle small">
        <input type="checkbox" checked={cleared} onChange={(e) => setCleared(e.target.checked)} /> Include cleared (last 7 days)
      </label>
      {!rows ? <Skeleton variant="card" /> : <AlarmTable rows={rows} empty={cleared ? "Nothing in the last 7 days." : "No open alarms."} />}
    </>
  );
}

function FieldTable({ title, rows }: { title: string; rows: { label: string; value: string | null | undefined }[] }) {
  const shown = rows.filter((r) => r.value !== null && r.value !== undefined && r.value !== "");
  if (!shown.length) return null;
  const half = Math.ceil(shown.length / 2);
  const cols = shown.length > 4 ? [shown.slice(0, half), shown.slice(half)] : [shown];
  return (
    <Section title={/details$/i.test(title) ? title : `${title} Details`}>
      <div className={cols.length > 1 ? "cp-kv cp-kv--2" : "cp-kv"}>
        {cols.map((c, i) => (
          <table key={i} className="cp-kv__t">
            <tbody>
              {c.map((r) => (
                <tr key={r.label}>
                  <th scope="row">{r.label}</th>
                  <td title={r.value ?? undefined}>{r.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </div>
    </Section>
  );
}

/** UAG settings read live with one GET set on 9443 (Monitoring role). Shown in Config (system) and Edge services (Horizon edge). */
function UagTables({ host, which }: { host: string; which: "edge" | "config" }) {
  const [u, setU] = useState<ReachUagDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let stop = false;
    fetchReachUagDetail(host)
      .then((r) => !stop && setU(r))
      .catch((e: Error) => !stop && setError(e.message));
    return () => {
      stop = true;
    };
  }, [host]);
  if (error) return <div className="card muted small">Gateway settings couldn't be read: {error}</div>;
  if (!u) return <div className="card muted small">Reading gateway settings…</div>;
  const fields: ReachField[] = which === "edge" ? u.horizon : u.system;
  if (which === "edge" && u.edgeServices?.length) {
    const sm = u.edgeSummary;
    const rows = u.edgeServices.map((s) => ({ ...s, group: null }));
    const { up, known } = upCount(rows);
    const configured = rows.filter((r) => r.status !== "Disabled").length;
    const a = u.appliance;
    const tiles: SvoTile[] = [
      { label: "Health status", value: levelWord(a.level), level: a.level },
      { label: "Active sessions", value: sm?.total ?? a.sessions, title: "The UAG's own session count from monitor/stats" },
      { label: "Authenticated sessions", value: a.authenticatedSessions },
      { label: "Session limit", value: sm?.sessionLimit ?? a.sessionLimit },
      { label: "Services up", value: known ? `${up} of ${known}` : null, level: known ? (up === known ? "ok" : "warn") : "unknown" },
      { label: "Authentication", value: sm?.auth ? `${sm.auth}${sm.idp ? ` · ${sm.idp}` : ""}` : null }
    ];
    return (
      <>
        <ServiceOverview tiles={tiles} heading="Edge services" count="1 service configured" sessionsLabel="Sessions via service"
          groups={[{ key: "edge", title: "Horizon Edge Service", subtitle: `${configured} of ${rows.length} components configured`, rows }]} />
        {sm?.details?.length ? <FieldTable title="Horizon edge service" rows={sm.details} /> : null}
      </>
    );
  }
  return (
    <>
      {fields.length ? (
        <FieldTable title={which === "edge" ? "Horizon edge service" : "Appliance"} rows={fields} />
      ) : (
        <div className="card muted small">{u.note ?? "The gateway returned no settings."}</div>
      )}
      {u.note && fields.length ? <p className="muted small">{u.note}</p> : null}
    </>
  );
}

/** Connection Server Services tab: status tiles, then the service, replication, events DB and domain groups with an overall status each. */
function CsServices({ d }: { d: ComponentDetail }) {
  const ov = (l: string) => d.overview.find((s) => s.label === l);
  const tile = (l: string, as = l): SvoTile => { const s = ov(l); return { label: as, value: s && s.value !== "–" ? s.value : null, level: s?.level ?? null }; };
  const rows = d.serviceHealth ?? [];
  const { up, known } = upCount(rows);
  const groups = groupsFromRows(rows, "Services");
  const tiles: SvoTile[] = [
    { label: "Health status", value: levelWord(d.level), level: d.level },
    tile("Connections", "Active sessions"), tile("CPU %", "CPU usage"), tile("Memory %", "Memory usage"), tile("Replication"), tile("Certificate"),
    { label: "Services up", value: known ? `${up} of ${known}` : null, level: known ? (up === known ? "ok" : "warn") : "unknown" }
  ];
  return <ServiceOverview tiles={tiles} heading="Connection Server services" count={`${groups.length} ${groups.length === 1 ? "group" : "groups"}`} groups={groups} />;
}

function Config({ d, kind }: { d: ComponentDetail; kind: DetailKind }) {
  return (
    <>
      {d.config.map((c) => (
        <FieldTable key={c.title} title={c.title} rows={c.rows} />
      ))}
      {kind === "uag" ? <UagTables host={d.id} which="config" /> : null}
      {!d.config.length && kind !== "uag" ? <div className="card muted small">No settings in the last poll.</div> : null}
    </>
  );
}

function AlarmTable({ rows, empty }: { rows: AlarmRow[]; empty: string }) {
  if (!rows.length) return <div className="card muted small">{empty}</div>;
  return (
    <div className="panel">
      <table className="data-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Alarm</th>
            <th>Since</th>
            <th>Duration</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id}>
              <td>
                <span className={`pill ${pill(a.level)}`}>{levelWord(a.level)}</span>
              </td>
              <td title={a.code}>{a.message}</td>
              <td>{a.firstSeenCt}</td>
              <td>{a.duration}</td>
              <td>{a.state === "open" ? (a.ackBy ? `Ack ${a.ackBy}` : "Open") : `Cleared ${a.clearedCt ?? ""}`}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
