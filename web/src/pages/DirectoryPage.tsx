import { useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import { accountHref, detailHref, groupHref as gHref, hashFor, hashQuery } from "../nav";
import { Skeleton } from "../components/Skeleton";
import { ListHead, ListTable, StatusIcon, type Col } from "../components/ListTable";
import { LineChart } from "../charts/LineChart";
import { HBars } from "../charts/Bars";
import { Donut } from "../charts/Donut";
import { knownPods, useScope } from "../scope";

/** Service accounts (Overview › Directory & Services) and Entitled Groups (Environment). Read-only. */
type CredSet = { name?: string; state?: string; targets?: string[]; pods?: string[]; lastOkCt?: string | null };
export type SvcRow = {
  key: string; account: string; displayName?: string | null; name?: string | null; source: string; status: string; health: string; level: string;
  accountKind?: "domain" | "local" | "apikey";
  pwdLastSetCt?: string | null; passwordExpires?: string | null; passwordDaysLeft?: number | null; neverExpires?: boolean; lastLogonCt?: string | null;
  lastBindCt?: string | null; bindState?: string | null; usedBy?: string | null; pods?: string | null; purpose?: string | null; owner?: string | null;
  upn?: string | null; badPwdCount?: number | null; lockoutCt?: string | null; accountExpiresCt?: string | null; accountDaysLeft?: number | null;
  reasons?: string[]; credentialSets?: CredSet[];
};
type SvcList = { rows: SvcRow[]; atCt?: string | null; error?: string | null; dc?: string | null; bindRequired?: string[] };
type GroupRow = { sid: string; name: string; domain?: string | null; members?: number | null; direct?: number | null; nested?: number | null; membership: string;
  truncated?: boolean; change7?: number | null; change30?: number | null; desktops: string[]; apps: string[]; desktopCount: number; appCount: number;
  active7?: number | null; active30?: number | null; entitledCount?: number; envs?: string[]; pods?: string[] };
type GroupList = { rows: GroupRow[]; atCt?: string | null; attemptCt?: string | null; error?: string | null; running?: boolean; retentionDays: number; bindRequired?: string[] };
type Ent = { type: string; name: string; pod?: string | null; scope?: string | null; poolId?: string | null; farmId?: string | null; farm?: string | null; geId?: string | null };
type Change = { at: number; atCt: string; sam: string; change: string; via: string };
type GroupDetail = GroupRow & { sam?: string; active: boolean; series: { t: number; total: number | null; direct: number | null }[];
  periods: { days: number; added: number; removed: number; net: number; delta: number | null }[]; days: number; changes: Change[];
  desktops: Ent[]; apps: Ent[]; retentionDays: number; atCt?: string | null; error?: string | null };

const LEVEL: Record<string, string> = { ok: "ok", warn: "warn", down: "down", disabled: "unknown", unknown: "unknown" };
const dash = (v?: string | number | null) => (v == null || v === "" ? "—" : String(v));
const signed = (n?: number | null) => (n == null ? "—" : n > 0 ? `+${n}` : String(n));
const deltaCls = (n?: number | null) => (n == null || n === 0 ? "" : n > 0 ? "ad-up" : "ad-down");
const names = (l: string[]) => (l.length <= 2 ? l.join(", ") || "—" : `${l.slice(0, 2).join(", ")} +${l.length - 2}`);
const acctHref = (r: SvcRow) => accountHref(r.key);
const groupHref = (r: { sid: string }) => gHref(r.sid);
const BIND_HREF = hashFor({ page: "settings", tab: "access", sub: "groups" });
const BIND = "Bind account required";

/** Missing bind account banner; links to the place the bind account is set. */
function BindBanner({ domains }: { domains?: string[] }) {
  if (!domains?.length) return null;
  return <div className="ah-empty"><b>{BIND}: {domains.join(", ")}</b><span>AD polling for {domains.length === 1 ? "it" : "them"} is off until one is set in <a className="rl-link" href={BIND_HREF}>Settings › Access control › Domains &amp; groups</a>.</span></div>;
}

/** A query value of the address bar (?account= / ?group=), kept in step with it. */
function useHashParam(name: string): string | null {
  const [v, setV] = useState(() => hashQuery().get(name));
  useEffect(() => {
    const on = () => setV(hashQuery().get(name));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, [name]);
  return v;
}

function useGet<T>(path: string, tick = 0): [T | null | undefined, string | null] {
  const [d, setD] = useState<T | null | undefined>(undefined);
  const [e, setE] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    if (!tick) setD(undefined);
    api<T>(path).then((v) => live && setD(v)).catch((x) => { if (live) { setD(null); setE(x instanceof Error ? x.message : String(x)); } });
    return () => { live = false; };
  }, [path, tick]);
  return [d, e];
}

function Health({ r }: { r: Pick<SvcRow, "health" | "level"> }) {
  return <span className="ad-health"><StatusIcon level={LEVEL[r.level] ?? "unknown"} title={r.health} />{r.health}</span>;
}

function Failed({ what, err }: { what: string; err: string | null }) {
  return <div className="ah-empty"><b>{what} can't be shown.</b><span>{err}</span></div>;
}

function ServiceAccounts() {
  const [d, err] = useGet<SvcList>("/api/reach/ad/service-accounts");
  const [f, setF] = useState<string | null>(null);
  const [kind, setKind] = useState<"domain" | "local" | "all">("domain");
  if (d === undefined) return <Skeleton variant="page" />;
  if (d === null) return <Failed what="Service accounts" err={err} />;
  const domainRows = d.rows.filter((r) => (r.accountKind ?? "domain") === "domain");
  const localRows = d.rows.filter((r) => (r.accountKind ?? "domain") !== "domain");
  const pool = kind === "local" ? localRows : kind === "all" ? d.rows : domainRows;
  const rows = pool.filter((r) => !f || r.health === f);
  // KPIs count domain accounts only — Local / API key never inflate Down.
  const n = (h: string) => domainRows.filter((r) => r.health === h).length;
  const tiles: [string, string][] = [["Up", "ok"], ["Down", "down"], ["Disabled", "unknown"], ["Bind account required", "warn"]];
  const cols: Col<SvcRow>[] = [
    { key: "health", label: "Health", value: (r) => r.health, render: (r) => <Health r={r} />, width: 120 },
    { key: "account", label: "Account", value: (r) => r.account, render: (r) => <a className="rl-link" href={acctHref(r)} title={r.displayName ?? undefined}>{r.account}</a> },
    { key: "kind", label: "Kind", value: (r) => (r.accountKind === "local" ? "Local" : r.accountKind === "apikey" ? "API key" : "Domain"), width: 88 },
    { key: "status", label: "Status", value: (r) => r.status, width: 110 },
    { key: "pwd", label: "Password last set", value: (r) => r.pwdLastSetCt ?? null, render: (r) => dash(r.pwdLastSetCt) },
    { key: "exp", label: "Password expires", value: (r) => (r.neverExpires ? "Never expires" : r.passwordExpires ?? null), render: (r) => dash(r.neverExpires ? "Never expires" : r.passwordExpires) },
    { key: "logon", label: "Last logon", value: (r) => r.lastLogonCt ?? null, render: (r) => dash(r.lastLogonCt) },
    { key: "bind", label: "Last bind by Hub", value: (r) => r.lastBindCt ?? null, render: (r) => dash(r.lastBindCt) },
    { key: "name", label: "Display name", value: (r) => r.displayName ?? null, secondary: true },
    { key: "source", label: "Source", value: (r) => r.source, secondary: true },
    { key: "used", label: "Used by", value: (r) => r.usedBy ?? null, secondary: true }
  ];
  return (
    <div className="ad-page">
      <div className="ad-meta muted small">{[d.dc && `DC ${d.dc}`, d.atCt && `Updated ${d.atCt}`].filter(Boolean).join(" · ")}</div>
      <BindBanner domains={d.bindRequired} />
      {d.error && !(d.bindRequired?.length && d.error.includes(BIND)) ? <div className="ah-empty"><b>Active Directory could not be read.</b><span>{d.error}</span></div> : null}
      <section className="ah-kpis">
        {tiles.map(([h, lvl]) => (
          <button type="button" key={h} className={"ah-kpi ah-kpi--" + lvl + (f === h ? " is-on" : "") + (!n(h) ? " is-zero" : "")} aria-pressed={f === h} onClick={() => setF(f === h ? null : h)}>
            <span className="ah-kpi__n">{n(h)}</span><span className="ah-kpi__l">{h}</span>
          </button>
        ))}
      </section>
      <div className="hd-seg" role="group" aria-label="Account kind" style={{ marginBottom: 8 }}>
        <button type="button" className={kind === "domain" ? "is-active" : ""} aria-pressed={kind === "domain"} onClick={() => setKind("domain")}>Domain ({domainRows.length})</button>
        <button type="button" className={kind === "local" ? "is-active" : ""} aria-pressed={kind === "local"} onClick={() => setKind("local")}>Local ({localRows.length})</button>
        <button type="button" className={kind === "all" ? "is-active" : ""} aria-pressed={kind === "all"} onClick={() => setKind("all")}>All</button>
      </div>
      <ListTable id="ad.svc" rows={rows} cols={cols} rowKey={(r) => r.key} initialSort={{ key: "health" }} csvName="service-accounts" rowHref={acctHref}
        empty={kind === "local" ? "No local accounts." : kind === "domain" ? "No domain accounts." : "No service accounts."} />
    </div>
  );
}

function Kv({ items }: { items: [string, React.ReactNode][] }) {
  return <dl className="kv">{items.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v ?? "—"}</dd></div>)}</dl>;
}

function AccountDetail({ id }: { id: string }) {
  const [r, err] = useGet<SvcRow & { atCt?: string | null }>("/api/reach/ad/service-accounts/" + encodeURIComponent(id));
  if (r === undefined) return <Skeleton variant="page" />;
  if (r === null) return <Failed what="This service account" err={err} />;
  const cs = r.credentialSets ?? [];
  const csCols: Col<CredSet>[] = [
    { key: "name", label: "Credential set", value: (c) => c.name ?? null },
    { key: "used", label: "Used for", value: (c) => (c.targets ?? []).join(", ") || null },
    { key: "pods", label: "Pods", value: (c) => (c.pods ?? []).join(", ") || null },
    { key: "state", label: "Last test", value: (c) => c.state ?? null },
    { key: "ok", label: "Last successful bind", value: (c) => c.lastOkCt ?? null, render: (c) => dash(c.lastOkCt) }
  ];
  return (
    <div className="ad-page">
      <header className="sv-head">
        <div className="sv-head__who"><div><h2 className="sv-head__name">{r.account} <Health r={r} /></h2>
          <span className="sv-head__sub">{[r.displayName, r.upn].filter(Boolean).join(" · ")}</span></div></div>
        <div className="sv-head__meta">
          <span><small>Status</small>{r.status}</span>
          <span><small>Source</small>{r.source}</span>
          {r.atCt ? <span><small>Updated</small>{r.atCt}</span> : null}
        </div>
      </header>
      {r.reasons?.length ? <ul className="ad-reasons">{r.reasons.map((x) => <li key={x}>{x}</li>)}</ul> : null}
      <div className="ad-grid">
        <section className="card"><h3 className="ad-h">Password and logon</h3>
          <Kv items={[["Password last set", dash(r.pwdLastSetCt)], ["Password expires", r.neverExpires ? "Never expires" : dash(r.passwordExpires)],
            ["Days left", r.neverExpires ? "—" : dash(r.passwordDaysLeft)], ["Last logon", dash(r.lastLogonCt)], ["Bad password count", dash(r.badPwdCount)],
            ["Locked since", dash(r.lockoutCt)], ["Account expires", dash(r.accountExpiresCt)]]} />
        </section>
        <section className="card"><h3 className="ad-h">Use</h3>
          <Kv items={[["Last bind by Hub", dash(r.lastBindCt)], ["Bind result", dash(r.bindState)], ["Used by", dash(r.usedBy)], ["Pods", dash(r.pods)],
            ["Purpose", dash(r.purpose)], ["Owner", dash(r.owner)]]} />
        </section>
      </div>
      {cs.length ? <section className="card"><h3 className="ad-h">Saved in Hub</h3>
        <ListTable id="ad.svc.cs" rows={cs} cols={csCols} rowKey={(c) => c.name ?? ""} csvName="credential-sets" empty="None." /></section> : null}
    </div>
  );
}

/** Why the unfiltered list is empty (never "yet" once a read has finished). */
export function groupsEmpty(d: { running?: boolean; atCt?: string | null; attemptCt?: string | null; error?: string | null }): string {
  if (d.running) return "Reading groups…";
  if (d.error) return "Last read failed";
  if (!d.atCt && !d.attemptCt) return "Not read yet";
  return "No entitled groups";
}

/** What a group is entitled to (donut slice / table filter). */
type EntKind = "desktops" | "apps" | "both";
const entKind = (r: GroupRow): EntKind | null => (r.desktopCount && r.appCount ? "both" : r.desktopCount ? "desktops" : r.appCount ? "apps" : null);
const ENT_LABEL: Record<EntKind, string> = { desktops: "Desktops only", apps: "Apps only", both: "Desktops and apps" };
const ACT_SEGS = [{ label: "Active 30d", value: 0, color: "#5B9BD5" }, { label: "Not active 30d", value: 0, color: "#C9D3E0" }];
const activePct = (r: GroupRow) => (r.members && r.active30 != null ? Math.min(100, (100 * r.active30) / r.members) : null);

function ActiveBar({ r }: { r: GroupRow }) {
  const p = activePct(r);
  if (p == null) return <span className="muted">–</span>;
  return (
    <span className="ch-cap" title={`${r.active30} of ${r.members} active in 30 days`}>
      <span className="ch-cap__track"><span className="ch-cap__fill is-ok" style={{ width: `${p}%` }} /></span>
      <span className="ch-cap__txt">{Math.round(p)}%</span>
    </span>
  );
}

function EntitledGroups() {
  // Every group entitled to anything on every monitored pod; the header's Env / Pod scope narrows it
  const scope = useScope();
  const [tick, setTick] = useState(0);
  const [kind, setKind] = useState<EntKind | null>(null);
  const exportRef = useRef<(() => void) | null>(null);
  const q = new URLSearchParams();
  if (scope.env !== "all") q.set("env", scope.env);
  if (scope.pod !== "all") q.set("pod", knownPods().find((p) => p.id === scope.pod)?.title ?? scope.pod);
  const [d, err] = useGet<GroupList>("/api/reach/ad/groups" + (q.toString() ? "?" + q : ""), tick);
  const head = <ListHead title="Entitled Groups" onRefresh={() => setTick((n) => n + 1)} onExport={() => exportRef.current?.()} />;
  if (d === undefined) return <div className="rl">{head}<Skeleton variant="page" /></div>;
  if (d === null) return <div className="rl">{head}<Failed what="Entitled groups" err={err} /></div>;
  const all = d.rows;
  const rows = kind ? all.filter((r) => entKind(r) === kind) : all;
  const sum = (f: (r: GroupRow) => number | null | undefined) => rows.reduce((a, r) => a + (f(r) ?? 0), 0);
  const envN = (e: string) => rows.filter((r) => (r.envs ?? []).includes(e)).length;
  const totals: [string, string | number][] = [
    ["Groups", rows.length.toLocaleString()],
    ["Desktop entitlements", sum((r) => r.desktopCount).toLocaleString()],
    ["App entitlements", sum((r) => r.appCount).toLocaleString()],
    ["Unused groups", rows.filter((r) => r.members != null && r.active30 === 0).length.toLocaleString()],
    ["Restricted", envN("Restricted").toLocaleString()],
    ["Standard", envN("Standard").toLocaleString()],
  ];
  const slices = (["desktops", "apps", "both"] as EntKind[]).map((k) => ({ key: k, label: ENT_LABEL[k], count: all.filter((r) => entKind(r) === k).length }));
  const hasAct = rows.some((r) => r.active30 != null);
  const bars = rows.filter((r) => r.members).map((r) => hasAct ? {
    key: r.sid, label: r.name, href: groupHref(r), sort: r.active30 ?? 0,
    segs: [{ ...ACT_SEGS[0], value: r.active30 ?? 0 }, { ...ACT_SEGS[1], value: Math.max(0, (r.members ?? 0) - (r.active30 ?? 0)) }],
    text: `${(r.active30 ?? 0).toLocaleString()} / ${(r.members ?? 0).toLocaleString()}`,
  } : { key: r.sid, label: r.name, href: groupHref(r), segs: [{ label: "Members", value: r.members ?? 0 }] });
  const cols: Col<GroupRow>[] = [
    { key: "name", label: "Group", value: (r) => r.name, render: (r) => <a className="rl-link" href={groupHref(r)}>{r.name}</a> },
    { key: "domain", label: "Domain", value: (r) => r.domain ?? null, secondary: true },
    { key: "members", label: "Members", num: true, value: (r) => r.members ?? null, render: (r) => dash(r.members) },
    { key: "a7", label: "Active 7d", num: true, value: (r) => r.active7 ?? null, render: (r) => dash(r.active7) },
    { key: "a30", label: "Active 30d", num: true, value: (r) => r.active30 ?? null, render: (r) => dash(r.active30) },
    { key: "a30p", label: "Active 30d %", num: true, value: (r) => activePct(r), render: (r) => <ActiveBar r={r} /> },
    { key: "membership", label: "Membership", value: (r) => r.membership, render: (r) => dash(r.membership), secondary: true },
    { key: "env", label: "Env", value: (r) => (r.envs ?? []).join(" / ") || null, items: (r) => r.envs ?? [] },
    { key: "ent", label: "Entitled to", num: true, value: (r) => r.entitledCount ?? r.desktopCount + r.appCount, render: (r) => <a className="rl-link" href={groupHref(r)}>{(r.entitledCount ?? r.desktopCount + r.appCount).toLocaleString()}</a> },
    { key: "desk", label: "Entitled desktops", filter: "text", value: (r) => r.desktopCount, items: (r) => r.desktops, render: (r) => <span title={r.desktops.join(", ")}>{names(r.desktops)}</span> },
    { key: "apps", label: "Entitled apps", filter: "text", value: (r) => r.appCount, items: (r) => r.apps, render: (r) => <span title={r.apps.join(", ")}>{names(r.apps)}</span> }
  ];
  return (
    <div className="rl">
      {head}
      <BindBanner domains={d.bindRequired} />
      {d.error && !(d.bindRequired?.length && d.error.includes(BIND)) ? <div className="ah-empty"><b>Last read failed.</b><span>{d.error}</span></div> : null}
      <dl className="rl-totals">
        {totals.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
        <div title={d.attemptCt ? `Last attempt ${d.attemptCt}` : undefined}><dt>Updated</dt><dd>{d.atCt ?? "–"}</dd></div>
      </dl>
      {all.length ? (
        <div className="rl-charts">
          {hasAct ? <HBars title="Most active groups (30 days)" bars={bars} segLegend={ACT_SEGS} /> : <HBars title="Largest groups" bars={bars} />}
          <Donut title="Entitled to" slices={slices} onSlice={(k) => setKind(kind === k ? null : (k as EntKind))} size={170} />
        </div>
      ) : null}
      <ListTable id="ad.groups" rows={rows} cols={cols} rowKey={(r) => r.sid} initialSort={{ key: "name" }} csvName="entitled-groups" rowHref={groupHref}
        exportRef={exportRef} empty={groupsEmpty(d)}
        tools={kind ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setKind(null)}>Entitled to: {ENT_LABEL[kind]} ✕</button> : null} />
    </div>
  );
}

function entHref(e: Ent): string | null {
  if (e.geId) return detailHref("ge", e.geId);
  if (e.type === "Desktop" && e.poolId) return detailHref("pool", e.poolId);
  if (e.type === "Application" && e.poolId) return detailHref("app", e.poolId);
  if (e.farmId) return detailHref("farm", e.farmId);
  return null;
}

function GroupDetailView({ id }: { id: string }) {
  const [days, setDays] = useState(30);
  const [g, err] = useGet<GroupDetail>(`/api/reach/ad/groups/${encodeURIComponent(id)}?days=${days}`);
  const [last, setLast] = useState<GroupDetail | null>(null);
  useEffect(() => { if (g) setLast(g); }, [g]);
  const d = g ?? last;
  if (d == null) return g === null ? <Failed what="This group" err={err} /> : <Skeleton variant="page" />;
  const opts = [30, 60, 90, 180, 365].filter((x) => !d.retentionDays || x <= d.retentionDays);
  const now = Date.now();
  const since = now - days * 86400000;
  const pts = d.series.filter((p) => p.t >= since);
  const series = [
    { key: "total", label: d.nested ? "Members (incl. nested groups)" : "Members", line: true, points: pts.filter((p) => p.total != null).map((p) => ({ t: p.t, v: p.total as number })) },
    ...(d.nested ? [{ key: "direct", label: "Direct members", line: true, dash: true, points: pts.filter((p) => p.direct != null).map((p) => ({ t: p.t, v: p.direct as number })) }] : [])
  ];
  const top = Math.max(1, ...pts.map((p) => p.total ?? 0));
  const yMax = top < 10 ? 10 : undefined;
  const entCols = (kind: string): Col<Ent>[] => [
    { key: "name", label: kind, value: (e) => e.name, render: (e) => { const h = entHref(e); return h ? <a className="rl-link" href={h}>{e.name}</a> : e.name; } },
    { key: "scope", label: "Scope", value: (e) => e.scope ?? null },
    { key: "pod", label: "Pod", value: (e) => e.pod ?? null, render: (e) => dash(e.pod) },
    { key: "farm", label: "Farm", value: (e) => e.farm ?? null, render: (e) => (e.farm && e.farmId ? <a className="rl-link" href={detailHref("farm", e.farmId)}>{e.farm}</a> : dash(e.farm)) }
  ];
  const chCols: Col<Change>[] = [
    { key: "at", label: "Seen", value: (c) => c.at, render: (c) => c.atCt },
    { key: "sam", label: "User", value: (c) => c.sam },
    { key: "change", label: "Change", value: (c) => c.change, render: (c) => <span className={"sv-pill sv-pill--" + (c.change === "added" ? "ok" : "down")}>{c.change === "added" ? "Added" : "Removed"}</span> },
    { key: "via", label: "Via", value: (c) => c.via }
  ];
  const seg = <span className="ch-seg">{opts.map((x) => <button type="button" key={x} className={x === days ? "is-on" : ""} aria-pressed={x === days} onClick={() => setDays(x)}>{x} days</button>)}</span>;
  return (
    <div className="ad-page">
      <header className="sv-head">
        <div className="sv-head__who"><div><h2 className="sv-head__name">{d.name}</h2>
          <span className="sv-head__sub">{[d.domain, d.membership === "Transitive" ? `Transitive membership: includes ${d.nested} nested group${d.nested === 1 ? "" : "s"}` : "Direct membership"].filter(Boolean).join(" · ")}</span></div></div>
        <div className="sv-head__meta">
          <span><small>Members</small>{dash(d.members)}</span>
          <span><small>Direct</small>{dash(d.direct)}</span>
          <span><small>Desktops</small>{d.desktops.length}</span>
          <span><small>Apps</small>{d.apps.length}</span>
          {d.atCt ? <span><small>Updated</small>{d.atCt}</span> : null}
        </div>
      </header>
      {d.truncated ? <div className="ah-empty"><b>Member list capped; changes not recorded</b></div> : null}
      <section className="card">
        <LineChart title="Group growth" yLabel="Users" series={series} hours={days * 24} now={now} yMax={yMax} tools={seg} empty="No member counts yet" />
      </section>
      <div className="ad-grid ad-grid--changes">
        <section className="card"><h3 className="ad-h">Added and removed</h3>
          <table className="data-table ad-periods">
            <thead><tr><th>Period</th><th className="num">Added</th><th className="num">Removed</th><th className="num">Net</th></tr></thead>
            <tbody>{d.periods.map((p) => <tr key={p.days} className={p.days === days ? "is-on" : ""}><td>{p.days} days</td><td className="num">{p.added}</td><td className="num">{p.removed}</td>
              <td className={"num " + deltaCls(p.net)}>{signed(p.net)}</td></tr>)}</tbody>
          </table>
        </section>
        <section className="card"><h3 className="ad-h">Changes in the last {days} days</h3>
          <ListTable id="ad.grp.changes" rows={d.changes} cols={chCols} rowKey={(c) => `${c.at}${c.sam}${c.change}`} initialSort={{ key: "at", desc: true }} csvName="group-changes" empty="No changes." />
        </section>
      </div>
      <section className="card"><h3 className="ad-h">Desktop entitlements</h3>
        <ListTable id="ad.grp.desk" rows={d.desktops} cols={entCols("Desktop pool")} rowKey={(e) => `${e.scope}${e.pod}${e.name}`} rowHref={entHref} csvName="desktop-entitlements" empty="None." /></section>
      <section className="card"><h3 className="ad-h">Application entitlements</h3>
        <ListTable id="ad.grp.apps" rows={d.apps} cols={entCols("Application")} rowKey={(e) => `${e.scope}${e.pod}${e.name}`} rowHref={entHref} csvName="app-entitlements" empty="None." /></section>
    </div>
  );
}

export function ServiceAccountsView() {
  const id = useHashParam("account");
  return id ? <AccountDetail key={id} id={id} /> : <ServiceAccounts />;
}

export function EntitledGroupsView() {
  const id = useHashParam("group");
  return id ? <GroupDetailView key={id} id={id} /> : <EntitledGroups />;
}

type PoolGroup = GroupRow & { via: string[] };

/** Entitlements tab on a desktop pool or farm page. Each group opens in Environment › Entitled Groups. */
export function EntitlementsTab({ kind, id }: { kind: "pool" | "farm" | "ge"; id: string }) {
  const [d, err] = useGet<GroupList & { rows: PoolGroup[] }>(`/api/reach/ad/groups?${kind}=${encodeURIComponent(id)}`);
  if (d === undefined) return <Skeleton variant="card" />;
  if (d === null) return <Failed what="Entitlements" err={err} />;
  const cols: Col<PoolGroup>[] = [
    { key: "name", label: "Group", value: (r) => r.name, render: (r) => <a className="rl-link" href={groupHref(r)}>{r.name}</a> },
    { key: "domain", label: "Domain", value: (r) => r.domain ?? null },
    { key: "members", label: "Members", num: true, value: (r) => r.members ?? null, render: (r) => dash(r.members) },
    { key: "c30", label: "30 days", num: true, value: (r) => r.change30 ?? null, render: (r) => <span className={deltaCls(r.change30)}>{signed(r.change30)}</span> },
    { key: "membership", label: "Membership", value: (r) => r.membership },
    ...(kind === "farm" ? [{ key: "via", label: "Entitled to", value: (r: PoolGroup) => r.via.join(", ") || null, render: (r: PoolGroup) => <span title={r.via.join(", ")}>{names(r.via)}</span> }] : [])
  ];
  return (
    <div className="ad-page">
      <BindBanner domains={d.bindRequired} />
      {d.error && !(d.bindRequired?.length && d.error.includes(BIND)) ? <div className="ah-empty"><b>Last read failed.</b><span>{d.error}</span></div> : null}
      <ListTable id={`ad.ents.${kind}`} rows={d.rows} cols={cols} rowKey={(r) => r.sid} initialSort={{ key: "name" }} csvName={`${kind}-entitlements`} rowHref={groupHref}
        empty={d.running ? "Reading groups…" : "No entitled groups."} />
    </div>
  );
}
