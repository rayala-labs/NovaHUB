import { zoned, userWallToServer } from "../utils/tz";
import { confirmDialog } from "../components/ConfirmHost";
import { Fragment, useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api } from "../api/client";
import { Skeleton } from "../components/Skeleton";
import { ListTable } from "../components/ListTable";
import { StatStrip } from "../components/StatStrip";
import { poll, same } from "../utils/poll";
import { hashFor, hashQuery } from "../nav";
import { LABEL, Pill, RolePill, CLS, type Site } from "./monitoringUi";
import { byRole, isNoData, timeOnly, type G } from "../utils/monitoringRows";
import { usePageActions } from "../utils/pageActions";
import { TeamsRules } from "./TeamsRules";
import { LeBoard, LeConfig } from "./LeTests";
import { CompliancePage } from "./Compliance";
import { ComponentForm, Kebab, PickerModal, RULE_LABEL, type PickOut } from "./MonitoringPicker";
import { CustomTileForm, LVSI_HREF, customFeed, customOf, customUrl, type CustomTile } from "./MonitoringCustom";
import { AcceptingLine, CheckButton, CheckProgress, Def, DeleteDialog, DryRunPanel, ManualResult, EnvironmentHealth, TileDrawer, TileGrid, Webhooks, delTile, dryRun, putTile, useRunCheck,
  type Accepting, type Board, type DryOut, type Hist, type SiteAvail, type Hook, type Payload, type Tile } from "./MonitoringRun";

/** Settings › Monitoring: status page components, Teams, maintenance and the payload log. Everything is off by default. Nothing
 * leaves the server until Publishing and a component are both enabled. */
type Maint = { id: number; component: string; node: string | null; change: string; description: string; startCt: string; endCt: string; startUnix?: number; endUnix?: number; state?: string; startedCt?: string | null; endedCt?: string | null;
  createdBy?: string | null; startMode?: "auto" | "manual"; startResult?: string | null; endResult?: string | null };
type StatusPagePost = { status?: string; accepted?: boolean; reason?: string | null; http?: number | null };
type MaintImpact = {
  sessions: number; connected: number | null; disconnected: number | null; poolCount: number; nodeCount: number;
  pools: { name: string; podName?: string; sessions: number; connected?: number | null; disconnected?: number | null; level?: string }[];
  nodes: { name: string; pod?: string; level?: string; component?: string }[];
  overlap: { id: number; change: string; state: string; component: string }[];
  pollerData: boolean;
};
type MaintMessage = { title: string; facts: { name: string; value: string }[] };
type MaintPreviewItem = { component: string; name?: string; message: MaintMessage };
type MaintWindowPreview = { id: number; kind: "start" | "end"; change: string; state: string; component: string; node?: string | null; name?: string; message: MaintMessage | null; serverOnly?: boolean; impact?: MaintImpact };

/** A Teams maintenance message as it will read in the channel. */
function MessageView({ m }: { m: MaintMessage }) {
  return <div className="maint-msg"><b>{m.title}</b><dl className="mon-dl">{m.facts.map((f) => <Fragment key={f.name}><dt>{f.name}</dt><dd>{f.value}</dd></Fragment>)}</dl></div>;
}

function ImpactBlock({ impact }: { impact?: MaintImpact | null }) {
  if (!impact) return null;
  return (
    <div className="maint-impact">
      <div className="small"><b>Impact</b>
        {" · "}{impact.sessions.toLocaleString()} sessions
        {impact.connected != null ? ` · ${impact.connected.toLocaleString()} connected` : ""}
        {impact.disconnected != null ? ` · ${impact.disconnected.toLocaleString()} disconnected` : ""}
        {" · "}{impact.poolCount} pools · {impact.nodeCount} nodes
        {!impact.pollerData ? " · no poll yet" : ""}
      </div>
      {impact.pools.length ? (
        <ul className="maint-impact__list">
          {impact.pools.slice(0, 8).map((p) => (
            <li key={`${p.podName}:${p.name}`}>{p.name}{p.podName ? ` · ${p.podName}` : ""} · {p.sessions} sess</li>
          ))}
        </ul>
      ) : <p className="small muted">No mapped pools with sessions</p>}
      {impact.overlap.length ? (
        <p className="small muted">Overlap: {impact.overlap.map((o) => `${o.change} (${o.state})`).join(", ")}</p>
      ) : null}
    </div>
  );
}
type View = { enabled: boolean; sending: boolean; mode: string; note: string; source: string;
  monitoring: { baseUrl: string; statusPageUrl: string; pageId: string; pageName: string; groupId?: string; assetPrefix?: string; environment?: string; debouncePolls: number; maxDataAgeMin?: number };
  sites?: Site[]; gaps?: { pod: string; why: string; hostOnly?: boolean }[]; retries?: { tile: string; attempt: number; dueUtc: string }[]; lastRunUtc?: string | null;
  teams: { enabled: boolean; webhook: string; webhooks?: Hook[]; repeatMin?: number; repeatDefault?: number; hubUrl?: string };
  settings: { sending: boolean; teamsEnabled: boolean; statusPageBaseUrl: string; statusPageUrl: string; hubUrl?: string; statusPageApiKey: string | null; teamsWebhook: string | null;
    siteRoles?: Record<string, string>; statusPageCredentialSetId?: number | null; statusPageCredentialName?: string | null; statusPageCredentialOptions?: { id: number; name: string; hasKey: boolean }[];
    teamsRepeatMin?: number; statusPagePollSeconds?: number; primaryAccepting?: { csHealthyMin: number; uagOkMin: number };
    confirmMode?: "direct" | "teams"; confirmWaitMin?: number;
    statusPageId?: string; statusPageName?: string; statusPageGroupId?: string; statusPageGroups?: { id: string; name: string }[]; statusPageGroupKeys?: Record<string, number | null>; assetPrefix?: string; statusPageEnvironment?: string };
  schedule?: { intervalMin: number; presets: number[]; pollSeconds: number; note: string; default?: number; statusPagePollSeconds?: number };
  accepting?: Accepting; board?: Board; canRunChecks?: boolean; manualCheckSec?: number; siteAvailability?: SiteAvail[]; history?: Record<string, Hist>; nowUnix?: number;
  tiles: Tile[]; maintenance: Maint[]; maintenanceKeepDays?: number; maintenanceRecentDays?: number; timeZoneLabel: string;
  hubChecks?: { key: string; label: string }[]; targetTypes?: { key: string; rule: string }[]; statusOrder?: string[]; customTiles?: CustomTile[]; teamsPost?: StatusPagePost; statusPagePost?: StatusPagePost; confirmationOpen?: number };
type LogRow = { id: number; atCt: string; component: string; node?: string | null; direction: string; kind: string; status: string; http?: number | null; acceptedAtCt?: string | null; note?: string | null; body?: unknown; providerReply?: string | null };

const J = (method: string, body?: unknown) => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
const PAY: Record<string, [string, string]> = {
  accepted: ["Accepted", "spill-ok"], rejected: ["Rejected", "spill-bad"], pending: ["No response (retrying)", "spill-warn"],
  staged: ["Staged (not sent)", "spill-none"], skipped: ["Not sent", "spill-none"],
  MANUAL: ["Manual check (not sent)", "spill-none"], "DRY RUN": ["Dry run (not sent)", "spill-warn"],
};
/** One line for a node row: outcome pill + time of day; the full text (date, accepted-at) is in the tooltip. */
function NodePayload({ p }: { p?: Payload | null }) {
  if (!p) return <span className="muted">—</span>;
  const [label, cls] = PAY[p.status ?? ""] ?? [p.status ?? "—", "spill-none"];
  const full = `${label} ${p.atCt ?? ""}${p.acceptedAtCt ? ` · accepted ${p.acceptedAtCt}` : ""}${p.status === "rejected" && p.http ? ` (HTTP ${p.http})` : ""}`;
  return <span title={full} className="ct-np"><span className={`spill ${cls}`}><i />{label}</span><span className="muted">{timeOnly(p.atCt)}</span></span>;
}
const EDIT_HREF: Record<string, string> = { cs: "#/settings/general", uag: "#/settings/general", vcenter: "#/settings/general", esxi: "#/settings/general", svcacct: "#/settings/svcaccounts" };
function groupName(id: string, name?: string | null) {
  const n = (name || "").trim();
  return n || id;
}
function pageGroups(v: View): { id: string; name: string }[] {
  const primary = v.settings.statusPageGroupId || v.monitoring.groupId;
  const out: { id: string; name: string }[] = primary ? [{ id: primary, name: groupName(primary) }] : [];
  for (const g of v.settings.statusPageGroups ?? []) {
    if (g?.id && !out.some((x) => x.id === g.id)) out.push({ id: g.id, name: groupName(g.id, g.name) });
  }
  for (const t of v.tiles) {
    if (t.groupId && !out.some((x) => x.id === t.groupId)) out.push({ id: t.groupId, name: groupName(t.groupId) });
  }
  // No group configured: one unnamed group holds every tile.
  return out.length ? out : [{ id: "", name: "Components" }];
}
const COMP_HREF = hashFor({ page: "monitoring", tab: "tiles" });
const CONN_HREF = hashFor({ page: "monitoring", tab: "connection" });
const MAINT_HREF = hashFor({ page: "monitoring", tab: "maintenance" });
const STATUS_HREF = hashFor({ page: "monitoring", tab: "status" });
const HEALTH_HREF = hashFor({ page: "monitoring", tab: "health" });
/** Live counts from the latest poll for the configured primary site; the threshold only in the tooltip; Unknown when stale. */
function primaryStat(v: View) {
  const a = v.accepting ?? null;
  const pa = v.settings.primaryAccepting;
  const csMin = a?.csMin ?? pa?.csHealthyMin ?? 1, uagMin = a?.uagMin ?? pa?.uagOkMin ?? 1;
  const site = (v.sites ?? []).filter((x) => x.role === "primary").map((x) => x.name).join(", ") || "Primary site";
  const at = v.lastRunUtc ? Date.parse(v.lastRunUtc) / 1000 : NaN;
  const now = v.nowUnix ?? Date.now() / 1000;
  const stale = !Number.isFinite(at) || now - at > (v.monitoring.maxDataAgeMin ?? 15) * 60 || !a?.cs || !a?.uag;
  const value = stale ? "Unknown" : a?.value === true ? "Available" : a?.value === false ? "Unavailable" : "Unknown";
  return { label: "Primary site service", value, level: (value === "Unavailable" ? "down" : value === "Unknown" ? "unknown" : "ok") as "ok" | "down" | "unknown",
    sub: stale ? `${site}: no recent poll data` : `${site}: ${a!.cs!.healthy}/${a!.cs!.total} CS · ${a!.uag!.healthy}/${a!.uag!.total} UAG healthy`,
    title: `Available = at least ${csMin} CS and ${uagMin} UAG healthy; set in Settings > Availability and polling` };
}
const every = (m?: number | null) => (m == null ? "—" : m === 0 ? "On change only" : `Every ${m} min`);
/** Interval picker. Presets + Custom minutes; 0 = only when the status changes; inherit = use the default. */
function IntervalSelect({ value, presets, onChange, inherit, label }: { value: number | null | undefined; presets: number[]; onChange: (v: number | null) => void; inherit?: number; label: string }) {
  const known = value == null || value === 0 || presets.includes(value);
  const [custom, setCustom] = useState(!known);
  const sel = custom ? "custom" : value == null ? "inherit" : String(value);
  return <span className="mon-interval">
    <select aria-label={label} value={sel} onChange={(e) => { const x = e.target.value; if (x === "custom") { setCustom(true); return; } setCustom(false); onChange(x === "inherit" ? null : Number(x)); }}>
      {inherit !== undefined ? <option value="inherit">Default ({every(inherit).toLowerCase()})</option> : null}
      {presets.map((m) => <option key={m} value={String(m)}>Every {m} min</option>)}
      <option value="0">Only when the status changes</option>
      <option value="custom">Custom…</option>
    </select>
    {custom ? <input type="number" min={1} max={1440} aria-label={label + " (minutes)"} defaultValue={value && value > 0 ? value : 20} style={{ width: 80, marginLeft: 6 }}
      onBlur={(e) => { const n = Number(e.target.value); if (n >= 1 && n <= 1440) onChange(n); }} /> : null}
    {custom ? <span className="small muted"> min</span> : null}
  </span>;
}

/** Monitoring sidebar: Status, Environment Health, Components, Schedule, Maintenance, LoginVSI, Compliance, Configuration. */
export function MonitoringPage({ section }: { section?: string }) {
  // how / polls / rules redirect via nav.resolve; treat as Status if they still arrive.
  if (section === "how" || section === "polls" || section === "rules") return <MonitoringTiles sec="status" />;
  if (section === "lvsi") return <LeBoard />;
  if (section === "compliance") return <CompliancePage />;
  return <MonitoringTiles sec={section ?? "status"} />;
}
/** Settings › Notifications and legacy `#/settings/monitoring` addresses. */
export function NotificationsCard({ sub }: { sub?: string }) {
  return <MonitoringPage section={sub} />;
}
/** @deprecated use MonitoringPage */
export const MonitoringPageAlias = MonitoringPage;

// Connection, Components, Site roles, Teams, LVSI (old ?view=sending / tiles links open Components).
const CONF_TABS: [string, string][] = [["connection", "Connection"], ["components", "Components"], ["roles", "Site roles"], ["teams", "Teams"], ["le", "LVSI"]];
const confView = () => { const q = hashQuery().get("view") ?? "connection"; const id = q === "sending" || q === "tiles" || q === "rules" ? "components" : q;
  return CONF_TABS.some(([t]) => t === id) ? id : "connection"; };
function MonitoringTiles({ sec }: { sec: string }) {
  const [v, setV] = useState<View | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { if (!msg) return; const t = window.setTimeout(() => setMsg(null), 3000); return () => window.clearTimeout(t); }, [msg]);
  const [open, setOpen] = useState<string | null>(null);
  const [edit, setEdit] = useState<Partial<Tile> | null>(null);
  const [custom, setCustom] = useState<{ t: CustomTile | null; groupId?: string } | null>(null);
  const [mapKey, setMapKey] = useState<string | null>(null);
  const [addTile, setAddTile] = useState(false);
  const [drawer, setDrawer] = useState<string | null>(() => hashQuery().get("tile"));
  const [cv, setCv] = useState<string>(() => confView());
  useEffect(() => { const on = () => setCv(confView()); window.addEventListener("hashchange", on); return () => window.removeEventListener("hashchange", on); }, []);
  const [del, setDel] = useState<Tile | null>(null);
  const [dry, setDry] = useState<DryOut | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { const on = () => setDrawer(hashQuery().get("tile")); window.addEventListener("hashchange", on); return () => window.removeEventListener("hashchange", on); }, []);
  const [maint, setMaint] = useState<{ components: string[]; node?: string } | null>(null);
  const [maintAct, setMaintAct] = useState<{ mid: number; action: "start" | "end" } | null>(null);
  const [cancelWin, setCancelWin] = useState<{ id: number; change: string } | null>(null);
  const [maintView, setMaintView] = useState<number | null>(null);
  const [maintOlder, setMaintOlder] = useState(false);
  const [maintComp, setMaintComp] = useState("");
  const [maintState, setMaintState] = useState("");
  const [log, setLog] = useState<LogRow[] | null>(null);
  const [json, setJson] = useState<unknown>(null);
  const load = useCallback(() => api<View>("/api/reach/notify").then((n) => { setV((p) => same(p, n)); setError(null); }).catch((e: Error) => setError(e.message)), []);
  useEffect(() => { void load(); return poll(() => void load(), 60000); }, [load]);
  useEffect(() => { if (sec === "status") api<{ items: LogRow[] }>("/api/reach/notify/log").then((r) => setLog(r.items)).catch(() => undefined); }, [sec]);
  const act = async (p: Promise<unknown>, ok: string) => {
    setMsg(null); setError(null);
    try { const r = await p; if (r && typeof r === "object" && "tiles" in (r as object)) setV(r as View); setMsg(ok); } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  const put = (patch: Record<string, unknown>, ok: string) => act(api("/api/reach/notify/settings", J("PUT", patch)), ok);
  /** true = the Hub saved it (a Monitoring post that was staged or rejected is reported but the tile is kept); false = the save failed. */
  const customAct = async (method: string, url: string, body: unknown, ok: string): Promise<boolean> => {
    setMsg(null); setError(null);
    try {
      const r = await api<View>(url, J(method, body));
      setV(r);
      const post = r.teamsPost ?? r.statusPagePost;
      if (post && !post.accepted && post.status !== "local" && post.status !== "staged" && post.status !== "cancelled") {
        setError(`${ok} Teams: ${PAY[post.status ?? ""]?.[0] ?? post.status}${post.reason ? ` (${post.reason})` : ""}`);
      }
      else setMsg(ok);
      return true;
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); return false; }
  };
  const sched = (val: number | null, set: (x: number | null) => void) => <IntervalSelect label="Component publish schedule" value={val} presets={v?.schedule?.presets ?? [1, 5, 10, 15, 30, 60]} inherit={v?.schedule?.intervalMin ?? 10} onChange={set} />;
  const mapT = mapKey ? v?.tiles.find((t) => t.key === mapKey) ?? null : null;
  const runDry = async (key?: string) => { setBusy(true); setError(null); try { setDry(await dryRun(key)); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); } };
  const chk = useRunCheck(() => void load());
  // Actions only when useful for this Monitoring section (shell hides empty menus).
  usePageActions((() => {
    const refresh = { onRefresh: () => void load() };
    if (sec === "tiles") return { ...refresh, links: [{ label: "Site roles", url: CONN_HREF + "?view=roles" }] };
    if (sec === "status") return { ...refresh, exports: [{ label: "Export payload CSV", run: () => { window.location.href = "/api/reach/notify/log.csv"; } }],
      links: [{ label: "Maintenance", url: MAINT_HREF }] };
    if (sec === "maintenance") return { ...refresh, links: [{ label: "Status", url: STATUS_HREF }] };
    if (sec === "schedule") return { ...refresh, links: [{ label: "Components", url: COMP_HREF }] };
    if (sec === "health") return { ...refresh, links: [{ label: "Status", url: STATUS_HREF }] };
    if (sec === "connection") return { links: [{ label: "Components", url: COMP_HREF }, { label: "Environment Health", url: HEALTH_HREF }] };
    return refresh;
  })());
  const hooks = v?.teams.webhooks ?? [];
  const dt = drawer && v ? v.tiles.find((t) => t.key === drawer) : undefined;
  if (error && !v) return <div className="card error" role="alert">{error}</div>;
  if (!v) return <div className="card"><Skeleton rows={6} /></div>;
  const s = v.settings;
  const bad = v.tiles.filter((t) => t.status && !["operational", "unknown", "not_applicable", "under_maintenance"].includes(t.status)).length;
  const unknown = v.tiles.filter((t) => t.status === "unknown" || t.stale).length;
  return (
    <>
      {sec === "status" ? <StatStrip stats={[
        { label: "Publishing", value: s.sending ? "Enabled" : "Disabled", level: s.sending ? "warn" : "ok" },
        { label: "Components on", value: `${v.tiles.filter((t) => t.enabled).length}/${v.tiles.length}`, sub: `Page ${v.monitoring.pageName}` },
        { label: "Would alert", value: bad, level: bad ? "warn" : "ok", sub: `${v.monitoring.debouncePolls}-poll debounce` },
        { label: "Data", value: unknown ? `${unknown} unknown` : "Fresh", level: unknown ? "warn" : "ok", sub: `Stale after ${v.monitoring.maxDataAgeMin ?? 15} min` },
        { label: "Teams", value: s.teamsEnabled ? "On" : "Off", sub: `${hooks.filter((h) => h.enabled).length} webhook(s) · repeat ${v.teams.repeatMin ?? 30} min` },
        primaryStat(v),
        { label: "Maintenance", value: v.maintenance.filter((m) => m.state !== "completed" && m.state !== "cancelled").length, sub: "Scheduled or active" }
      ]} /> : null}
      {msg ? <div className="set-toast" role="status">{/saved|^saved/i.test(msg) ? "Saved" : msg}</div> : null}
      {error ? <div className="error banner" role="alert">{error}</div> : null}
      {sec === "status" && (v.gaps?.length || v.retries?.length) ? <div className="card mon-banner-warn">
        {v.gaps?.length ? <><b className="small">Not read in the last poll</b>
          <ul className="small" style={{ margin: "4px 0" }}>{v.gaps.map((g, i) => <li key={i}>{g.pod}: {g.why}</li>)}</ul></> : null}
        {v.retries?.length ? <p className="small" style={{ margin: 0 }}><b>Retrying:</b> {v.retries.map((r) => `${r.tile} (attempt ${r.attempt}, due ${r.dueUtc.slice(11, 16)} UTC)`).join(", ")}</p> : null}
      </div> : null}
      {sec === "status" && v.sites?.length ? <div className="card"><div className="mon-head"><h3 style={{ margin: 0 }}>Sites</h3><a className="btn btn--ghost btn--sm" href={CONN_HREF}>Edit roles</a></div>
        <div className="mon-sites">{v.sites.map((x) => <div key={x.name} className="mon-site"><span>{x.name}</span><RolePill role={x.role} /></div>)}</div></div> : null}

      {sec === "connection" ? <div className="set-stack">
        {/* Monitoring configuration laid out like Settings: one tab row, one compact card per tab. */}
        <div className="hd-tabs" role="tablist" aria-label="Monitoring configuration">
          {CONF_TABS.map(([id, label]) => <a key={id} role="tab" href={CONN_HREF + (id === "connection" ? "" : "?view=" + id)} aria-selected={cv === id}
            className={`hd-tabs__tab${cv === id ? " hd-tabs__tab--active" : ""}`}>{label}</a>)}
        </div>
        {cv === "connection" ? <><SetCard title="Alerting"><ConnForm /></SetCard>
          <SetCard title="Publishing"><div className="set-grid">
            <Switch label="Enable alerting" on={s.sending}
              onChange={async (on) => {
                if (!on || await confirmDialog("Enable alerting? Teams messages will send for enabled components.")) void put({ sending: on }, "Saved.");
              }} />
            <Switch label="Teams notifications" on={s.teamsEnabled}
              onChange={(on) => void put({ teamsEnabled: on }, "Saved.")} />
          </div></SetCard></> : null}
        {cv === "components" ? <>
          <SetCard title="Components">
            {pageGroups(v).map((g) => {
              const primary = pageGroups(v)[0].id;
              const rows = v.tiles.filter((t) => (t.groupId || primary) === g.id);
              return <div key={g.id}>
                <div className="mon-head"><h3 style={{ margin: "8px 0" }}>{g.name}</h3>
                  <button type="button" className="btn btn--sm" onClick={() => setEdit({ name: "", componentId: "", rule: "cs", pools: [], members: [], groupId: g.id })}>Add tile</button></div>
                <table className="data-table set-table mon-send-t"><thead><tr><th>Tile</th><th>Tile ID</th><th>Schedule</th><th>Alert</th></tr></thead><tbody>
                  {rows.map((t) => <tr key={t.key}><td>{t.name}</td><td className="small">{t.componentId ? <code>{t.componentId}</code> : <span className="muted">Teams only</span>}</td>
                    <td className="small">{t.componentId ? every(t.effectiveIntervalMin) : "–"}</td>
                    <td><Switch on={!!t.enabled} label={"Alert " + t.name} hideLabel onChange={(on) => void put({ components: { [t.key]: on } }, `${t.name}: alerting ${on ? "enabled" : "disabled"}.`)} /></td></tr>)}
                  {customOf(v.customTiles, g.id, primary).map((t) => <tr key={t.key}><td><button type="button" className="linklike" onClick={() => setCustom({ t })}>{t.name}</button>
                    <span className="ct-tag">{t.source === "lvsi" ? "LoginVSI" : "Manual"}</span></td><td className="small"><code>{t.componentId}</code></td>
                    <td className="small">{customFeed(t)}</td>
                    <td><Switch on={t.publish} label={"Alert " + t.name} hideLabel onChange={(on) => void customAct("PUT", customUrl(t.key), { publish: on }, `${t.name}: alerting ${on ? "enabled" : "disabled"}.`)} /></td></tr>)}
                  {!rows.length && !customOf(v.customTiles, g.id, primary).length ? <tr><td colSpan={4} className="muted small">No tiles</td></tr> : null}
                </tbody></table>
              </div>;
            })}
          </SetCard>
        </> : null}
        {cv === "roles" ? <SetCard title="Site roles"><SiteRoles sites={v.sites ?? []} onSet={(name, role) => put({ siteRoles: { [name]: role } }, role ? `${name} is now ${role}.` : `${name} uses its default role.`)} /></SetCard> : null}
        {cv === "teams" ? <SetCard title="Teams webhooks"><Webhooks hooks={hooks} put={(p, ok) => put(p, ok)} tiles={v.tiles.map((t) => ({ key: t.key, name: t.name }))} /></SetCard> : null}
        {cv === "teams" ? <SetCard title="Teams notifications"><TeamsRules onChanged={() => void load()} /></SetCard> : null}
        {cv === "le" ? <LeConfig /> : null}
        {cv === "components" ? <>
          <SetCard title="Availability and polling"><AcceptForm v={v} onSave={(p, ok) => put(p, ok)} /></SetCard>
        </> : null}
      </div> : null}

      {sec === "schedule" ? <div className="card">
        <h3 style={{ marginTop: 0 }}>Publish schedule</h3>
        {v.schedule ? <div className="mon-sched">
          <label>Publish schedule <IntervalSelect label="Publish schedule" value={v.schedule.intervalMin} presets={v.schedule.presets} onChange={(m) => void put({ sendIntervalMin: m ?? 10 }, `Publish schedule: ${every(m ?? 10).toLowerCase()}.`)} /></label>
          {v.schedule.intervalMin === (v.schedule.default ?? 10) ? <Def what="every 10 min" /> : <span className="small muted">Default: every {v.schedule.default ?? 10} min</span>}
        </div> : null}
        <div className="table-wrap mon-log-wrap"><table className="data-table mon-table mon-log">
          <thead><tr><th>#</th><th>Tile</th><th>Tile ID</th><th>Schedule</th><th>Effective</th><th>Next publish ({v.timeZoneLabel})</th></tr></thead>
          <tbody>{v.tiles.map((t) => <tr key={t.key}>
            <td>{t.n}</td><td>{t.name}</td>
            <td className="small"><code>{t.componentId ?? "—"}</code></td>
            <td>{t.componentId ? <IntervalSelect key={t.key + String(t.intervalMin)} label={"Schedule for " + t.name} value={t.intervalMin ?? null} presets={v.schedule?.presets ?? [1, 5, 10, 15, 30, 60]} inherit={v.schedule?.intervalMin ?? 10}
              onChange={(m) => void act(api(`/api/reach/notify/tiles/${encodeURIComponent(t.key)}`, J("PUT", { intervalMin: m })), `${t.name}: ${m == null ? "uses the default" : every(m).toLowerCase()}.`)} /> : <span className="muted small">Teams only</span>}</td>
            <td className="small">{t.componentId ? <>{every(t.effectiveIntervalMin)}{t.intervalInherited ? <span className="muted"> (default)</span> : null}</> : "—"}</td>
            <td className="small">{t.scheduleNote ? <span className="muted">{t.scheduleNote}</span> : t.nextSendCt ?? "—"}</td>
          </tr>)}</tbody></table></div>
      </div> : null}

      {sec === "status" ? <div className="card">
        <div className="mon-head"><h3 style={{ margin: 0 }}>Status now</h3><span>
          <button type="button" className="btn btn--sm" disabled={busy} onClick={() => void runDry()}>{busy ? "Dry run…" : "Dry run all"}</button>{" "}
          <a className="btn btn--ghost btn--sm" href={COMP_HREF}>Manage components</a></span></div>
        <AcceptingLine a={v.accepting ?? null} />
        <TileGrid tiles={v.tiles} onOpen={setDrawer} onEdit={setMapKey} onAdd={() => setAddTile(true)}
          onRemove={(k) => void act(api(`/api/reach/notify/status-tiles/${encodeURIComponent(k)}`, J("PUT", { shown: false })), `${v.tiles.find((t) => t.key === k)?.name ?? k} removed from Status.`)}
          onReorder={(keys) => { setV((p) => (p ? { ...p, tiles: p.tiles.map((t) => ({ ...t, pos: keys.indexOf(t.key) >= 0 ? keys.indexOf(t.key) : t.pos })) } : p));
            void act(api("/api/reach/notify/status-order", J("PUT", { keys })), "Order saved."); }} />
      </div> : null}

      {sec === "health" ? <div className="card eh-card">
        <div className="mon-head"><div><h3 style={{ margin: 0 }}>Environment Health</h3></div></div>
        {chk.checking ? <CheckProgress checking={chk.checking} name={chk.checking.key === "*" ? undefined : v.tiles.find((t) => t.key === chk.checking?.key)?.name} /> : null}
        {chk.err ? <div className="error banner" role="alert">{chk.err}</div> : null}
        <EnvironmentHealth board={v.board} tiles={v.tiles} sites={v.sites} avail={v.siteAvailability} hist={v.history} now={v.nowUnix} lastRunUtc={v.lastRunUtc} sending={!!v.sending && !!v.enabled} gaps={v.gaps}
          onOpen={setDrawer} canRun={v.canRunChecks} checking={chk.checking} onCheck={(k) => void chk.run(k)}
          runAll={<CheckButton canRun={v.canRunChecks} checking={chk.checking} onCheck={(k) => void chk.run(k)} primary />} />
      </div> : null}

      {sec === "tiles" ? <StatStrip stats={[
        { label: "Publishing", value: s.sending ? "Enabled" : "Disabled", level: s.sending ? "warn" : "ok" },
        { label: "Components", value: v.tiles.length, sub: `${v.tiles.filter((t) => t.componentId).length} mapped to Monitoring` },
        { label: "Monitoring on", value: `${v.tiles.filter((t) => t.enabled).length}/${v.tiles.length}` },
        { label: "Teams on", value: `${v.tiles.filter((t) => t.teamsOn).length}/${v.tiles.length}` },
        { label: "Not operational", value: bad, level: bad ? "warn" : "ok" },
        { label: "Maintenance", value: v.tiles.filter((t) => t.maintenance).length }
      ]} /> : null}
      {sec === "tiles" ? <div className="ct-page">
        {pageGroups(v).map((g, gi) => {
          const primary = pageGroups(v)[0].id;
          const rows = v.tiles.filter((t) => (t.groupId || primary) === g.id);
          return <section key={g.id} className="card ct-group">
            <div className="mon-head"><h3 style={{ margin: 0 }}>{g.name} <span className="mon-group-id">{g.id}</span></h3>
              <span className="mon-head__actions">
                {gi === 0 ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy} onClick={() => void runDry()}>Dry run all</button> : null}
                <button type="button" className="btn btn--sm" onClick={() => setEdit({ name: "", componentId: "", rule: "cs", pools: [], members: [], groupId: g.id })}>Add tile</button>
              </span></div>
            <table className="es-t es-t--tight ct-t">
              <thead><tr><th>Tile</th><th className="ct-c">Alert</th><th className="ct-c">Teams</th><th>Status</th><th>Primary</th><th>Secondary</th><th>Last payload</th><th aria-label="Actions" /></tr></thead>
              <tbody>
              {rows.flatMap((t) => { const nd = isNoData(t); const sg = byRole(t.explain?.groups); const p = t.lastPayload; return [
              <tr key={t.key} className={open === t.key ? "is-open" : undefined}>
                <td className="ct-name" title={t.name}><button type="button" className="linklike" aria-expanded={open === t.key} onClick={() => setOpen(open === t.key ? null : t.key)}
                  title={`Tile ID: ${t.componentId ?? "not mapped"}${t.componentId ? ` · ${every(t.effectiveIntervalMin)}` : ""}`}>
                  <span className="ct-car">{open === t.key ? "▾" : "▸"}</span>{t.name}</button>
                  <span className="ct-n" title={`${t.nodes.length} nodes`}>{t.nodes.length}</span>
                  {t.localOnly || !t.componentId ? <span className="ct-tag">{t.rule === "svcacct" ? "Teams only" : "Local"}</span> : null}
                  {t.maintenance ? <span className="ct-tag ct-tag--warn">Maint</span> : null}</td>
                <td className="ct-c"><Switch compact label={"Alert for " + t.name} on={!!t.enabled} onChange={(on) => void put({ components: { [t.key]: on } }, `${t.name} ${on ? "on" : "off"}.`)} /></td>
                <td className="ct-c"><Switch compact label={"Teams for " + t.name} on={!!t.teamsOn} onChange={(on) => void act(putTile(t.key, { teamsOn: on }), `Teams ${on ? "on" : "off"} for ${t.name}.`)} /></td>
                <td>{nd ? <span className="spill spill-none" title={t.noData ?? undefined}><i />No data</span> : t.status ? <Pill s={t.stale ? "unknown" : t.status} title={t.stale ? "Stale data" : undefined} /> : <span className="spill spill-none"><i />Debouncing</span>}</td>
                <td className="ct-sites">{nd ? null : <Sites gs={sg.primary} />}</td>
                <td className="ct-sites">{nd ? null : <Sites gs={sg.secondary} />}</td>
                <td className="ct-pay">{nd || !p ? null : <span title={`${PAY[p.status ?? ""]?.[0] ?? p.status ?? ""} ${p.atCt ?? ""}${p.acceptedAtCt ? ` · accepted ${p.acceptedAtCt}` : ""}`}>
                  {timeOnly(p.atCt)}{p.status === "rejected" ? <span className="ct-tag ct-tag--bad">{PAY.rejected?.[0] ?? "Rejected"}</span> : null}</span>}</td>
                <td className="ct-act"><Kebab label={`Actions for ${t.name}`} items={[
                  { label: "Maintenance", run: () => setMaint({ components: [t.key] }) },
                  { label: "Dry run", run: () => void runDry(t.key), disabled: busy },
                  { label: "Edit", run: () => setDrawer(t.key) },
                  { label: "Edit mapping", run: () => setMapKey(t.key) },
                  { label: "View payload", run: () => setJson(p?.body ?? t.wouldPost ?? {}), disabled: !p?.body && !t.wouldPost },
                  { label: "Publish test", disabled: !s.sending || !t.enabled, title: !s.sending || !t.enabled ? "Enable publishing and this component first" : undefined,
                    run: async () => { if (await confirmDialog(`Publish a test for ${t.name}?`)) void act(api("/api/reach/notify/test", J("POST", { component: t.key })).then(load), "Test published."); } },
                  { label: "Delete", run: () => setDel(t), danger: true }
                ]} /></td>
              </tr>,
              open === t.key ? <tr key={t.key + ":n"} className="mon-nodes"><td colSpan={8}>
                <div className="ct-meta small">
                  {t.componentId ? <span><b>Tile ID</b> <code>{t.componentId}</code></span> : <span><b>Hub check</b> {RULE_LABEL[t.rule ?? ""] ?? t.rule}</span>}
                  {t.componentId ? <span><b>Schedule</b> {every(t.effectiveIntervalMin)}{t.intervalInherited ? " (default)" : ""}{t.nextSendCt ? ` · next ${timeOnly(t.nextSendCt)}` : ""}</span> : null}
                  {t.summary ? <span><b>Detail</b> {t.summary}</span> : null}
                  {t.stale ? <span><b>Stale</b>{t.keptStatus ? ` Monitoring keeps ${LABEL[t.keptStatus] ?? t.keptStatus}` : ""}</span> : null}
                  <span><b>Teams</b> {t.teamsGate ? `no alert (${t.teamsGate})` : "alerts"}</span>
                </div>
                {t.nodes.length ? <table className="ct-nt"><thead><tr><th>Node</th><th>Pod</th><th>Status</th><th>Last payload</th><th aria-label="Actions" /></tr></thead><tbody>
                  {t.nodes.map((n) => <tr key={n.name}><td title={n.name}>{n.name}{n.maintenance ? <span className="ct-tag ct-tag--warn">Maint</span> : null}</td><td title={n.pod ?? undefined}>{n.pod ?? "—"}</td><td>{n.status ?? n.level ?? "—"}</td>
                    <td className="ct-pay"><NodePayload p={n.lastPayload} /></td>
                    <td className="ct-nact"><div>
                      {n.editKind && EDIT_HREF[n.editKind] ? <a className="btn btn--ghost btn--sm" href={EDIT_HREF[n.editKind]} title={`Edit ${n.name} in Settings`}>Edit</a> : null}
                      <button type="button" className="btn btn--ghost btn--sm" onClick={() => setMaint({ components: [t.key], node: n.name })}>Maintenance</button></div></td></tr>)}
                </tbody></table> : <p className="small muted">No nodes in the last poll.</p>}
                {t.teamsPreview ? <details><summary className="small">Teams alert card (preview)</summary><pre className="mon-json">{JSON.stringify(t.teamsPreview, null, 2)}</pre></details> : null}
              </td></tr> : null
            ]; })}
              {customOf(v.customTiles, g.id, primary).map((t) => { const sent = t.sentStatus; return <tr key={t.key}>
                <td className="ct-name" title={`Tile ID: ${t.componentId} · ${customFeed(t)}${t.assetTag ? ` · Asset ${t.assetTag}` : ""}`}><button type="button" className="linklike" onClick={() => setCustom({ t })}><span className="ct-car" aria-hidden="true" />{t.name}</button>
                  <span className="ct-tag">{t.source === "lvsi" ? "LoginVSI" : "Manual"}</span></td>
                <td className="ct-c"><Switch compact label={"Alert for " + t.name} on={t.publish} onChange={(on) => void customAct("PUT", customUrl(t.key), { publish: on }, `${t.name} ${on ? "on" : "off"}.`)} /></td>
                <td className="ct-c muted">—</td>
                <td>{t.source === "manual" && t.status ? <Pill s={t.status} /> : sent ? <Pill s={sent} /> : <span className="spill spill-none"><i />No result</span>}</td>
                <td className="ct-sites" /><td className="ct-sites" />
                <td className="ct-pay">{t.sentCt ? <span title={`${PAY[t.sentResult ?? ""]?.[0] ?? t.sentResult ?? ""} ${t.sentCt}${t.sentReason ? ` · ${t.sentReason}` : ""}`}>{timeOnly(t.sentCt)}
                  {t.sentResult === "rejected" ? <span className="ct-tag ct-tag--bad">{PAY.rejected?.[0] ?? "Rejected"}</span> : null}</span> : null}</td>
                <td className="ct-act"><Kebab label={`Actions for ${t.name}`} items={[
                  { label: "Edit", run: () => setCustom({ t }) },
                  ...(t.source === "manual" ? [{ label: "Send now", disabled: !s.sending || !t.publish, title: !s.sending || !t.publish ? "Enable publishing and this tile first" : undefined,
                    run: () => void customAct("POST", customUrl(t.key) + "/send", {}, `${t.name}: sent.`) }] : [{ label: "Open test", run: () => { window.location.hash = LVSI_HREF; } }]),
                  { label: "Delete", danger: true, run: async () => { if (await confirmDialog(t.source === "lvsi" ? `Remove ${t.name} from Monitoring? The LoginVSI test stays.` : `Delete ${t.name}?`)) void customAct("DELETE", customUrl(t.key), undefined, `${t.name} removed.`); } }
                ]} /></td></tr>; })}
              {!rows.length && !customOf(v.customTiles, g.id, primary).length ? <tr><td colSpan={8} className="muted small">No tiles</td></tr> : null}
              </tbody>
            </table>
          </section>;
        })}
      </div> : null}

      {sec === "maintenance" ? (() => {
        const keepDays = v.maintenanceKeepDays ?? 180;
        const recentDays = v.maintenanceRecentDays ?? 7;
        const recentCut = Date.now() / 1000 - recentDays * 86400;
        const open = (m: Maint) => m.state === "scheduled" || m.state === "active";
        const inRecent = (m: Maint) => open(m) || (m.endUnix ?? 0) >= recentCut;
        const byAge = maintOlder ? v.maintenance : v.maintenance.filter(inRecent);
        const maintKeys = [...new Set(byAge.map((m) => m.component))].sort((a, b) => a.localeCompare(b));
        const labelOf = (key: string) => v.tiles.find((t) => t.key === key)?.name ?? key;
        const teamsOf = (m: Maint) => { const res = m.state === "active" || m.state === "scheduled" ? m.startResult : (m.endResult ?? m.startResult); return res ? (PAY[res] ?? [res])[0] : "—"; };
        const shown = byAge.filter((m) => {
          if (maintComp && m.component !== maintComp) return false;
          if (maintState && m.state !== maintState) return false;
          return true;
        });
        const olderN = v.maintenance.filter((m) => !inRecent(m)).length;
        const maintTiles = v.tiles.filter((t) => t.shown !== false);
        return <div className="card">
          <div className="mon-head"><h3 style={{ margin: 0 }}>Maintenance windows</h3>
            {maintTiles.length ? <button type="button" className="btn btn--sm btn--primary" onClick={() => setMaint({ components: [] })}>Schedule</button> : null}</div>
          {maintTiles.length ? <div className="mon-grid mon-grid--maint">
            {maintTiles.map((t) => {
              const win = v.maintenance.find((m) => m.component === t.key && !m.node && (m.state === "active" || m.state === "scheduled"));
              const inMaint = !!(t.maintenance || win?.state === "active" || t.status === "under_maintenance");
              const st = inMaint ? "under_maintenance" : (t.status ?? "unknown");
              const click = () => {
                if (win?.state === "active") setMaintAct({ mid: win.id, action: "end" });
                else if (win?.state === "scheduled") setMaintAct({ mid: win.id, action: "start" });
                else setMaint({ components: [t.key] });
              };
              return <button key={t.key} type="button" className={`mon-tile mon-tile--${st}`} onClick={click}
                title={t.name}
                aria-label={`${t.name}: ${inMaint ? "End maintenance" : win ? "Start maintenance" : "Schedule maintenance"}`}>
                <span className="mon-tile__name">{t.name}</span>
                <span className="mon-tile__st"><Pill s={inMaint ? "under_maintenance" : t.status} /></span>
                <span className="mon-tile__meta small" title={win ? `${win.change} · ${win.state}` : "Schedule"}>{win ? <>{win.change} · {win.state === "active" ? "End now" : "Start now"}</> : "Schedule"}</span>
                <span className="mon-tile__sw small">{t.teamsOn !== false ? "Teams on" : "Teams off"}{inMaint ? " · Maintenance" : ""}</span>
              </button>;
            })}
          </div> : <p className="small muted">No components yet.</p>}
          <div className="mon-head mw-filt" style={{ marginTop: 12, marginBottom: 8 }}>
            <span className="mw-filt__controls">
              <label className="small">Component <select aria-label="Component" value={maintComp} onChange={(e) => setMaintComp(e.target.value)}>
                <option value="">All</option>
                {maintKeys.map((k) => <option key={k} value={k}>{labelOf(k)}</option>)}
              </select></label>
              <label className="small">State <select aria-label="State" value={maintState} onChange={(e) => setMaintState(e.target.value)}>
                <option value="">All</option>
                <option value="scheduled">Scheduled</option>
                <option value="active">Active</option>
                <option value="completed">Completed</option>
                <option value="cancelled">Cancelled</option>
              </select></label>
              <label className="small"><input type="checkbox" checked={maintOlder} onChange={(e) => setMaintOlder(e.target.checked)} /> Show older ({keepDays} d)</label>
            </span>
            <span className="small muted">{maintOlder ? `${shown.length} of ${keepDays} d` : `${shown.length} · last ${recentDays} d`}{!maintOlder && olderN ? ` · ${olderN} older` : ""}</span>
          </div>
          <ListTable<Maint> id="monitoring.maintenance" rows={shown} rowKey={(m) => String(m.id)} initialSort={{ key: "window", desc: true }} csvName="maintenance-windows"
            onRowClick={(m) => setMaintView(m.id)}
            empty={v.maintenance.length ? "No windows match." : "No maintenance windows."}
            cols={[
              { key: "change", label: "Reference", value: (m) => m.change, render: (m) => <strong title={m.change}>{m.change}</strong> },
              { key: "component", label: "Component", value: (m) => (m.node ? `${labelOf(m.component)} / ${m.node}` : labelOf(m.component)) },
              { key: "window", label: `Window (${v.timeZoneLabel})`, value: (m) => `${m.startCt} – ${m.endCt}`, sort: (m) => m.startUnix ?? m.startCt },
              { key: "started", label: "Started", value: (m) => m.startedCt ?? (m.startMode === "manual" ? "Start now" : "—") },
              { key: "ended", label: "Ended", value: (m) => m.endedCt ?? "—", secondary: true },
              { key: "teams", label: "Teams", value: (m) => teamsOf(m),
                render: (m) => { const res = m.state === "active" || m.state === "scheduled" ? m.startResult : (m.endResult ?? m.startResult); return res === "accepted" ? <span className="spill spill-ok"><i />Sent</span> : teamsOf(m); } },
              { key: "description", label: "Description", value: (m) => m.description || "—", secondary: true },
              { key: "createdBy", label: "Created by", value: (m) => (m.createdBy || "").trim() || "—", secondary: true },
              { key: "state", label: "State", value: (m) => m.state ?? "–", render: (m) => { const st = m.state ?? "–"; return <span className={`spill ${st === "active" ? "spill-warn" : st === "scheduled" ? "spill-ok" : "spill-none"}`}><i />{st[0].toUpperCase() + st.slice(1)}</span>; } },
              { key: "actions", label: "Actions", value: () => "", render: (m) => <span className="mw-act">
                {m.state === "scheduled" ? <>
                  <button type="button" className="btn btn--sm" onClick={() => setMaintAct({ mid: m.id, action: "start" })}>Start now</button>
                  <button type="button" className="btn btn--ghost btn--sm" onClick={() => setCancelWin({ id: m.id, change: m.change })}>Cancel</button>
                </> : null}
                {m.state === "active" ? <button type="button" className="btn btn--sm" onClick={() => setMaintAct({ mid: m.id, action: "end" })}>End now</button> : null}
              </span> }
            ]} />
        </div>;
      })() : null}

      {sec === "status" ? <div className="card">
        <div className="mon-head"><h3 style={{ margin: 0 }}>Payload log (24 h)</h3>
          <span><button type="button" className="btn btn--ghost btn--sm" onClick={() => api<{ items: LogRow[] }>("/api/reach/notify/log").then((r) => setLog(r.items)).catch((e: Error) => setError(e.message))}>{log ? "Refresh" : "Show log"}</button>
            <a className="btn btn--ghost btn--sm" href="/api/reach/notify/log.csv">Export CSV</a></span></div>
        {log ? (log.length ? <div className="table-wrap mon-log-wrap"><table className="data-table mon-log" data-hd-table="monitoring.payload-log"><thead><tr>
          <th data-hd-col="time">Time ({v.timeZoneLabel})</th><th data-hd-col="component">Component</th><th data-hd-col="direction">Direction</th><th data-hd-col="kind">Kind</th><th data-hd-col="status">Status</th><th data-hd-col="accepted">Accepted</th><th data-hd-col="note">Note</th><th data-hd-col="json" aria-label="JSON" />
        </tr></thead><tbody>
          {log.map((e) => <tr key={e.id}><td className="mw-when">{e.atCt}</td><td title={e.component + (e.node ? ` / ${e.node}` : "")}>{e.component}{e.node ? ` / ${e.node}` : ""}</td><td>{e.direction}</td><td>{e.kind}</td><td>{(() => { const [l, c] = e.kind === "maintenance" && e.status === "pending" ? ["Scheduled", "spill-warn"] : PAY[e.status] ?? [e.status, "spill-none"]; return <span className={`spill ${c}`}><i />{l}</span>; })()}{e.http ? ` (${e.http})` : ""}</td><td className="mw-when">{e.acceptedAtCt ?? "—"}</td><td className="small mon-log__note" title={e.note ?? undefined}>{e.note ?? "—"}</td>
            <td>{e.body || e.providerReply ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setJson({ request: e.body, reply: e.providerReply ?? null })}>JSON</button> : null}</td></tr>)}
        </tbody></table></div> : <p className="small muted">Nothing logged in 24 hours.</p>) : null}
      </div> : null}

      {json ? <div className="mon-modal cp-modal" role="dialog" aria-label="Payload JSON"><h3>Payload</h3><pre className="mon-json">{JSON.stringify(json, null, 2)}</pre><span className="cp-actions"><button type="button" className="btn btn--sm" onClick={() => setJson(null)}>Close</button></span></div> : null}
      {maintView != null ? <MaintDetail mid={maintView} onClose={() => setMaintView(null)} /> : null}
      {cancelWin ? <div className="mon-scrim" onMouseDown={() => setCancelWin(null)}>
        <div className="mon-modal mon-confirm" role="dialog" aria-modal="true" aria-label={`Cancel ${cancelWin.change}`} onMouseDown={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === "Escape") setCancelWin(null); }}>
          <h3>Cancel {cancelWin.change}</h3>
          <span className="cp-actions">
            <button type="button" className="btn btn--sm btn--danger" onClick={() => { const w = cancelWin; setCancelWin(null); void act(api(`/api/reach/notify/maintenance/${w.id}/end`, J("POST")), "Cancelled."); }}>Cancel window</button>
            <button type="button" className="btn btn--ghost btn--sm" autoFocus onClick={() => setCancelWin(null)}>Keep</button>
          </span>
        </div>
      </div> : null}
      {edit ? <PickerModal title="Add tile" onClose={() => setEdit(null)}><ComponentForm mode="add" t={edit} groups={pageGroups(v)} schedule={sched} onCancel={() => setEdit(null)}
        onCustom={(gid) => { setEdit(null); setCustom({ t: null, groupId: gid }); }}
        onSave={(b) => void act(api("/api/reach/notify/tiles", J("POST", b)), "Tile added.").then(() => setEdit(null))} /></PickerModal> : null}
      {custom ? <PickerModal title={custom.t ? `Edit · ${custom.t.name}` : "Add tile"} onClose={() => setCustom(null)}>
        <CustomTileForm key={custom.t?.key ?? "new"} t={custom.t} groups={pageGroups(v)} groupId={custom.groupId} onCancel={() => setCustom(null)}
          onType={(k) => { setCustom(null); setEdit({ name: "", componentId: "", rule: "cs", pools: [], members: [], groupId: custom.groupId, targetType: k } as Partial<Tile>); }}
          onSave={(b) => void (custom.t ? customAct("PUT", customUrl(custom.t.key), b, `${custom.t.name}: saved.`) : customAct("POST", "/api/reach/notify/custom-tiles", b, "Tile added."))
            .then((saved) => { if (saved) setCustom(null); })} />
        {error ? <p className="error small" role="alert">{error}</p> : null}</PickerModal> : null}
      {mapT ? <PickerModal title={`Edit mapping · ${mapT.name}`} onClose={() => setMapKey(null)}><ComponentForm key={mapT.key} mode="edit" t={mapT} schedule={sched} onCancel={() => setMapKey(null)}
        onSave={(b) => void act(putTile(mapT.key, mapBody(b, mapT)), `${mapT.name}: mapping saved.`).then(() => setMapKey(null))} /></PickerModal> : null}
      {addTile ? <AddTileDialog tiles={v.tiles} hubChecks={v.hubChecks ?? []} schedule={sched} onClose={() => setAddTile(false)}
        onShow={(k) => void act(api(`/api/reach/notify/status-tiles/${encodeURIComponent(k)}`, J("PUT", { shown: true })), "Added to Status.").then(() => setAddTile(false))}
        onSave={(b) => void act(api("/api/reach/notify/tiles", J("POST", b)), "Component added.").then(() => setAddTile(false))} /> : null}
      {dt ? <TileDrawer t={dt} hooks={hooks} presets={v.schedule?.presets ?? [1, 5, 10, 15, 30, 60]} defIv={v.schedule?.intervalMin ?? 10} defRepeat={v.teams.repeatMin ?? 30}
        onClose={() => { setDrawer(null); if (hashQuery().get("tile")) history.replaceState(null, "", location.hash.split("?")[0]); }}
        onPatch={(b, ok) => void act(putTile(dt.key, b), ok)} onToggle={(on) => void put({ components: { [dt.key]: on } }, `${dt.name}: alerting ${on ? "on" : "off"}.`)}
        onDry={() => void runDry(dt.key)} onMaint={() => setMaint({ components: [dt.key] })} onDelete={() => setDel(dt)}
        canRun={v.canRunChecks} checking={chk.checking} onCheck={(k) => void chk.run(k)} hist={v.history?.[dt.key]} now={v.nowUnix} /> : null}
      {dt && chk.checking ? <div className="mon-modal" role="status"><CheckProgress checking={chk.checking} name={dt.name} /></div> : null}
      {dt && chk.err && sec !== "health" ? <div className="mon-modal" role="alert"><p className="error">{chk.err}</p><button type="button" className="btn btn--sm" onClick={() => chk.setErr(null)}>Close</button></div> : null}
      {chk.result ? <ManualResult d={chk.result} onClose={() => chk.setResult(null)} onDry={(k) => { chk.setResult(null); void runDry(k); }} /> : null}
      {del ? <DeleteDialog t={del} onClose={() => setDel(null)} onConfirm={(name) => void act(delTile(del.key, name), `${del.name} deleted (audited).`).then(() => { setDel(null); setDrawer(null); })} /> : null}
      {dry ? <DryRunPanel d={dry} onClose={() => setDry(null)} /> : null}
      {maint ? <MaintDialog m={maint} tiles={v.tiles.filter((t) => t.shown !== false)} allTiles={v.tiles} onClose={() => setMaint(null)}
        onSave={(b, startNow) => api<View>("/api/reach/notify/maintenance", J("POST", b))
          .then((n) => {
            setV(n); setMaint(null); setMsg(startNow ? "Scheduled." : "Maintenance scheduled.");
            if (!startNow) return;
            const keys = new Set([...(Array.isArray(b.components) ? b.components : []), b.component].map((x) => String(x || "")).filter(Boolean));
            const hit = n.maintenance.filter((x) => keys.has(x.component) && x.state === "scheduled").sort((a, c) => c.id - a.id)[0];
            if (hit) setMaintAct({ mid: hit.id, action: "start" });
          })} /> : null}
      {maintAct ? <MaintSendDialog mid={maintAct.mid} action={maintAct.action} onClose={() => setMaintAct(null)}
        send={() => api<View & { statusPagePost?: StatusPagePost }>(`/api/reach/notify/maintenance/${maintAct.mid}/${maintAct.action === "start" ? "start" : "end"}`, J("POST"))}
        onDone={(n, line) => { setV(n); if (line.ok) { setError(null); setMsg(line.text); } else { setMsg(null); setError(line.text); } }} /> : null}
    </>
  );
}

/** Settings building blocks: stacked card, 2-column field, read-only config row, switch. */
function SetCard({ title, children }: { title: string; children: ReactNode }) {
  return <section className="card set-card" aria-label={title}><h3 className="set-card__title">{title}</h3>{children}</section>;
}
function Field({ label, extra, badge, wide, children }: { label: string; extra?: ReactNode; badge?: ReactNode; wide?: boolean; children: ReactNode }) {
  // Links sit inline next to the control as icon links.
  return <div className={`set-field${wide ? " set-field--wide" : ""}`}><label className="set-field__label">{label}{badge}</label><span className="set-field__ctl">{children}{extra ? <span className="set-field__extra">{extra}</span> : null}</span></div>;
}
/** The state reads Enabled / Disabled; in a table row the label is only for screen readers. Compact is the track only. */
function Switch({ label, on, onChange, hideLabel, compact, disabled }: { label: string; on: boolean; onChange: (on: boolean) => void; hideLabel?: boolean; compact?: boolean; disabled?: boolean }) {
  return <label className={`set-switch${compact ? " set-switch--compact" : ""}`}><input type="checkbox" role="switch" aria-label={label} checked={on} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
    <span className="set-switch__track" aria-hidden="true"><span /></span>
    {compact ? null : <span><span className="set-field__label">{hideLabel ? null : <>{label} · </>}{on ? "Enabled" : "Disabled"}</span></span>}
  </label>;
}

/** Role per discovered site (primary or secondary/DR). Every server inherits its site's role. */
function SiteRoles({ sites, onSet }: { sites: Site[]; onSet: (name: string, role: string | null) => void }) {
  return sites.length ? <table className="data-table set-table"><colgroup><col style={{ width: "60%" }} /><col style={{ width: "40%" }} /></colgroup>
    <thead><tr><th>Site</th><th>Role</th></tr></thead><tbody>
      {sites.map((x) => <tr key={x.name}><td>{x.name}</td>
        <td><select aria-label={"Role for " + x.name} value={x.role} onChange={(e) => onSet(x.name, e.target.value === x.default ? null : e.target.value)}>
          <option value="primary">Primary</option><option value="secondary">Secondary (DR)</option></select></td></tr>)}
    </tbody></table> : <p className="muted">No sites yet.</p>;
}

function ConnForm() {
  return <p className="muted small">Microsoft Teams</p>;
}

/** Edit mapping body. Name stays; a Monitoring component already mapped stays; a Teams-only tile can get one. */
function mapBody(b: PickOut, t: Tile): Record<string, unknown> {
  const o: Record<string, unknown> = { rule: b.rule, targetType: b.targetType, targets: b.targets, pools: b.pools, members: b.members, intervalMin: b.intervalMin };
  if (!t.componentId && b.componentId) o.componentId = b.componentId;
  return o;
}

/** "+ Add" on Status: put back a component removed from Status, or add a new one with the same picker. */
function AddTileDialog({ tiles, hubChecks, schedule, onClose, onShow, onSave }: { tiles: Tile[]; hubChecks: { key: string; label: string }[];
  schedule: (v: number | null, set: (v: number | null) => void) => ReactNode; onClose: () => void; onShow: (k: string) => void; onSave: (b: PickOut) => void }) {
  const hidden = tiles.filter((t) => t.shown === false);
  const [pick, setPick] = useState(hidden[0]?.key ?? "");
  const [check, setCheck] = useState("");
  const typeFor: Record<string, string> = { esxi: "vcenter", rds: "farm" };
  return <PickerModal title="Add tile" onClose={onClose}>
    {hidden.length ? <div className="mon-form cp-form">
      <label>Component<select aria-label="Component not shown" value={pick} onChange={(e) => setPick(e.target.value)}>
        {hidden.map((t) => <option key={t.key} value={t.key}>{t.name}</option>)}</select></label>
      <span><button type="button" className="btn btn--sm btn--primary" disabled={!pick} onClick={() => onShow(pick)}>Show on Status</button></span>
    </div> : null}
    <div className="mon-form cp-form"><label>Hub check<select aria-label="Hub check" value={check} onChange={(e) => setCheck(e.target.value)}>
      <option value="">Select…</option>{hubChecks.map((h) => <option key={h.key} value={h.key}>{h.label}</option>)}</select></label></div>
    {check ? <ComponentForm key={check} mode="add" t={{ targetType: typeFor[check] ?? check, rule: check }} schedule={schedule} onCancel={onClose} onSave={onSave} />
      : <span><button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button></span>}
  </PickerModal>;
}

/** Primary site service availability minimums, Teams repeat and the optional Monitoring-only poll. */
function AcceptForm({ v, onSave }: { v: View; onSave: (p: Record<string, unknown>, ok: string) => void }) {
  const pa = v.settings.primaryAccepting ?? { csHealthyMin: 1, uagOkMin: 1 };
  const rep = v.settings.teamsRepeatMin ?? 30;
  const [cs, setCs] = useState(String(pa.csHealthyMin));
  const [uag, setUag] = useState(String(pa.uagOkMin));
  const [r, setR] = useState(String(rep));
  const dirty = Number(cs) !== pa.csHealthyMin || Number(uag) !== pa.uagOkMin || Number(r) !== rep;
  const save = (e: FormEvent) => { e.preventDefault(); const p: Record<string, unknown> = {};
    if (Number(cs) !== pa.csHealthyMin || Number(uag) !== pa.uagOkMin) p.primaryAccepting = { csHealthyMin: Number(cs), uagOkMin: Number(uag) };
    if (Number(r) !== rep) p.teamsRepeatMin = Number(r);
    if (Object.keys(p).length) onSave(p, "Availability and polling saved."); };
  return <form onSubmit={save} autoComplete="off">
    <div className="set-grid">
      <Field label="Min. healthy Connection Servers" badge={Number(cs) === 1 ? <Def what="1 Connection Server" /> : null}>
        <input type="number" min={1} max={20} value={cs} onChange={(e) => setCs(e.target.value)} aria-label="Healthy primary-site Connection Server minimum" /></Field>
      <Field label="Min. healthy UAGs" badge={Number(uag) === 1 ? <Def what="1 UAG" /> : null}>
        <input type="number" min={1} max={20} value={uag} onChange={(e) => setUag(e.target.value)} aria-label="OK primary-site UAG minimum" /></Field>
      <Field label="Teams repeat" badge={r === "30" ? <Def what="Teams repeat 30 min" /> : null}>
        <select aria-label="Teams repeat" value={r} onChange={(e) => setR(e.target.value)}>
          {[15, 30, 60, 120].map((m) => <option key={m} value={String(m)}>Every {m} min</option>)}<option value="0">No repeat</option></select></Field>
    </div>
    <div className="set-foot"><button type="submit" className="btn btn--primary btn--sm" disabled={!dirty}>Save</button></div>
  </form>;
}

/** datetime-local value in the browser's local zone. */
function localDt(addMin = 0) {
  const x = new Date(Date.now() + addMin * 60000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${x.getFullYear()}-${p(x.getMonth() + 1)}-${p(x.getDate())}T${p(x.getHours())}:${p(x.getMinutes())}`;
}

/** Schedule a window. The start message goes now or at the start time; the end message goes with End now or at the end time. */
function MaintDialog({ m, tiles, allTiles, onClose, onSave }: {
  m: { components: string[]; node?: string }; tiles: Tile[]; allTiles: Tile[]; onClose: () => void;
  onSave: (b: Record<string, unknown>, startNow?: boolean) => void | Promise<unknown>;
}) {
  const [picked, setPicked] = useState<string[]>(() => m.components.filter(Boolean));
  const [change, setChange] = useState("");
  const [desc, setDesc] = useState("");
  const [start, setStart] = useState(() => localDt(0));
  const [end, setEnd] = useState(() => localDt(120));
  const [mode, setMode] = useState<"auto" | "manual">("manual");
  const [items, setItems] = useState<MaintPreviewItem[] | null>(null);
  const [normChange, setNormChange] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const node = m.node;
  const title = node
    ? `${allTiles.find((t) => t.key === picked[0])?.name ?? picked[0]} / ${node}`
    : picked.length === 1 ? (tiles.find((t) => t.key === picked[0])?.name ?? allTiles.find((t) => t.key === picked[0])?.name ?? picked[0])
      : picked.length ? `${picked.length} components` : "pick components";
  const body = {
    components: picked, component: picked[0] ?? "", node: node ?? null, change, description: desc,
    startCt: userWallToServer(start), endCt: userWallToServer(end), startMode: mode,
  };
  const toggle = (key: string) => {
    if (node) return;
    setItems(null); setNormChange(null);
    setPicked((cur) => cur.includes(key) ? cur.filter((k) => k !== key) : [...cur, key]);
  };
  const [impact, setImpact] = useState<MaintImpact | null>(null);
  const preview = () => {
    setBusy(true);
    setErr(null);
    api<{ items: MaintPreviewItem[]; change: string; impact?: MaintImpact }>("/api/reach/notify/maintenance/preview", J("POST", body))
      .then((r) => { setItems(r.items); setNormChange(r.change); setImpact(r.impact ?? null); })
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };
  const sendNow = mode === "manual";
  const confirmSave = () => {
    if (!items || !normChange) return;
    setErr(null);
    Promise.resolve(onSave({ ...body, change: normChange }, sendNow)).catch((e: Error) => setErr(e.message));
  };
  return (
    <div className="mon-modal cp-modal" role="dialog" aria-label="Schedule maintenance">
      <h3>Schedule maintenance · {title}</h3>
      <form className="cp-form" onSubmit={(e) => { e.preventDefault(); confirmSave(); }}>
        {!node ? <div className="cp-field">
          <span className="cp-field__label">Components</span>
          <div className="mon-pick-list">
            {tiles.map((t) => <label key={t.key}>
              <input type="checkbox" checked={picked.includes(t.key)} onChange={() => toggle(t.key)} />
              <span>{t.name}</span>
            </label>)}
          </div>
        </div> : null}
        {err ? <div className="error banner" role="alert">{err}</div> : null}
        <label>Reference<input value={change} onChange={(e) => { setChange(e.target.value); setItems(null); setNormChange(null); setErr(null); }} maxLength={40} required /></label>
        <label>Summary<input value={desc} maxLength={120} onChange={(e) => setDesc(e.target.value)} /></label>
        <label>{zoned("Start")}<input type="datetime-local" value={start} onChange={(e) => { setStart(e.target.value); setItems(null); setNormChange(null); }} required /></label>
        <label>{zoned("End")}<input type="datetime-local" value={end} onChange={(e) => { setEnd(e.target.value); setItems(null); setNormChange(null); }} required /></label>
        <label>Start message<select aria-label="When to send the start message" value={mode} onChange={(e) => setMode(e.target.value as "auto" | "manual")}>
          <option value="manual">Send now</option>
          <option value="auto">Send at start time</option>
        </select></label>
        <span className="cp-actions">
          <button type="button" className="btn btn--ghost btn--sm" disabled={busy || !picked.length || !change || !start || !end} onClick={preview}>Preview</button>
          <button type="submit" className="btn btn--sm btn--primary" disabled={!items || !normChange}>{sendNow ? "Start now" : "Schedule"}</button>
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
        </span>
      </form>
      {items ? <div className="maint-preview">
        <ImpactBlock impact={impact} />
        {items.length ? <div className="small"><b>Teams message</b></div> : <div className="small muted">Server window: local mute only</div>}
        {items.map((it) => <MessageView key={it.component} m={it.message} />)}
      </div> : null}
    </div>
  );
}

function postLine(p?: StatusPagePost): { ok: boolean; text: string } {
  if (p?.accepted || p?.status === "accepted") return { ok: true, text: "Teams message sent" };
  if (p?.status === "staged" || p?.status === "local" || p?.status === "dry-run" || p?.status === "cancelled") {
    return { ok: true, text: p.reason || (p.status === "local" ? "Local mute only" : "Not sent") };
  }
  return { ok: false, text: p?.reason || "Teams message failed." };
}

type MaintPost = LogRow & { url?: string | null; accepted?: boolean | null; reason?: string | null };
type MaintDetailView = {
  window: Maint & { name: string };
  posts: MaintPost[]; messages: { start?: MaintMessage | null; end?: MaintMessage | null }; impact?: MaintImpact; timeZoneLabel: string;
};

const messageOf = (body: unknown): MaintMessage | null => {
  const b = body as { title?: string; sections?: { facts?: MaintMessage["facts"] }[] } | null;
  return b?.title ? { title: b.title, facts: (b.sections ?? []).flatMap((x) => x.facts ?? []) } : null;
};
const postAction = (p: MaintPost) => {
  const st = messageOf(p.body)?.facts.find((f) => f.name === "Status")?.value;
  return st === "Maintenance started" ? "Start" : st === "Maintenance ended" ? "End" : p.status === "pending" ? "Scheduled" : "Local";
};

/** One maintenance window: details, every message logged for it and the start / end messages. */
function MaintDetail({ mid, onClose }: { mid: number; onClose: () => void }) {
  const [d, setD] = useState<MaintDetailView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api<MaintDetailView>(`/api/reach/notify/maintenance/${mid}`).then(setD).catch((e: Error) => setErr(e.message));
  }, [mid]);
  const w = d?.window;
  const sent = (d?.posts ?? []).filter((p) => p.body);
  return (
    <div className="mon-scrim mw-detail-scrim" onMouseDown={onClose}>
      <div className="mon-modal mw-detail" role="dialog" aria-modal="true" aria-label={`Maintenance ${w?.change ?? ""}`} tabIndex={-1}
        onMouseDown={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === "Escape") onClose(); }}>
        <div className="mw-detail__head">
          <h3>{w ? `${w.change} · ${w.name}${w.node ? ` / ${w.node}` : ""}` : "Maintenance"}</h3>
          <button type="button" className="btn btn--ghost btn--sm" autoFocus onClick={onClose}>Close</button>
        </div>
        {err ? <div className="error banner" role="alert">{err}</div> : null}
        {!d && !err ? <p className="small muted">…</p> : null}
        {w ? <>
          <dl className="mon-dl mw-detail__dl">
            <dt>State</dt><dd>{(w.state ?? "–").replace(/^./, (x) => x.toUpperCase())}</dd>
            <dt>Window ({d?.timeZoneLabel})</dt><dd>{w.startCt} – {w.endCt}</dd>
            <dt>Start mode</dt><dd>{w.startMode === "manual" ? "Manual" : "Auto"}</dd>
            <dt>Started</dt><dd>{w.startedCt ?? "—"}{w.startResult ? ` · ${w.startResult}` : ""}</dd>
            <dt>Ended</dt><dd>{w.endedCt ?? "—"}{w.endResult ? ` · ${w.endResult}` : ""}</dd>
            <dt>Teams</dt><dd>{(w.state === "active" || w.state === "scheduled" ? w.startResult : (w.endResult ?? w.startResult)) ?? "—"}</dd>
            <dt>Created by</dt><dd>{(w.createdBy || "").trim() || "—"}</dd>
            <dt>Description</dt><dd>{w.description || "—"}</dd>
            <dt>Channel</dt><dd>{w.node ? "Server window: local mute only" : "Microsoft Teams"}</dd>
          </dl>
          <ImpactBlock impact={d?.impact} />
          <h4 className="mw-detail__h">Messages ({d?.posts.length ?? 0})</h4>
          {d?.posts.length ? <div className="mw-posts">
            {d.posts.map((p) => {
              const [lbl, cls] = p.kind === "maintenance" && p.status === "pending" ? ["Scheduled", "spill-warn"] : PAY[p.status] ?? [p.status, "spill-none"];
              return <div key={p.id + p.atCt} className="mw-post">
                <div className="mw-post__head">
                  <span className="mw-when">{p.atCt}</span>
                  <strong>{postAction(p)}</strong>
                  <span className={`spill ${cls}`}><i />{lbl}</span>
                  {p.http ? <span className="small">HTTP {p.http}</span> : null}
                  {p.acceptedAtCt ? <span className="small muted">Accepted {p.acceptedAtCt}</span> : null}
                </div>
                {p.note || p.reason ? <div className="small mw-post__note">{[p.note, p.reason].filter(Boolean).join(" · ")}</div> : null}
                {messageOf(p.body) ? <MessageView m={messageOf(p.body)!} /> : null}
              </div>;
            })}
          </div> : <p className="small muted">No messages logged</p>}
          {!sent.length ? [d?.messages.start, d?.messages.end].map((m, i) => (m ? <MessageView key={i} m={m} /> : null)) : null}
        </> : null}
      </div>
    </div>
  );
}

/** Show the Teams message, then send it (Start now / End now). */
function MaintSendDialog({ mid, action, onClose, send, onDone }: {
  mid: number; action: "start" | "end"; onClose: () => void;
  send: () => Promise<View & { statusPagePost?: StatusPagePost }>; onDone: (v: View, line: { ok: boolean; text: string }) => void;
}) {
  const [prev, setPrev] = useState<MaintWindowPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => {
    setBusy(true);
    api<MaintWindowPreview>(`/api/reach/notify/maintenance/${mid}/preview`)
      .then(setPrev)
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  }, [mid]);
  const label = action === "start" ? "Start maintenance" : "End maintenance";
  const sendLabel = action === "start" ? "Start now" : "End now";
  const go = () => {
    if (!prev || result) return;
    setBusy(true);
    setErr(null);
    send()
      .then((v) => {
        const line = postLine(v.statusPagePost);
        setResult(line);
        onDone(v, line);
      })
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };
  return (
    <div className="mon-modal cp-modal" role="dialog" aria-label={label}>
      <h3>{label} · {prev?.change ?? "…"}{prev?.name ? ` · ${prev.name}` : ""}</h3>
      {busy && !prev ? <p className="small muted">…</p> : null}
      {err ? <div className="error banner" role="alert">{err}</div> : null}
      {result ? <div className={result.ok ? "set-toast" : "error banner"} role={result.ok ? "status" : "alert"}>{result.text}</div> : null}
      {prev ? <div className="cp-form">
        <dl className="mon-dl">
          <dt>Reference</dt><dd>{prev.change}</dd>
          <dt>Component</dt><dd>{prev.name ?? prev.component}{prev.node ? ` / ${prev.node}` : ""}</dd>
          <dt>Channel</dt><dd>{prev.serverOnly ? "Local mute only" : "Microsoft Teams"}</dd>
        </dl>
        <ImpactBlock impact={prev.impact} />
        {prev.message ? <MessageView m={prev.message} /> : null}
        <span className="cp-actions">
          {result ? <button type="button" className="btn btn--sm btn--primary" onClick={onClose}>Close</button>
            : <button type="button" className="btn btn--sm btn--primary" disabled={busy} onClick={go}>{sendLabel}</button>}
          {result ? null : <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>}
        </span>
      </div> : null}
    </div>
  );
}

/** Compact site pill: site name + status dot (status in the tooltip). */
/** One site pill per cell; extra sites collapse to "+N" (names in the tooltip) so nothing is clipped. */
function Sites({ gs }: { gs: G[] }) {
  if (!gs.length) return null;
  return <>{<SitePill g={gs[0]} />}{gs.length > 1 ? <span className="ct-tag" title={gs.slice(1).map((g) => `${g.group}: ${LABEL[g.status] ?? g.status}`).join("\n")}>+{gs.length - 1}</span> : null}</>;
}

function SitePill({ g }: { g: G }) {
  const l = LABEL[g.status] ?? g.status;
  return <span className={`spill ${CLS[g.status] ?? "spill-none"} ct-site`} title={`${g.group}: ${l}${g.toStatusPage === false && g.status !== "operational" ? " · Teams only" : ""}`}><i />{g.group.replace(/-STANDARD$/i, "").replace(/-Restricted$/i, " Restricted")}</span>;
}

