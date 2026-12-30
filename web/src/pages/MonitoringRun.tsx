import { Fragment, useEffect, useState, type ReactNode } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { api } from "../api/client";
import { hashFor, hashQuery } from "../nav";
import { LABEL, Pill, RolePill } from "./monitoringUi";
import { stamp } from "../utils/tz";
import { Kebab, RULE_LABEL } from "./MonitoringPicker";
import { IgnoreButton, IgnoredChip, type IgnoredTag } from "../components/Ignore";
import { usePageActions } from "../utils/pageActions";
import { useRuntimeCapability } from "../runtimeContext";

/** Monitoring-style component grid + details panel, Environment Health, Run check now, Teams webhooks, dry run and Component history. Nothing here sends:
 *  Dry run builds the exact request and the Teams card but never posts and never changes state. */
export type Payload = { atUnix?: number; acceptedAtUnix?: number | null; atCt?: string; acceptedAtCt?: string | null; status?: string; kind?: string; http?: number | null; body?: unknown; note?: string | null };
export type Node = { name: string; pod?: string; level?: string; status?: string; send: boolean; maintenance: boolean; editKind?: string | null; lastPayload?: Payload | null };
export type Group = { group: string; site?: string; role?: string; status: string; toStatusPage?: boolean; route?: string; matched?: string | null; vars?: Record<string, number>;
  failing?: string[]; failingDetail?: { name: string; site?: string; text: string; type?: string | null; level?: string | null }[]; nodes?: { name: string; site?: string; level: string; maint?: boolean; checks?: Record<string, unknown>; type?: string | null; ignored?: IgnoredTag }[] };
export type Explain = { status?: string; statusPageStatus?: string; groups?: Group[]; unknown?: { group: string; why?: string }[]; teamsOnly?: boolean; teamsSeverity?: string };
export type Tile = { n: number; key: string; name: string; componentId: string | null; assetTag?: string | null; pageId?: string; groupId?: string;
  rule?: string; pools?: string[]; members?: string[]; builtin?: boolean; localOnly?: boolean;
  targetType?: string | null; targets?: string[]; targetsMigrated?: boolean; shown?: boolean; pos?: number | null;
  status: string | null; raw: string | null; summary: string | null; wouldPost: unknown; url: string | null; enabled: boolean; maintenance: boolean;
  nodes: Node[]; excluded: string[]; statusPageStatus: string | null; mismatch: boolean; lastPayload?: Payload | null;
  statusPageGate?: string | null; teamsGate?: string | null; teamsPreview?: unknown; intervalMin?: number | null; statusPageWould?: string | null; route?: string; stale?: boolean; keptStatus?: string | null;
  explain?: Explain | null; effectiveIntervalMin?: number | null; intervalInherited?: boolean; nextSendCt?: string | null; scheduleNote?: string | null;
  teamsOn?: boolean; teamsMin?: string; teamsRepeatMin?: number | null; effectiveTeamsRepeatMin?: number | null; teamsRepeatInherited?: boolean; webhooks?: string[]; teamsWebhookNames?: string[];
  confirm?: "direct" | "teams" | null;
  posted?: string | null; sentToStatusPage?: { status?: string; result?: string; reason?: string | null; atCt?: string } | null; teamsLastCt?: string | null; openSinceCt?: string | null;
  manual?: Manual | null; noData?: string | null; decision?: string | null; debounce?: { polls?: number; window?: string[]; confirmed?: string | null; statusPageWindow?: string[]; statusPageConfirmed?: string | null } | null };
/** Result of the last "Run check now" for a component (live read-only poll; nothing is sent). */
export type Manual = { atUtc?: string; atCt?: string | null; status: string | null; statusPageStatus: string | null; summary: string | null; by?: string | null; ms?: number;
  groups?: { group: string; role?: string; status: string; matched?: string | null; vars?: Record<string, number>; failing?: string[] }[];
  unknown?: { group: string; why?: string }[]; pods?: number; failed?: string[]; waitSec?: number };
export type ManualOut = { atCt?: string; ms?: number; mode: string; summary?: string; note?: string | null; accepting?: Accepting; gaps?: { pod: string; why: string }[]; nextInSec?: number;
  tiles: { key: string; name: string; componentId?: string | null; status: string | null; statusPageStatus: string | null; summary: string | null; manual?: Manual | null }[] };
export type Checking = { key: string; started: number } | null;
export type Hook = { id: string; name: string; enabled: boolean; configured: boolean; masked?: string | null; format?: "adaptive" | "messagecard"; lastSentMs?: number | null; lastStatus?: string | null };
type HookTest = { webhook: string; format: string; status: string; http: number | null; reason: string | null };
export type Accepting = { value: boolean | null; why?: string; text?: string; csMin?: number; uagMin?: number; cs?: { healthy: number; total: number }; uag?: { healthy: number; total: number } } | null;
export type Board = { sites: string[]; rows: { key: string; name: string; status: string | null; statusPageWould: string | null; cells: Record<string, { ok: number; warn: number; down: number; unknown: number; total: number; level: string; gap?: string }> }[] };

/** "What was checked" as labels and plain values (never raw JSON). */
const CHECK_LABELS: Record<string, string> = { status: "Status", level: "Level", services: "Services", servicesDown: "Services down",
  replication: "Replication", certDaysLeft: "Certificate days left", note: "Note", why: "Why", usable: "Usable hosts", hosts: "Hosts", enabled: "Enabled" };
const checkLabel = (k: string) => CHECK_LABELS[k] ?? (k.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/[_-]+/g, " ").replace(/^./, (c) => c.toUpperCase()));
function checkValue(v: unknown): string {
  if (v === null || v === undefined || v === "") return "";
  if (typeof v === "boolean") return v ? "Yes" : "No";
  if (Array.isArray(v)) return v.map(checkValue).filter(Boolean).join(", ");
  if (typeof v === "object") return Object.entries(v as Record<string, unknown>).map(([k, x]) => [checkLabel(k), checkValue(x)] as const).filter(([, x]) => x).map(([k, x]) => `${k} ${x}`).join(", ");
  return String(v);
}
function checkText(checks: Record<string, unknown> | null | undefined): string {
  return Object.entries(checks ?? {}).map(([k, v]) => [checkLabel(k), checkValue(v)] as const).filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join(" · ");
}
const J = (method: string, body?: unknown) => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
export const TEAMS_MIN: [string, string][] = [["degraded_performance", "Degraded and worse"], ["partial_outage", "Partial and worse"], ["major_outage", "Major only"]];

/** Marks a value that is still the shipped default (configurable). */
export const Def = ({ what }: { what?: string }) => <span className="pill mon-def" title={what ? "Default: " + what : "Default value"}>Default</span>;

const short = (s?: string | null) => (s ? LABEL[s] ?? s : "No data");
const lvlCls = (l?: string) => (l === "ok" ? "is-ok" : l === "warn" ? "is-warn" : l === "down" ? "is-down" : "is-unknown");

/** Component grid in the Monitoring status page layout: name, status, Monitoring component (or the Hub check it runs); select one to open its details.
 *  Only tiles shown on Status, in the saved order; drag to reorder, ⋯ for Edit mapping / Remove, "+ Add" as the last card. */
export function TileGrid({ tiles, onOpen, onEdit, onRemove, onReorder, onAdd }: { tiles: Tile[]; onOpen: (k: string) => void;
  onEdit?: (k: string) => void; onRemove?: (k: string) => void; onReorder?: (keys: string[]) => void; onAdd?: () => void }) {
  const list = tiles.filter((t) => t.shown !== false).map((t, i) => ({ t, i })).sort((a, b) => (a.t.pos ?? 1e6 + a.i) - (b.t.pos ?? 1e6 + b.i)).map((x) => x.t);
  const [drag, setDrag] = useState<string | null>(null);
  const [over, setOver] = useState<string | null>(null);
  const drop = (target: string) => {
    if (!drag || drag === target || !onReorder) return;
    const keys = list.map((t) => t.key).filter((k) => k !== drag);
    keys.splice(keys.indexOf(target), 0, drag);
    onReorder(keys);
  };
  return <div className="mon-grid">{list.map((t) => {
    const st = t.status ?? "unknown";
    return <div key={t.key} className={`mon-tile-wrap${over === t.key && drag && drag !== t.key ? " is-over" : ""}${drag === t.key ? " is-drag" : ""}`}
      draggable={!!onReorder} onDragStart={(e) => { setDrag(t.key); e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", t.key); }}
      onDragOver={(e) => { if (drag) { e.preventDefault(); setOver(t.key); } }} onDragLeave={() => setOver((o) => (o === t.key ? null : o))}
      onDrop={(e) => { e.preventDefault(); drop(t.key); setDrag(null); setOver(null); }} onDragEnd={() => { setDrag(null); setOver(null); }}>
      <button type="button" className={`mon-tile mon-tile--${st}`} onClick={() => onOpen(t.key)} aria-label={`${t.name}: ${short(t.status)}`}>
        <span className="mon-tile__name">{t.name}</span>
        <span className="mon-tile__st"><Pill s={t.status} /></span>
        <span className="mon-tile__meta small">Teams</span>
        <span className="mon-tile__meta small muted">{t.componentId ? <code>{t.componentId}</code> : <>Hub check: {RULE_LABEL[t.rule ?? ""] ?? t.rule ?? "—"}</>}</span>
        <span className="mon-tile__sw small">{t.enabled ? "Monitoring on" : "Monitoring off"} · {t.teamsOn ? "Teams on" : "Teams off"}{t.maintenance ? " · Maintenance" : ""}</span>
      </button>
      {onEdit || onRemove ? <span className="mon-tile__menu"><Kebab label={`Actions for ${t.name}`} icon="⋯" items={[
        ...(onEdit ? [{ label: "Edit mapping", run: () => onEdit(t.key) }] : []),
        ...(onRemove ? [{ label: "Remove", run: () => onRemove(t.key), danger: true }] : [])]} /></span> : null}
    </div>;
  })}
    {onAdd ? <button type="button" className="mon-tile mon-tile--add" onClick={onAdd} aria-label="Add tile"><span className="mon-tile__plus" aria-hidden="true">+</span><span className="mon-tile__name">Add</span></button> : null}
  </div>;
}

/** Environment Health: one page for anyone (not only operations) with the health of every monitored component,
 *  grouped by service area, per site, what was sent to Monitoring and a live read-only Run check now per component. */
export type SiteAvail = { site: string; role?: string; value: boolean | null; why?: string; cs?: { healthy: number; total: number }; uag?: { healthy: number; total: number } };
export type Hist = [number, string | null, string][];
export const AREAS: [string, string, string[]][] = [
  ["access", "User access", ["uag", "cs"]],
  ["pools", "Desktop pools", ["pool"]],
  ["apps", "Applications", ["rds"]],
  ["infra", "Infrastructure", ["vcenter", "esxi", "eventdb", "cert"]],
  ["identity", "Identity", ["ad", "truesso", "svcacct"]]
];
const SEV: Record<string, number> = { operational: 1, under_maintenance: 1, degraded_performance: 2, partial_outage: 3, major_outage: 4 };
export const ago = (unix?: number | null, now?: number) => {
  if (!unix) return null;
  const d = Math.max(0, Math.round((now ?? Date.now() / 1000) - unix));
  return d < 60 ? `${d} s ago` : d < 3600 ? `${Math.round(d / 60)} min ago` : d < 86400 ? `${Math.floor(d / 3600)} h ${Math.round((d % 3600) / 60)} min ago` : `${Math.floor(d / 86400)} d ago`;
};
const ROLE: Record<string, string> = { primary: "Primary", secondary: "Secondary", dr: "Secondary" };

/** 24 h status history: one bar per poll, height and colour by severity; gaps are polls with no data. */
export function Sparkline({ h, now, w = 280, ht = 36 }: { h?: Hist; now?: number; w?: number; ht?: number }) {
  if (!h?.length) return <span className="small muted">No polls in the last 24 hours.</span>;
  const end = now ?? Date.now() / 1000, start = end - 86400, bw = Math.max(1.5, w / 144 - 0.6);
  return <svg className="eh-spark" viewBox={`0 0 ${w} ${ht}`} role="img" aria-label={`Status history, ${h.length} polls in 24 hours`}>
    <line x1="0" y1={ht - 0.5} x2={w} y2={ht - 0.5} className="eh-spark__base" />
    {h.map(([t, st, src], i) => { const x = ((t - start) / 86400) * (w - bw); const sev = st ? SEV[st] ?? 0 : 0;
      const hh = sev ? 8 + (sev - 1) * ((ht - 10) / 3) : 4;
      return <rect key={i} x={Math.max(0, x)} y={ht - hh} width={bw} height={hh} rx="0.8" className={`eh-spark__b eh-st--${st ?? "unknown"}${src === "manual" ? " is-manual" : ""}`}>
        <title>{stamp(t * 1000, true)} · {short(st)}{src === "manual" ? " (manual check)" : ""}</title></rect>; })}
  </svg>;
}

function SiteChip({ site, c, role }: { site: string; role?: string; c?: { ok: number; warn: number; down: number; unknown: number; total: number; level: string; gap?: string } }) {
  const txt = !c || !c.total ? (c?.gap ? "Not read" : "None") : `${c.ok}/${c.total}`;
  const tip = !c || !c.total ? (c?.gap ? `${site}: not read (${c.gap})` : `${site}: nothing of this type`) : `${site}: ${c.ok} OK${c.warn ? `, ${c.warn} warning` : ""}${c.down ? `, ${c.down} down` : ""}${c.unknown ? `, ${c.unknown} unknown` : ""} of ${c.total}`;
  return <span className={`eh-site ${c && c.total ? lvlCls(c.level) : "is-none"}`} title={tip}><b>{site}</b>{role ? <em>{ROLE[role] ?? role}</em> : null}<span>{txt}</span></span>;
}

export function EnvironmentHealth({ board, tiles, sites, avail, hist, now, lastRunUtc, sending, gaps, onOpen, canRun, checking, onCheck, runAll }: {
  board?: Board; tiles: Tile[]; sites?: { name: string; role?: string }[]; avail?: SiteAvail[]; hist?: Record<string, Hist>; now?: number; lastRunUtc?: string | null; sending: boolean;
  gaps?: { pod: string; why: string; hostOnly?: boolean }[];
  onOpen: (k: string) => void; canRun?: boolean; checking?: Checking; onCheck: (key?: string) => void; runAll: ReactNode }) {
  const cells = new Map((board?.rows ?? []).map((r) => [r.key, r.cells]));
  const siteNames = board?.sites?.length ? board.sites : (sites ?? []).map((x) => x.name);
  const roleOf = new Map((sites ?? []).map((x) => [x.name, x.role]));
  const nowU = now ?? Date.now() / 1000;
  const last = lastRunUtc ? Date.parse(lastRunUtc) / 1000 : null;
  const count = (f: (t: Tile) => boolean) => tiles.filter(f).length;
  const nd = (t: Tile) => !t.status || t.status === "unknown";
  const counts: [string, number, string][] = [
    ["Operational", count((t) => t.status === "operational"), "operational"],
    ["Degraded", count((t) => t.status === "degraded_performance"), "degraded_performance"],
    ["Partial outage", count((t) => t.status === "partial_outage"), "partial_outage"],
    ["Major outage", count((t) => t.status === "major_outage"), "major_outage"],
    ["Maintenance", count((t) => t.status === "under_maintenance"), "under_maintenance"],
    ["No data", count(nd), "unknown"]
  ];
  const unread = (gaps ?? []).filter((g) => g.hostOnly);
  const ruleOf = (t: Tile) => t.rule ?? t.key;
  const used = new Set<string>();
  const groups = AREAS.map(([id, label, rules]) => { const ts = tiles.filter((t) => rules.includes(ruleOf(t))); ts.forEach((t) => used.add(t.key)); return { id, label, ts }; });
  const other = tiles.filter((t) => !used.has(t.key));
  if (other.length) groups.push({ id: "other", label: "Other", ts: other });
  return <div className="eh">
    <div className="eh-strip">
      {(avail ?? []).map((a) => <div key={a.site} className={`eh-kpi eh-avail ${a.value === true ? "is-ok" : a.value === false ? "is-down" : "is-unknown"}`} title={a.why}>
        <span className="eh-kpi__eyebrow">{ROLE[a.role ?? ""] ?? "Site"} site · {a.site}</span>
        <span className="eh-kpi__big">{a.value === true ? "Available" : a.value === false ? "Unavailable" : "No data"}</span>
        <span className="eh-kpi__sub">{a.value === null ? a.why : <>CS {a.cs?.healthy ?? 0}/{a.cs?.total ?? 0} healthy · UAG {a.uag?.healthy ?? 0}/{a.uag?.total ?? 0} OK</>}</span>
      </div>)}
      <div className="eh-kpi eh-counts"><span className="eh-kpi__eyebrow">Components · {tiles.length}</span>
        <div className="eh-counts__row">{counts.filter(([, n, st]) => n || st === "operational" || st === "major_outage").map(([l, n, st]) =>
          <span key={st} className={`eh-count eh-st--${st}${n ? "" : " is-zero"}`}><b>{n}</b>{l}</span>)}</div></div>
      <div className="eh-kpi"><span className="eh-kpi__eyebrow">Last poll</span>
        <span className="eh-kpi__big">{last ? ago(last, nowU) : "Not yet"}</span>
        <span className="eh-kpi__sub">{last ? new Date(last * 1000).toLocaleString([], { hour: "2-digit", minute: "2-digit", month: "short", day: "numeric" }) : "Waiting for the first poll"}</span></div>
      <div className={`eh-kpi ${sending ? "is-ok" : "is-off"}`}><span className="eh-kpi__eyebrow">Monitoring publishing</span>
        <span className="eh-kpi__big">{sending ? "Enabled" : "Disabled"}</span>
        <span className="eh-kpi__sub"><a href="#/monitoring/connection">Configuration</a></span></div>
      <div className="eh-kpi eh-run">{runAll}</div>
    </div>
    {unread.length ? <div className="mon-banner-warn" role="status"><b className="small">Not read</b>
      <ul className="small" style={{ margin: "4px 0" }}>{unread.map((g) => <li key={g.pod}>{g.why}</li>)}</ul></div> : null}
    {groups.filter((g) => g.ts.length).map((g) => <section key={g.id} className="eh-group" aria-label={g.label}>
      <h4 className="eh-group__h">{g.label}<span>{g.ts.length}</span></h4>
      <div className="eh-grid">{g.ts.map((t) => {
        const c = cells.get(t.key) ?? {};
        const sent = t.sentToStatusPage?.status ?? null;
        const should = t.componentId ? (t.statusPageWould ?? t.manual?.statusPageStatus ?? t.status) : null;
        const diff = !!t.componentId && !!sent && !!should && sent !== should;
        const st = t.status ?? "unknown";
        // Show local score on the Monitoring line while nothing has been published (Publishing / per-tile Monitoring still gate the real send).
        return <article key={t.key} className={`eh-tile eh-tile--${st}${diff ? " is-diff" : ""}`}>
          <button type="button" className="eh-tile__open" onClick={() => onOpen(t.key)} aria-label={`${t.name}: ${short(t.status)}. Open details`}>
            <span className="eh-tile__head"><span className="eh-tile__name" title={t.name}>{t.name}</span><Pill s={t.status} /></span>
            {nd(t) ? <span className="eh-nodata"><b>No data</b> {t.noData ?? t.summary ?? "Not read in the last poll"}</span>
              : <span className="eh-sites">{siteNames.filter((sn) => !!c[sn]?.total || !!c[sn]?.gap).map((sn) => <SiteChip key={sn} site={sn} role={roleOf.get(sn)} c={c[sn]} />)}</span>}
          </button>
          <span className="eh-tile__foot"><Sparkline h={hist?.[t.key]} now={nowU} w={240} ht={28} />
            <CheckButton k={t.key} canRun={canRun} checking={checking} onCheck={onCheck} wait={t.manual?.waitSec} /></span>
        </article>;
      })}</div>
    </section>)}
    {!tiles.length ? <p className="small muted">No components configured. <a href="#/monitoring/tiles">Add components</a></p> : null}
  </div>;
}

/** State for Run check now / Run all checks (shared by the overview, the details panel and How it works). */
export function useRunCheck(after?: () => void) {
  const [checking, setChecking] = useState<Checking>(null);
  const [result, setResult] = useState<ManualOut | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async (key?: string) => {
    setErr(null); setChecking({ key: key ?? "*", started: Date.now() });
    try { setResult(await runCheck(key)); after?.(); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); } finally { setChecking(null); }
  };
  return { checking, result, setResult, err, setErr, run };
}

/** One live, read-only check. Disabled while a check runs or for the per-component cool-down. */
export function CheckButton({ k, canRun, checking, onCheck, wait, primary, label }: { k?: string; canRun?: boolean; checking?: Checking; onCheck: (key?: string) => void; wait?: number;
  primary?: boolean; label?: string }) {
  const mine = !!checking && checking.key === (k ?? "*");
  const other = !!checking && !mine;
  const why = !canRun ? "Needs the settings.write or health.checks.run permission"
    : wait ? `Checked recently; available again in ${wait} s`
    : other ? "Another check is running"
    : "Read-only check; no alerts sent";
  // Only the active tile says Checking…; the others keep their label (disabled).
  return <button type="button" className={`btn btn--sm${primary ? "" : " btn--ghost"}`} disabled={!canRun || !!checking || !!wait} title={why} onClick={() => onCheck(k)}>
    {mine ? "Checking…" : label ?? (k ? "Run check now" : "Run all checks")}</button>;
}

/** Progress while a live check runs. */
export function CheckProgress({ checking, name }: { checking: Checking; name?: string }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const i = window.setInterval(() => setNow(Date.now()), 500); return () => window.clearInterval(i); }, []);
  if (!checking) return null;
  const secs = Math.max(0, Math.round((now - checking.started) / 1000));
  return <div className="mon-check-progress small" role="status" aria-live="polite"><span className="mon-spinner" aria-hidden="true" />
    Checking {name ?? "all components"}… {secs} s</div>;
}

/** Result of Run check now, with Dry run to see exactly what a live send would post. */
export function ManualResult({ d, onClose, onDry }: { d: ManualOut; onClose: () => void; onDry: (key?: string) => void }) {
  const one = d.tiles.length === 1 ? d.tiles[0].key : undefined;
  return <div className="mon-modal mon-modal--wide" role="dialog" aria-label="Check result">
    <div className="mon-head"><h3 style={{ margin: 0 }}>Check result · {d.atCt}</h3>
      <span><button type="button" className="btn btn--ghost btn--sm" onClick={() => onDry(one)}>Dry run</button> <button type="button" className="btn btn--sm" onClick={onClose}>Close</button></span></div>
    <p className="small"><span className="pill">MANUAL</span> {d.summary} <span className="muted">Took {((d.ms ?? 0) / 1000).toFixed(1)} s.{d.note ? ` Data: ${d.note}.` : ""}</span></p>
    <AcceptingLine a={d.accepting ?? null} />
    {d.gaps?.length ? <p className="small">Not read: {d.gaps.map((g) => `${g.pod} (${g.why})`).join("; ")}</p> : null}
    <div className="table-wrap"><table className="data-table mon-table"><thead><tr><th>Component</th><th>Status</th><th>By site</th><th>Detail</th></tr></thead><tbody>
      {d.tiles.map((t) => <tr key={t.key}><td>{t.name}</td><td><Pill s={t.status} /></td>
        <td className="small">{(t.manual?.groups ?? []).map((g) => <div key={g.group}>{g.role ? <RolePill role={g.role} /> : null} {g.group}: {short(g.status)}{g.matched ? <code className="muted"> {g.matched}</code> : null}</div>)}
          {(t.manual?.unknown ?? []).map((u) => <div key={u.group} className="muted">{u.group}: not read ({u.why ?? "no data"})</div>)}</td>
        <td className="small mon-detail">{t.summary ?? "—"}</td></tr>)}
    </tbody></table></div>
    <p className="small muted" style={{ marginBottom: 0 }}>Next check in {d.nextInSec ?? 30} s.</p>
  </div>;
}

export function AcceptingLine({ a }: { a: Accepting }) {
  if (!a) return null;
  const cls = a.value === true ? "spill-ok" : a.value === false ? "spill-bad" : "spill-none";
  return <p className="small mon-accepting"><span className={`spill ${cls}`} title={a.text ?? a.why ?? undefined}><i />Primary site: {a.value === true ? "Available" : a.value === false ? "Unavailable" : "Unknown"}</span>
    {" "}<a href="#/monitoring/connection">Change</a></p>;
}

type DrawerDraft = {
  enabled: boolean; intervalMin: number | null; teamsOn: boolean; teamsMin: string;
  teamsRepeatMin: number | null; webhooks: string[]; confirm: "" | "direct" | "teams";
};
const drawerDraft = (t: Tile): DrawerDraft => ({
  enabled: t.enabled, intervalMin: t.intervalMin ?? null, teamsOn: !!t.teamsOn,
  teamsMin: t.teamsMin ?? "degraded_performance", teamsRepeatMin: t.teamsRepeatMin ?? null,
  webhooks: [...(t.webhooks ?? [])], confirm: t.confirm ?? "",
});
const draftEq = (a: DrawerDraft, b: DrawerDraft) =>
  a.enabled === b.enabled && a.intervalMin === b.intervalMin && a.teamsOn === b.teamsOn && a.teamsMin === b.teamsMin
  && a.teamsRepeatMin === b.teamsRepeatMin && a.confirm === b.confirm
  && a.webhooks.length === b.webhooks.length && a.webhooks.every((x, i) => x === b.webhooks[i]);

/** Details panel for one component: status, publish toggles (Save to persist), sites, actions. */
export function TileDrawer({ t, hooks, presets, defIv, defRepeat, onClose, onPatch, onToggle, onDry, onMaint, onDelete, canRun, checking, onCheck, hist, now }: {
  t: Tile; hooks: Hook[]; presets: number[]; defIv: number; defRepeat: number; onClose: () => void; hist?: Hist; now?: number;
  onPatch: (b: Record<string, unknown>, ok: string) => void; onToggle: (on: boolean) => void; onDry: () => void; onMaint: () => void; onDelete: () => void;
  canRun?: boolean; checking?: Checking; onCheck?: (key?: string) => void }) {
  const ex = t.explain;
  const [draft, setDraft] = useState(() => drawerDraft(t));
  useEffect(() => { setDraft(drawerDraft(t)); }, [t.key]);
  const saved = drawerDraft(t);
  const dirty = !draftEq(draft, saved);
  const failing = (ex?.groups ?? []).flatMap((g) => (g.failingDetail ?? []).map((x) => ({ ...x, site: x.site ?? g.group })));
  const healthy = (v?: Record<string, number>) => (v && v.healthy != null && v.total != null ? `${v.healthy}/${v.total}` : null);
  const close = async () => { if (dirty && !await confirmDialog("Discard unsaved changes?")) return; onClose(); };
  const save = () => {
    if (!dirty) return;
    const patch: Record<string, unknown> = {};
    if (draft.intervalMin !== saved.intervalMin) patch.intervalMin = draft.intervalMin;
    if (draft.teamsOn !== saved.teamsOn) patch.teamsOn = draft.teamsOn;
    if (draft.teamsMin !== saved.teamsMin) patch.teamsMin = draft.teamsMin;
    if (draft.teamsRepeatMin !== saved.teamsRepeatMin) patch.teamsRepeatMin = draft.teamsRepeatMin;
    if (draft.confirm !== saved.confirm) patch.confirm = draft.confirm || null;
    if (draft.webhooks.join("\0") !== saved.webhooks.join("\0")) patch.webhooks = draft.webhooks;
    if (Object.keys(patch).length) onPatch(patch, "Saved.");
    if (draft.enabled !== saved.enabled) onToggle(draft.enabled);
  };
  return <aside className="mon-drawer" role="dialog" aria-label={`${t.name} details`}>
    <div className="mon-head"><h3 style={{ margin: 0 }}>{t.name}</h3><button type="button" className="btn btn--ghost btn--sm" onClick={close} aria-label="Close">✕</button></div>
    <div className="mon-drawer__st"><Pill s={t.status} />{t.componentId ? <> → <Pill s={t.statusPageWould ?? t.statusPageStatus} /></> : <span className="muted small"> Teams only</span>}</div>
    {t.summary ? <p className="small" style={{ margin: "6px 0" }}>{t.summary}</p> : null}
    {!t.status || t.status === "unknown" ? <p className="eh-nodata small">No data{t.noData ? `: ${t.noData}` : ""}</p> : null}
    <div className="eh-dsec"><div className="eh-dsec__h small"><b>Last 24 h</b><span className="muted">{hist?.length ?? 0}</span></div><Sparkline h={hist} now={now} w={330} ht={40} /></div>
    {failing.length ? <div className="eh-dsec"><div className="eh-dsec__h small"><b>Failing ({failing.length})</b></div>
      <table className="data-table mon-table eh-fail"><thead><tr><th>Server</th><th>Site</th><th>Reason</th><th /></tr></thead><tbody>
        {failing.map((x, i) => <tr key={x.name + i}><td><code>{x.name}</code></td><td className="small">{x.site}</td><td className="small">{x.text}</td>
          <td>{x.type ? <IgnoreButton type={x.type} name={x.name} pod={x.site} level={x.level ?? "down"} /> : null}</td></tr>)}</tbody></table></div> : null}
    <div className="eh-links small"><a href={`#/monitoring/tiles`}>Components</a><a href={`#/monitoring/status`}>Status</a></div>
    {onCheck ? <div className="mon-drawer__check small"><CheckButton k={t.key} canRun={canRun} checking={checking} onCheck={onCheck} wait={t.manual?.waitSec} primary />
      {t.manual ? <span className="muted">{t.manual.atCt}: {short(t.manual.status)}</span> : null}</div> : null}
    <dl className="mon-dl small">
      <dt>Tile ID</dt><dd><code>{t.componentId ?? "—"}</code></dd>
    </dl>
    <h4>Publish</h4>
    <div className="mon-drawer__row">
      <label><input type="checkbox" checked={draft.enabled} disabled={!t.componentId} onChange={(e) => setDraft((d) => ({ ...d, enabled: e.target.checked }))} /> Monitoring</label>
      <label>Schedule <select aria-label="Monitoring schedule" value={draft.intervalMin == null ? "" : String(draft.intervalMin)} onChange={(e) => setDraft((d) => ({ ...d, intervalMin: e.target.value === "" ? null : Number(e.target.value) }))}>
        <option value="">Every {defIv} min</option>{presets.map((m) => <option key={m} value={String(m)}>Every {m} min</option>)}<option value="0">On change</option></select></label>
    </div>
    <div className="mon-drawer__row">
      <label><input type="checkbox" checked={draft.teamsOn} onChange={(e) => setDraft((d) => ({ ...d, teamsOn: e.target.checked }))} /> Teams</label>
      <label>Level <select aria-label="Teams minimum level" value={draft.teamsMin} onChange={(e) => setDraft((d) => ({ ...d, teamsMin: e.target.value }))}>
        {TEAMS_MIN.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
      <label>Repeat <select aria-label="Teams repeat" value={draft.teamsRepeatMin == null ? "" : String(draft.teamsRepeatMin)} onChange={(e) => setDraft((d) => ({ ...d, teamsRepeatMin: e.target.value === "" ? null : Number(e.target.value) }))}>
        <option value="">Every {defRepeat} min</option>{[15, 30, 60, 120].map((m) => <option key={m} value={String(m)}>Every {m} min</option>)}<option value="0">Off</option></select></label>
    </div>
    <div className="mon-drawer__row">
      <label>Monitoring outage delivery <select aria-label="Monitoring outage delivery override" value={draft.confirm}
        onChange={(e) => setDraft((d) => ({ ...d, confirm: e.target.value as DrawerDraft["confirm"] }))}>
        <option value="">Use global setting</option>
        <option value="direct">Publish directly</option>
        <option value="teams">Confirm in Teams</option>
      </select></label>
    </div>
    {hooks.length ? <div className="mon-drawer__row small">{hooks.map((h) => <label key={h.id}><input type="checkbox" checked={draft.webhooks.includes(h.id)}
      onChange={(e) => setDraft((d) => { const n = new Set(d.webhooks); if (e.target.checked) n.add(h.id); else n.delete(h.id); return { ...d, webhooks: [...n] }; })} /> {h.name}{h.enabled ? "" : " (off)"}</label>)}</div> : null}
    <dl className="mon-dl small">
      <dt>Next</dt><dd>{t.scheduleNote ?? t.nextSendCt ?? "—"}</dd>
      {t.teamsLastCt ? <><dt>Teams</dt><dd>{t.teamsLastCt}</dd></> : null}
      {t.openSinceCt ? <><dt>Open since</dt><dd>{t.openSinceCt}</dd></> : null}
    </dl>
    <h4>Sites</h4>
    {ex?.groups?.length ? ex.groups.map((g) => <div key={g.group} className="mon-group small">
      <div>{g.role ? <RolePill role={g.role} /> : null} <b>{g.group}</b> <Pill s={g.status} />{healthy(g.vars) ? <span className="muted"> · {healthy(g.vars)}</span> : null}</div>
      {g.failingDetail?.length ? <div className="muted">{g.failingDetail.map((f) => f.name).join(", ")}</div> : null}
      {g.nodes?.length ? <details><summary>Servers ({g.nodes.length})</summary><table className="data-table mon-table"><thead><tr><th>Server</th><th>Level</th><th>Checks</th></tr></thead><tbody>
        {g.nodes.map((nd) => <tr key={nd.name}><td>{nd.name}{nd.maint ? " · maint" : ""}</td><td className={lvlCls(nd.level)}>{nd.ignored ? <IgnoredChip tag={nd.ignored} /> : nd.level}{!nd.ignored && nd.type ? <> <IgnoreButton type={nd.type} name={nd.name} pod={nd.site} level={nd.level} /></> : null}</td>
          <td className="small">{checkText(nd.checks) || "—"}</td></tr>)}
      </tbody></table></details> : null}
    </div>) : null}
    {ex?.unknown?.length ? <p className="small muted">{ex.unknown.map((u) => u.group).join(", ")}</p> : null}
    <div className="mon-drawer__actions">
      <button type="button" className="btn btn--sm btn--primary" disabled={!dirty} onClick={save}>Save</button>
      <button type="button" className="btn btn--sm" onClick={onDry}>Dry run</button>
      {t.componentId ? <button type="button" className="btn btn--ghost btn--sm" onClick={onMaint}>Maintenance</button> : null}
      <button type="button" className="btn btn--ghost btn--sm mon-danger" onClick={onDelete}>Delete</button>
    </div>
  </aside>;
}

/** Delete needs the exact component name typed (server checks it again and writes an audit entry). */
export function DeleteDialog({ t, onClose, onConfirm }: { t: Tile; onClose: () => void; onConfirm: (name: string) => void }) {
  const [v, setV] = useState("");
  return <div className="mon-modal cp-modal" role="dialog" aria-label="Delete component">
    <h3>Delete {t.name}</h3>
    <form className="cp-form" onSubmit={(e) => { e.preventDefault(); if (v === t.name) onConfirm(v); }}>
      <label>Confirm name<input value={v} onChange={(e) => setV(e.target.value)} autoFocus placeholder={t.name} aria-label="Confirm name" /></label>
      <span className="cp-actions">
        <button type="submit" className="btn btn--sm mon-danger" disabled={v !== t.name}>Delete</button>
        <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
      </span>
    </form></div>;
}

type DryTile = { key: string; name: string; status: string | null; statusPageStatus: string | null; decision?: string;
  statusPageGate?: string | null; teams?: { webhooks: string[]; card: unknown; gate?: string | null; note?: string | null; kind?: string | null } | null; wouldDispatch?: string[]; note?: string | null };
export type DryOut = { atCt?: string; summary?: string; note?: string | null; accepting?: Accepting; gaps?: { pod: string; why: string }[]; tiles: DryTile[] };

export function DryRunPanel({ d, onClose }: { d: DryOut; onClose: () => void }) {
  return <div className="mon-modal mon-modal--wide" role="dialog" aria-label="Dry run">
    <div className="mon-head"><h3 style={{ margin: 0 }}>Dry run · {d.atCt}</h3><button type="button" className="btn btn--sm" onClick={onClose}>Close</button></div>
    <p className="small"><span className="pill pill--warn">DRY RUN</span> {d.summary} {d.note ? <span className="muted">Data: {d.note}.</span> : null}</p>
    <AcceptingLine a={d.accepting ?? null} />
    {d.gaps?.length ? <p className="small">Not read: {d.gaps.map((g) => `${g.pod} (${g.why})`).join("; ")}</p> : null}
    {d.tiles.map((t) => <section key={t.key} className="mon-dry">
      <h4 style={{ margin: "8px 0 4px" }}>{t.name}: <Pill s={t.status} /></h4>
      <p className="small muted" style={{ margin: 0 }}>{t.decision}{t.note ? ` · ${t.note}` : ""}</p>
      <p className="small" style={{ margin: "4px 0" }}><b>Would publish:</b> {t.wouldDispatch?.length ? t.wouldDispatch.join(", ") : "nothing"}</p>
      {t.teams ? <><p className="small" style={{ margin: "4px 0" }}><b>Teams</b> ({t.teams.kind ?? "no message"}) to {t.teams.webhooks.length ? t.teams.webhooks.join(", ") : "no webhook"}: {t.teams.gate ? <span className="mon-blocked">blocked: {t.teams.gate}</span> : "gate open"}{t.teams.note ? ` · ${t.teams.note}` : ""}</p>
        {t.teams.card ? <details><summary className="small">Teams message</summary><pre className="mon-json">{JSON.stringify(t.teams.card, null, 2)}</pre></details> : null}</> : null}
    </section>)}
  </div>;
}

/** Multiple Teams webhooks: Name (required), URL (masked: host + last 6 characters), Enabled, Last sent; Test / Edit / Delete.
 * Edit opens an inline form for name, URL (blank keeps the saved one) and card format. URLs are stored encrypted. */
export function Webhooks({ hooks, put, tiles = [] }: { hooks: Hook[]; put: (p: Record<string, unknown>, ok: string) => Promise<void>; tiles?: { key: string; name: string }[] }) {
  const persist = useRuntimeCapability("credentials.persist");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [tried, setTried] = useState(false);
  const [comp, setComp] = useState("");
  const [res, setRes] = useState<Record<string, string>>({});
  const [edit, setEdit] = useState<{ id: string; name: string; url: string; format: string } | null>(null);
  const test = async (h: Hook, mode: "test" | "sample") => {
    if (mode === "sample" && !comp) { setRes({ ...res, [h.id]: "Pick a component for the sample first." }); return; }
    if (!await confirmDialog(mode === "test" ? `Post a test message to ${h.name}?` : `Post a TEST sample alert to ${h.name}? It runs a dry run first; nothing goes to Monitoring.`)) return;
    setRes({ ...res, [h.id]: "Sending…" });
    void api<HookTest>(`/api/reach/notify/webhooks/${encodeURIComponent(h.id)}/test`, J("POST", mode === "test" ? { mode } : { mode, component: comp, status: "partial_outage" }))
      .then((r) => setRes((x) => ({ ...x, [h.id]: `${r.status} · HTTP ${r.http ?? "none"}${r.reason ? ` · ${r.reason}` : ""}` })))
      .catch((e: Error) => setRes((x) => ({ ...x, [h.id]: e.message })));
  };
  const add = () => {
    setTried(true);
    if (!name.trim() || !url.trim()) return;
    void put({ webhookAdd: { name: name.trim(), url } }, `Webhook ${name.trim()} added.`).then(() => { setName(""); setUrl(""); setTried(false); });
  };
  const save = (h: Hook) => {
    if (!edit || !edit.name.trim()) return;
    const p: Record<string, unknown> = { id: h.id };
    if (edit.name.trim() !== h.name) p.name = edit.name.trim();
    if (edit.url.trim()) p.url = edit.url.trim();
    if (edit.format !== (h.format ?? "messagecard")) p.format = edit.format;
    if (Object.keys(p).length === 1) { setEdit(null); return; }
    void put({ webhookEdit: p }, `${edit.name.trim()} saved.`).then(() => setEdit(null));
  };
  const sent = (h: Hook) => h.lastSentMs ? <span className="set-hooks__sent">{stamp(h.lastSentMs)}{h.lastStatus && h.lastStatus !== "accepted" ? <span className="mon-blocked small">{h.lastStatus}</span> : null}</span> : "Never";
  const masked = (m?: string | null) => { if (!m) return "Not set"; const k = m.lastIndexOf("…"); return k < 0 ? m : <span className="set-hooks__url" title={m}><span>{m.slice(0, k)}</span><span>{m.slice(k)}</span></span>; };
  // One table; the Add row sits in the table footer, aligned with the columns.
  return <>
    <table className="data-table set-table set-hooks"><colgroup><col style={{ width: "17%" }} /><col style={{ width: "30%" }} /><col style={{ width: "9%" }} /><col style={{ width: "17%" }} /><col style={{ width: "27%" }} /></colgroup>
      <thead><tr><th>Name</th><th>URL</th><th>Enabled</th><th>Last sent</th><th>Actions</th></tr></thead>
      <tbody>{hooks.length ? hooks.map((h) => edit?.id === h.id
        ? <tr key={h.id} className="set-edit">
          <td><input value={edit.name} maxLength={60} required aria-invalid={!edit.name.trim()} aria-label={"Name for " + h.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} />
            {!edit.name.trim() ? <div className="mon-blocked small">Name is required.</div> : null}</td>
          <td><input type="password" autoComplete="off" aria-label={"New URL for " + h.name} value={edit.url} disabled={!persist.available} title={persist.reason} onChange={(e) => setEdit({ ...edit, url: e.target.value })} placeholder={h.masked ?? "URL https://…"} /></td>
          <td colSpan={2}><select aria-label={"Format for " + h.name} value={edit.format} onChange={(e) => setEdit({ ...edit, format: e.target.value })}>
            <option value="adaptive">Adaptive Card</option><option value="messagecard">MessageCard (legacy)</option></select></td>
          <td><span className="set-inline"><button type="button" className="btn btn--sm" disabled={!edit.name.trim()} onClick={() => save(h)}>Save</button>
            <button type="button" className="btn btn--ghost btn--sm" onClick={() => setEdit(null)}>Cancel</button></span></td></tr>
        : <tr key={h.id}><td className="set-hooks__name">{h.name}</td>
          <td>{masked(h.masked)}</td>
          <td><input type="checkbox" role="switch" aria-label={"Enable " + h.name} checked={h.enabled} onChange={(e) => void put({ webhookEdit: { id: h.id, enabled: e.target.checked } }, `${h.name} ${e.target.checked ? "on" : "off"}.`)} /></td>
          <td>{sent(h)}</td>
          <td><span className="set-hooks__act"><button type="button" className="btn btn--ghost btn--sm" disabled={!h.configured} onClick={() => test(h, "test")}>Test</button>
            {tiles.length ? <button type="button" className="btn btn--ghost btn--sm" disabled={!h.configured} onClick={() => test(h, "sample")}>Sample</button> : null}
            <button type="button" className="btn btn--ghost btn--sm" onClick={() => setEdit({ id: h.id, name: h.name, url: "", format: h.format ?? "messagecard" })}>Edit</button>
            <button type="button" className="btn btn--ghost btn--sm mon-danger" onClick={async () => { if (await confirmDialog(`Delete the ${h.name} webhook?`)) void put({ webhookDelete: h.id }, `${h.name} deleted.`); }}>Delete</button></span>
            {res[h.id] ? <div className="muted small">{res[h.id]}</div> : null}</td></tr>)
        : <tr><td colSpan={5} className="muted">No webhooks yet.</td></tr>}</tbody>
      <tfoot><tr className="set-add">
        <td><input value={name} onChange={(e) => setName(e.target.value)} maxLength={60} required aria-invalid={tried && !name.trim()} placeholder="Name" aria-label="New webhook name" />
          {tried && !name.trim() ? <div className="mon-blocked small">Name is required.</div> : null}</td>
        <td colSpan={3}><input type="password" autoComplete="off" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="Webhook URL https://…" aria-label="New webhook URL"
          disabled={!persist.available} title={persist.reason}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } }} /></td>
        <td><button type="button" className="btn btn--sm" disabled={!persist.available || !url.trim()} title={persist.reason} onClick={add}>Add</button></td>
      </tr></tfoot>
    </table>
    <div className="set-foot set-foot--left">
      {hooks.length && tiles.length ? <label className="set-inline">Sample alert component <select value={comp} onChange={(e) => setComp(e.target.value)}><option value="">Pick…</option>{tiles.map((t) => <option key={t.key} value={t.key}>{t.name}</option>)}</select></label> : null}
    </div>
  </>;
}

type PollTile = { name: string; status: string | null; raw?: string | null; monitoring?: string | null; decision?: string; why?: string; note?: string; summary?: string | null; post?: string | null; postReason?: string | null; body?: unknown };
type PollRow = { id: number; atCt: string; source: string; ms?: number; pods: number; failed: number; accepting: boolean | null; events: number; bad: string[]; tiles: Record<string, PollTile> };
type FlatPoll = { id: number; atCt: string; pods: number; key: string; t: PollTile };
type HistTab = "scores" | "posts";
type LogRow = { id: number; atCt: string; component: string; node?: string | null; direction: string; kind: string; status: string; http?: number | null; acceptedAtCt?: string | null; note?: string | null; body?: unknown; providerReply?: string | null };

const OUTAGE = new Set(["partial_outage", "major_outage"]);
const PAY_RESULT: Record<string, [string, string]> = {
  accepted: ["Accepted", "spill-ok"], rejected: ["Rejected", "spill-bad"], pending: ["Pending", "spill-warn"],
  staged: ["Staged", "spill-none"], skipped: ["Not sent", "spill-none"],
  MANUAL: ["Manual", "spill-none"], "DRY RUN": ["Dry run", "spill-warn"],
};

function face(t: PollTile): "outage" | "event" | "ok" {
  const vals = [t.status || "", t.monitoring || ""];
  if (vals.some((s) => OUTAGE.has(s))) return "outage";
  if (vals.includes("degraded_performance")) return "event";
  return "ok";
}

/** Scores Note: scoring only; Holding N of M = debounce toward a worse status. */
function scoreNote(t: PollTile): string {
  const stored = (t.note ?? t.why ?? "").trim();
  if (stored) {
    const low = stored.toLowerCase();
    if (low.startsWith("posted ") || low.startsWith("unchanged") || low.startsWith("staged") || low.startsWith("sent ")
      || low.startsWith("no send") || low === "unchanged" || low.startsWith("no monitoring") || low === "monitoring post" || low === "nothing sent"
      || /^debounce\s+\d+\s*\/\s*\d+$/i.test(stored)) {
      /* fall through — rewrite cryptic Debounce N/M from older rows */
    } else {
      return stored;
    }
  }
  const text = (t.decision || "").trim();
  if (!text) return "";
  if (text.startsWith("Unknown")) return text.split(";")[0].trim() || "Unknown";
  if (text.startsWith("No data")) return "No data";
  if (text.startsWith("Under maintenance")) return "Under maintenance";
  if (text.startsWith("Not applicable")) return "Not applicable";
  const dm = text.match(/debounce\s+(\d+)\s*\/\s*(\d+)/i);
  if (dm) {
    const bits = [`Holding ${dm[1]} of ${dm[2]}`];
    const scored = text.match(/^Scored\s+([^;]+)/i);
    const kept = text.match(/(?:Monitoring keeps|keeps)\s+([^);]+)/i);
    if (scored) bits.push(`this poll ${scored[1].trim()}`);
    if (kept) bits.push(`still ${kept[1].trim()}`);
    return bits.join(" · ");
  }
  for (const part of text.split(";")) {
    const p = part.trim();
    const low = p.toLowerCase();
    if (low === "teams only" || low.startsWith("teams only")) return "Teams only";
    if (low.startsWith("teams ")) return p;
  }
  return "";
}

/** This poll (raw) vs confirmed (after debounce). Never invent Operational from a missing Monitoring field. */
function pollConfirmed(t: PollTile): { poll: string | null; confirmed: string | null } {
  const poll = (t.raw ?? t.status) || null;
  const confirmed = t.status || null;
  return { poll, confirmed };
}

function machineLine(t: PollTile): string {
  if (face(t) === "ok") return "";
  const fromBody = t.body && typeof t.body === "object" && t.body !== null && "summary" in t.body ? String((t.body as { summary?: unknown }).summary || "") : "";
  return (t.summary || fromBody).trim();
}

function sameQuiet(a: FlatPoll, b: FlatPoll) {
  const aa = pollConfirmed(a.t); const bb = pollConfirmed(b.t);
  return a.key === b.key && aa.poll === bb.poll && aa.confirmed === bb.confirmed && scoreNote(a.t) === scoreNote(b.t);
}

/** Identical healthy scores for one component fold into the newest row. Event and outage rows stay open. */
function collapsePolls(rows: FlatPoll[]) {
  const by = new Map<string, FlatPoll[]>();
  rows.forEach((r) => { const list = by.get(r.key) ?? []; list.push(r); by.set(r.key, list); });
  const groups: { head: FlatPoll; n: number }[] = [];
  by.forEach((list) => {
    let i = 0;
    while (i < list.length) {
      const head = list[i];
      if (face(head.t) !== "ok") { groups.push({ head, n: 1 }); i += 1; continue; }
      let j = i + 1;
      while (j < list.length && sameQuiet(head, list[j])) j += 1;
      groups.push({ head, n: j - i });
      i = j;
    }
  });
  groups.sort((a, b) => b.head.id - a.head.id || a.head.key.localeCompare(b.head.key));
  return groups;
}

function histTabFromHash(): HistTab {
  return hashQuery().get("tab") === "posts" ? "posts" : "scores";
}

/** Hub note before any appended Monitoring HTTP body (`Monitoring: {…}`). API also strips this. */
function postNote(note: string | null | undefined): string {
  const t = (note || "").trim();
  if (!t) return "";
  const i = t.search(/(?:^|\s)Monitoring:\s*/);
  return (i >= 0 ? t.slice(0, i) : t).trim();
}

function replyOf(e: LogRow): string | null {
  if (e.providerReply) return e.providerReply;
  const t = (e.note || "").trim();
  const m = t.match(/(?:^|\s)Monitoring:\s*(\{[\s\S]*\}|.*)$/);
  return m ? m[1].trim() : null;
}

/** Component history (24 h): Poll log + Monitoring post Logs. */
export function PollLogView({ onError }: { onError: (e: string) => void }) {
  const [tab, setTab] = useState<HistTab>(() => histTabFromHash());
  const [comp, setComp] = useState<string>(() => hashQuery().get("tile") ?? "");
  const [busy, setBusy] = useState(false);
  const [rows, setRows] = useState<PollRow[] | null>(null);
  const [log, setLog] = useState<LogRow[] | null>(null);
  const [pick, setPick] = useState("");
  const [json, setJson] = useState<unknown>(null);
  const [kind, setKind] = useState("");
  const [result, setResult] = useState("");

  const refresh = () => {
    setBusy(true);
    const job = tab === "scores"
      ? api<{ items: PollRow[] }>("/api/reach/notify/polls").then((r) => setRows(r.items))
      : api<{ items: LogRow[] }>("/api/reach/notify/log").then((r) => setLog(r.items));
    return job.catch((e: Error) => onError(e.message)).finally(() => setBusy(false));
  };

  useEffect(() => {
    const on = () => {
      setComp(hashQuery().get("tile") ?? "");
      setTab(histTabFromHash());
      setPick("");
    };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);

  useEffect(() => { void refresh(); }, [tab]);

  usePageActions({
    onRefresh: () => { void refresh(); },
    exports: tab === "posts" ? [{ label: "Export CSV", run: () => { window.location.href = "/api/reach/notify/log.csv"; } }] : undefined,
    links: [
      { label: "Status", url: hashFor({ page: "monitoring", tab: "status" }) },
    ],
  });

  const selectTab = (id: HistTab) => {
    setPick("");
    const q = hashQuery();
    if (id === "posts") q.set("tab", "posts"); else q.delete("tab");
    if (comp) q.set("tile", comp); else q.delete("tile");
    const qs = q.toString();
    const base = window.location.hash.split("?")[0] || "#/monitoring/polls";
    window.location.hash = qs ? `${base}?${qs}` : base;
    setTab(id);
  };

  const live = (rows ?? []).filter((r) => r.source !== "dryrun" && r.source !== "manual");
  const flat = live.flatMap((poll) => Object.entries(poll.tiles).map(([key, t]) => ({ id: poll.id, atCt: poll.atCt, pods: poll.pods, key, t })));
  const scoreOptions = [...new Map(flat.map((r) => [r.key, r.t.name])).entries()];
  // One component = every poll in 24 h (no collapse). All = collapse quiet repeats so the table stays usable.
  const shown: { head: FlatPoll; n: number }[] = (() => {
    if (!comp) return collapsePolls(flat);
    return flat
      .filter((r) => r.key === comp)
      .sort((a, b) => b.id - a.id)
      .map((head) => ({ head, n: 1 }));
  })();

  const statusPagePosts = (log ?? []).filter((e) => (e.direction || "").toLowerCase().includes("monitoring") || e.kind === "maintenance");
  const postKeys = [...new Set(statusPagePosts.map((e) => e.component))].sort((a, b) => a.localeCompare(b));
  const postKinds = [...new Set(statusPagePosts.map((e) => e.kind).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const labelOf = (key: string) => scoreOptions.find(([k]) => k === key)?.[1] ?? key;
  const filteredPosts = statusPagePosts.filter((e) => {
    if (comp && e.component !== comp) return false;
    if (kind && e.kind !== kind) return false;
    if (result && e.status !== result) return false;
    return true;
  });

  return <div className="card">
    <div className="mon-head">
      <h3 style={{ margin: 0 }}>Component history (24 h)</h3>
      <button type="button" className="btn btn--ghost btn--sm" disabled={busy} onClick={() => void refresh()}>{busy ? "Refreshing…" : "Refresh"}</button>
    </div>
    <div className="hd-tabs hd-tabs--sub" role="tablist" style={{ marginBottom: 12 }}>
      <button type="button" role="tab" aria-selected={tab === "scores"} className={`hd-tabs__tab${tab === "scores" ? " hd-tabs__tab--active" : ""}`} onClick={() => selectTab("scores")}>Poll log</button>
      <button type="button" role="tab" aria-selected={tab === "posts"} className={`hd-tabs__tab${tab === "posts" ? " hd-tabs__tab--active" : ""}`} onClick={() => selectTab("posts")}>Monitoring post Logs</button>
    </div>

    {tab === "scores" ? <>
      <div className="mon-head" style={{ marginBottom: 8 }}>
        <label className="small">Component <select aria-label="Component" value={comp} onChange={(e) => { setComp(e.target.value); setPick(""); }}>
          <option value="">All</option>{scoreOptions.map(([k, name]) => <option key={k} value={k}>{name}</option>)}</select></label>
      </div>
      {rows === null ? <p className="small muted">Loading…</p> : shown.length ? <div className="table-wrap"><table className="data-table mon-table mon-poll"><thead><tr>
        <th>Time</th><th>Component</th><th>Pods</th><th>This poll</th><th>Confirmed</th><th>Note</th>
      </tr></thead><tbody>
        {shown.map((g) => {
          const r = g.head;
          const kindFace = face(r.t);
          const { poll, confirmed } = pollConfirmed(r.t);
          const note = scoreNote(r.t);
          const machines = machineLine(r.t);
          const id = `${r.id}:${r.key}`;
          const on = pick === id;
          return <Fragment key={id}>
            <tr className={kindFace === "outage" ? "is-outage" : kindFace === "event" ? "is-event" : undefined} aria-selected={on} onClick={() => setPick(on ? "" : id)} tabIndex={0}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setPick(on ? "" : id); } }}>
              <td className="mon-when">{r.atCt}{g.n > 1 ? <span className="muted" title={`${g.n} identical polls in 24 h`}> · {g.n} polls</span> : null}</td>
              <td>{r.t.name}</td>
              <td className="num">{r.pods}</td>
              <td className="mon-status"><Pill s={poll} /></td>
              <td className="mon-status"><Pill s={confirmed} /></td>
              <td className="dec"><div>{note || "—"}</div>{machines && machines !== note ? <div className="muted small">{machines}</div> : null}</td>
            </tr>
            {on ? <tr className="mon-poll-pay-row"><td colSpan={6}><div className="small">Score · {r.t.name}</div>
              {r.t.summary ? <div className="small">{r.t.summary}</div> : null}
              {r.t.decision ? <div className="small muted">{r.t.decision}</div> : null}
              {r.t.body ? <pre className="mon-json">{JSON.stringify(r.t.body, null, 2)}</pre> : null}</td></tr> : null}
          </Fragment>;
        })}
      </tbody></table></div> : <p className="small muted">No polls logged in 24 hours{comp ? " for this component" : ""}.</p>}
    </> : <>
      <div className="mon-head" style={{ marginBottom: 8 }}>
        <span>
          <label className="small">Component <select aria-label="Component" value={comp} onChange={(e) => setComp(e.target.value)}>
            <option value="">All</option>
            {postKeys.map((k) => <option key={k} value={k}>{labelOf(k)}</option>)}
            {scoreOptions.filter(([k]) => !postKeys.includes(k)).map(([k, name]) => <option key={k} value={k}>{name}</option>)}
          </select></label>
          <label className="small">Kind <select aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">All</option>{postKinds.map((k) => <option key={k} value={k}>{k}</option>)}</select></label>
          <label className="small">Result <select aria-label="Result" value={result} onChange={(e) => setResult(e.target.value)}>
            <option value="">All</option>
            <option value="accepted">Accepted</option>
            <option value="rejected">Rejected</option>
            <option value="pending">Pending</option>
            <option value="staged">Staged</option>
          </select></label>
          <a className="btn btn--ghost btn--sm" href="/api/reach/notify/log.csv">Export CSV</a>
        </span>
      </div>
      {log === null ? <p className="small muted">Loading…</p> : filteredPosts.length ? <div className="table-wrap"><table className="data-table mon-table"><thead><tr>
        <th>Time</th><th>Component</th><th>Kind</th><th>Result</th><th>Note</th><th />
      </tr></thead><tbody>
        {filteredPosts.map((e) => {
          const [label, cls] = e.kind === "maintenance" && e.status === "pending" ? ["Scheduled", "spill-warn"] as const : (PAY_RESULT[e.status] ?? [e.status, "spill-none"]);
          return <tr key={e.id}>
            <td>{e.atCt}</td>
            <td>{labelOf(e.component)}{e.node ? ` / ${e.node}` : ""}</td>
            <td>{e.kind}</td>
            <td><span className={`spill ${cls}`}><i />{label}</span>{e.http ? ` (${e.http})` : ""}</td>
            <td className="small">{postNote(e.note) || "—"}</td>
            <td>{e.body || replyOf(e) ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setJson({ request: e.body, reply: replyOf(e) })}>JSON</button> : null}</td>
          </tr>;
        })}
      </tbody></table></div> : <p className="small muted">No Monitoring post logs in 24 hours.</p>}
      {json ? <div className="mon-modal cp-modal" role="dialog" aria-label="Payload JSON"><h3>Payload</h3><pre className="mon-json">{JSON.stringify(json, null, 2)}</pre><span className="cp-actions"><button type="button" className="btn btn--sm" onClick={() => setJson(null)}>Close</button></span></div> : null}
    </>}
  </div>;
}

export const tileApi = (key: string) => `/api/reach/notify/tiles/${encodeURIComponent(key)}`;
export const putTile = (key: string, b: Record<string, unknown>) => api(tileApi(key), J("PUT", b));
export const delTile = (key: string, name: string) => api(`${tileApi(key)}?confirm=${encodeURIComponent(name)}`, J("DELETE"));
export const runCheck = (key?: string) => api<ManualOut>(key ? `/api/reach/notify/check/${encodeURIComponent(key)}` : "/api/reach/notify/check", J("POST"));
export const dryRun = (key?: string) => api<DryOut>(key ? `/api/reach/notify/dryrun/${encodeURIComponent(key)}` : "/api/reach/notify/dryrun", J("POST"));
