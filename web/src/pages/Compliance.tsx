import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { api } from "../api/client";
import { downloadText, toCsv } from "../charts/palette";
import { useCan } from "../appAuthContext";
import { hashFor, hashQuery } from "../nav";
import { ListTable, type Col } from "../components/ListTable";
import { ViewTabs } from "../components/Sidebar";
import { Skeleton } from "../components/Skeleton";
import { StatStrip } from "../components/StatStrip";
import { usePageActions } from "../utils/pageActions";
import { poll, same } from "../utils/poll";
import { safeExternalUrl } from "../utils/externalUrl";

/** Monitoring › Compliance: running vs vendor latest per component, and every CVE that hits it (exploited ones, CISA KEV, first). */
type Cve = { id: string; name: string | null; state: string; stateLabel: string; reason: string | null; added: string | null; due: string | null;
  ransomware: boolean; cvss: number | null; severity: string | null; url: string; kev: boolean; published: string | null; omsa: string | null; omsaUrl: string | null;
  fix: string | null };
type Row = { key: string; type: string; typeLabel: string; role: string | null; name: string; env: string | null; pods: string[]; parent: string | null;
  model: string | null; serviceTag: string | null; osName: string | null; usedBy: string[] | null; running: string | null; latest: string | null;
  latestInLine: string | null; fixedIn: string | null; newest: string | null; risk: string; riskLabel: string; maxCvss: number | null; action: string; latestSource: string | null; status: string; statusLabel: string; reason: string | null; level: string; exploited: number; cveCount: number;
  cves: Cve[]; staleMin: number | null; gatewayType: string | null; address: string | null; gwStatus: string | null; lastContact: string | null; internal: boolean | null };
type ScopeCve = { id: string; name: string | null; vendor: string | null; product: string | null; added: string | null; due: string | null; ransomware: boolean;
  cvss: number | null; severity: string | null; summary: string | null; action: string | null; products: string[]; nvd: boolean; vendorRanges: boolean; rows: number; url: string;
  kev: boolean; published: string | null; omsa: string | null; omsaUrl: string | null; watched: boolean; note: Note | null };
type Note = { change: string | null; notes: string | null; updatedBy: string | null; updatedCt: string | null };
type Found = { id: string; name: string | null; summary: string | null; published: string | null; cvss: number | null; severity: string | null; kev: boolean;
  assigner: string | null; other: string[]; tracked: string[]; omsa: { id: string; url: string | null } | null; inList: boolean; watched: boolean; url: string; note: Note | null;
  components: { key: string; name: string; type: string; typeLabel: string; env: string | null; pods?: string[]; running?: string | null; state: string; stateLabel: string;
    reason: string | null; fix?: string | null }[] };
type Cat = { id: number; product: string; version: string; build: string | null; model: string | null; released: string | null; note: string | null;
  source: string; updatedBy: string | null };
type Ref = Omit<Cat, "id" | "updatedBy"> & { id: number | null; updatedBy: string | null };
type Dec = { cve: string; product: string; state: string; version: string | null; build: string | null; note: string | null; updatedBy: string | null };
type Feed = { lastOkCt: string | null; lastTryCt: string | null; error: string | null; count: number | null; version: string | null } | null;
type View = { rows: Row[]; summary: Record<"total" | "current" | "patch" | "release" | "unknown" | "exploited" | "cves" | "withCves", number> & { risk: Record<string, number> }; cves: ScopeCve[];
  catalog: Cat[]; advisory: Omit<Cat, "id" | "updatedBy">[]; decisions: Dec[];
  feeds: { enabled: boolean; busy: boolean; kev: Feed; nvd: Feed; nvdscope: Feed; omnissa: Feed; cverecord: Feed; scope: Feed }; products: { id: string; label: string }[];
  updatedCt: string | null; checkedCt?: string | null; nextCheckCt?: string | null };

const J = (method: string, body?: unknown) => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
const STATE_CLS: Record<string, string> = { affected: "spill-bad", check: "spill-warn", fixed: "spill-ok", accepted: "spill-none" };
const ROLE_SHORT: Record<string, string> = { "Connection Server host": "CS", "Golden image": "Image" };
const STATUS_CLS: Record<string, string> = { current: "spill-ok", patch: "spill-none", release: "spill-none", unknown: "spill-none" };
const seen = (m: number | null) => (m == null ? "Live" : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} d ago`);
const TABS = [["overview", "Overview"], ["components", "Components"], ["cves", "CVEs"], ["latest", "Latest versions"], ["feeds", "Feeds"]] as const;
const RISKS: [string, string][] = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["ok", "OK"], ["unknown", "Unknown"]];
const RISK_CLS: Record<string, string> = { critical: "spill-bad", high: "spill-warn", medium: "spill-med", low: "spill-none", ok: "spill-ok", unknown: "spill-none", none: "spill-none" };
const RISK_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4, ok: 5, none: 6 };
const RISK_TIP: Record<string, string> = { critical: "Exploited CVE or CVSS 9.0+", high: "CVSS 7.0+", medium: "Other open CVE, or a release behind", low: "A patch behind",
  ok: "Up to date, no open CVE", unknown: "Version could not be compared" };
const RiskPill = ({ risk, label }: { risk: string; label: string }) => <span className={"spill " + (RISK_CLS[risk] ?? "spill-none")} title={RISK_TIP[risk]}><i />{label}</span>;
/** A CVE's own criticality: only when it hits a running component. */
const cveRisk = (c: ScopeCve) => (!c.rows ? "none" : c.kev || (c.cvss ?? 0) >= 9 ? "critical" : (c.cvss ?? 0) >= 7 ? "high" : "medium");
type Tab = (typeof TABS)[number][0];
const HREF = hashFor({ page: "monitoring", tab: "compliance" });
const tabOf = (): Tab => { const q = hashQuery().get("view"); return TABS.find(([id]) => id === q)?.[0] ?? "overview"; };
const KINDS: [string, string][] = [["all", "All"], ["horizon", "Connection Servers"], ["uag", "UAGs"], ["vcenter", "vCenters"], ["esxi", "ESXi hosts"],
  ["windows", "Windows"], ["dell-bios", "Dell BIOS"], ["dell-idrac", "Dell iDRAC"]];
const kindOf = (): string => { const q = hashQuery().get("kind"); return KINDS.some(([k]) => k === q) ? (q as string) : "all"; };
const KIND_HREF = (k: string) => HREF + "?view=components" + (k === "all" ? "" : "&kind=" + k);

export function CompliancePage() {
  const write = useCan()("settings.write");
  const [v, setV] = useState<View | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>(tabOf);
  const [kind, setKind] = useState<string>(kindOf);
  useEffect(() => { const on = () => { setTab(tabOf()); setKind(kindOf()); }; window.addEventListener("hashchange", on); return () => window.removeEventListener("hashchange", on); }, []);
  const [sel, setSel] = useState<string | null>(null);
  const [decide, setDecide] = useState<{ cve: string; product: string } | null>(null);
  const load = useCallback(() => api<View>("/api/compliance").then((r) => { setV((p) => same(p, r)); setErr(null); }).catch((e: Error) => setErr(e.message)), []);
  useEffect(() => { void load(); return poll(() => void load(), 300000); }, [load]);
  useEffect(() => { if (!msg) return; const t = window.setTimeout(() => setMsg(null), 3000); return () => window.clearTimeout(t); }, [msg]);
  useEffect(() => { if (!v?.feeds.busy) return; const t = window.setTimeout(() => void load(), 5000); return () => window.clearTimeout(t); }, [v, load]);
  const run = async (key: string, p: () => Promise<unknown>, ok: string) => {
    setBusy(key); setErr(null);
    try { await p(); setMsg(ok); await load(); return true; } catch (e) { setErr(e instanceof Error ? e.message : String(e)); return false; } finally { setBusy(null); }
  };
  const refresh = write ? () => void run("refresh", () => api("/api/compliance/refresh", J("POST")), "Checking.") : undefined;
  usePageActions({ onRefresh: refresh ?? (() => void load()) });
  const label = useMemo(() => new Map((v?.products ?? []).map((p) => [p.id, p.label])), [v]);
  if (!v) return err ? <div className="card error" role="alert">{err}</div> : <div className="card"><Skeleton rows={6} /></div>;
  const s = v.summary;
  const cur = v.rows.find((r) => r.key === sel) ?? null;
  const scoped = kind === "all" ? v.rows : v.rows.filter((r) => r.type === kind);
  const base = tab === "components" ? scoped : v.rows;
  const rk = (k: string) => base.filter((r) => r.risk === k).length;
  const counts: Record<Tab, number | null> = { overview: null, components: s.total, cves: v.cves.length, latest: v.catalog.length + v.advisory.length, feeds: null };
  return <div className="rl">
    {msg ? <div className="set-toast" role="status">{msg}</div> : null}
    {err ? <div className="banner error" role="alert">{err}</div> : null}
    <ViewTabs label="Compliance" active={tab} tabs={TABS.map(([id, text]) => ({ id, label: text, count: counts[id], href: HREF + (id === "overview" ? "" : "?view=" + id) }))} />
    <StatStrip stats={[
      { label: "Checked", value: v.feeds.busy ? "Checking…" : (v.checkedCt ?? "—"), sub: v.nextCheckCt ? `Next ${v.nextCheckCt}` : undefined },
      { label: "Components", value: base.length },
      ...RISKS.map(([k, text]) => ({ label: text, value: rk(k), title: RISK_TIP[k],
        level: (k === "critical" ? (rk(k) ? "down" : "ok") : k === "high" ? (rk(k) ? "warn" : "ok") : k === "ok" ? "ok" : undefined) as "ok" | "warn" | "down" | undefined })),
    ]} />
    {tab === "overview" ? <Overview rows={v.rows} /> : null}
    {tab === "components" ? <>
      <ViewTabs small label="Component report" active={kind}
        tabs={KINDS.map(([k, text]) => ({ id: k, label: text, count: k === "all" ? v.rows.length : v.rows.filter((r) => r.type === k).length, href: KIND_HREF(k) }))} />
      <ComponentsTable rows={scoped} kind={kind} onPick={(k) => setSel(k === sel ? null : k)} />
      {cur ? <RowDetail r={cur} write={write} onDecide={(cve) => setDecide({ cve, product: cur.type })} onClose={() => setSel(null)} /> : null}
    </> : null}
    {tab === "cves" ? <CvesTable v={v} label={label} write={write} busy={busy} run={run} onDecide={(cve, product) => setDecide({ cve, product })} /> : null}
    {tab === "latest" ? <LatestCard v={v} label={label} write={write} busy={busy} run={run} /> : null}
    {tab === "feeds" ? <FeedsCard v={v} label={label} write={write} busy={busy} run={run} /> : null}
    {decide ? <DecisionForm v={v} label={label} init={decide} busy={busy} run={run} onClose={() => setDecide(null)} /> : null}
  </div>;
}

/** Overview: risk by type, then what to do first (one line per risk, type and action). */
function Overview({ rows }: { rows: Row[] }) {
  const num = (n: number, cls: string) => (n ? <span className={"spill " + cls}><i />{n}</span> : "0");
  const types = KINDS.filter(([k]) => k !== "all").map(([kind, label]) => {
    const rs = rows.filter((r) => r.type === kind);
    const c = (k: string) => rs.filter((r) => r.risk === k).length;
    const st = (k: string) => rs.filter((r) => r.status === k).length;
    return { kind, label, total: rs.length, patch: st("patch"), release: st("release"), critical: c("critical"), high: c("high"), medium: c("medium"), low: c("low"), ok: c("ok"), unknown: c("unknown"), exploited: rs.filter((r) => r.exploited).length };
  }).filter((t) => t.total);
  type T = (typeof types)[number];
  const tcols: Col<T>[] = [
    { key: "type", label: "Type", value: (t) => t.label, render: (t) => <a className="rl-link" href={KIND_HREF(t.kind)}>{t.label}</a> },
    { key: "total", label: "Components", num: true, value: (t) => t.total },
    { key: "critical", label: "Critical", num: true, value: (t) => t.critical, render: (t) => num(t.critical, "spill-bad") },
    { key: "high", label: "High", num: true, value: (t) => t.high, render: (t) => num(t.high, "spill-warn") },
    { key: "medium", label: "Medium", num: true, value: (t) => t.medium, render: (t) => num(t.medium, "spill-med") },
    { key: "low", label: "Low", num: true, value: (t) => t.low },
    { key: "ok", label: "OK", num: true, value: (t) => t.ok },
    { key: "unknown", label: "Unknown", num: true, value: (t) => t.unknown },
    { key: "patch", label: "Patch behind", num: true, value: (t) => t.patch },
    { key: "release", label: "Release behind", num: true, value: (t) => t.release },
    { key: "exploited", label: "With exploited CVE", num: true, value: (t) => t.exploited },
  ];
  const groups = new Map<string, { risk: string; kind: string; typeLabel: string; action: string; count: number; cvss: number | null; exploited: number }>();
  for (const r of rows) {
    if (r.action === "None") continue;
    const k = [r.risk, r.type, r.action].join("|");
    const g = groups.get(k) ?? { risk: r.risk, kind: r.type, typeLabel: r.typeLabel, action: r.action, count: 0, cvss: null, exploited: 0 };
    g.count += 1; g.exploited = Math.max(g.exploited, r.exploited); g.cvss = Math.max(g.cvss ?? 0, r.maxCvss ?? 0) || null;
    groups.set(k, g);
  }
  const todo = [...groups.values()].sort((a, b) => (RISK_RANK[a.risk] ?? 9) - (RISK_RANK[b.risk] ?? 9) || b.count - a.count);
  type G = (typeof todo)[number];
  const gcols: Col<G>[] = [
    { key: "risk", label: "Risk", value: (g) => RISKS.find(([k]) => k === g.risk)?.[1], sort: (g) => RISK_RANK[g.risk] ?? 9,
      render: (g) => <RiskPill risk={g.risk} label={RISKS.find(([k]) => k === g.risk)?.[1] ?? ""} /> },
    { key: "type", label: "Type", value: (g) => g.typeLabel, render: (g) => <a className="rl-link" href={KIND_HREF(g.kind)}>{g.typeLabel}</a> },
    { key: "action", label: "Action", value: (g) => g.action },
    { key: "count", label: "Components", num: true, value: (g) => g.count },
    { key: "cvss", label: "Max CVSS", num: true, value: (g) => g.cvss },
    { key: "kev", label: "Exploited CVEs", num: true, value: (g) => g.exploited },
  ];
  return <>
    <ListTable id="monitoring.compliance.overview" rows={types} cols={tcols} rowKey={(t) => t.kind} initialSort={{ key: "type" }} csvName="compliance-by-type" empty="No components in the last poll." fold={10} />
    <ListTable id="monitoring.compliance.todo" rows={todo} cols={gcols} rowKey={(g) => [g.risk, g.kind, g.action].join("|")} initialSort={{ key: "risk" }} csvName="compliance-actions"
      empty="Nothing to do." fold={10} />
  </>;
}

function ComponentsTable({ rows, kind, onPick }: { rows: Row[]; kind: string; onPick: (key: string) => void }) {
  const live = rows.every((r) => r.staleMin == null);
  const cols: Col<Row>[] = [
    { key: "risk", label: "Risk", value: (r) => r.riskLabel, sort: (r) => RISK_RANK[r.risk] ?? 9, render: (r) => <RiskPill risk={r.risk} label={r.riskLabel} /> },
    { key: "type", label: "Type", value: (r) => r.role ? `${r.typeLabel} (${ROLE_SHORT[r.role] ?? r.role})` : r.typeLabel, secondary: kind !== "all" },
    { key: "name", label: "Name", value: (r) => r.name, render: (r) => <button type="button" className="rl-linkbtn" onClick={() => onPick(r.key)}>{r.name}</button> },
    { key: "env", label: "Env", value: (r) => r.env, secondary: true },
    { key: "pod", label: "Pod", value: (r) => r.pods.join(", "), items: (r) => r.pods, secondary: kind === "all" },
    { key: "run", label: "Running", value: (r) => r.running ?? r.osName },
    { key: "fix", label: "Fixed in", value: (r) => r.fixedIn },
    { key: "latest", label: "Latest", value: (r) => r.latest },
    { key: "status", label: "Status", secondary: true, value: (r) => r.statusLabel, render: (r) => <span className={"spill " + (STATUS_CLS[r.status] ?? "spill-none")} title={r.reason ?? undefined}><i />{r.status === "unknown" && r.reason ? r.reason : r.statusLabel}</span> },
    { key: "cves", label: "CVEs", num: true, value: (r) => r.cveCount },
    { key: "cvss", label: "Max CVSS", num: true, value: (r) => r.maxCvss, secondary: true },
    { key: "kev", label: "Exploited", num: true, value: (r) => r.exploited, render: (r) => r.exploited ? <span className="spill spill-warn"><i />{r.exploited}</span> : "0" },
    { key: "action", label: "Action", value: (r) => r.action, render: (r) => <span className="cve-act">{r.action}</span> },
    { key: "newest", label: "Newest release", value: (r) => r.newest, secondary: true },
    { key: "seen", label: "Seen", value: (r) => seen(r.staleMin), secondary: kind === "uag" || live },
    { key: "addr", label: "Address", value: (r) => r.address, secondary: kind !== "uag" },
    { key: "gw", label: "Gateway", value: (r) => r.gatewayType?.replace("_GATEWAY", "").replace(/_/g, " ") ?? null, secondary: true },
    { key: "gws", label: "Gateway status", value: (r) => r.gwStatus, secondary: true },
    { key: "contact", label: "Last contacted", value: (r) => r.lastContact, secondary: true },
    { key: "role", label: "Role", value: (r) => r.role, secondary: true },
    { key: "parent", label: "vCenter", value: (r) => r.parent, secondary: true },
    { key: "model", label: "Model", value: (r) => r.model, secondary: true },
    { key: "line", label: "Latest in line", value: (r) => r.latestInLine, secondary: true },
    { key: "why", label: "Reason", value: (r) => r.reason, secondary: true },
  ];
  return <ListTable id={"monitoring.compliance." + kind} rows={rows} cols={cols} rowKey={(r) => r.key} initialSort={{ key: "risk" }} csvName={"compliance-" + kind} empty="No components in the last poll." fold={10} />;
}

function RowDetail({ r, write, onDecide, onClose }: { r: Row; write: boolean; onDecide: (cve: string) => void; onClose: () => void }) {
  return <section className="card set-card" aria-label={r.name}>
    <div className="mon-head"><h3 className="set-card__title" style={{ margin: 0 }}>{r.name}</h3>
      <span className="ev-actions"><button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Close</button></span></div>
    <dl className="le-facts">
      <div><dt>Type</dt><dd>{r.role ? `${r.typeLabel} · ${r.role}` : r.typeLabel}</dd></div>
      <div><dt>Running</dt><dd>{r.running ?? "—"}</dd></div>
      <div><dt>Risk</dt><dd><RiskPill risk={r.risk} label={r.riskLabel} /></dd></div>
      <div className="le-facts__wide"><dt>Action</dt><dd>{r.action}</dd></div>
      <div><dt>Fixed in</dt><dd>{r.fixedIn ?? "—"}</dd></div>
      <div><dt>Latest</dt><dd title={r.latestSource === "advisory" ? "Advisory" : undefined}>{r.latest ?? "—"}</dd></div>
      <div><dt>Latest in line</dt><dd>{r.latestInLine ?? "—"}</dd></div>
      {r.newest ? <div><dt>Newest release</dt><dd>{r.newest}</dd></div> : null}
      {r.env ? <div><dt>Env</dt><dd>{r.env}</dd></div> : null}
      {r.pods.length ? <div><dt>Pod</dt><dd>{r.pods.join(", ")}</dd></div> : null}
      {r.type === "uag" ? <>
        {r.address ? <div><dt>Address</dt><dd>{r.address}</dd></div> : null}
        {r.gatewayType ? <div><dt>Gateway</dt><dd>{r.gatewayType.replace("_GATEWAY", "").replace(/_/g, " ")}{r.internal ? " · Internal" : ""}</dd></div> : null}
        {r.gwStatus ? <div><dt>Gateway status</dt><dd>{r.gwStatus}</dd></div> : null}
        {r.lastContact ? <div><dt>Last contacted</dt><dd>{r.lastContact}</dd></div> : null}
      </> : null}
      {r.osName ? <div><dt>OS</dt><dd>{r.osName}</dd></div> : null}
      {r.parent ? <div><dt>vCenter</dt><dd>{r.parent}</dd></div> : null}
      {r.model ? <div><dt>Model</dt><dd>{r.model}{r.serviceTag ? ` · ${r.serviceTag}` : ""}</dd></div> : null}
      {r.usedBy?.length ? <div className="le-facts__wide"><dt>Used by</dt><dd>{r.usedBy.join(", ")}</dd></div> : null}
      <div><dt>Status</dt><dd>{r.statusLabel}{r.reason ? ` · ${r.reason}` : ""}</dd></div>
    </dl>
    {r.cves.length ? <table className="data-table small cve-hits">
      <thead><tr><th>CVE</th><th>Name</th><th>State</th><th>Exploited</th><th>Fix</th><th>Advisory</th><th>CVSS</th>{write ? <th /> : null}</tr></thead>
      <tbody>{r.cves.map((c) => <tr key={c.id}>
        <td>{safeExternalUrl(c.url) ? <a className="rl-link" href={safeExternalUrl(c.url)!} target="_blank" rel="noopener noreferrer">{c.id}</a> : c.id}</td>
        <td className="cell-clip" title={c.name ?? undefined}>{c.name ?? "—"}</td>
        <td><span className={"spill " + (STATE_CLS[c.state] ?? "spill-none")}><i />{c.stateLabel}</span></td>
        <td>{c.kev ? <span className="spill spill-warn" title={[c.added ? `KEV added ${c.added}` : "", c.ransomware ? "Ransomware" : ""].filter(Boolean).join(" · ") || undefined}><i />Yes</span> : "—"}</td>
        <td className="cell-clip" title={c.reason ?? undefined}>{c.fix ?? c.reason ?? "—"}</td>
        <td>{c.omsa ? (safeExternalUrl(c.omsaUrl) ? <a className="rl-link" href={safeExternalUrl(c.omsaUrl)!} target="_blank" rel="noopener noreferrer">{c.omsa}</a> : c.omsa) : "—"}</td>
        <td>{c.cvss ?? "—"}</td>
        {write ? <td><button type="button" className="btn btn--ghost btn--sm" onClick={() => onDecide(c.id)}>Decision</button></td> : null}
      </tr>)}</tbody>
    </table> : <p className="muted">No CVEs</p>}
  </section>;
}

function CvesTable({ v, label, write, busy, run, onDecide }: { v: View; label: Map<string, string>; write: boolean; busy: string | null; run: Run;
  onDecide: (cve: string, product: string) => void }) {
  const dec = new Map(v.decisions.map((d) => [d.cve, d]));
  const [pick, setPick] = useState<string | null>(null);
  const [found, setFound] = useState<Found | null>(null);
  const shown = pick ? fromList(v, pick, label) : found;
  const open = (id: string) => { setFound(null); setPick(id); };
  const cols: Col<ScopeCve>[] = [
    { key: "risk", label: "Risk", value: (c) => (cveRisk(c) === "none" ? "No hit" : RISKS.find(([k]) => k === cveRisk(c))?.[1]), sort: (c) => RISK_RANK[cveRisk(c)],
      render: (c) => <RiskPill risk={cveRisk(c)} label={cveRisk(c) === "none" ? "No hit" : (RISKS.find(([k]) => k === cveRisk(c))?.[1] ?? "")} /> },
    { key: "id", label: "CVE", value: (c) => c.id, render: (c) => <button type="button" className="rl-linkbtn" onClick={() => open(c.id)}>{c.id}</button> },
    { key: "name", label: "Name", value: (c) => c.name },
    { key: "prod", label: "Product", value: (c) => c.products.map((p) => label.get(p) ?? p).join(", "), items: (c) => c.products.map((p) => label.get(p) ?? p) },
    { key: "rows", label: "Hits", num: true, value: (c) => c.rows, secondary: true },
    { key: "kev", label: "Exploited", value: (c) => (c.kev ? "Yes" : "No"), render: (c) => (c.kev ? <span className="spill spill-warn"><i />Yes</span> : "No") },
    { key: "pub", label: "Published", value: (c) => c.published ?? c.added, secondary: true },
    { key: "omsa", label: "Advisory", value: (c) => c.omsa },
    { key: "cvss", label: "CVSS", num: true, value: (c) => c.cvss },
    { key: "dec", label: "Decision", value: (c) => { const d = dec.get(c.id); return d ? (d.state === "fixed_in" ? `Fixed in ${d.version}${d.build ? ` (${d.build})` : ""}` : "Not affected") : null; } },
    ...(write ? [{ key: "act", label: "", width: 96, value: () => "", render: (c: ScopeCve) =>
      <button type="button" className="btn btn--ghost btn--sm" onClick={() => onDecide(c.id, c.products[0])}>Decision</button> } as Col<ScopeCve>] : []),
    { key: "due", label: "KEV due", value: (c) => c.due, secondary: true },
    { key: "added", label: "KEV added", value: (c) => c.added, secondary: true },
    { key: "vendor", label: "KEV product", value: (c) => [c.vendor, c.product].filter(Boolean).join(" "), secondary: true },
    { key: "sev", label: "Severity", value: (c) => c.severity, secondary: true },
    { key: "rw", label: "Ransomware", value: (c) => (c.ransomware ? "Known" : "—"), secondary: true },
    { key: "kept", label: "Kept", value: (c) => (c.watched ? "Yes" : "No"), secondary: true },
    { key: "change", label: "Change made", value: (c) => c.note?.change ?? null, secondary: true },
    { key: "notes", label: "Notes", value: (c) => c.note?.notes ?? null, secondary: true },
    { key: "src", label: "Ranges", value: (c) => (c.vendorRanges ? "Vendor" : c.nvd ? "NVD" : "Pending"), secondary: true },
  ];
  return <>
    <CveSearch onFound={(r) => { setPick(null); setFound(r); }} />
    {shown ? <CveCard key={shown.id} res={shown} write={write} busy={busy} run={run} onDecide={onDecide}
      onChange={(r) => { if (!pick) setFound(r); }} onClose={() => { setPick(null); setFound(null); }} /> : null}
    <ListTable id="monitoring.compliance.cves" rows={v.cves} cols={cols} rowKey={(c) => c.id} initialSort={{ key: "risk" }} csvName="compliance-cves" fold={10}
      empty={v.feeds.enabled ? "No feed read yet." : "Vendor feeds are off."} />
  </>;
}

/** The CVE window for a row of the CVEs list, built from the page data (no outbound read). */
function fromList(v: View, id: string, label: Map<string, string>): Found | null {
  const c = v.cves.find((x) => x.id === id);
  if (!c) return null;
  const comps = v.rows.flatMap((r) => r.cves.filter((x) => x.id === id).map((x) => ({ key: r.key, name: r.name, type: r.type, typeLabel: r.typeLabel, env: r.env,
    pods: r.pods, running: r.running, state: x.state, stateLabel: x.stateLabel, reason: x.reason, fix: x.fix })));
  comps.sort((a, b) => Number(!HIT.has(a.state)) - Number(!HIT.has(b.state)) || a.typeLabel.localeCompare(b.typeLabel) || a.name.localeCompare(b.name));
  return { id, name: c.name, summary: c.summary, published: c.published ?? c.added, cvss: c.cvss, severity: c.severity, kev: c.kev, assigner: null, other: [],
    tracked: c.products.map((p) => label.get(p) ?? p), omsa: c.omsa ? { id: c.omsa, url: c.omsaUrl } : null, inList: true, watched: c.watched, url: c.url, note: c.note, components: comps };
}
const HIT = new Set(["affected", "check"]);
const CVE_ORG = (id: string) => "https://www.cve.org/CVERecord?id=" + encodeURIComponent(id);
const KEV_HREF = (id: string) => "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + encodeURIComponent(id);

function exportCve(r: Found) {
  const head = toCsv(["Field", "Value"], [["CVE", r.id], ["Name", r.name], ["CVSS", r.cvss], ["Severity", r.severity], ["Exploited", r.kev ? "Yes" : "No"],
    ["Published", r.published], ["Our products", r.tracked.join(", ")], ["Advisory", r.omsa?.id], ["Advisory link", r.omsa?.url], ["NVD", r.url], ["CVE record", CVE_ORG(r.id)],
    ...(r.kev ? [["CISA KEV", KEV_HREF(r.id)]] : []), ["Summary", r.summary], ["Change made", r.note?.change], ["Notes", r.note?.notes],
    ["Notes updated", r.note ? `${r.note.updatedCt ?? ""} ${r.note.updatedBy ?? ""}`.trim() : null]]);
  const body = toCsv(["Name", "Type", "Env", "Pod", "Running", "State", "Fix"],
    r.components.map((c) => [c.name, c.typeLabel, c.env, (c.pods ?? []).join(", "), c.running, c.stateLabel, c.fix ?? c.reason]));
  downloadText(`${r.id}.csv`, head + "\r\n" + body);
}

function CveSearch({ onFound }: { onFound: (r: Found) => void }) {
  const [q, setQ] = useState("");
  const [e, setE] = useState<string | null>(null);
  const [wait, setWait] = useState(false);
  const go = (ev: FormEvent) => {
    ev.preventDefault(); setWait(true); setE(null);
    api<Found>("/api/compliance/lookup?id=" + encodeURIComponent(q.trim())).then(onFound).catch((x: Error) => setE(x.message)).finally(() => setWait(false));
  };
  return <section className="card set-card" aria-label="Search CVE">
    <form className="cve-find" onSubmit={go}>
      <label>CVE<input aria-label="CVE" value={q} maxLength={20} placeholder="CVE-2026-114938" onChange={(x) => setQ(x.target.value)} required /></label>
      <button type="submit" className="btn btn--sm" disabled={wait || !q.trim()}>{wait ? "Searching…" : "Search"}</button>
    </form>
    {e ? <div className="banner error" role="alert">{e}</div> : null}
  </section>;
}

function CveCard({ res, write, busy, run, onDecide, onChange, onClose }: { res: Found; write: boolean; busy: string | null; run: Run;
  onDecide: (cve: string, product: string) => void; onChange: (r: Found) => void; onClose: () => void }) {
  const ref = useRef<HTMLElement>(null);
  useEffect(() => { ref.current?.scrollIntoView({ block: "nearest" }); }, []);
  const keep = () => void run("watch", () => api("/api/compliance/watch", J("PUT", { id: res.id })), "Kept on the list.").then((ok) => ok && onChange({ ...res, watched: true, inList: true }));
  const drop = () => void run("unwatch", () => api("/api/compliance/watch?id=" + encodeURIComponent(res.id), J("DELETE")), "Removed.").then((ok) => ok && onChange({ ...res, watched: false }));
  const [edit, setEdit] = useState(false);
  const ext = (href: string, text: string) => {
    const safe = safeExternalUrl(href);
    return safe ? <a className="rl-link" href={safe} target="_blank" rel="noopener noreferrer">{text}</a> : <>{text}</>;
  };
  return <section ref={ref} className="card set-card" aria-label={res.id}>
    <div className="mon-head"><h3 className="set-card__title cve-card__title">{res.id}{res.name ? ` · ${res.name}` : ""}</h3>
      <span className="ev-actions">
        {write && res.tracked.length && !res.inList && !res.watched ? <button type="button" className="btn btn--sm" disabled={busy !== null} onClick={keep}>Keep on list</button> : null}
        {write && res.watched ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={drop}>Remove</button> : null}
        {write ? <button type="button" className="btn btn--ghost btn--sm" aria-pressed={edit} onClick={() => setEdit((x) => !x)}>Notes</button> : null}
        <button type="button" className="btn btn--ghost btn--sm" onClick={() => exportCve(res)}>Export</button>
        <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Close</button></span></div>
    <dl className="le-facts">
      <div><dt>Exploited</dt><dd>{res.kev ? "Yes" : "No"}</dd></div>
      <div><dt>CVSS</dt><dd>{res.cvss ?? "—"}{res.severity ? ` · ${res.severity}` : ""}</dd></div>
      {res.published ? <div><dt>Published</dt><dd>{res.published}</dd></div> : null}
      {res.assigner ? <div><dt>Assigner</dt><dd>{res.assigner}</dd></div> : null}
      <div><dt>Our products</dt><dd>{res.tracked.length ? res.tracked.join(", ") : "None"}</dd></div>
      <div><dt>Hits</dt><dd>{res.components.filter((c) => HIT.has(c.state)).length}</dd></div>
      {res.omsa ? <div><dt>Advisory</dt><dd>{res.omsa.url ? ext(res.omsa.url, res.omsa.id) : res.omsa.id}</dd></div> : null}
      <div className="le-facts__wide"><dt>Source</dt><dd className="cve-card__src">{ext(res.url, "NVD")}{ext(CVE_ORG(res.id), "CVE record")}{res.kev ? ext(KEV_HREF(res.id), "CISA KEV") : null}</dd></div>
      {res.other.length ? <div className="le-facts__full"><dt>Affected products</dt><dd>{res.other.join(", ")}</dd></div> : null}
      {res.summary && res.summary !== res.name ? <div className="le-facts__full"><dt>Summary</dt><dd>{res.summary}</dd></div> : null}
      {!edit && res.note?.change ? <div className="le-facts__full"><dt>Change made</dt><dd className="cve-card__text">{res.note.change}</dd></div> : null}
      {!edit && res.note?.notes ? <div className="le-facts__full"><dt>Notes</dt><dd className="cve-card__text">{res.note.notes}</dd></div> : null}
      {!edit && res.note ? <div className="le-facts__wide"><dt>Notes updated</dt><dd>{[res.note.updatedCt, res.note.updatedBy].filter(Boolean).join(" · ")}</dd></div> : null}
    </dl>
    {edit ? <CveNotes res={res} busy={busy} run={run} onDone={(note) => { onChange({ ...res, note }); setEdit(false); }} onCancel={() => setEdit(false)} /> : null}
    {res.components.length ? <table className="data-table small cve-hits">
      <thead><tr><th>Name</th><th>Type</th><th>Env</th><th>Pod</th><th>Running</th><th>State</th><th>Fix</th>{write ? <th /> : null}</tr></thead>
      <tbody>{res.components.map((c) => <tr key={c.key}><td>{c.name}</td><td>{c.typeLabel}</td><td>{c.env ?? "—"}</td><td>{(c.pods ?? []).join(", ") || "—"}</td>
        <td>{c.running ?? "—"}</td><td><span className={"spill " + (STATE_CLS[c.state] ?? "spill-none")}><i />{c.stateLabel}</span></td>
        <td className="cell-clip" title={c.reason ?? undefined}>{c.fix ?? c.reason ?? "—"}</td>
        {write ? <td><button type="button" className="btn btn--ghost btn--sm" onClick={() => onDecide(res.id, c.type)}>Decision</button></td> : null}</tr>)}</tbody>
    </table> : <p className="muted">{res.tracked.length ? "No component hit" : "Not a tracked product"}</p>}
  </section>;
}
function CveNotes({ res, busy, run, onDone, onCancel }: { res: Found; busy: string | null; run: Run; onDone: (n: Note | null) => void; onCancel: () => void }) {
  const [f, setF] = useState({ change: res.note?.change ?? "", notes: res.note?.notes ?? "" });
  let saved: Note | null = null;
  const save = (ev: FormEvent) => {
    ev.preventDefault();
    void run("note", () => api<{ note: Note | null }>("/api/compliance/note", J("PUT", { cve: res.id, ...f })).then((r) => { saved = r.note; }), "Notes saved.")
      .then((ok) => ok && onDone(saved));
  };
  return <form className="cve-notes" onSubmit={save} aria-label="Notes">
    <label>Change made<textarea rows={3} maxLength={1000} value={f.change} onChange={(x) => setF({ ...f, change: x.target.value })} /></label>
    <label>Notes<textarea rows={3} maxLength={2000} value={f.notes} onChange={(x) => setF({ ...f, notes: x.target.value })} /></label>
    <div className="cve-notes__act">
      <button type="submit" className="btn btn--sm" disabled={busy !== null}>{busy === "note" ? "Saving…" : "Save"}</button>
      <button type="button" className="btn btn--ghost btn--sm" onClick={onCancel}>Cancel</button></div>
  </form>;
}
type Run = (key: string, p: () => Promise<unknown>, ok: string) => Promise<boolean>;

function LatestCard({ v, label, write, busy, run }: { v: View; label: Map<string, string>; write: boolean; busy: string | null; run: Run }) {
  const blank = { product: v.products[0]?.id ?? "esxi", version: "", build: "", model: "", released: "", note: "" };
  const [f, setF] = useState(blank);
  const dell = f.product.startsWith("dell-");
  const add = (e: FormEvent) => {
    e.preventDefault();
    void run("add", () => api("/api/compliance/catalog", J("POST", { ...f, model: dell ? f.model : "" })), "Added.").then((ok) => ok && setF({ ...blank, product: f.product }));
  };
  const cols: Col<Ref>[] = [
    { key: "prod", label: "Product", value: (c) => label.get(c.product) ?? c.product },
    { key: "ver", label: "Version", value: (c) => c.version },
    { key: "build", label: "Build", value: (c) => c.build },
    { key: "model", label: "Model", value: (c) => c.model },
    { key: "rel", label: "Released", value: (c) => c.released },
    { key: "note", label: "Note", value: (c) => c.note },
    { key: "src", label: "Source", value: (c) => (c.source === "manual" ? "Manual" : "Advisory") },
    { key: "by", label: "By", value: (c) => c.updatedBy, secondary: true },
    ...(write ? [{ key: "act", label: "", width: 80, value: () => "", render: (c: Ref) => c.id === null ? null : <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null}
      onClick={async () => { if (await confirmDialog(`Remove ${label.get(c.product) ?? c.product} ${c.version}?`)) void run("del" + c.id, () => api(`/api/compliance/catalog/${c.id}`, J("DELETE")), "Removed."); }}>Remove</button> } as Col<Ref>] : []),
  ];
  const refs: Ref[] = [...v.catalog, ...v.advisory.map((a) => ({ ...a, id: null, updatedBy: null }))];
  return <>
    {write ? <section className="card set-card" aria-label="Add latest version">
      <form className="cve-cat" onSubmit={add}>
        <label>Product<select aria-label="Product" value={f.product} onChange={(e) => setF({ ...f, product: e.target.value })}>
          {v.products.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}</select></label>
        <label>Version<input aria-label="Version" value={f.version} maxLength={40} onChange={(e) => setF({ ...f, version: e.target.value })} required /></label>
        <label>Build<input aria-label="Build" value={f.build} maxLength={20} inputMode="numeric" onChange={(e) => setF({ ...f, build: e.target.value })} /></label>
        {dell ? <label>Model<input aria-label="Model" value={f.model} maxLength={60} onChange={(e) => setF({ ...f, model: e.target.value })} required /></label> : null}
        <label>Released<input aria-label="Released" type="date" value={f.released} onChange={(e) => setF({ ...f, released: e.target.value })} /></label>
        <label className="cve-cat__note">Note<input aria-label="Note" value={f.note} maxLength={200} onChange={(e) => setF({ ...f, note: e.target.value })} /></label>
        <div><button type="submit" className="btn btn--sm" disabled={busy !== null || !f.version.trim()}>{busy === "add" ? "Adding…" : "Add"}</button></div>
      </form>
    </section> : null}
    <ListTable id="monitoring.compliance.latest" rows={refs} cols={cols} rowKey={(c) => (c.id ?? "a") + c.product + c.version + (c.build ?? "")} initialSort={{ key: "prod" }}
      csvName="compliance-latest" empty="None" fold={10} />
  </>;
}

function FeedsCard({ v, label, write, busy, run }: { v: View; label: Map<string, string>; write: boolean; busy: string | null; run: Run }) {
  const fd = v.feeds;
  const rows: [string, Feed][] = [["CISA KEV", fd.kev], ["NVD exploited", fd.nvd], ["NVD products", fd.nvdscope], ["Omnissa advisories", fd.omnissa],
    ["CVE record", fd.cverecord], ["In scope", fd.scope]];
  return <>
    <section className="card set-card" aria-label="Vendor feeds">
      <div className="mon-head"><h3 className="set-card__title" style={{ margin: 0 }}>Vendor feeds</h3>
        <span className="ev-actions">
          <span className={"spill " + (fd.enabled ? "spill-ok" : "spill-none")}><i />{fd.enabled ? (fd.busy ? "Reading" : "On") : "Off"}</span>
          {write ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null}
            onClick={() => void run("feeds", () => api("/api/compliance/settings", J("PUT", { feeds: !fd.enabled })), fd.enabled ? "Feeds off." : "Feeds on.")}>{fd.enabled ? "Turn off" : "Turn on"}</button> : null}
          {write ? <button type="button" className="btn btn--sm" disabled={busy !== null || fd.busy}
            onClick={() => void run("refresh", () => api("/api/compliance/refresh", J("POST")), "Checking.")}>{fd.busy ? "Checking…" : "Check now"}</button> : null}
        </span></div>
      <table className="data-table small">
        <thead><tr><th>Feed</th><th>Last read</th><th>Last try</th><th>Entries</th><th>Error</th></tr></thead>
        <tbody>{rows.map(([n, f]) => <tr key={n}><td>{n}</td><td>{f?.lastOkCt ?? "—"}</td><td>{f?.lastTryCt ?? "—"}</td><td>{f?.count ?? "—"}</td>
          <td className={f?.error ? "error" : undefined}>{f?.error ?? "—"}</td></tr>)}</tbody>
      </table>
    </section>
    <section className="card set-card" aria-label="Decisions">
      <h3 className="set-card__title">Decisions</h3>
      {v.decisions.length ? <table className="data-table small">
        <thead><tr><th>CVE</th><th>Product</th><th>Decision</th><th>Note</th><th>By</th>{write ? <th /> : null}</tr></thead>
        <tbody>{v.decisions.map((d) => <tr key={d.cve + d.product}><td>{d.cve}</td><td>{label.get(d.product) ?? d.product}</td>
          <td>{d.state === "fixed_in" ? `Fixed in ${d.version}${d.build ? ` (${d.build})` : ""}` : "Not affected"}</td><td>{d.note ?? "—"}</td><td>{d.updatedBy ?? "—"}</td>
          {write ? <td><button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null}
            onClick={() => void run("clr" + d.cve, () => api(`/api/compliance/decision?cve=${encodeURIComponent(d.cve)}&product=${encodeURIComponent(d.product)}`, J("DELETE")), "Cleared.")}>Clear</button></td> : null}
        </tr>)}</tbody>
      </table> : <p className="muted">None</p>}
    </section>
  </>;
}

function DecisionForm({ v, label, init, busy, run, onClose }: { v: View; label: Map<string, string>; init: { cve: string; product: string }; busy: string | null; run: Run; onClose: () => void }) {
  const cve = v.cves.find((c) => c.id === init.cve);
  const prods = cve?.products.length ? cve.products : [init.product];
  const cur = v.decisions.find((d) => d.cve === init.cve && d.product === init.product);
  const [f, setF] = useState({ product: prods.includes(init.product) ? init.product : prods[0], state: cur?.state ?? "fixed_in", version: cur?.version ?? "", build: cur?.build ?? "", note: cur?.note ?? "" });
  const save = (e: FormEvent) => {
    e.preventDefault();
    void run("dec", () => api("/api/compliance/decision", J("PUT", { cve: init.cve, ...f })), "Saved.").then((ok) => ok && onClose());
  };
  return <div className="mon-scrim" onMouseDown={onClose}>
    <form className="mon-modal cp-modal cve-dec" role="dialog" aria-modal="true" aria-label={`Decision ${init.cve}`} onSubmit={save}
      onMouseDown={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === "Escape") onClose(); }}>
      <h3>Decision · {init.cve}</h3>
      <div className="cp-form cve-dec__grid">
        <label>Product<select aria-label="Product" value={f.product} onChange={(e) => setF({ ...f, product: e.target.value })}>
          {prods.map((p) => <option key={p} value={p}>{label.get(p) ?? p}</option>)}</select></label>
        <label>Decision<select aria-label="Decision" value={f.state} onChange={(e) => setF({ ...f, state: e.target.value })}>
          <option value="fixed_in">Fixed in</option><option value="not_affected">Not affected</option></select></label>
        {f.state === "fixed_in" ? <>
          <label>Version<input aria-label="Version" value={f.version} maxLength={40} onChange={(e) => setF({ ...f, version: e.target.value })} required /></label>
          <label>Build<input aria-label="Build" value={f.build} maxLength={20} inputMode="numeric" onChange={(e) => setF({ ...f, build: e.target.value })} /></label>
        </> : null}
        <label className="cve-dec__wide">{f.state === "not_affected" ? "Reason" : "Note"}<textarea aria-label="Note" rows={2} value={f.note} maxLength={300}
          onChange={(e) => setF({ ...f, note: e.target.value })} required={f.state === "not_affected"} /></label>
      </div>
      <div className="cp-actions cve-dec__act">
        {v.decisions.some((d) => d.cve === init.cve && d.product === f.product) ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null}
          onClick={() => void run("dec", () => api(`/api/compliance/decision?cve=${encodeURIComponent(init.cve)}&product=${encodeURIComponent(f.product)}`, J("DELETE")), "Cleared.").then((ok) => ok && onClose())}>Clear</button> : null}
        <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
        <button type="submit" className="btn btn--primary btn--sm" disabled={busy !== null}>{busy === "dec" ? "Saving…" : "Save"}</button>
      </div>
    </form>
  </div>;
}
