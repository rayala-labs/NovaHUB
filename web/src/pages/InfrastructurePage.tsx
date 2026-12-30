import { useCallback, useEffect, useMemo, useState } from "react";
import { fetchInfrastructure, fetchReachInfrastructure, peek } from "../api/client";
import { ReachCapacityPanel, type CapacityView } from "./ReachCapacityPanel";
import { ReachInsightsPanel, type InsightsView } from "./ReachInsightsPanel";
import { useCan } from "../appAuthContext";
import type { ReachInfraResponse, ReachLevel, ReachLicense, ReachPod, ReachRow, ReachSection } from "../api/reachTypes";
import { pillClass } from "../utils/pillClass";
import { AlarmsPanel } from "./AlarmsPanel";
import { envOfPod, inScope, scopeLabel, useScope } from "../scope";
import { safeExternalUrl } from "../utils/externalUrl";

type Item = { kind: string; id?: string; name?: string; status?: string; details?: string };
/** One card per onboarded pod, discovered from /api/reach/infrastructure (no site or pod names in code). */
type SiteDef = { id: string; title: string; site: string; restricted: boolean };

function siteIdForPod(pod: ReachPod): string {
  return pod.podId || pod.podName || pod.siteKey || "";
}

function sitesFrom(reach: ReachInfraResponse | null): SiteDef[] {
  const out: SiteDef[] = [];
  for (const p of reach?.pods ?? []) {
    const id = siteIdForPod(p);
    if (out.some((s) => s.id === id)) continue;
    const restricted = envOfPod(p.podName, p.env ?? (p.restricted == null ? null : p.restricted ? "Restricted" : "Standard")) === "Restricted";
    const site = p.siteName || p.podName;
    out.push({ id, title: site && site !== p.podName ? `${p.podName} (${site})` : p.podName, site, restricted });
  }
  return out;
}

/** Display order of the sections; the label is what shows on chips and drill headers. */
const SECTION_ORDER: { kind: string; chip: string; title: string }[] = [
  { kind: "connection-server", chip: "Brokers", title: "Connection Servers" },
  { kind: "gateway", chip: "Gateways", title: "Gateways" },
  { kind: "virtual-center", chip: "vCenter", title: "vCenter" },
  { kind: "esxi-host", chip: "ESXi", title: "ESXi hosts" },
  { kind: "ad-domain", chip: "AD", title: "AD domains" },
  { kind: "saml", chip: "SAML", title: "SAML authenticators" },
  { kind: "true-sso", chip: "TrueSSO", title: "TrueSSO" },
  { kind: "events-db", chip: "Events DB", title: "Events database" }
];

/** A pool row from /api/infrastructure belongs to the pod whose name appears in it, else to the pod you are signed in to. */
function siteIdFor(item: Item, pods: ReachPod[], local: string | null): string | null {
  const text = `${item.name ?? ""} ${item.details ?? ""} ${item.id ?? ""}`.toLowerCase();
  const hit = pods.find((p) => p.podName && text.includes(p.podName.toLowerCase()));
  return hit ? siteIdForPod(hit) : local;
}

// ---- status rollup for Pools (from /api/infrastructure) ----
function rank(status?: string): number {
  const s = (status ?? "").toLowerCase();
  if (!s || s === "-") return 0;
  if (/(down|error|fail|expired|critical)/.test(s)) return 3;
  if (/(warn|degrad|expir|issue|problem)/.test(s)) return 2;
  return 1;
}

function rollupLevel(items: Item[]): ReachLevel {
  let worst = 0;
  for (const item of items) worst = Math.max(worst, rank(item.status));
  return worst >= 3 ? "down" : worst === 2 ? "warn" : worst === 1 ? "ok" : "unknown";
}

function tightDetail(details?: string): string {
  if (!details) return "";
  const parts = details.split(";").map((s) => s.trim()).filter(Boolean);
  const keep = parts.filter((p) => /^(host|version|type|ip|gateway_type|cluster)=/i.test(p));
  const chosen = (keep.length ? keep : parts.slice(0, 2)).slice(0, 3);
  const text = chosen.map((p) => p.replace(/^[^=]+=/, "")).join(" | ");
  return text.length > 56 ? text.slice(0, 53) + "..." : text;
}

// ---- level helpers ----
const LEVEL_WORD: Record<ReachLevel, string> = { ok: "OK", warn: "Warn", down: "Down", unknown: "-" };
const levelPill = (l?: ReachLevel | null) =>
  l === "ok" ? "pill pill--ok" : l === "warn" ? "pill pill--warn" : l === "down" ? "pill pill--error" : "pill";
const chipMod = (l?: ReachLevel | null) => (l === "ok" || l === "warn" || l === "down" ? l : "none");

function countBad(rows: ReachRow[]): { down: number; warn: number } {
  let down = 0;
  let warn = 0;
  for (const r of rows) {
    if (r.level === "down") down++;
    else if (r.level === "warn") warn++;
  }
  return { down, warn };
}

function sectionChipText(s: ReachSection | undefined): string {
  if (!s) return "-";
  if (s.availability === "not-available") return "n/a";
  if (s.availability === "not-permitted") return "no access";
  if (s.availability === "error") return "error";
  if (s.availability === "not-connected") return "-";
  if (s.rows.length === 0) return "0";
  const { down, warn } = countBad(s.rows);
  if (down) return `${down}/${s.rows.length} down`;
  if (warn) return `${warn}/${s.rows.length} warn`;
  return `${s.rows.length} OK`;
}

function sectionTitle(s: ReachSection | undefined, fallback: string): string {
  if (!s) return fallback;
  if (s.availability === "ok") return `${fallback}: ${s.rows.length} (${LEVEL_WORD[s.level]})`;
  return `${fallback}: ${s.note ?? s.availability}`;
}

function ExternalLink({ href, children, title }: { href?: string | null; children: React.ReactNode; title?: string }) {
  const safe = safeExternalUrl(href);
  if (!safe) return null;
  return (
    <a className="infra-link" href={safe} target="_blank" rel="noopener noreferrer" title={title ?? "Open linked dashboard (new tab)"}>
      {children}
    </a>
  );
}

function Chip({ label, level, text, title }: { label: string; level?: ReachLevel | null; text: string; title?: string }) {
  return (
    <span className={`infra-chip infra-chip--${chipMod(level)}`} title={title}>
      {label} {text}
    </span>
  );
}

function licenseChip(l?: ReachLicense | null): { text: string; title: string } {
  if (!l || l.availability === "not-connected") return { text: "-", title: "License" };
  if (l.availability !== "ok") return { text: l.availability === "not-permitted" ? "no access" : "n/a", title: `License: ${l.note ?? l.availability}` };
  const days = l.daysLeft == null ? "" : l.daysLeft < 0 ? "expired" : `${l.daysLeft}d`;
  return { text: days || LEVEL_WORD[l.level], title: `License ${l.edition ?? ""} ${l.mode ?? ""}${l.expiresCt ? `, expires ${l.expiresCt}` : ""}`.trim() };
}

function CertBadge({ row }: { row: ReachRow }) {
  if (row.certDaysLeft == null && !row.certNote) return null;
  const text = row.certDaysLeft == null ? "Cert ?" : row.certDaysLeft < 0 ? "Cert expired" : `Cert ${row.certDaysLeft}d`;
  const title = [row.certExpiresCt ? `Certificate expires ${row.certExpiresCt}` : null, row.certNote].filter(Boolean).join(". ");
  return (
    <span className={`infra-chip infra-chip--${chipMod(row.certLevel)}`} title={title || undefined}>
      {text}
    </span>
  );
}

function Replication({ row }: { row: ReachRow }) {
  if (!row.subs || row.subs.length === 0 || row.kind !== "connection-server") return null;
  const repl = row.subs.filter((s) => !s.name.startsWith("svc:"));
  if (repl.length === 0) return null;
  const bad = repl.filter((s) => s.level === "down" || s.level === "warn");
  if (bad.length === 0) {
    return (
      <span className="infra-chip infra-chip--ok" title={repl.map((s) => `${s.name}: ${s.status ?? "-"}`).join("\n")}>
        Repl {repl.length} OK
      </span>
    );
  }
  return (
    <>
      {bad.map((s) => (
        <span key={s.name} className={`infra-chip infra-chip--${chipMod(s.level)}`} title={`Replication to ${s.name}: ${s.status ?? "-"}`}>
          Repl {s.name.split(".")[0]} {s.status ?? ""}
        </span>
      ))}
    </>
  );
}

function ReachLines({ section, emptyText }: { section?: ReachSection; emptyText: string }) {
  if (!section) return <p className="muted small infra-empty">{emptyText}</p>;
  if (section.availability !== "ok") {
    return (
      <p className={`small infra-empty infra-note infra-note--${section.availability}`} title={section.sourcePath ?? undefined}>
        {section.note ?? "Not available."}
      </p>
    );
  }
  if (section.rows.length === 0) return <p className="muted small infra-empty">None configured.</p>;
  return (
    <ul className={`infra-lines${section.rows.length > 8 ? " infra-lines--scroll" : ""}`}>
      {section.rows.map((r, i) => (
        <li key={`${r.id ?? r.name}-${i}`}>
          <span className="infra-lines__name" title={r.name}>{r.name}</span>
          <span className={levelPill(r.level)}>{r.status ?? LEVEL_WORD[r.level]}</span>
          <CertBadge row={r} />
          <Replication row={r} />
          {r.group ? <span className="infra-lines__detail">{r.group}</span> : null}
          {r.detail ? <span className="infra-lines__detail">{r.detail}</span> : null}
        </li>
      ))}
    </ul>
  );
}

function LegacyLines({ items }: { items: Item[] }) {
  if (items.length === 0) return <p className="muted small infra-empty">None.</p>;
  return (
    <ul className={`infra-lines${items.length > 8 ? " infra-lines--scroll" : ""}`}>
      {items.map((r, i) => (
        <li key={r.id ?? i}>
          <span className="infra-lines__name">{r.name ?? "-"}</span>
          <span className={pillClass(r.status)}>{r.status ?? "-"}</span>
          {tightDetail(r.details) ? <span className="infra-lines__detail">{tightDetail(r.details)}</span> : null}
        </li>
      ))}
    </ul>
  );
}

function ScorePill({ pod, busy }: { pod?: ReachPod; busy: boolean }) {
  if (!pod) return <span className="pill">{busy ? "..." : "-"}</span>;
  if (pod.scope === "not-connected") return <span className="pill" title={pod.note ?? undefined}>Not connected</span>;
  if (pod.healthScore == null) return <span className="pill">-</span>;
  return (
    <span className={levelPill(pod.level)} title={pod.health?.text || "Health score"}>
      {pod.healthScore} {LEVEL_WORD[pod.level]}
    </span>
  );
}

function InfraHealthView() {
  const [rows, setRows] = useState<Item[]>(() => peek(fetchInfrastructure) ?? []);
  const [reach, setReach] = useState<ReachInfraResponse | null>(() => peek(fetchReachInfrastructure) ?? null);
  const [error, setError] = useState<string | null>(null);
  const [reachError, setReachError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [active, setActive] = useState<string>("");
  const [picked, setPicked] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError(null);
    setReachError(null);
    const [itemsR, reachR] = await Promise.allSettled([fetchInfrastructure(), fetchReachInfrastructure()]);
    if (itemsR.status === "fulfilled") setRows(itemsR.value);
    else setError(itemsR.reason instanceof Error ? itemsR.reason.message : "Failed to load pools");
    if (reachR.status === "fulfilled") setReach(reachR.value);
    else setReachError(reachR.reason instanceof Error ? reachR.reason.message : "Failed to load infrastructure health");
    setBusy(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const SITES = useMemo(() => sitesFrom(reach), [reach]);
  const localId = useMemo(() => {
    const l = reach?.pods.find((p) => p.local);
    return l ? siteIdForPod(l) : null;
  }, [reach]);

  const pools = useMemo(() => {
    const map: Record<string, Item[]> = {};
    for (const s of SITES) map[s.id] = [];
    for (const r of rows) {
      if (r.kind !== "desktop-pool") continue;
      const id = siteIdFor(r, reach?.pods ?? [], localId);
      if (id && map[id]) map[id].push(r);
    }
    return map;
  }, [rows, reach, SITES, localId]);

  const pods = useMemo(() => {
    const map: Record<string, ReachPod> = {};
    for (const p of reach?.pods ?? []) {
      const id = siteIdForPod(p);
      if (!map[id]) map[id] = p;
    }
    return map;
  }, [reach]);

  // Default the drill to the pod you are signed in to, until the user picks one.
  useEffect(() => {
    if (picked) return;
    if (localId) setActive(localId);
  }, [localId, picked]);

  const scope = useScope();
  const visibleSites = useMemo(() => SITES.filter((s) => inScope(scope, s.id)), [SITES, scope]);
  // Keep the drill on a pod inside the Env / Pod scope chosen in the top bar.
  useEffect(() => {
    if (visibleSites.length && !visibleSites.some((s) => s.id === active)) setActive(visibleSites[0].id);
  }, [visibleSites, active]);

  const pod = pods[active];
  const section = (kind: string) => pod?.sections.find((s) => s.kind === kind);
  const lic = pod?.license;
  const activeSite = SITES.find((s) => s.id === active);

  return (
    <div className="panel infra-page">
      <div className="panel__toolbar">
        <h2 className="panel__title">Infrastructure</h2>
        {reach?.healthScore != null ? (
          <span className={`${levelPill(reach.level)} infra-score`} title="Lowest pod score">
            Health {reach.healthScore}
          </span>
        ) : null}
        {reach ? <span className="muted small">Updated {reach.generatedAtCt}</span> : null}
        <div className="panel__actions">
          <ExternalLink href={reach?.linkedDashboardUrl}>Linked dashboard ↗</ExternalLink>
          <button type="button" className="btn btn--primary" onClick={() => void load()} disabled={busy}>
            {busy ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      {reachError ? <div className="error banner">Health checks: {reachError}</div> : null}
      {visibleSites.length < SITES.length ? <p className="muted small infra-scope-note">Showing {scopeLabel(scope)}.</p> : null}
      <div className="infra-sites" role="list">
        {visibleSites.map((s) => {
          const p = pods[s.id];
          const sitePools = pools[s.id] ?? [];
          const on = active === s.id;
          const sec = (kind: string) => p?.sections.find((x) => x.kind === kind);
          const lc = licenseChip(p?.license);
          return (
            <button
              key={s.id}
              type="button"
              role="listitem"
              className={`infra-site design-b-card${on ? " infra-site--active" : ""}`}
              onClick={() => {
                setActive(s.id);
                setPicked(true);
              }}
              aria-pressed={on}
            >
              <div className="infra-site__head">
                <span className="infra-site__title">{s.title}</span>
                <span className="infra-site__meta">
                  {p?.sessions != null ? <span className="muted small">{p.sessions.toLocaleString()} sessions</span> : null}
                  <ScorePill pod={p} busy={busy} />
                </span>
              </div>
              <div className="infra-chips">
                {SECTION_ORDER.map((o) => {
                  const x = sec(o.kind);
                  return <Chip key={o.kind} label={o.chip} level={x?.availability === "ok" ? x.level : undefined} text={sectionChipText(x)} title={sectionTitle(x, o.title)} />;
                })}
                <Chip label="License" level={p?.license?.availability === "ok" ? p.license.level : undefined} text={lc.text} title={lc.title} />
                <Chip label="Pools" level={sitePools.length ? rollupLevel(sitePools) : undefined} text={sitePools.length ? `${sitePools.length} ${LEVEL_WORD[rollupLevel(sitePools)]}` : "-"} />
              </div>
            </button>
          );
        })}
      </div>

      <div className="card design-b-card infra-detail">
        <div className="infra-detail__head">
          <strong>{pod?.podName ?? activeSite?.title ?? "Pod"}</strong>
          {pod?.broker ? <span className="muted small">{pod.broker}</span> : null}
          <ScorePill pod={pod} busy={busy} />
          {pod?.note ? <span className="small infra-note">{pod.note}</span> : null}
          <span className="infra-detail__spacer" />
          <ExternalLink href={pod?.linkedDashboardUrl}>Pod dashboard ↗</ExternalLink>
        </div>
        {pod && pod.scope !== "not-connected" ? (
          <div className="infra-license small">
            <span className="infra-license__label">License</span>
            {lic && lic.availability === "ok" ? (
              <>
                <span className={levelPill(lic.level)}>{lic.health ?? LEVEL_WORD[lic.level]}</span>
                <span>{[lic.edition, lic.mode, lic.usageModel].filter(Boolean).join(" · ") || "-"}</span>
                {lic.expiresCt ? (
                  <span>
                    expires {lic.expiresCt}
                    {lic.daysLeft != null ? ` (${lic.daysLeft < 0 ? "expired" : `${lic.daysLeft} days`})` : ""}
                  </span>
                ) : null}
                {lic.supportExpiresCt ? <span className="muted">support until {lic.supportExpiresCt}</span> : null}
              </>
            ) : (
              <span className="muted">{lic?.note ?? "Not available."}</span>
            )}
            <ExternalLink href={lic?.linkedDashboardUrl ?? pod.linkedDashboardUrl}>
              CCU dashboard ↗
            </ExternalLink>
          </div>
        ) : null}
        {pod?.scope === "not-connected" ? (
          <p className="small infra-empty infra-note">
            {pod.note ?? "Not connected."}
          </p>
        ) : null}
        <div className="infra-drill">
          {SECTION_ORDER.map((o) => (
            <div key={o.kind}>
              <h3>
                {o.title}
                {section(o.kind)?.availability === "ok" ? <span className="muted infra-count"> {section(o.kind)!.rows.length}</span> : null}
              </h3>
              <ReachLines section={section(o.kind)} emptyText={busy ? "Loading…" : pod ? "Not read." : "No pod data."} />
            </div>
          ))}
          <div>
            <h3>
              Pools<span className="muted infra-count"> {(pools[active] ?? []).length}</span>
            </h3>
            <LegacyLines items={pools[active] ?? []} />
          </div>
        </div>
        {reach ? (
          <p className="muted small infra-foot">
            Certificate/license warning: {reach.thresholds.certWarnDays}/{reach.thresholds.licenseWarnDays} days. Times in {reach.timeZoneLabel}.
          </p>
        ) : null}
      </div>
    </div>
  );
}

const INSIGHT_IDS: InfraView[] = ["clients", "logon", "uag", "global"];
const isInsight = (v: InfraView): v is InsightsView => INSIGHT_IDS.includes(v);
const isCapacity = (v: InfraView): v is CapacityView => v !== "health" && v !== "alarms" && !isInsight(v);

export type InfraView = "health" | "alarms" | CapacityView | InsightsView;

/** One view, picked by the sidebar page and its horizontal tab (see nav.ts). Capacity views share one panel so switching tabs does
 * not reload the data. */
export function InfrastructurePage({ view }: { view: InfraView }) {
  const canInsights = useCan()("insights.read");
  if (view === "health") return <InfraHealthView />;
  if (view === "alarms") return <AlarmsPanel />;
  if (isInsight(view)) {
    return canInsights ? <ReachInsightsPanel view={view} /> : <p className="muted small">Requires insights.read.</p>;
  }
  return <ReachCapacityPanel view={isCapacity(view) ? view : "machines"} />;
}
