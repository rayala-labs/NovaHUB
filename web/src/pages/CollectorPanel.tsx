import { Fragment, useState } from "react";
import { saveCollector, type CollectorInput, type CollectorPod, type CollectorServer, type CollectorSettings } from "../api/client";
import type { MonitoredComponent } from "../api/reachTypes";

type Row = { inventorySeconds: string; monitorSeconds: string; secondarySeconds: string; failoverAfter: string; pinned: boolean; primary: string };
type IntervalKey = "inventorySeconds" | "monitorSeconds" | "secondarySeconds";
type ServerActions = {
  components: MonitoredComponent[];
  actionBusy?: string | null;
  onAdd: (pod: CollectorPod) => void;
  onEdit: (component: MonitoredComponent) => void;
  onTest: (component: MonitoredComponent) => void;
  onToggle: (component: MonitoredComponent) => void;
  onDelete: (component: MonitoredComponent) => void;
};
const INTERVALS: { key: IntervalKey; label: string; custom: string }[] = [
  { key: "inventorySeconds", label: "Inventory", custom: "inventory_s" },
  { key: "monitorSeconds", label: "Health", custom: "monitor_s" },
  { key: "secondarySeconds", label: "Secondary", custom: "secondary_s" }
];
/** Interval choices (minutes) and failover counts offered in the dropdowns. */
export const INTERVAL_MINUTES = [1, 2, 5, 10, 15, 30, 60];
export const FAILOVER_CHOICES = [1, 2, 3, 4, 5];
const short = (h: string) => h.split(".")[0];
export const minutesText = (sec: number) => (sec % 60 === 0 ? `${sec / 60} min` : `${sec} s`);
export function agoText(ms: number | null | undefined, now: number): string {
  if (!ms) return "Never";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return "Just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} h ago` : `${Math.round(h / 24)} d ago`;
}
const serverDot = (sv: CollectorServer | undefined) => (!sv ? "unknown" : sv.lastCheck ? (sv.lastCheck.ok ? "ok" : "down") : sv.failures ? "down" : "unknown");

/** One interval dropdown: "Inherit (5 min)" (muted) or a set value. A saved value outside the list stays selectable. */
function IntervalSelect({ label, value, inherit, disabled, onChange, allowInherit = true }: { label: string; value: string; inherit: number; disabled: boolean; onChange: (v: string) => void; allowInherit?: boolean }) {
  const opts = INTERVAL_MINUTES.map((m) => m * 60);
  if (value && !opts.includes(Number(value))) opts.push(Number(value));
  opts.sort((a, b) => a - b);
  return (
    <select className={`input col-sel${value === "" ? " col-sel--inherit" : ""}`} aria-label={label} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
      {allowInherit ? <option value="">{`Inherit (${minutesText(inherit)})`}</option> : null}
      {opts.map((v) => <option key={v} value={String(v)}>{minutesText(v)}</option>)}
    </select>
  );
}

function FailoverSelect({ label, value, inherit, disabled, onChange, allowInherit = true }: { label: string; value: string; inherit: number; disabled: boolean; onChange: (v: string) => void; allowInherit?: boolean }) {
  const opts = [...FAILOVER_CHOICES];
  if (value && !opts.includes(Number(value))) opts.push(Number(value));
  return (
    <select className={`input col-sel col-sel--n${value === "" ? " col-sel--inherit" : ""}`} aria-label={label} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
      {allowInherit ? <option value="">{`Inherit (${inherit})`}</option> : null}
      {opts.map((v) => <option key={v} value={String(v)}>{v}</option>)}
    </select>
  );
}

/** One row per Horizon environment: Environment (env chip), Primary (with status dot), Current collector, Inventory / Health / Secondary intervals,
 *  Failover Auto / Pinned (after N failures when Auto), Last poll. Rows inherit the defaults (muted) until changed; the defaults are edited
 *  from the Defaults popover. One sticky Save / Discard bar saves every changed row. */
export function CollectorPanel({ col, canEdit, onSaved, onError, serverActions, now = Date.now() }: {
  col: CollectorSettings; canEdit: boolean; onSaved: (c: CollectorSettings, msg: string) => void; onError: (m: string) => void;
  serverActions?: ServerActions; now?: number;
}) {
  const g = col.global;
  const init = (): Record<string, Row> => {
    const m: Record<string, Row> = { "*": { inventorySeconds: String(g.inventorySeconds), monitorSeconds: String(g.monitorSeconds), secondarySeconds: String(g.secondarySeconds), failoverAfter: String(g.failoverAfter), pinned: false, primary: "" } };
    for (const p of col.pods) {
      const own = (k: string, v: number) => (p.custom.includes(k) ? String(v) : "");
      m[p.podId] = { inventorySeconds: own("inventory_s", p.inventorySeconds), monitorSeconds: own("monitor_s", p.monitorSeconds), secondarySeconds: own("secondary_s", p.secondarySeconds),
        failoverAfter: own("failover_n", p.failoverAfter), pinned: p.pinned, primary: p.primary ?? "" };
    }
    return m;
  };
  const [base] = useState<Record<string, Row>>(init);
  const [rows, setRows] = useState<Record<string, Row>>(init);
  const [busy, setBusy] = useState(false);
  const [defaultsOpen, setDefaultsOpen] = useState(false);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const set = (pod: string, k: keyof Row, v: string | boolean) => setRows((r) => ({ ...r, [pod]: { ...r[pod], [k]: v } }));
  const dirty = Object.keys(rows).filter((k) => JSON.stringify(rows[k]) !== JSON.stringify(base[k]));
  const d = rows["*"];
  const inh = { inventorySeconds: Number(d.inventorySeconds), monitorSeconds: Number(d.monitorSeconds), secondarySeconds: Number(d.secondarySeconds), failoverAfter: Number(d.failoverAfter) };
  const save = async () => {
    const num = (v: string) => (v.trim() === "" ? null : Number(v));
    setBusy(true);
    let last: CollectorSettings | null = null;
    try {
      for (const pod of ["*", ...dirty.filter((k) => k !== "*")].filter((k) => dirty.includes(k))) {
        const r = rows[pod];
        const body: CollectorInput = { inventorySeconds: num(r.inventorySeconds), monitorSeconds: num(r.monitorSeconds), secondarySeconds: num(r.secondarySeconds), failoverAfter: num(r.failoverAfter) };
        if (pod !== "*") { body.pinned = r.pinned; if (r.primary && r.primary !== base[pod].primary) body.primary = r.primary; }
        last = await saveCollector(pod, body);
      }
      if (last) onSaved(last, dirty.length === 1 ? "Collection saved." : `Collection saved for ${dirty.length} rows.`);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setBusy(false);
    }
  };
  const off = !canEdit || busy;
  const norm = (v?: string | null) => (v ?? "").toLowerCase().split(".")[0];
  const podComponents = (p: CollectorPod) => {
    const hosts = new Set(p.servers.map((s) => norm(s.host)));
    const podNames = new Set([p.podId, p.podName].map((x) => x.toLowerCase()));
    return serverActions?.components.filter((c) =>
      hosts.has(norm(c.host)) || hosts.has(norm(c.name)) || podNames.has((c.podFound ?? c.pod ?? "").toLowerCase())
    ) ?? [];
  };
  const memberHosts = (p: CollectorPod, comps = podComponents(p)) =>
    [...new Set([...p.servers.map((s) => s.host), ...comps.map((c) => c.host)])];
  const toggleExpanded = (pod: string) => setExpanded((old) => {
    const next = new Set(old);
    if (next.has(pod)) next.delete(pod); else next.add(pod);
    return next;
  });
  const members = (p: CollectorPod, primary: string, cur: string) => {
    const comps = podComponents(p);
    const hosts = memberHosts(p, comps);
    return (
      <div className="col-members" role="region" aria-label={`${p.podName || p.podId} connection servers`}>
        <div className="col-members__head">
          <strong>Connection servers</strong>
          {canEdit && serverActions ? <button type="button" className="btn btn--primary btn--sm" onClick={() => serverActions.onAdd(p)}>+ Add server</button> : null}
        </div>
        <div className="col-members__grid col-members__labels" aria-hidden="true">
          <span>Server</span><span>Role</span><span>Reachability</span><span>Credential</span><span>Actions</span>
        </div>
        {hosts.map((host) => {
          const sv = p.servers.find((s) => norm(s.host) === norm(host));
          const comp = comps.find((c) => norm(c.host) === norm(host) || norm(c.name) === norm(host));
          const role = norm(host) === norm(cur) ? (norm(host) === norm(primary) ? "Primary · Current" : "Current") : norm(host) === norm(primary) ? "Primary" : "Secondary";
          const reach = !comp?.enabled ? "Disabled" : !sv?.lastCheck ? "Pending" : sv.lastCheck.ok ? "Reachable" : "Failed";
          const dot = !comp?.enabled || !sv ? "unknown" : serverDot(sv);
          return (
            <div className="col-members__grid" key={host}>
              <span className="col-members__server" title={host}><i className={`col-dot col-dot--${dot}`} aria-hidden="true" />{short(host)}</span>
              <span>{role}</span>
              <span title={sv?.lastCheck?.why ?? undefined}>{reach}{sv?.lastCheck ? ` · ${agoText(sv.lastCheck.ms, now)}` : ""}</span>
              <span title={comp?.credentialSetName ?? comp?.username ?? undefined}>{comp?.credentialSetName ?? comp?.username ?? "–"}</span>
              <span className="col-members__actions">
                <a className="btn btn--ghost btn--sm" href="#/connection-servers">Health</a>
                {canEdit && serverActions && comp ? <>
                  <button type="button" className="btn btn--ghost btn--sm" disabled={!!serverActions.actionBusy} onClick={() => serverActions.onTest(comp)}>Test</button>
                  <button type="button" className="btn btn--ghost btn--sm" disabled={!!serverActions.actionBusy} onClick={() => serverActions.onEdit(comp)}>Edit</button>
                  <button type="button" className="btn btn--ghost btn--sm" disabled={!!serverActions.actionBusy} onClick={() => serverActions.onToggle(comp)}>{comp.enabled ? "Disable" : "Enable"}</button>
                  <button type="button" className="btn btn--danger btn--sm" disabled={!!serverActions.actionBusy} onClick={() => serverActions.onDelete(comp)}>Remove</button>
                </> : null}
              </span>
            </div>
          );
        })}
      </div>
    );
  };
  const line = (p: CollectorPod) => {
    const pod = p.podId, name = p.podName || p.podId, r = rows[pod];
    const primary = r?.primary || p.primary || "";
    const cur = p.acting || primary;
    const away = !!(p.acting && primary && p.acting !== primary);
    const curSv = p.servers.find((x) => x.host === cur);
    const open = expanded.has(pod);
    const serverCount = memberHosts(p).length;
    return (
      <Fragment key={pod}>
      <tr key={pod} className={dirty.includes(pod) ? "col-row--dirty" : undefined}>
        <td className="col-pod"><span className="col-pod__name" title={name}>{name}</span>{p.env ? <span className="col-env">{p.env}</span> : null}
          <button type="button" className="col-members__toggle" aria-expanded={open} onClick={() => toggleExpanded(pod)}>{serverCount} server{serverCount === 1 ? "" : "s"}</button>
        </td>
        <td className="small"><span className="col-primary-cell">
          <i className={`col-dot col-dot--${serverDot(p.servers.find((x) => x.host === primary))}`} aria-hidden="true" />
          {canEdit && p.servers.length ? (
            <select className="input col-primary" aria-label={`${name} primary`} value={primary} disabled={busy} onChange={(e) => set(pod, "primary", e.target.value)}>
              {primary ? null : <option value="">–</option>}
              {p.servers.map((s) => <option key={s.host} value={s.host} title={s.host}>{short(s.host)}</option>)}
            </select>
          ) : <span title={primary || undefined}>{primary ? short(primary) : "–"}</span>}
        </span></td>
        <td className="small col-curcell">{cur ? <span className={away ? "col-cur col-cur--away" : "col-cur"} title={away && p.failedOver ? `Failed over from ${short(p.failedOver.from)}` : cur}>
          <i className={`col-dot col-dot--${away ? "warn" : serverDot(curSv)}`} aria-hidden="true" />{short(cur)}</span> : "–"}</td>
        {INTERVALS.map((f) => (
          <td key={f.key}><IntervalSelect label={`${name} ${f.label}`} value={r?.[f.key] ?? ""} inherit={inh[f.key]} disabled={off} onChange={(v) => set(pod, f.key, v)} /></td>
        ))}
        <td><span className="col-fo">
          <span className="col-seg" role="group" aria-label={`${name} failover`}>
            <button type="button" className="col-seg__b" aria-pressed={!r?.pinned} disabled={off} onClick={() => set(pod, "pinned", false)}>Auto</button>
            <button type="button" className="col-seg__b" aria-pressed={!!r?.pinned} disabled={off} onClick={() => set(pod, "pinned", true)}>Pinned</button>
          </span>
          {!r?.pinned ? <label className="col-after small">after<FailoverSelect label={`${name} failover after`} value={r?.failoverAfter ?? ""} inherit={inh.failoverAfter} disabled={off} onChange={(v) => set(pod, "failoverAfter", v)} /></label> : null}
        </span></td>
        <td className="small"><span className="col-last"><i className={`col-dot col-dot--${!p.lastPoll ? "unknown" : p.lastPoll.ok ? "ok" : "down"}`} aria-hidden="true" />{agoText(p.lastPoll?.ms, now)}</span></td>
      </tr>
      {open ? <tr key={`${pod}-servers`} className="col-members-row"><td colSpan={8}>{members(p, primary, cur)}</td></tr> : null}
      </Fragment>
    );
  };
  return (
    <div className="col-panel">
      <div className="col-panel__head">
        <h4 className="col-panel__title">Horizon collection</h4>
        <span className="col-defaults">
          <button type="button" className="btn btn--ghost btn--sm" aria-expanded={defaultsOpen} onClick={() => setDefaultsOpen((o) => !o)}>Defaults</button>
          {defaultsOpen ? (
            <div className="col-pop" role="dialog" aria-label="Collection defaults">
              {INTERVALS.map((f) => (
                <label key={f.key} className="col-pop__f small">{f.label}
                  <IntervalSelect label={`Default ${f.label}`} value={d[f.key]} inherit={inh[f.key]} disabled={off} allowInherit={false} onChange={(v) => set("*", f.key, v)} /></label>
              ))}
              <label className="col-pop__f small">Failover after
                <FailoverSelect label="Default failover after" value={d.failoverAfter} inherit={inh.failoverAfter} disabled={off} allowInherit={false} onChange={(v) => set("*", "failoverAfter", v)} /></label>
              <div className="col-pop__a"><button type="button" className="btn btn--sm" onClick={() => setDefaultsOpen(false)}>Close</button></div>
            </div>
          ) : null}
        </span>
      </div>
      <div className="table-wrap">
        <table className="data-table col-table">
          <thead>
            <tr>
              <th>Environment</th>
              <th>Primary</th>
              <th>Current collector</th>
              {INTERVALS.map((f) => <th key={f.key}>{f.label}</th>)}
              <th>Failover</th>
              <th>Last poll</th>
            </tr>
          </thead>
          <tbody>{col.pods.map(line)}</tbody>
        </table>
      </div>
      {canEdit && dirty.length ? (
        <div className="col-savebar" role="region" aria-label="Unsaved collection changes">
          <span className="small">{dirty.length === 1 ? "1 change" : `${dirty.length} changes`}</span>
          <button type="button" className="btn btn--ghost btn--sm" disabled={busy} onClick={() => setRows(base)}>Discard</button>
          <button type="button" className="btn btn--primary btn--sm" disabled={busy} onClick={() => void save()}>{busy ? "Saving…" : "Save"}</button>
        </div>
      ) : null}
    </div>
  );
}
