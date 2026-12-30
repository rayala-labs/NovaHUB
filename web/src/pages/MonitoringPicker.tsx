import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import { useEntities, useReachData, type Entities } from "../utils/reachData";
import type { Tile } from "./MonitoringRun";

/** Monitoring component picker. Type, targets picked from Hub's live inventory (grouped by pod and env, status dots,
 *  select all per pod), health rule from the type, name from type + targets, Monitoring component picked from Monitoring's own list. */
export type TargetType = "cs" | "uag" | "vcenter" | "farm" | "pool" | "gdesktop" | "gapp" | "ad" | "truesso" | "eventdb" | "cert" | "svcacct";
export const TYPES: { key: TargetType; label: string; rule: string }[] = [
  { key: "cs", label: "Connection Server", rule: "cs" }, { key: "uag", label: "UAG", rule: "uag" }, { key: "vcenter", label: "vCenter / ESXi host", rule: "vcenter" },
  { key: "farm", label: "RDS farm", rule: "rds" }, { key: "pool", label: "Desktop pool", rule: "pool" }, { key: "gdesktop", label: "Global desktop", rule: "pool" },
  { key: "gapp", label: "Global app", rule: "rds" }, { key: "ad", label: "AD", rule: "ad" }, { key: "truesso", label: "TrueSSO / SAML", rule: "truesso" },
  { key: "eventdb", label: "Event DB", rule: "eventdb" }, { key: "cert", label: "Certificate", rule: "cert" }, { key: "svcacct", label: "Service accounts", rule: "svcacct" }
];
export const RULE_LABEL: Record<string, string> = { cs: "Connection Servers", uag: "UAG", vcenter: "vCenter", esxi: "ESXi hosts", ad: "Active Directory", truesso: "TrueSSO / SAML",
  eventdb: "Event database", pool: "Pools", rds: "Farms", cert: "Certificates", svcacct: "Service accounts" };
const RULE_TYPE: Record<string, TargetType> = { cs: "cs", uag: "uag", vcenter: "vcenter", esxi: "vcenter", rds: "farm", pool: "pool", ad: "ad", truesso: "truesso", eventdb: "eventdb", cert: "cert", svcacct: "svcacct" };
export const typeOf = (t: Partial<Tile> & { targetType?: string | null }): TargetType => (t.targetType as TargetType) || RULE_TYPE[t.rule ?? ""] || "cs";

/** One pickable target. pools / members: what the health rule reads for it (a global desktop reads its local pools, a global app its farms). */
export type Target = { id: string; name: string; pod: string; env: string; level?: string | null; sub?: string; pools?: string[]; members?: string[]; esxi?: boolean };
const lv = (x?: string | null) => (x === "ok" || x === "warn" || x === "down" ? x : "unknown");

export function inventory(e: Entities, type: TargetType): Target[] {
  const node = (r: { name: string; podName: string; env: string; level?: string | null }, sub?: string) => ({ id: `${r.podName}|${r.name}`, name: r.name, pod: r.podName, env: r.env, level: r.level, sub, members: [r.name] });
  switch (type) {
    case "cs": return e.cs.map((r) => node(r));
    case "uag": return e.gateways.map((r) => node(r));
    case "vcenter": return [...e.vcenters.map((r) => node(r, "vCenter")), ...e.esxi.map((r) => ({ ...node(r, "ESXi host"), esxi: true }))];
    case "farm": return e.farms.map((r) => ({ ...node(r), members: [r.name] }));
    case "pool": return e.pools.map((r) => ({ ...node(r), pools: [r.name], members: [] }));
    case "gdesktop": return e.ge.filter((g) => g.kind !== "application").map((g) => {
      const ids = new Set([g.id, ...(g.poolIds ?? [])]);
      const pools = e.pools.filter((p) => (p.globalEntitlementId && ids.has(p.globalEntitlementId)) || ids.has(p.id));
      return { id: `ge|${g.id}`, name: g.name, pod: g.podNames?.length ? g.podNames.join(", ") : g.fed, env: g.env, level: worst(pools.map((p) => p.level)), sub: `${pools.length} pools`, pools: [...new Set(pools.map((p) => p.name))], members: [] };
    });
    case "gapp": return e.ge.filter((g) => g.kind === "application").map((g) => {
      const ids = new Set([g.id, ...(g.poolIds ?? [])]);
      const apps = e.appPools.filter((a) => (a.globalEntitlementId && ids.has(a.globalEntitlementId)) || ids.has(a.id));
      const farms = [...new Set(apps.map((a) => a.farm).filter((x): x is string => !!x))];
      return { id: `ge|${g.id}`, name: g.name, pod: g.podNames?.length ? g.podNames.join(", ") : g.fed, env: g.env, level: worst(e.farms.filter((f) => farms.includes(f.name)).map((f) => f.level)), sub: `${farms.length} farms`, members: farms };
    });
    case "ad": return e.svc.filter((r) => r.svcKind === "ad-domain").map((r) => node(r));
    case "truesso": return e.svc.filter((r) => r.svcKind === "saml" || r.svcKind === "true-sso").map((r) => node(r, r.svcKind === "saml" ? "SAML" : "TrueSSO"));
    case "eventdb": return e.svc.filter((r) => r.svcKind === "events-db").map((r) => node(r));
    case "cert": return [...e.cs.map((r) => node(r, "Connection Server")), ...e.gateways.map((r) => node(r, "UAG")), ...e.vcenters.map((r) => node(r, "vCenter"))];
    default: return [];
  }
}
function worst(ls: (string | null | undefined)[]) { return ls.includes("down") ? "down" : ls.includes("warn") ? "warn" : ls.length ? "ok" : "unknown"; }

/** What the health rule reads for the picked targets (sent with targetType / targets so the old fields stay in step). */
export function derive(type: TargetType, picked: Target[], names: string[]) {
  const ruleOf = TYPES.find((x) => x.key === type)?.rule ?? "cs";
  const rule = type === "vcenter" && picked.some((p) => p.esxi) ? "esxi" : ruleOf;
  const pools = [...new Set(picked.flatMap((p) => p.pools ?? []))];
  const members = [...new Set(picked.flatMap((p) => p.members ?? []))];
  // a saved name that isn't in the live inventory (pod not polled right now) is kept as it is
  const known = new Set(picked.map((p) => p.name));
  const extra = names.filter((n) => !known.has(n));
  return { rule, pools: rule === "pool" ? [...pools, ...(type === "pool" ? extra : [])] : [], members: rule === "pool" ? [] : [...members, ...(type === "gdesktop" || type === "gapp" ? [] : extra)] };
}
export const defaultName = (type: TargetType, names: string[]) => {
  const l = TYPES.find((x) => x.key === type)?.label ?? "Component";
  return !names.length ? l : names.length === 1 ? `${l} · ${names[0]}` : `${l} · ${names[0]} +${names.length - 1}`;
};

/** Searchable multi-select of targets, grouped by pod and env, status dots, select all per pod. */
export function TargetPicker({ items, value, onChange, loading }: { items: Target[]; value: string[]; onChange: (names: string[]) => void; loading?: boolean }) {
  const [q, setQ] = useState("");
  const sel = new Set(value);
  const f = q.trim().toLowerCase();
  const shown = items.filter((i) => !f || i.name.toLowerCase().includes(f) || i.pod.toLowerCase().includes(f) || (i.sub ?? "").toLowerCase().includes(f));
  const groups = new Map<string, Target[]>();
  for (const i of shown) { const k = `${i.pod}|${i.env}`; groups.set(k, [...(groups.get(k) ?? []), i]); }
  const missing = value.filter((n) => !items.some((i) => i.name === n));
  const flip = (names: string[], on: boolean) => onChange(on ? [...new Set([...value, ...names])] : value.filter((v) => !names.includes(v)));
  return <div className="cp-pick" role="group" aria-label="Targets">
    <div className="cp-pick__bar"><input type="search" aria-label="Search targets" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />
      <span className="small muted">{value.length ? `${value.length} selected` : "All"}</span>
      {value.length ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => onChange([])}>Clear</button> : null}</div>
    <div className="cp-pick__list">
      {loading && !items.length ? <p className="small muted">Loading…</p> : null}
      {!loading && !items.length ? <p className="small muted">None in the last poll</p> : null}
      {[...groups.entries()].map(([k, rows]) => { const [pod, env] = k.split("|"); const all = rows.every((r) => sel.has(r.name));
        return <div key={k} className="cp-grp">
          <label className="cp-grp__head"><input type="checkbox" aria-label={`Select all in ${pod}`} checked={all} onChange={(e) => flip(rows.map((r) => r.name), e.target.checked)} />
            <b>{pod}</b><span className="ct-tag">{env}</span><span className="small muted">{rows.length}</span></label>
          {rows.map((r) => <label key={r.id} className="cp-row"><input type="checkbox" checked={sel.has(r.name)} onChange={(e) => flip([r.name], e.target.checked)} />
            <span className={`cp-dot cp-dot--${lv(r.level)}`} aria-label={lv(r.level)} /><span className="cp-row__name">{r.name}</span>{r.sub ? <span className="small muted">{r.sub}</span> : null}</label>)}
        </div>; })}
      {missing.length ? <div className="cp-grp"><span className="cp-grp__head"><b>Not in the last poll</b></span>
        {missing.map((n) => <label key={n} className="cp-row"><input type="checkbox" checked onChange={() => flip([n], false)} /><span className="cp-dot cp-dot--unknown" /><span className="cp-row__name">{n}</span></label>)}</div> : null}
    </div>
  </div>;
}

/** Monitoring's components (name + group) read with Hub's saved Monitoring connection; cached 10 min server side. */
export type StatusPageComp = { id: string; name: string; group?: string | null; groupId?: string | null; status?: string | null; mappedTo?: string | null };
type CompList = { items: StatusPageComp[]; error: string | null; fetchedCt?: string | null; cached?: boolean };
export function useStatusPageComponents() {
  const [d, setD] = useState<CompList | null>(null);
  const [busy, setBusy] = useState(false);
  // Monitoring refuses the component list for some keys: pick from the components of the shipped starter preset for the saved page (names shown, ids kept inside)
  const known = useCallback(async (): Promise<StatusPageComp[]> => {
    try {
      const [p, v] = await Promise.all([fetch("/presets/mon-vdi-employee-essentials.json").then((r) => r.json()),
        api<{ settings?: { statusPageId?: string }; monitoring?: { pageId?: string }; tiles: { key: string; componentId?: string | null }[] }>("/api/reach/notify")]);
      const page = v.settings?.statusPageId || v.monitoring?.pageId;
      if (!page || page !== p.monitoring?.pageId) return [];
      const used = new Map(v.tiles.filter((t) => t.componentId).map((t) => [t.componentId as string, t.key]));
      return (p.components as { name: string; componentId: string }[]).map((c) => ({ id: c.componentId, name: c.name, group: null, mappedTo: used.get(c.componentId) ?? null }));
    } catch { return []; }
  }, []);
  const load = useCallback((refresh = false) => { setBusy(true);
    return api<CompList>(`/api/reach/notify/mon-components${refresh ? "?refresh=1" : ""}`)
      .then(async (r) => { if (r.error && /isn't available for this key/.test(r.error)) { const k = await known(); if (k.length) return { ...r, items: k, error: null }; } return r; })
      .then(setD).catch((e: Error) => setD({ items: [], error: e.message })).finally(() => setBusy(false)); }, [known]);
  useEffect(() => { void load(false); }, [load]);
  return { list: d, busy, refresh: () => void load(true) };
}

export function StatusPageComponentSelect({ value, onChange, self, list, busy, refresh }: { value: string; onChange: (id: string, name?: string) => void; self?: string; list: CompList | null; busy: boolean; refresh: () => void }) {
  const items = (list?.items ?? []).filter((c) => !c.mappedTo || c.mappedTo === self || c.id === value);
  const groups = new Map<string, StatusPageComp[]>();
  for (const c of items) { const g = c.group || "No group"; groups.set(g, [...(groups.get(g) ?? []), c]); }
  const err = list?.error;
  return <span className="cp-monitoring">
    {err ? <input aria-label="Tile ID" value={value} onChange={(e) => onChange(e.target.value.trim())} pattern="[A-Za-z0-9_-]{4,64}" placeholder="Tile ID" />
      : <select aria-label="Monitoring component" value={value} disabled={!list} onChange={(e) => { const c = items.find((x) => x.id === e.target.value); onChange(e.target.value, c?.name); }}>
        <option value="">{list ? (items.length ? "Select a Monitoring component…" : "No unmapped components") : "Loading…"}</option>
        {groups.size <= 1 ? items.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)
          : [...groups.entries()].map(([g, cs]) => <optgroup key={g} label={g}>{cs.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</optgroup>)}
      </select>}
    <button type="button" className="btn btn--ghost btn--sm" aria-label="Refresh Monitoring components" title="Refresh" disabled={busy} onClick={refresh}>{busy ? "…" : "↻"}</button>
    {err ? <span className="error small" role="alert">{err}</span> : null}
  </span>;
}

export type PickOut = { name: string; componentId: string | null; rule: string; targetType: TargetType; targets: string[]; pools: string[]; members: string[]; intervalMin: number | null; teamsOnly?: boolean; groupId?: string };

/** Add component / Edit mapping / Status "+ Add": one form. On edit the name and an already mapped Monitoring component stay locked. */
export function ComponentForm({ t, mode, onSave, onCancel, schedule, submitLabel, groups, onCustom }: {
  t: Partial<Tile> & { targetType?: string | null; targets?: string[] }; mode: "add" | "edit"; onSave: (b: PickOut) => void; onCancel: () => void;
  schedule: (v: number | null, set: (v: number | null) => void) => React.ReactNode; submitLabel?: string; groups?: { id: string; name: string }[];
  onCustom?: (groupId: string) => void;
}) {
  const { data } = useReachData({ infra: true, capacity: true, uag: true, global: true });
  const e = useEntities(data);
  const [type, setType] = useState<TargetType>(typeOf(t));
  const [names, setNames] = useState<string[]>(t.targets ?? (t.rule === "pool" ? t.pools ?? [] : t.members ?? []));
  const items = useMemo(() => inventory(e, type), [e, type]);
  const picked = items.filter((i) => names.includes(i.name));
  const d = derive(type, picked, names);
  const [rule, setRule] = useState<string | null>(mode === "edit" ? t.rule ?? null : null);
  const effRule = rule ?? d.rule;
  const [name, setName] = useState(t.name ?? "");
  const [nameTouched, setNameTouched] = useState(mode === "edit" || !!t.name);
  const effName = nameTouched ? name : defaultName(type, names);
  const [cid, setCid] = useState(t.componentId ?? "");
  const [gid, setGid] = useState(t.groupId || groups?.[0]?.id || "");
  const [teamsOnly, setTeamsOnly] = useState(mode === "edit" ? !t.componentId : false);
  const [iv, setIv] = useState<number | null>(t.intervalMin ?? null);
  const comps = useStatusPageComponents();
  const locked = mode === "edit" && !!t.componentId;
  const lockedComp = locked ? comps.list?.items.find((c) => c.id === t.componentId) : undefined;
  const first = useRef(true);
  useEffect(() => { if (first.current) { first.current = false; return; } setNames([]); setRule(null); }, [type]);
  const cidMissing = !teamsOnly && !cid;
  return <form className="cp-form" onSubmit={(ev) => { ev.preventDefault();
    onSave({ name: effName.trim(), componentId: teamsOnly ? null : cid || null, rule: effRule, targetType: type, targets: names, pools: effRule === "pool" ? d.pools : [], members: effRule === "pool" ? [] : d.members, intervalMin: iv, teamsOnly, groupId: gid || undefined }); }}>
    <label>Type<select aria-label="Type" value={type === "gdesktop" ? "pool" : type} onChange={(ev) => { if (ev.target.value === "custom") { onCustom?.(gid); return; } const v = ev.target.value as TargetType; setType(v === "pool" ? "gdesktop" : v); }}>
      {TYPES.filter((x) => x.key !== "gdesktop").map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
      {onCustom ? <option value="custom">Custom</option> : null}</select></label>
    <div className="cp-field"><span className="cp-field__label">Targets</span>
      {type === "pool" || type === "gdesktop" ? <div className="hd-tabs" role="tablist" aria-label="Pool kind">
        <button type="button" role="tab" aria-selected={type === "gdesktop"} className={`hd-tabs__tab${type === "gdesktop" ? " hd-tabs__tab--active" : ""}`} onClick={() => setType("gdesktop")}>Global Desktops</button>
        <button type="button" role="tab" aria-selected={type === "pool"} className={`hd-tabs__tab${type === "pool" ? " hd-tabs__tab--active" : ""}`} onClick={() => setType("pool")}>Desktop pools</button></div> : null}
      <TargetPicker items={items} value={names} onChange={setNames} loading={data.loading} /></div>
    <label>Health rule<select aria-label="Health rule" value={effRule} onChange={(ev) => setRule(ev.target.value)}>{Object.entries(RULE_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
    {mode === "edit" ? <label>Name<input value={effName} readOnly aria-readonly="true" /></label>
      : <label>Name<input value={effName} maxLength={80} required onChange={(ev) => { setNameTouched(true); setName(ev.target.value); }} /></label>}
    {mode === "add" && groups && groups.length > 1 ? <label>Component<select aria-label="Component" value={gid} onChange={(ev) => setGid(ev.target.value)}>{groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}</select></label> : null}
    <div className="cp-field"><span className="cp-field__label">Monitoring component</span>
      {locked ? <span className="cp-monitoring">{lockedComp ? <span>{lockedComp.name}{lockedComp.group ? <span className="muted"> · {lockedComp.group}</span> : null}</span> : null}</span>
        : <span className="cp-mon-wrap">{teamsOnly ? <span className="muted small">Teams only</span> : <StatusPageComponentSelect value={cid} self={t.key} {...comps} onChange={(id, n) => { setCid(id); if (n && !nameTouched && mode === "add") { setName(n); setNameTouched(true); } }} />}
          <label className="cp-inline"><input type="checkbox" checked={teamsOnly} onChange={(ev) => setTeamsOnly(ev.target.checked)} /> Teams only</label></span>}
    </div>
    {!teamsOnly ? <div className="cp-field"><span className="cp-field__label">Monitoring publish schedule</span>{schedule(iv, setIv)}</div> : null}
    <span className="cp-actions"><button type="submit" className="btn btn--sm btn--primary" disabled={(mode === "add" && cidMissing) || !effName.trim()}>{submitLabel ?? (mode === "add" ? "Add" : "Save")}</button>
      <button type="button" className="btn btn--ghost btn--sm" onClick={onCancel}>Cancel</button></span>
  </form>;
}

/** Shared modal shell. */
export function PickerModal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  useEffect(() => { const esc = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); }; document.addEventListener("keydown", esc); return () => document.removeEventListener("keydown", esc); }, [onClose]);
  return <div className="mon-modal cp-modal" role="dialog" aria-label={title}><h3 style={{ marginTop: 0 }}>{title}</h3>{children}</div>;
}

export type KItem = { label: string; run: () => void; disabled?: boolean; title?: string; danger?: boolean };
/** Row kebab menu. */
export function Kebab({ label, items, icon = "⋮" }: { label: string; items: KItem[]; icon?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!open) return;
    const off = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", off); document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", off); document.removeEventListener("keydown", esc); };
  }, [open]);
  return (
    <span className="ct-kebab" ref={ref}>
      <button type="button" className="hr-x" aria-label={label} aria-haspopup="menu" aria-expanded={open} onClick={(e) => { e.stopPropagation(); setOpen(!open); }}>{icon}</button>
      {open ? <span className="ct-menu" role="menu">{items.map((i) => <button key={i.label} type="button" role="menuitem" disabled={i.disabled} title={i.title}
        className={i.danger ? "is-danger" : undefined} onClick={(e) => { e.stopPropagation(); setOpen(false); i.run(); }}>{i.label}</button>)}</span> : null}
    </span>
  );
}
