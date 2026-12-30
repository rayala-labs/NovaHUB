import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import "../styles/teamsRules.css";

/** Teams notification rules (Settings › Monitoring › Teams). One row per alert type; labels only. */
export type TeamsRule = { key: string; name: string; group: "component" | "capacity" | "compliance" | "alarm"; enabled: boolean; severity: "all" | "critical" | "warning";
  webhooks: string[]; repeatMin: number | null; scope: string[]; options: string[] };
type RulesView = { rules: TeamsRule[]; webhooks: { id: string; name: string; enabled: boolean }[]; repeatDefault: number; teamsEnabled: boolean };

const J = (method: string, body?: unknown) => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
const GROUPS: [TeamsRule["group"], string][] = [["component", "Components"], ["capacity", "Capacity"], ["compliance", "Compliance"], ["alarm", "Hub alarms"]];
const REPEATS = [5, 10, 15, 30, 60, 120];

function useOutside(open: boolean, close: () => void) {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!open) return;
    const h = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) close(); };
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
    document.addEventListener("mousedown", h); document.addEventListener("keydown", k);
    return () => { document.removeEventListener("mousedown", h); document.removeEventListener("keydown", k); };
  }, [open, close]);
  return ref;
}

/** A compact multi-select: a button with the summary, a checkbox list, optional typed entry. Empty = all / any. */
function Multi({ label, empty, items, value, onSave, add }: { label: string; empty: string; items: { id: string; name: string }[]; value: string[];
  onSave: (v: string[]) => void; add?: boolean }) {
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState<string[]>(value);
  const [q, setQ] = useState("");
  const [up, setUp] = useState(false);
  const close = useCallback(() => setOpen(false), []);
  const ref = useOutside(open, close);
  useEffect(() => { if (!open) { setSel(value); setQ(""); } }, [open, value]);
  const names = new Map(items.map((i) => [i.id, i.name]));
  const text = value.length === 0 ? empty : value.length === 1 ? (names.get(value[0]) ?? value[0]) : `${value.length} selected`;
  const all = [...items, ...sel.filter((x) => !names.has(x)).map((x) => ({ id: x, name: x }))];
  const shown = q ? all.filter((i) => i.name.toLowerCase().includes(q.toLowerCase())) : all;
  const toggle = (id: string) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  return <div className="tr-multi" ref={ref}>
    <button type="button" className="tr-multi__btn" aria-label={label} aria-expanded={open} title={value.map((x) => names.get(x) ?? x).join(", ") || empty}
      onClick={(e) => {
        const b = e.currentTarget.getBoundingClientRect(), box = e.currentTarget.closest(".set-card")?.getBoundingClientRect();
        setUp(Math.min(window.innerHeight, box?.bottom ?? window.innerHeight) - b.bottom < 300 && b.top - (box?.top ?? 0) > 300);
        setOpen((o) => !o);
      }}><span>{text}</span><svg viewBox="0 0 10 6" width="10" height="6" aria-hidden="true"><path d="M1 1l4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg></button>
    {open ? <div className={"tr-multi__menu" + (up ? " tr-multi__menu--up" : "")} role="dialog" aria-label={label}>
      {add || all.length > 8 ? <input className="tr-multi__q" placeholder={add ? "Search or add" : "Search"} aria-label={label + " search"} value={q} onChange={(e) => setQ(e.target.value)}
        onKeyDown={(e) => { if (e.key === "Enter" && add && q.trim()) { e.preventDefault(); if (!sel.includes(q.trim())) setSel((s) => [...s, q.trim()]); setQ(""); } }} /> : null}
      <label className="tr-multi__opt"><input type="checkbox" checked={sel.length === 0} onChange={() => setSel([])} />{empty}</label>
      <div className="tr-multi__list">
        {shown.map((i) => <label key={i.id} className="tr-multi__opt"><input type="checkbox" checked={sel.includes(i.id)} onChange={() => toggle(i.id)} /><span>{i.name}</span></label>)}
        {add && q.trim() && !all.some((i) => i.name.toLowerCase() === q.trim().toLowerCase())
          ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => { setSel((s) => [...s, q.trim()]); setQ(""); }}>Add “{q.trim()}”</button> : null}
      </div>
      <div className="tr-multi__foot"><button type="button" className="btn btn--ghost btn--sm" onClick={close}>Cancel</button>
        <button type="button" className="btn btn--sm" onClick={() => { const t = q.trim(); onSave(add && t && !sel.includes(t) ? [...sel, t] : sel); setOpen(false); }}>Save</button></div>
    </div> : null}
  </div>;
}

function RepeatSelect({ value, dflt, label, onChange }: { value: number | null; dflt: number; label: string; onChange: (v: number | null) => void }) {
  const opts = value != null && value > 0 && !REPEATS.includes(value) ? [...REPEATS, value].sort((a, b) => a - b) : REPEATS;
  return <select aria-label={label} value={value == null ? "d" : String(value)} onChange={(e) => onChange(e.target.value === "d" ? null : Number(e.target.value))}>
    <option value="d">Default ({dflt ? `${dflt} min` : "off"})</option>
    {opts.map((m) => <option key={m} value={String(m)}>Every {m} min</option>)}
    <option value="0">No repeat</option>
  </select>;
}

function Toggle({ on, label, onChange }: { on: boolean; label: string; onChange: (on: boolean) => void }) {
  return <label className="set-switch"><input type="checkbox" role="switch" aria-label={label} checked={on} onChange={(e) => onChange(e.target.checked)} />
    <span className="set-switch__track" aria-hidden="true"><span /></span><span className="set-field__label">{on ? "Enabled" : "Disabled"}</span></label>;
}

export function TeamsRules({ onChanged }: { onChanged?: () => void }) {
  const [v, setV] = useState<RulesView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  useEffect(() => { if (!msg) return; const t = window.setTimeout(() => setMsg(null), 3000); return () => window.clearTimeout(t); }, [msg]);
  useEffect(() => { api<RulesView>("/api/reach/notify/teams-rules").then(setV).catch((e: Error) => setError(e.message)); }, []);
  const save = async (r: TeamsRule, patch: Partial<TeamsRule>, ok: string) => {
    setError(null);
    setV((p) => (p ? { ...p, rules: p.rules.map((x) => (x.key === r.key ? { ...x, ...patch } : x)) } : p));
    try {
      const n = await api<RulesView>("/api/reach/notify/teams-rules/" + encodeURIComponent(r.key), J("PUT", patch));
      setV(n); setMsg(ok);
      if (r.group === "component") onChanged?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      api<RulesView>("/api/reach/notify/teams-rules").then(setV).catch(() => undefined);
    }
  };
  const test = async (r: TeamsRule) => {
    setBusy(r.key); setError(null);
    try {
      const res = await api<{ results: { webhook: string; status: string; reason?: string | null }[] }>(`/api/reach/notify/teams-rules/${encodeURIComponent(r.key)}/test`, J("POST", {}));
      const bad = res.results.filter((x) => x.status !== "accepted");
      if (bad.length) setError(`${r.name}: ${bad.map((x) => `${x.webhook} ${x.reason || x.status}`).join("; ")}`);
      else setMsg(`${r.name}: test sent to ${res.results.map((x) => x.webhook).join(", ")}.`);
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };
  if (!v) return error ? <p className="error">{error}</p> : <p className="muted">Loading…</p>;
  const hooks = v.webhooks.filter((h) => h.enabled).map((h) => ({ id: h.id, name: h.name }));
  return <div className="tr-rules">
    {msg ? <p className="tr-msg" role="status">{msg}</p> : null}
    {error ? <p className="error" role="alert">{error}</p> : null}
    <table className="data-table set-table tr-table">
      <colgroup><col className="tr-c-name" /><col className="tr-c-sev" /><col className="tr-c-on" /><col className="tr-c-hooks" /><col className="tr-c-rep" /><col className="tr-c-scope" /><col className="tr-c-act" /></colgroup>
      <thead><tr><th>Alert</th><th>Severity</th><th>Teams</th><th>Webhooks</th><th>Repeat</th><th>Scope</th><th aria-label="Actions" /></tr></thead>
      {GROUPS.map(([g, title]) => {
        const rows = v.rules.filter((r) => r.group === g);
        return rows.length ? <tbody key={g}>
          <tr className="tr-group"><th colSpan={7} scope="colgroup">{title}</th></tr>
          {rows.map((r) => <tr key={r.key} className={r.enabled ? undefined : "tr-off"}>
            <td className="tr-name" title={r.name}>{r.name}</td>
            <td><select aria-label={"Severity for " + r.name} value={r.severity} onChange={(e) => void save(r, { severity: e.target.value as TeamsRule["severity"] }, `${r.name}: saved.`)}>
              <option value="all">All</option><option value="critical">Critical</option><option value="warning">Warning</option></select></td>
            <td><Toggle on={r.enabled} label={"Teams for " + r.name} onChange={(on) => void save(r, { enabled: on }, `${r.name}: Teams ${on ? "enabled" : "disabled"}.`)} /></td>
            <td><Multi label={"Webhooks for " + r.name} empty="All webhooks" items={hooks} value={r.webhooks} onSave={(w) => void save(r, { webhooks: w }, `${r.name}: saved.`)} /></td>
            <td>{r.group === "compliance" ? "—" : <RepeatSelect label={"Repeat for " + r.name} value={r.repeatMin} dflt={v.repeatDefault} onChange={(m) => void save(r, { repeatMin: m }, `${r.name}: saved.`)} />}</td>
            <td><Multi label={"Scope for " + r.name} empty="Any item" add items={r.options.map((o) => ({ id: o, name: o }))} value={r.scope}
              onSave={(sc) => void save(r, { scope: sc }, `${r.name}: saved.`)} /></td>
            <td className="tr-act"><button type="button" className="btn btn--ghost btn--sm" disabled={busy === r.key || !hooks.length} onClick={() => void test(r)}>{busy === r.key ? "Sending…" : "Send test"}</button></td>
          </tr>)}
        </tbody> : null;
      })}
    </table>
  </div>;
}
