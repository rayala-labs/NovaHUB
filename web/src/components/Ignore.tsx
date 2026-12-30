/* Ignore failing health items, show them greyed only when asked, and restore them (Settings > Ignored items). */
import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Col } from "./ListTable";

export type IgnoreRow = { id: number; type: string; name: string; pod: string | null; reason: string; by: string; at: number; until: number | null; expired: boolean; atCt?: string | null; untilCt?: string | null };
export type IgnoredTag = { reason: string; by?: string | null; until?: number | null } | null | undefined;

const LS = "hd.showIgnored";

/** Ignored rows are hidden by default; one switch for every list, kept across pages. */
export function useShowIgnored(): [boolean, (v: boolean) => void] {
  const [on, setOn] = useState(() => { try { return localStorage.getItem(LS) === "1"; } catch { return false; } });
  useEffect(() => {
    const f = () => { try { setOn(localStorage.getItem(LS) === "1"); } catch { /* none */ } };
    window.addEventListener("hd-show-ignored", f);
    return () => window.removeEventListener("hd-show-ignored", f);
  }, []);
  const set = (v: boolean) => { try { localStorage.setItem(LS, v ? "1" : "0"); } catch { /* none */ } setOn(v); window.dispatchEvent(new Event("hd-show-ignored")); };
  return [on, set];
}

export function visibleRows<T extends { ignored?: IgnoredTag }>(rows: T[], show: boolean): T[] {
  return show ? rows : rows.filter((r) => !r.ignored);
}

export function ShowIgnoredToggle({ count }: { count: number }) {
  const [on, set] = useShowIgnored();
  if (!count) return null;
  return (
    <label className="ig-toggle">
      <input type="checkbox" checked={on} onChange={(e) => set(e.target.checked)} /> Show ignored ({count})
    </label>
  );
}

export function IgnoredChip({ tag }: { tag: IgnoredTag }) {
  if (!tag) return null;
  return <span className="ig-chip" title={tag.reason + (tag.by ? " · " + tag.by : "")}>Ignored</span>;
}

const EXP = [{ d: 0, l: "Never" }, { d: 7, l: "7 days" }, { d: 30, l: "30 days" }];

export function IgnoreDialog({ type, name, pod, onClose, onDone }: { type: string; name: string; pod?: string | null; onClose: () => void; onDone?: () => void }) {
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(0);
  const [allPods, setAllPods] = useState(!pod);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const save = async () => {
    setBusy(true); setError(null);
    try {
      await api("/api/reach/ignores", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ type, name, pod: allPods ? "" : pod ?? "", reason, days }) });
      onDone?.(); onClose();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  return (
    <div className="ig-back" onClick={onClose}>
      <div className="ig-dlg" role="dialog" aria-label={"Ignore " + name} onClick={(e) => e.stopPropagation()}>
        <div className="ig-dlg__head">Ignore {name}</div>
        <label className="ig-field">Reason<textarea value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} rows={3} /></label>
        <div className="ig-field">Expires
          <div className="hd-seg" role="radiogroup" aria-label="Expires">
            {EXP.map((x) => <button key={x.d} type="button" className={days === x.d ? "is-active" : ""} aria-pressed={days === x.d} onClick={() => setDays(x.d)}>{x.l}</button>)}
          </div>
        </div>
        {pod ? <label className="ig-check"><input type="checkbox" checked={allPods} onChange={(e) => setAllPods(e.target.checked)} /> All pods</label> : null}
        {error ? <p className="ig-err" role="alert">{error}</p> : null}
        <div className="ig-dlg__foot">
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn--primary btn--sm" disabled={busy || !reason.trim()} onClick={() => void save()}>Ignore</button>
        </div>
      </div>
    </div>
  );
}

/** Row action: shown on failing rows only. */
export function IgnoreButton({ type, name, pod, level, onDone }: { type: string; name: string; pod?: string | null; level?: string | null; onDone?: () => void }) {
  const [open, setOpen] = useState(false);
  if (level !== "down" && level !== "warn") return null;
  return (
    <>
      <button type="button" className="btn btn--ghost btn--sm" onClick={(e) => { e.stopPropagation(); e.preventDefault(); setOpen(true); }}>Ignore</button>
      {open ? <IgnoreDialog type={type} name={name} pod={pod} onClose={() => setOpen(false)} onDone={onDone} /> : null}
    </>
  );
}

/** Settings > Ignored items. */
export function IgnoredItemsPage() {
  const [rows, setRows] = useState<IgnoreRow[] | null>(null);
  const [canEdit, setCanEdit] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const load = () => api<{ rows: IgnoreRow[]; canEdit: boolean }>("/api/reach/ignores")
    .then((r) => { setRows(r.rows ?? []); setCanEdit(!!r.canEdit); setError(null); })
    .catch((e) => { setRows([]); setError(e instanceof Error ? e.message : String(e)); });
  useEffect(() => { void load(); }, []);
  const restore = async (id: number) => {
    try { await api(`/api/reach/ignores/${id}`, { method: "DELETE" }); await load(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  return (
    <section className="card">
      <div className="card__head"><h2 className="card__title">Ignored items</h2></div>
      {error ? <p className="ig-err" role="alert">{error}</p> : null}
      {rows && !rows.length ? <p className="muted">No ignored items.</p> : null}
      {rows?.length ? (
        <table className="data-table ig-table">
          <thead><tr><th>Item</th><th>Type</th><th>Pod</th><th>Reason</th><th>By</th><th>When</th><th>Expires</th><th /></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} className={r.expired ? "ig-row--expired" : undefined}>
                <td>{r.name}</td><td>{r.type}</td><td>{r.pod || "All pods"}</td><td>{r.reason}</td><td>{r.by}</td>
                <td>{r.atCt ?? "–"}</td><td>{r.expired ? "Expired" : r.untilCt ?? "Never"}</td>
                <td>{canEdit ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => void restore(r.id)}>Restore</button> : null}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </section>
  );
}

/** An Ignored chip and an Ignore action on failing rows of health lists (rows read from the pod sections carry ignoreType). */
export function withIgnoreCols(cols: Col<any>[], rows: any[], reload: () => unknown): Col<any>[] {
  if (!rows.some((r) => r.ignoreType && (r.ignored || r.level === "down" || r.level === "warn"))) return cols;
  return [...cols, {
    key: "ignore", label: "", value: (r) => (r.ignored ? "Ignored" : ""), width: 90,
    render: (r) => (r.ignored ? <IgnoredChip tag={r.ignored} /> : r.ignoreType ? <IgnoreButton type={r.ignoreType} name={r.name} pod={r.podName} level={r.level} onDone={() => void reload()} /> : null)
  }];
}

