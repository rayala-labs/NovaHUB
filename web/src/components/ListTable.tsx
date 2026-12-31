import { isOwnControl } from "../utils/sessionLinks";
import { usePageActions } from "../utils/pageActions";
import { isValidElement, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { downloadText, toCsv } from "../charts/palette";
import { applyFilters, enumOptions, filterKind, isActive, type ColFilter, type FilterKind } from "../lib/tableFilter";
import { useWindowedRows } from "../utils/useWindowedRows";
import { safeExternalUrl } from "../utils/externalUrl";

export type Col<T> = {
  key: string; label: string;
  /** Sort / filter / CSV value. */
  value: (r: T) => string | number | null | undefined;
  /** Sort order when it differs from the shown value (Critical before High). */
  sort?: (r: T) => string | number | null | undefined;
  render?: (r: T) => ReactNode;
  num?: boolean;
  /** Hidden until picked in the column menu. */
  secondary?: boolean;
  width?: number;
  /** Header tooltip. */
  hint?: string;
  /** Filter kind (default: num → number expression, few distinct values → checkbox list, else contains). */
  filter?: FilterKind;
  /** List cells: every item (the cell may show "A, B +3"); the filter matches any item. */
  items?: (r: T) => (string | null | undefined)[] | null | undefined;
};

/** Text a cell shows (dates, durations, "+" suffixes), so the CSV reads as the table does. */
export function nodeText(n: ReactNode): string {
  if (n == null || typeof n === "boolean") return "";
  if (typeof n === "string" || typeof n === "number") return String(n);
  if (Array.isArray(n)) return n.map(nodeText).join("");
  if (isValidElement(n)) {
    const p = n.props as { children?: ReactNode; title?: string };
    return typeof n.type === "string" ? nodeText(p.children) : (p.title ?? "");
  }
  return "";
}

/** List cells (items) export every item; otherwise the shown text, or the raw value when the cell shows none. */
export function cellText<T>(c: Col<T>, r: T): string | number | null | undefined {
  if (!c.render || c.items) return c.value(r);
  const t = nodeText(c.render(r)).trim();
  return t ? t : c.value(r);
}

const SIZES = [10, 25, 50, 100];
/** Rows shown in fold mode; 0 = all. One choice for every table. */
const SHOW = [10, 25, 50, 100, 0];
const LS_SHOW = "hd.show";

const Funnel = () => (
  <svg viewBox="0 0 12 12" width="10" height="10" aria-hidden="true"><path d="M1.5 2h9L7 6.2V10L5 9V6.2z" fill="currentColor" /></svg>
);

/** Table with a funnel filter on every column header, sortable headers, a status icon column, and a footer with the column picker,
 * "1 - 10 of N items", a Show 10 / 25 / 50 / 100 / All picker and Show more (`fold={0}` keeps "Items per page" and pages). CSV export
 * of the filtered rows. */
export function ListTable<T>({ id, rows, cols, rowKey, initialSort, empty = "Nothing to show.", tools, csvName, exportRef, rowHref, rowClass, onRowClick, fold = 10 }: {
  id: string; rows: T[]; cols: Col<T>[]; rowKey: (r: T) => string; initialSort?: { key: string; desc?: boolean }; empty?: string;
  tools?: ReactNode; csvName?: string; exportRef?: { current: (() => void) | null };
  /** The whole row opens this page (links and buttons inside the row still work on their own). */
  rowHref?: (r: T) => string | null;
  /** Extra row class (ignored rows are greyed). */
  rowClass?: (r: T) => string | undefined;
  /** A single click (or Enter) on the row; links and buttons inside the row still work on their own. */
  onRowClick?: (r: T) => void;
  /** Default rows shown (until the user picks Show N / All), then Show more instead of pages. */
  fold?: number;
}) {
  const lsKey = `hd.cols.${id}`;
  const [f, setF] = useState<Record<string, ColFilter>>({});
  const [openF, setOpenF] = useState<string | null>(null);
  const [sort, setSort] = useState(initialSort ?? { key: cols[1]?.key ?? cols[0].key, desc: false });
  const [page, setPage] = useState(0);
  const [step, setStep] = useState(() => {
    const s = localStorage.getItem(LS_SHOW);
    const n = s === null ? NaN : Number(s);
    return SHOW.includes(n) ? n : fold;
  });
  const [open, setOpen] = useState(step);
  const pickShow = (n: number) => { setStep(n); setOpen(n); try { localStorage.setItem(LS_SHOW, String(n)); } catch { /* ignore */ } };
  const [size, setSize] = useState(() => {
    const n = Number(localStorage.getItem("hd.pagesize") ?? 10);
    return SIZES.includes(n) ? n : 10;
  });
  // With no saved choice the default follows the current columns, so a column that fills in after mount (UAG cert days) appears.
  const [saved, setSaved] = useState<Set<string> | null>(() => {
    try {
      const s = JSON.parse(localStorage.getItem(lsKey) ?? "null") as string[] | null;
      if (Array.isArray(s)) return new Set(s);
    } catch { /* ignore */ }
    return null;
  });
  const shown = useMemo(() => saved ?? new Set(cols.filter((c) => !c.secondary).map((c) => c.key)), [saved, cols]);
  const [pick, setPick] = useState(false);
  const [pickPos, setPickPos] = useState<{ top?: number; bottom?: number; left: number; maxH: number } | null>(null);
  const pickRef = useRef<HTMLDivElement>(null);
  const fRef = useRef<HTMLDivElement>(null);
  // The filter popover is fixed to the viewport so the table's scroll box never clips it (short lists)
  const [fPos, setFPos] = useState<{ top: number; left: number } | null>(null);
  const openFilter = (k: string, el: HTMLElement) => {
    if (openF === k) { setOpenF(null); return; }
    const r = (el.closest("th") ?? el).getBoundingClientRect();
    setFPos({ top: Math.round(r.bottom + 2), left: Math.round(Math.max(8, Math.min(r.left, window.innerWidth - 268))) });
    setOpenF(k);
  };
  useEffect(() => {
    if (!openF) return;
    const close = (e: Event) => { if (!fRef.current?.contains(e.target as Node)) setOpenF(null); };
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => { window.removeEventListener("scroll", close, true); window.removeEventListener("resize", close); };
  }, [openF]);
  useEffect(() => {
    if (!pick && !openF) return;
    const off = (e: MouseEvent) => {
      if (pick && !pickRef.current?.contains(e.target as Node)) setPick(false);
      if (openF && !fRef.current?.contains(e.target as Node)) setOpenF(null);
    };
    document.addEventListener("mousedown", off);
    return () => document.removeEventListener("mousedown", off);
  }, [pick, openF]);
  const visible = cols.filter((c) => shown.has(c.key));
  const filtered = useMemo(() => {
    const out = applyFilters(rows, cols, f);
    const c = cols.find((x) => x.key === sort.key);
    if (!c) return out;
    const dir = sort.desc ? -1 : 1;
    return [...out].sort((a, b) => {
      const sv = c.sort ?? c.value;
      const x = sv(a), y = sv(b);
      if (x === y) return 0;
      if (x === null || x === undefined || x === "") return 1;
      if (y === null || y === undefined || y === "") return -1;
      return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })) * dir;
    });
  }, [rows, cols, f, sort]);
  const pages = Math.max(1, Math.ceil(filtered.length / size));
  const p = Math.min(page, pages - 1);
  const slice = fold ? (open ? filtered.slice(0, open) : filtered) : filtered.slice(p * size, p * size + size);
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtual = useWindowedRows(slice, scrollRef);
  useEffect(() => { setPage(0); setOpen(step); }, [f, size, fold, step]);
  useEffect(() => {
    if (virtual.windowed && scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [f, sort, step, virtual.windowed]);

  function exportCsv() {
    downloadText(`${csvName ?? id}.csv`, "\ufeff" + toCsv(visible.map((c) => c.label), filtered.map((r) => visible.map((c) => cellText(c, r)))));
  }
  if (exportRef) exportRef.current = exportCsv;
  const csvRef = useRef(exportCsv);
  csvRef.current = exportCsv;
  usePageActions(rows.length ? { exports: [{ label: csvName ? `Export CSV (${csvName.replace(/[-_.]/g, " ")})` : "Export CSV", run: () => csvRef.current() }] } : null);
  function toggleCol(k: string) {
    setSaved(() => {
      const n = new Set(shown);
      if (n.has(k)) { if (n.size > 1) n.delete(k); } else n.add(k);
      try { localStorage.setItem(lsKey, JSON.stringify([...n])); } catch { /* ignore */ }
      return n;
    });
  }
  const anyF = Object.values(f).some(isActive);
  const clearAll = () => { setF({}); setOpenF(null); };
  const setText = (k: string, text: string) => setF((x) => ({ ...x, [k]: { ...x[k], text } }));
  const togglePick = (k: string, v: string) => setF((x) => {
    const cur = new Set(x[k]?.picks ?? []);
    if (cur.has(v)) cur.delete(v); else cur.add(v);
    return { ...x, [k]: { ...x[k], picks: [...cur] } };
  });
  const from = filtered.length ? (fold ? 1 : p * size + 1) : 0;
  const to = fold ? slice.length : Math.min(filtered.length, p * size + size);

  return (
    <div className="ch-card rl-table-card">
      {tools ? <div className="rl-tools">{tools}</div> : null}
      <div ref={scrollRef} className={`rl-scroll${virtual.windowed ? " virt-wrap" : ""}`}>
        <table className="rl-table" data-hd-table={id}>
          <thead>
            <tr>
              {visible.map((c) => (
                <th key={c.key} className={c.num ? "num" : undefined} data-hd-col={c.key} style={c.width ? { width: c.width } : undefined}
                  aria-sort={sort.key === c.key ? (sort.desc ? "descending" : "ascending") : undefined}>
                  <span className="rl-th">
                    <button type="button" className="rl-th__sort" title={c.hint} onClick={() => setSort((s) => ({ key: c.key, desc: s.key === c.key ? !s.desc : !!c.num }))}>
                      {c.label}{sort.key === c.key ? <span aria-hidden="true" className="rl-th__dir">{sort.desc ? "▾" : "▴"}</span> : null}
                    </button>
                    {c.label ? (
                      <button type="button" className={`rl-th__f${isActive(f[c.key]) ? " is-on" : ""}`} aria-label={`Filter ${c.label}`} title={`Filter ${c.label}`} onClick={(e) => openFilter(c.key, e.currentTarget)}>
                        <Funnel />
                      </button>
                    ) : null}
                  </span>
                  {openF === c.key ? (() => {
                    const kind = filterKind(c, rows);
                    const opts = kind === "enum" ? enumOptions(c, rows) : [];
                    const picks = f[c.key]?.picks ?? [];
                    return (
                      <div className={`rl-fpop rl-fpop--${kind}`} ref={fRef} data-kind={kind} style={fPos ? { position: "fixed", top: fPos.top, left: fPos.left } : undefined}>
                        <div className="rl-fpop__row">
                          <input autoFocus type="search" className="input" placeholder={kind === "num" ? "e.g. >5, <10, =3, 5-10" : "Contains…"} aria-label={`Filter ${c.label}`}
                            title={kind === "num" ? "Number or range" : "Contains"} value={f[c.key]?.text ?? ""}
                            onChange={(e) => setText(c.key, e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === "Escape") setOpenF(null); }} />
                          {isActive(f[c.key]) ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => { setF((x) => ({ ...x, [c.key]: {} })); setOpenF(null); }}>Clear</button> : null}
                        </div>
                        {kind === "enum" ? (
                          <div className="rl-fpop__list" role="group" aria-label={`${c.label} values`}>
                            {opts.map(([v, n]) => (
                              <label key={v}><input type="checkbox" checked={picks.includes(v)} onChange={() => togglePick(c.key, v)} /> <span>{v}</span> <small className="muted">{n.toLocaleString()}</small></label>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    );
                  })() : null}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {slice.length === 0 ? (
              <tr><td colSpan={visible.length} className="muted rl-empty" style={{ textAlign: "center", padding: 20 }}>
                {rows.length && anyF ? (
                  <span className="rl-empty--filtered">0 of {rows.length.toLocaleString()} match filters <button type="button" className="btn btn--ghost btn--sm" onClick={clearAll}>Clear filters</button></span>
                ) : empty}
              </td></tr>
            ) : <>
              {virtual.padTop ? <tr className="virt-pad" aria-hidden="true"><td colSpan={visible.length} style={{ height: virtual.padTop }} /></tr> : null}
              {virtual.slice.map((r) => (
              <tr key={rowKey(r)} className={[rowHref?.(r) || onRowClick ? "lt-row--link" : "", rowClass?.(r) ?? ""].join(" ").trim() || undefined} tabIndex={rowHref?.(r) || onRowClick ? 0 : undefined}
                title={rowHref?.(r) ? "Double-click or press Enter to open" : undefined}
                onClick={onRowClick ? (ev) => { if (!isOwnControl(ev.target)) onRowClick(r); } : undefined}
                onDoubleClick={rowHref ? (ev) => { const h = rowHref(r); if (h && !isOwnControl(ev.target)) window.location.hash = h.replace(/^#/, ""); } : undefined}
                onKeyDown={rowHref || onRowClick ? (ev) => {
                  if (ev.key !== "Enter" || isOwnControl(ev.target)) return;
                  if (onRowClick) { onRowClick(r); return; }
                  const h = rowHref?.(r); if (h) window.location.hash = h.replace(/^#/, "");
                } : undefined}>
                {visible.map((c) => {
                  const raw = c.value(r);
                  const tip = typeof raw === "string" || typeof raw === "number" ? String(raw) : undefined;
                  return <td key={c.key} className={c.num ? "num" : undefined} title={tip}>{c.render ? c.render(r) : (raw ?? "–")}</td>;
                })}
              </tr>
              ))}
              {virtual.padBottom ? <tr className="virt-pad" aria-hidden="true"><td colSpan={visible.length} style={{ height: virtual.padBottom }} /></tr> : null}
            </>}
          </tbody>
        </table>
      </div>
      <div className="rl-pager">
        <div className="rl-cols" ref={pickRef}>
          <button type="button" className="ch-icon ch-icon--wide" aria-label="Columns" title="Columns" aria-expanded={pick} onClick={(e) => {
            if (pick) { setPick(false); return; }
            const r = e.currentTarget.getBoundingClientRect();
            const below = window.innerHeight - r.bottom;
            const above = r.top;
            const left = Math.round(Math.max(8, Math.min(r.left, window.innerWidth - 240)));
            setPickPos(below >= 200 || below >= above
              ? { top: Math.round(r.bottom + 4), left, maxH: Math.max(160, Math.min(360, below - 12)) }
              : { bottom: Math.round(window.innerHeight - r.top + 4), left, maxH: Math.max(160, Math.min(360, above - 72)) });
            setPick(true);
          }}>
            <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true"><path d="M2 3h12v10H2zM6 3v10M10 3v10" fill="none" stroke="currentColor" strokeWidth="1.3" /></svg>
            Columns
          </button>
          {pick ? (
            <div className="rl-cols__menu rl-cols__menu--up" role="menu" style={pickPos ? { position: "fixed", top: pickPos.top ?? "auto", bottom: pickPos.bottom ?? "auto", left: pickPos.left, right: "auto", maxHeight: pickPos.maxH, zIndex: 40 } : undefined}>
              {cols.map((c) => (
                <label key={c.key}><input type="checkbox" checked={shown.has(c.key)} onChange={() => toggleCol(c.key)} /> {c.label || "Status"}</label>
              ))}
            </div>
          ) : null}
        </div>
        <span className="spacer" />
        {fold ? null : <label className="rl-pager__size">Items per page
          <select value={size} onChange={(e) => { const n = Number(e.target.value); setSize(n); try { localStorage.setItem("hd.pagesize", String(n)); } catch { /* ignore */ } }}>
            {SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>}
        {anyF && rows.length ? <span className="rl-pager__filtered muted">Filtered from {rows.length.toLocaleString()} · <button type="button" className="rl-linkbtn" onClick={clearAll}>Clear filters</button></span> : null}
        <span className="rl-pager__count">{from} - {to} of {filtered.length} items</span>
        {fold ? <span className="rl-pager__more">
          {open && open < filtered.length ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setOpen((x) => x + (step || fold))}>Show more</button> : null}
          <label className="rl-pager__size">Show
            <select value={step} onChange={(e) => pickShow(Number(e.target.value))}>
              {SHOW.map((n) => <option key={n} value={n}>{n || "All"}</option>)}
            </select>
          </label>
        </span> : <span className="rl-pager__nav">
          <button type="button" aria-label="First page" disabled={p === 0} onClick={() => setPage(0)}>|‹</button>
          <button type="button" aria-label="Previous page" disabled={p === 0} onClick={() => setPage(p - 1)}>‹</button>
          <span className="rl-pager__page" aria-current="page">{p + 1}</span>
          <button type="button" aria-label="Next page" disabled={p >= pages - 1} onClick={() => setPage(p + 1)}>›</button>
          <button type="button" aria-label="Last page" disabled={p >= pages - 1} onClick={() => setPage(pages - 1)}>›|</button>
        </span>}
      </div>
    </div>
  );
}

/** Status icon (health dot) used in list tables. */
export function StatusIcon({ level, title }: { level: string | null | undefined; title?: string }) {
  const l = level === "ok" || level === "warn" || level === "down" ? level : "unknown";
  const label = title ?? { ok: "Healthy", warn: "Warning", down: "Down", unknown: "Unknown" }[l];
  return (
    <span className="rl-st" title={label} role="img" aria-label={label}>
      <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
        {l === "ok" ? <><circle cx="8" cy="8" r="6.4" fill="none" stroke="#3c9a2e" strokeWidth="1.3" /><path d="m5.2 8.1 1.9 1.9 3.7-3.8" stroke="#3c9a2e" strokeWidth="1.4" fill="none" /></>
          : l === "warn" ? <><path d="M8 1.8 14.6 13.8H1.4z" fill="none" stroke="#e08a00" strokeWidth="1.3" strokeLinejoin="round" /><path d="M8 6.2v3.4M8 11.4v.2" stroke="#e08a00" strokeWidth="1.4" /></>
          : l === "down" ? <><circle cx="8" cy="8" r="6.4" fill="none" stroke="#d4332b" strokeWidth="1.3" /><path d="M8 4.6v4.2M8 10.9v.3" stroke="#d4332b" strokeWidth="1.5" /></>
          : <circle cx="8" cy="8" r="6" fill="none" stroke="#8a94a6" strokeWidth="2" />}
      </svg>
    </span>
  );
}

export type ActionLink = { label: string; url: string; group?: string };

/** Console links for a host, opened in a new tab (read-only: we only link, we never call these consoles). */
export const consoleUrl = {
  cs: (host: string) => `https://${host}/admin/`,
  uag: (host: string, adminUrl?: string | null) => (adminUrl ? adminUrl.replace(/\/+$/, "").replace(/\/admin$/, "") : `https://${host}:9443`) + "/admin/",
  vcenter: (host: string) => `https://${host}/ui/`,
  esxi: (host: string) => `https://${host}/ui/`
};

/** Actions menu: Refresh, Export CSV, console links; Print only when something else is present. */
export function ActionsMenu({ onRefresh, onExport, exports, links, onPrint }: {
  onRefresh?: () => void; onExport?: () => void; exports?: { label: string; run: () => void }[]; links?: ActionLink[]; onPrint?: () => void;
}) {
  const [open, setOpen] = useState(false);
  // Fixed to the viewport so Dashboard / page-body cards never paint over the menu (same idea as column filters).
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const openMenu = (el: HTMLElement) => {
    if (open) { setOpen(false); return; }
    const r = el.getBoundingClientRect();
    const width = 200;
    setPos({ top: Math.round(r.bottom + 2), left: Math.round(Math.max(8, Math.min(r.left, window.innerWidth - width - 8))) });
    setOpen(true);
  };
  useEffect(() => {
    if (!open) return;
    const off = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    const close = () => setOpen(false);
    document.addEventListener("mousedown", off);
    document.addEventListener("keydown", esc);
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => {
      document.removeEventListener("mousedown", off);
      document.removeEventListener("keydown", esc);
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [open]);
  const ls = (links ?? []).flatMap((l) => {
    const url = safeExternalUrl(l.url);
    return url ? [{ ...l, url }] : [];
  });
  const ex = [...(onExport ? [{ label: "Export CSV", run: onExport }] : []), ...(exports ?? [])];
  const useful = !!(onRefresh || ex.length || ls.length);
  if (!useful) return null;
  const print = useful ? onPrint : undefined;
  let lastGroup: string | undefined;
  return (
    <div className="rl-actions" ref={ref}>
      <button type="button" aria-haspopup="menu" aria-expanded={open} onClick={(e) => openMenu(e.currentTarget)}>Actions ▾</button>
      {open ? (
        <div className="rl-menu rl-menu--fixed" role="menu" style={pos ? { position: "fixed", top: pos.top, left: pos.left } : undefined}>
          {onRefresh ? <button type="button" role="menuitem" onClick={() => { setOpen(false); onRefresh(); }}>Refresh</button> : null}
          {ex.map((e, i) => <button key={e.label + i} type="button" role="menuitem" onClick={() => { setOpen(false); e.run(); }}>{e.label}</button>)}
          {print ? <button type="button" role="menuitem" onClick={() => { setOpen(false); print(); }}>Print to PDF</button> : null}
          {ls.map((l, i) => {
            const head = l.group && l.group !== lastGroup ? l.group : null;
            lastGroup = l.group;
            return (
              <span key={l.url + i} className="rl-menu__link">
                {head ? <span className="rl-menu__group" role="presentation">{head}</span> : null}
                <a role="menuitem" href={l.url} target="_blank" rel="noopener noreferrer" onClick={() => setOpen(false)}>{l.label} ↗</a>
              </span>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}

/** Title + Actions menu (Refresh, Export CSV, console links). The menu sits on the page title line when the shell has a slot. */
export function ListHead({ title, onRefresh, onExport, links, children }: { title: string; onRefresh?: () => void; onExport?: () => void; links?: ActionLink[]; children?: ReactNode }) {
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => setSlot(document.getElementById("hd-head-slot")), []);
  // In the shell, the page-level Actions menu shows these (tables register their own Export CSV); standalone, render it here.
  usePageActions(slot ? { onRefresh, links } : null);
  const menu = !slot && (onRefresh || onExport || links?.length) ? <ActionsMenu onRefresh={onRefresh} onExport={onExport} links={links} onPrint={() => window.print()} /> : null;
  if (slot) return <>{children ? <div className="rl-head rl-head--tools">{children}</div> : null}</>;
  return (
    <div className="rl-head">
      <h2>{title}</h2>
      {menu}
      {children}
    </div>
  );
}
