/** Drag the right edge of a header to resize columns on every .data-table / .rl-table.
 *  Widths persist in localStorage. No extra DOM inside <th> (React owns those cells). */

const SEL = "table.data-table:not([data-hd-no-resize]), table.rl-table:not([data-hd-no-resize])";
const STORE = "hd.colw.";
const MIN = 48;
const EDGE = 6;

function storeKey(table: HTMLTableElement): string {
  const named = table.getAttribute("data-hd-table") || table.id;
  if (named) return STORE + named;
  const heads = [...(table.tHead?.rows[0]?.cells ?? [])].map((c) => (c.textContent || "").trim()).join("|");
  return STORE + `auto:${location.hash || "/"}:${heads}`;
}

function load(key: string): Record<string, number> {
  try {
    const raw = JSON.parse(localStorage.getItem(key) || "null") as Record<string, number> | null;
    if (!raw || typeof raw !== "object") return {};
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(raw)) {
      const n = Number(v);
      if (Number.isFinite(n) && n >= MIN) out[k] = Math.round(n);
    }
    return out;
  } catch {
    return {};
  }
}

function save(key: string, widths: Record<string, number>) {
  try {
    if (!Object.keys(widths).length) localStorage.removeItem(key);
    else localStorage.setItem(key, JSON.stringify(widths));
  } catch { /* ignore */ }
}

function colKey(th: HTMLTableCellElement, i: number): string {
  return th.getAttribute("data-hd-col") || th.getAttribute("data-key") || `c${i}:${(th.textContent || "").trim()}`;
}

function ensureColgroup(table: HTMLTableElement, n: number): HTMLTableColElement[] {
  let cg = table.querySelector(":scope > colgroup") as HTMLTableColElement | null;
  if (!cg) {
    cg = document.createElement("colgroup");
    table.insertBefore(cg, table.firstChild);
  }
  while (cg.children.length < n) cg.appendChild(document.createElement("col"));
  while (cg.children.length > n) cg.lastElementChild?.remove();
  return [...cg.children] as HTMLTableColElement[];
}

function measure(ths: HTMLTableCellElement[]): number[] {
  return ths.map((th) => Math.max(MIN, Math.round(th.getBoundingClientRect().width)));
}

function applyCols(cols: HTMLTableColElement[], widths: number[]) {
  cols.forEach((col, i) => {
    const w = widths[i];
    col.style.width = w == null ? "" : `${w}px`;
  });
}

function nearEdge(th: HTMLTableCellElement, clientX: number): boolean {
  const r = th.getBoundingClientRect();
  return clientX >= r.right - EDGE && clientX <= r.right + 2;
}

function applySaved(table: HTMLTableElement) {
  const ths = [...(table.tHead?.rows[0]?.cells ?? [])] as HTMLTableCellElement[];
  if (!ths.length) return;
  ths.forEach((th) => th.classList.add("hd-th-resize"));
  const saved = load(storeKey(table));
  if (!Object.keys(saved).length) return;
  const cols = ensureColgroup(table, ths.length);
  const widths = measure(ths);
  let any = false;
  ths.forEach((th, i) => {
    const w = saved[colKey(th, i)];
    if (w != null) { widths[i] = w; any = true; }
  });
  if (!any) return;
  table.classList.add("hd-table-resized");
  applyCols(cols, widths);
}

function bindTable(table: HTMLTableElement) {
  if (table.dataset.hdResizeBound === "1") {
    applySaved(table);
    return;
  }
  table.dataset.hdResizeBound = "1";
  const thead = table.tHead;
  if (!thead) return;

  thead.addEventListener("mousemove", (e) => {
    const th = (e.target as Element | null)?.closest?.("th");
    if (!th || !thead.contains(th)) { thead.style.cursor = ""; return; }
    thead.style.cursor = nearEdge(th as HTMLTableCellElement, e.clientX) ? "col-resize" : "";
  });
  thead.addEventListener("mouseleave", () => { thead.style.cursor = ""; });

  thead.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    const th = (e.target as Element | null)?.closest?.("th") as HTMLTableCellElement | null;
    if (!th || !thead.contains(th) || !nearEdge(th, e.clientX)) return;
    // Don't start a sort/filter click when grabbing the edge.
    e.preventDefault();
    e.stopPropagation();
    const ths = [...(table.tHead?.rows[0]?.cells ?? [])] as HTMLTableCellElement[];
    const index = ths.indexOf(th);
    if (index < 0) return;
    const key = storeKey(table);
    const cols = ensureColgroup(table, ths.length);
    const widths = measure(ths);
    applyCols(cols, widths);
    table.classList.add("hd-table-resized");
    const startX = e.clientX;
    const startW = widths[index];
    document.body.classList.add("hd-col-dragging");
    const move = (ev: MouseEvent) => {
      widths[index] = Math.max(MIN, startW + (ev.clientX - startX));
      applyCols(cols, widths);
    };
    const up = () => {
      document.removeEventListener("mousemove", move);
      document.removeEventListener("mouseup", up);
      document.body.classList.remove("hd-col-dragging");
      const saved = load(key);
      ths.forEach((h, i) => { saved[colKey(h, i)] = widths[i]; });
      save(key, saved);
    };
    document.addEventListener("mousemove", move);
    document.addEventListener("mouseup", up);
  });

  thead.addEventListener("dblclick", (e) => {
    const th = (e.target as Element | null)?.closest?.("th") as HTMLTableCellElement | null;
    if (!th || !thead.contains(th) || !nearEdge(th, e.clientX)) return;
    e.preventDefault();
    e.stopPropagation();
    const ths = [...(table.tHead?.rows[0]?.cells ?? [])] as HTMLTableCellElement[];
    const index = ths.indexOf(th);
    if (index < 0) return;
    const key = storeKey(table);
    const saved = load(key);
    delete saved[colKey(th, index)];
    const still = Object.keys(saved).length;
    save(key, saved);
    const cols = ensureColgroup(table, ths.length);
    if (!still) {
      table.classList.remove("hd-table-resized");
      cols.forEach((c) => { c.style.width = ""; });
      return;
    }
    const widths = measure(ths);
    ths.forEach((h, i) => {
      const k = colKey(h, i);
      if (saved[k] != null) widths[i] = saved[k];
      else if (i === index) widths[i] = Math.max(MIN, Math.round(h.scrollWidth + 16));
    });
    applyCols(cols, widths);
  });

  applySaved(table);
}

function scan(root: ParentNode = document) {
  root.querySelectorAll<HTMLTableElement>(SEL).forEach(bindTable);
}

/** Start watching the app for tables; call once from the shell. */
export function startTableColResize(root: ParentNode = document): () => void {
  scan(root);
  const mo = new MutationObserver((muts) => {
    for (const m of muts) {
      if (m.type !== "childList") continue;
      m.addedNodes.forEach((n) => {
        if (!(n instanceof Element)) return;
        if (typeof n.matches === "function" && n.matches(SEL)) bindTable(n as HTMLTableElement);
        else scan(n);
      });
    }
  });
  mo.observe(root instanceof Document ? root.body : (root as Element), { childList: true, subtree: true });
  const onHash = () => requestAnimationFrame(() => scan(root));
  window.addEventListener("hashchange", onHash);
  return () => {
    mo.disconnect();
    window.removeEventListener("hashchange", onHash);
  };
}
