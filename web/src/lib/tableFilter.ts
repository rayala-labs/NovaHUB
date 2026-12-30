import { isValidElement, type ReactNode } from "react";

/** Column filters for ListTable. Text = case-insensitive contains on the displayed text (list cells: any item);
 *  numbers = >, <, >=, <=, =, or a range (5-10); enums = a checkbox list. All client-side, on the rows already read. */
export type FilterKind = "text" | "num" | "enum";
export type ColFilter = { text?: string; picks?: string[] };
export type FilterCol<T> = {
  key: string; label: string;
  value: (r: T) => string | number | null | undefined;
  render?: (r: T) => ReactNode;
  num?: boolean;
  /** Force a filter kind (default: num → "num", few distinct values → "enum", else "text"). */
  filter?: FilterKind;
  /** List cells (desktops, apps, pods): every item, also the ones the cell shortens to "+3". */
  items?: (r: T) => (string | null | undefined)[] | null | undefined;
};

export const BLANK = "(blank)";
const DASHES = new Set(["", "—", "–", "-"]);
const norm = (s: string) => s.replace(/\s+/g, " ").trim().toLowerCase();

/** Text of a React node without rendering it: strings, numbers, children, and title / aria-label / label props. */
export function nodeText(n: ReactNode, out: string[] = [], depth = 0, attrs = true): string[] {
  if (n === null || n === undefined || typeof n === "boolean" || depth > 12) return out;
  if (typeof n === "string" || typeof n === "number") { out.push(String(n)); return out; }
  if (Array.isArray(n)) { for (const x of n) nodeText(x as ReactNode, out, depth + 1, attrs); return out; }
  if (isValidElement(n)) {
    const p = (n.props ?? {}) as Record<string, unknown>;
    if (attrs) for (const k of ["title", "aria-label", "label"]) if (typeof p[k] === "string" || typeof p[k] === "number") out.push(String(p[k]));
    nodeText(p.children as ReactNode, out, depth + 1, attrs);
  }
  return out;
}

function rendered<T>(c: FilterCol<T>, r: T, attrs = true): string[] {
  if (!c.render) return [];
  try { return nodeText(c.render(r), [], 0, attrs); } catch { return []; }
}

/** Everything the cell shows (and its tooltip / list items), for the contains match. */
export function cellText<T>(c: FilterCol<T>, r: T): string {
  const v = c.value(r);
  const parts: string[] = [];
  if (v !== null && v !== undefined) parts.push(String(v), typeof v === "number" ? v.toLocaleString() : "");
  for (const x of c.items?.(r) ?? []) if (x) parts.push(String(x));
  parts.push(rendered(c, r, false).join(""), rendered(c, r).join(" "));
  return norm(parts.filter(Boolean).join(" \u2502 "));
}

/** Label of a row in an enum column: the displayed text, else the value. */
export function enumLabel<T>(c: FilterCol<T>, r: T): string {
  const shown = (rendered(c, r, false).join("").trim() ? rendered(c, r, false) : rendered(c, r)).join("").replace(/\s+/g, " ").trim();
  const v = c.value(r);
  const s = shown || (v === null || v === undefined ? "" : String(v)).trim();
  return DASHES.has(s) ? BLANK : s;
}

const NUM = String.raw`-?(?:\d+(?:\.\d*)?|\.\d+)`;
/** ">5", "<= 10", "=3", "3", "5-10", "5..10", "5 to 10" → predicate; anything else → null (falls back to contains). */
export function parseNum(q: string): ((n: number) => boolean) | null {
  const s = q.trim().replace(/(\d),(?=\d{3}\b)/g, "$1").replace(/%$/, "").trim();
  let m = new RegExp(`^(>=|<=|=>|=<|>|<|==|=)?\\s*(${NUM})$`).exec(s);
  if (m) {
    const x = Number(m[2]);
    switch (m[1]) {
      case ">": return (n) => n > x;
      case "<": return (n) => n < x;
      case ">=": case "=>": return (n) => n >= x;
      case "<=": case "=<": return (n) => n <= x;
      default: {
        // "=12.5" / "12" match what the cell shows: the value rounded to the typed precision
        const dec = (m[2].split(".")[1] ?? "").length;
        const tol = 0.5 * 10 ** -dec;
        return (n) => n === x || Math.abs(n - x) < tol - 1e-12;
      }
    }
  }
  m = new RegExp(`^(${NUM})\\s*(?:-|–|\\.\\.|to)\\s*(${NUM})$`, "i").exec(s);
  if (m) {
    const a = Math.min(Number(m[1]), Number(m[2])), b = Math.max(Number(m[1]), Number(m[2]));
    return (n) => n >= a && n <= b;
  }
  return null;
}

export function numOf<T>(c: FilterCol<T>, r: T): number | null {
  const v = c.value(r);
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  if (v === null || v === undefined) return null;
  const m = /-?\d[\d,]*(?:\.\d+)?|-?\.\d+/.exec(String(v));
  return m ? Number(m[0].replace(/,/g, "")) : null;
}

const ENUM_MAX = 12;
/** Kind of filter a column gets. `rows` decide auto-enum: a short text column with few distinct values. */
export function filterKind<T>(c: FilterCol<T>, rows: T[]): FilterKind {
  if (c.filter) return c.filter;
  if (c.num) return "num";
  if (c.items || rows.length < 3) return "text";
  const seen = new Set<string>();
  for (const r of rows) {
    const l = enumLabel(c, r);
    if (l.length > 40) return "text";
    seen.add(l);
    if (seen.size > ENUM_MAX) return "text";
  }
  return seen.size >= 1 && seen.size < rows.length ? "enum" : "text";
}

/** Distinct enum labels with row counts, most common first. */
export function enumOptions<T>(c: FilterCol<T>, rows: T[]): [string, number][] {
  const n = new Map<string, number>();
  for (const r of rows) { const l = enumLabel(c, r); n.set(l, (n.get(l) ?? 0) + 1); }
  return [...n].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], undefined, { numeric: true }));
}

export const isActive = (f: ColFilter | undefined) => !!(f && ((f.text ?? "").trim() || (f.picks?.length ?? 0) > 0));

export function matches<T>(c: FilterCol<T>, r: T, f: ColFilter, kind: FilterKind): boolean {
  if (f.picks?.length && !f.picks.includes(enumLabel(c, r))) return false;
  const q = (f.text ?? "").trim();
  if (!q) return true;
  if (kind === "num") {
    const p = parseNum(q);
    if (p) { const n = numOf(c, r); return n !== null && p(n); }
  }
  return cellText(c, r).includes(norm(q));
}

export function applyFilters<T>(rows: T[], cols: FilterCol<T>[], f: Record<string, ColFilter>): T[] {
  const active = Object.entries(f).filter(([, v]) => isActive(v))
    .map(([k, v]) => [cols.find((c) => c.key === k), v] as const).filter((x): x is readonly [FilterCol<T>, ColFilter] => !!x[0]);
  if (!active.length) return rows;
  const kinds = active.map(([c]) => filterKind(c, rows));
  return rows.filter((r) => active.every(([c, v], i) => matches(c, r, v, kinds[i])));
}
