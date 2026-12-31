/** Hide a data column when no row has a value for it (no empty columns), e.g. RDS CPU/Memory or vCenter State when Horizon does not report them. Status, action and unlabeled columns always stay. */
export function dropEmptyCols<C extends { key?: string; label?: unknown; value?: (r: any) => unknown }>(cols: C[], rows: readonly unknown[]): C[] {
  if (!rows.length) return cols;
  const keep = new Set(["status", "actions", "open"]);
  const blank = (v: unknown) => v == null || v === "" || v === "–" || v === "-" || v === "—";
  return cols.filter((c) => !c.key || keep.has(c.key) || !c.label || !c.value || rows.some((r) => !blank(c.value!(r))));
}
