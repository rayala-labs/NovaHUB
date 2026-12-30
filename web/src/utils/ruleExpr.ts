/** Monitoring health-rule conditions as structured clauses. Mirrors backend/hhd/notify/rules.py parse_when:
 * "value op number" clauses joined with and / or ("and" binds tighter). The right side may also be a value name. */
export type Clause = { join: "and" | "or"; metric: string; op: string; rhs: string };
export const OPS = [">=", ">", "<=", "<", "==", "!="];
const CLAUSE = /^\s*([A-Za-z]+)\s*(>=|<=|==|!=|>|<)\s*([A-Za-z]+|-?\d+)\s*$/;

/** Clauses, or null when the text can't be shown as clauses (edit it raw). */
export function parseExpr(text: string): Clause[] | null {
  const t = (text ?? "").trim();
  if (!t) return [];
  const out: Clause[] = [];
  const alts = t.split(/\s+or\s+/);
  for (let i = 0; i < alts.length; i++) {
    const parts = alts[i].split(/\s+and\s+/);
    for (let j = 0; j < parts.length; j++) {
      const m = CLAUSE.exec(parts[j]);
      if (!m) return null;
      out.push({ join: i > 0 && j === 0 ? "or" : "and", metric: m[1], op: m[2], rhs: m[3] });
    }
  }
  return out;
}

export function printExpr(cs: Clause[]): string {
  return cs.map((c, i) => `${i ? ` ${c.join} ` : ""}${c.metric} ${c.op} ${c.rhs}`).join("").trim();
}

/** null when valid, else a short reason. */
export function validateExpr(text: string, vars: string[]): string | null {
  const t = (text ?? "").trim();
  if (!t) return "Empty condition";
  const cs = parseExpr(t);
  if (!cs) return "Use: value op number";
  for (const c of cs) {
    if (!vars.includes(c.metric)) return `Unknown value ${c.metric}`;
    if (!/^-?\d+$/.test(c.rhs) && !vars.includes(c.rhs)) return `Unknown value ${c.rhs}`;
  }
  return null;
}

/** "a, b ,,c" or a list -> unique trimmed names. */
export function tagList(v: string | string[]): string[] {
  const xs = Array.isArray(v) ? v : v.split(/[,\s]+/);
  return [...new Set(xs.map((x) => x.trim()).filter(Boolean))];
}
