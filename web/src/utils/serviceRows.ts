import type { ReachLevel } from "../api/reachTypes.ts";

export type ServiceHealthRow = {
  key: string; label: string; status: string; level: ReachLevel | null; group?: string | null; secondary?: string | null; reason?: string | null;
  sessions?: number | null; code?: string | null;
};


/** The count in the header: Disabled and Unknown rows are not counted. */
export function upCount(rows: ServiceHealthRow[]): { up: number; known: number } {
  const known = rows.filter((r) => r.status !== "Disabled" && r.level !== "unknown" && r.level != null);
  return { up: known.filter((r) => r.level === "ok").length, known: known.length };
}

/** Sub-text only for Down / Warning / Unknown rows, and never the status word again. */
export function rowDetail(r: ServiceHealthRow): string | null {
  if (r.status === "Up" || r.status === "Disabled" || r.level === "ok") return null;
  const t = r.reason ?? null;
  return t && t.toLowerCase() !== r.status.toLowerCase() ? t : null;
}

/** A secondary value that only repeats the status (e.g. "UP") is dropped. */
export function rowSecondary(r: ServiceHealthRow): string | null {
  const s = r.secondary?.trim();
  if (!s) return null;
  const n = s.toLowerCase().replace(/_/g, " ");
  return n === r.status.toLowerCase() || ["up", "ok", "running", "green"].includes(n) ? null : s;
}


export type SvcWord = "Healthy" | "Warning" | "Down" | "Disabled" | "Unknown";

/** The word a row shows in the services overview. */
export function statusWord(r: ServiceHealthRow): SvcWord {
  if (r.status === "Disabled") return "Disabled";
  return r.level === "ok" ? "Healthy" : r.level === "warn" ? "Warning" : r.level === "down" ? "Down" : "Unknown";
}

/** A group's overall status: Down beats Warning beats Healthy; Disabled and Unknown rows are ignored; nothing known is Unknown. */
export function overallWord(rows: ServiceHealthRow[]): SvcWord {
  const on = rows.filter((r) => r.status !== "Disabled");
  if (on.some((r) => r.level === "down")) return "Down";
  if (on.some((r) => r.level === "warn")) return "Warning";
  if (on.some((r) => r.level === "ok")) return "Healthy";
  return "Unknown";
}

/** Rows grouped by their `group`, in first-seen order; rows without a group share one group named `fallback`. */
export function groupRows(rows: ServiceHealthRow[], fallback: string): { title: string; rows: ServiceHealthRow[] }[] {
  const out: { title: string; rows: ServiceHealthRow[] }[] = [];
  for (const r of rows) {
    const t = r.group || fallback;
    const g = out.find((x) => x.title === t);
    if (g) g.rows.push(r); else out.push({ title: t, rows: [r] });
  }
  return out;
}
