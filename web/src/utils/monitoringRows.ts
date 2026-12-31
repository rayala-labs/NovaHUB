/** Monitoring Components table helpers (pure). */
export type G = { group: string; status: string; role?: string | null; toStatusPage?: boolean };

/** "Nov 1, 2026 7:39:12 PM CT" / "2026-11-01 19:39 CT" -> "7:39 PM". */
export function timeOnly(s?: string | null): string {
  if (!s) return "";
  const m = /(\d{1,2}):(\d{2})(?::\d{2})?\s*([AP]M)/i.exec(s);
  if (m) return `${Number(m[1])}:${m[2]} ${m[3].toUpperCase()}`;
  const h = /(?:^|[ T])(\d{1,2}):(\d{2})(?::\d{2})?(?!\d)/.exec(s);
  if (!h) return s;
  const hh = Number(h[1]);
  return `${hh % 12 || 12}:${h[2]} ${hh < 12 ? "AM" : "PM"}`;
}

/** Site results split by role; groups without a role count as primary. */
export function byRole(groups?: G[] | null): { primary: G[]; secondary: G[] } {
  const g = groups ?? [];
  return { primary: g.filter((x) => x.role !== "secondary"), secondary: g.filter((x) => x.role === "secondary") };
}

/** A component with no reading at all: show one muted "No data" pill, nothing else. */
export const isNoData = (t: { status: string | null; raw: string | null; noData?: string | null }) => !!t.noData || (!t.status && !t.raw);
