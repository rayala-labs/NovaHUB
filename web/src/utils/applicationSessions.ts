import type { ApplicationRow, SessionRow } from "../types";

type Counts = { total: number; unscoped: number; pods: Map<string, number> };

/** Build once per session payload; each application lookup is then O(1) per distinct display/name alias. */
export function applicationSessionCounter(sessions: SessionRow[]) {
  const byName = new Map<string, Counts>();
  for (const s of sessions) {
    if (s.sessionType !== "APPLICATION" || !s.desktopName) continue;
    const x = byName.get(s.desktopName) ?? { total: 0, unscoped: 0, pods: new Map<string, number>() };
    x.total++;
    if (s.podId) x.pods.set(s.podId, (x.pods.get(s.podId) ?? 0) + 1); else x.unscoped++;
    byName.set(s.desktopName, x);
  }
  return (app: ApplicationRow) => [...new Set([app.displayName, app.name].filter(Boolean))].reduce((n, name) => {
    const x = byName.get(name!);
    return n + (x ? (app.podId ? x.unscoped + (x.pods.get(app.podId) ?? 0) : x.total) : 0);
  }, 0);
}
