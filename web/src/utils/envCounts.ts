/** Live counts for the sidebar's Environment entries (pools, farms, applications, machines, pods). */
type L = (c: Record<string, number>) => void;
const counts: Record<string, number> = {};
const updatedAt: Record<string, number> = {};
const ls = new Set<L>();
export function publishEnvCount(key: string, n: number, at = Date.now()) {
  updatedAt[key] = at;
  if (counts[key] === n) return;
  counts[key] = n;
  ls.forEach((l) => l({ ...counts }));
}

/** True when a mounted list page has refreshed this sidebar count recently enough for the shell poll to yield. */
export function envCountFresh(key: string, maxAgeMs: number, now = Date.now()): boolean {
  const at = updatedAt[key];
  return Number.isFinite(at) && now >= at && now - at <= maxAgeMs;
}

export function onEnvCounts(l: L): () => void {
  ls.add(l);
  l({ ...counts });
  return () => ls.delete(l);
}
