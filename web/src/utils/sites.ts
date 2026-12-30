/** Pure helpers for pod sites. */
type PodLike = { siteName?: string | null; siteKey?: string | null; name: string };

/** A pod's site (the site name from Settings, else its key, else the pod itself). */
export function siteOf(p: PodLike): string {
  return p.siteName ?? p.siteKey ?? p.name;
}

/** Sites with more than one pod (the Pods page shows site chips only then). */
export function multiPodSites(pods: PodLike[]): string[] {
  const n = new Map<string, number>();
  for (const p of pods) n.set(siteOf(p), (n.get(siteOf(p)) ?? 0) + 1);
  return [...n.entries()].filter(([, c]) => c > 1).map(([k]) => k).sort((a, b) => a.localeCompare(b));
}

/** #/environment/sites[/<site>][?q] -> #/environment/pods?site=<site>&q; null for any other address. */
export function sitesRedirect(hash: string): string | null {
  const st = /^#\/?environment\/sites(?:\/([^/?]+))?(?:\?(.*))?$/.exec(hash);
  if (!st) return null;
  const q = new URLSearchParams(st[2] ?? "");
  if (st[1]) q.set("site", decodeURIComponent(st[1]));
  const qs = q.toString();
  return "#/environment/pods" + (qs ? "?" + qs : "");
}

/** A host name without its domain (an IP address stays whole). */
export function shortHost(h: string): string {
  return /^\d+(\.\d+){3}$/.test(h) ? h : h.split(".")[0] || h;
}
