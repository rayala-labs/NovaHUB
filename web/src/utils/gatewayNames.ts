/** Gateway IPs / host names from sessions -> the UAG or Connection Server name (+ pod), resolved by the backend
 * (monitored components' DNS, then reverse DNS). Cached for the page's life; the IP stays available for tooltips. */
import { useEffect, useState } from "react";
import { api } from "../api/client";

export type GatewayInfo = { label: string; sub: string | null; ip: string | null; kind: "uag" | "cs" | "direct" | "unmatched" | "unknown" | string };
const cache = new Map<string, GatewayInfo>();
const pending = new Set<string>();
let version = 0;
const subs = new Set<(v: number) => void>();

export function gwInfo(key: string | null | undefined): GatewayInfo | undefined {
  return key ? cache.get(key) : undefined;
}
/** Display name for a session's gateway: resolved name, else the raw key; no gateway -> "Direct". */
export function gwLabel(key: string | null | undefined): string {
  if (!key) return "Direct";
  return cache.get(key)?.label ?? key;
}
export function gwTitle(key: string | null | undefined): string | undefined {
  const i = gwInfo(key);
  return key ? [i?.label, i?.sub, i?.ip ?? key].filter(Boolean).join(" · ") : undefined;
}

export function useGatewayNames(keys: (string | null | undefined)[]): number {
  const [v, setV] = useState(version);
  const want = [...new Set(keys.filter((k): k is string => !!k && !cache.has(k) && !pending.has(k)))].slice(0, 100);
  const sig = want.join(",");
  useEffect(() => {
    const f = (n: number) => setV(n);
    subs.add(f);
    return () => { subs.delete(f); };
  }, []);
  useEffect(() => {
    if (!want.length) return;
    want.forEach((k) => pending.add(k));
    api<{ names: Record<string, GatewayInfo> }>(`/api/reach/gateway-names?keys=${encodeURIComponent(sig)}`)
      .then((r) => { Object.entries(r.names ?? {}).forEach(([k, i]) => cache.set(k, i)); version += 1; subs.forEach((s) => s(version)); })
      .catch(() => undefined)
      .finally(() => want.forEach((k) => pending.delete(k)));
  }, [sig]); // eslint-disable-line react-hooks/exhaustive-deps
  return v;
}
