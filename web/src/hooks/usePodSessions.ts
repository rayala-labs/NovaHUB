import { useEffect, useState } from "react";
import { fetchPodSessions, type PodSessions } from "../api/client";

/**
 * The pod Sessions / pool / farm / GE tabs and the Sessions POD filter. Shows the poller's cached rows first, then
 * refreshes through each pod's acting primary. null = still loading (never shown as 0).
 */
export function usePodSessions(pods: string[] = [], live = true): { data: PodSessions | null; refreshing: boolean; error: string | null } {
  const key = pods.join(",");
  const [data, setData] = useState<PodSessions | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let stop = false;
    const want = key ? key.split(",") : [];
    setData(null);
    setError(null);
    fetchPodSessions("cache", want)
      .then((r) => { if (!stop && r.pods.length) setData((d) => d ?? r); })
      .catch(() => undefined);
    if (live) {
      setRefreshing(true);
      fetchPodSessions("live", want)
        .then((r) => !stop && setData(r))
        .catch((e: Error) => !stop && setError(e.message))
        .finally(() => !stop && setRefreshing(false));
    }
    return () => { stop = true; };
  }, [key, live]);
  return { data, refreshing, error };
}
