import type { ComponentDetail, ReachGeFederation, ReachGeRow } from "../api/reachTypes";

const fmtN = (v: number | null | undefined) => (v == null ? "–" : v.toLocaleString());

/** One Global Entitlement, from the global-sessions view (no backend page for GEs). */
export function geDetail(fed: ReachGeFederation, ge: ReachGeRow, updatedCt: string | null): ComponentDetail {
  // Env from the member Pods' stored Env; the header shows the Pods' names once, then the Env.
  const envs = ge.envs?.length ? ge.envs : [fed.env || (fed.restricted ? "Restricted" : "Standard")];
  const pods = ge.podNames?.length ? ge.podNames : (fed.pods ?? []).map((p) => p.podName);
  const read = (fed.pods ?? []).filter((p) => p.availability === "ok").length;
  const cap = ge.capacity;
  const app = /app/i.test(ge.kind);
  return {
    kind: "ge", id: ge.id, name: ge.name, level: fed.level, env: envs.join(" / "), pod: pods.join(", ") || fed.label, pollerData: true,
    updatedCt, sessionField: "globalEntitlement", sessionValues: [ge.name, ge.id],
    // The Sessions tab finds this GE's sessions by its local pools (or application pools) on every pod, from this same read.
    sessionPools: ge.sessionPools ?? ge.poolIds ?? [], sessionApps: ge.sessionApps ?? [], sessionSource: "Cloud Pod global sessions", historyPrefix: `ge:${ge.id.toLowerCase()}:`, openAlarms: 0, links: [], config: [],
    overview: [
      { label: "Sessions", value: ge.sessions.toLocaleString() },
      { label: "Connected", value: ge.connected.toLocaleString() },
      { label: "Disconnected", value: ge.disconnected.toLocaleString() },
      { label: "Pods", value: String(ge.byPod.length) },
      ...(cap ? [{ label: app ? "Farms" : "Local pools", value: String(cap.pools) }] : []),
      ...(cap && !app ? [
        { label: "Configured", value: fmtN(cap.machines) },
        { label: "Available", value: fmtN(cap.available) },
        { label: "In use", value: fmtN(cap.inUse) },
        { label: "% used", value: cap.usedPercent == null ? "–" : `${cap.usedPercent}%` }] : []),
      ...ge.protocols.slice(0, 3).map((p) => ({ label: p.label, value: p.count.toLocaleString() }))
    ],
    health: [{ label: fed.pods?.length ? `Federation · ${read} of ${fed.pods.length} pods read` : "Federation", level: fed.level, code: "federation" }],
    members: {
      title: "Sessions by Pod", columns: ["Pod", "Sessions"], truncated: false,
      rows: ge.byPod.map((p) => ({ cells: [p.podName, String(p.sessions)], kind: "pod", id: p.podId }))
    }
  };
}

