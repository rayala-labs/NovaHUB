import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { UserCell } from "../components/UserCell";
import { fetchApplications, fetchMachines, fetchSessions, peek } from "../api/client";
import { Donut, type Slice } from "../charts/Donut";
import { ListHead, ListTable, StatusIcon, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { useCan } from "../appAuthContext";
import { detailHref, podDetailHref } from "../nav";
import { envMatch, useScope } from "../scope";
import type { ApplicationRow, MachineRow, SessionRow } from "../types";
import { poll, same } from "../utils/poll";
import { publishEnvCount } from "../utils/envCounts";
import { REFRESH_MS } from "../utils/reachData";
import { applicationSessionCounter } from "../utils/applicationSessions";

/** Machine states that need a look (Horizon REST machine states). */
export const PROBLEM_STATES = new Set([
  "AGENT_UNREACHABLE", "AGENT_ERROR", "AGENT_CONFIG_ERROR", "AGENT_DRAIN_MODE", "AGENT_DRAIN_UNTIL_RESTART", "ERROR", "PROVISIONING_ERROR",
  "PROTOCOL_FAILURE", "DOMAIN_FAILURE", "UNKNOWN", "ALREADY_USED", "INVALID_IP", "DELETING", "UNASSIGNED_USER_CONNECTED", "UNASSIGNED_USER_DISCONNECTED"
]);
export function machineLevel(state?: string): "ok" | "warn" | "down" | "unknown" {
  const s = (state ?? "").toUpperCase();
  if (!s) return "unknown";
  if (PROBLEM_STATES.has(s)) return s.startsWith("AGENT_UN") || s.includes("ERROR") || s.includes("FAILURE") ? "down" : "warn";
  if (s === "MAINTENANCE" || s.includes("PROVISION") || s === "CUSTOMIZING" || s === "WAITING_FOR_AGENT") return "warn";
  return "ok";
}
const pretty = (s?: string) => (s ? s.replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase()) : "–");

/** Every value is a slice (the Donut folds the tail into "Other", so the total stays the real total). `raw` keeps names as Horizon
 * has them: farm names are not enum words ("RDS-A01-RemoteApps", not "Rds-a01-remoteapps"). */
function topSlices(values: (string | undefined)[], raw = false): Slice[] {
  const m = new Map<string, number>();
  values.forEach((v) => m.set(v || "–", (m.get(v || "–") ?? 0) + 1));
  return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ key: k, label: raw ? k : pretty(k), count: n }));
}

function useList<T>(fn: () => Promise<T[]>, countKey: string) {
  const [rows, setRows] = useState<T[] | undefined>(() => peek(fn));
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      const r = await fn();
      setRows((p) => same(p, r));
      publishEnvCount(countKey, r.length);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [fn, countKey]);
  useEffect(() => {
    void load();
    return poll(() => void load(), REFRESH_MS);
  }, [load]);
  return { rows, error, load };
}

const userHref = (u: string) => `#/helpdesk/user/${encodeURIComponent(u)}`;

/** Pod and Env columns for lists merged from every pod. */
export function podEnvCols<T extends { podId?: string; podName?: string; env?: string }>(): Col<T>[] {
  return [
    { key: "pod", label: "Pod", value: (r) => r.podName, render: (r) => (r.podId ? <a className="rl-link" href={detailHref("pod", r.podId)}>{r.podName ?? r.podId}</a> : r.podName ?? "–") },
    { key: "env", label: "Env", value: (r) => r.env }
  ];
}

/** The header's Env / Pod scope applied to rows tagged with their pod. */
function useScoped<T extends { podId?: string; env?: string }>(rows: T[]): T[] {
  const scope = useScope();
  return rows.filter((r) => (scope.env === "all" || !r.env || envMatch(scope.env, r.env)) && (scope.pod === "all" || !r.podId || r.podId === scope.pod));
}

export function MachinesList() {
  const { rows, error, load } = useList<MachineRow>(fetchMachines, "machines");
  const [state, setState] = useState<string | null>(null);
  const exp = useRef<(() => void) | null>(null);
  const list = useScoped(rows ?? []);
  const shown = state ? list.filter((m) => (m.state || "–") === state) : list;
  const cols: Col<MachineRow>[] = [
    { key: "status", label: "", value: (r) => ({ down: 0, warn: 1, ok: 2, unknown: 3 })[machineLevel(r.state)], render: (r) => <StatusIcon level={machineLevel(r.state)} />, width: 36 },
    { key: "name", label: "Name", value: (r) => r.name, render: (r) => <a className="rl-link" href={podDetailHref("machine", r.id, r.podId)}>{r.name ?? r.id}</a> },
    ...podEnvCols<MachineRow>(),
    { key: "dns", label: "DNS Name", value: (r) => r.dnsName, secondary: true },
    { key: "user", label: "User", value: (r) => r.userName, render: (r) => <UserCell r={r} href={r.userName ? userHref(r.userName) : null} /> },
    { key: "pool", label: "Pool", value: (r) => r.poolName, render: (r) => (r.desktopPoolId ? <a className="rl-link" href={detailHref("pool", r.desktopPoolId)}>{r.poolName ?? r.desktopPoolId}</a> : r.poolName ?? "–") },
    { key: "state", label: "State", value: (r) => pretty(r.state) },
    { key: "agent", label: "Agent", value: (r) => r.agentVersion },
    { key: "os", label: "OS", value: (r) => r.operatingSystem, secondary: true },
    { key: "host", label: "Host", value: (r) => r.hostName, secondary: true },
    { key: "power", label: "Power", value: (r) => pretty(r.powerState), secondary: true },
    { key: "maint", label: "Maintenance", value: (r) => (r.inMaintenanceMode ? "Yes" : "No"), secondary: true }
  ];
  return (
    <div className="rl">
      <ListHead title="Machines" onRefresh={() => void load()} onExport={() => exp.current?.()} />
      {error && !rows ? <p className="error banner">{error}</p> : null}
      {!rows ? <Skeleton variant="page" /> : (
        <>
          <div className="rl-charts">
            <Donut title="State" slices={topSlices(list.map((m) => m.state))} onSlice={setState} />
            <Donut title="Agent version" slices={topSlices(list.map((m) => m.agentVersion), true)} />
          </div>
          <ListTable id="env.machines" rows={shown} cols={cols} rowKey={(r) => (r.podId ?? "") + "|" + r.id} initialSort={{ key: "status" }} csvName="machines" exportRef={exp}
            tools={state ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setState(null)}>State: {pretty(state)} ✕</button> : null} />
        </>
      )}
    </div>
  );
}

export function ApplicationsList() {
  const can = useCan();
  const { rows, error, load } = useList<ApplicationRow>(fetchApplications, "applications");
  // Sessions of every pod (CPA), so each pod's application counts its own sessions
  const [sessions, setSessions] = useState<SessionRow[] | undefined>(() => peek(() => fetchSessions(true)));
  useEffect(() => { fetchSessions(true).then((s) => setSessions((p) => same(p, s))).catch(() => undefined); }, []);
  const [farm, setFarm] = useState<string | null>(null);
  const exp = useRef<(() => void) | null>(null);
  const list = useScoped(rows ?? []);
  const appSessions = useMemo(() => applicationSessionCounter(sessions ?? []), [sessions]);
  const shown = farm ? list.filter((a) => (a.farmName || "–") === farm) : list;
  const cols: Col<ApplicationRow>[] = [
    { key: "name", label: "Application", value: (r) => r.displayName ?? r.name, render: (r) => <a className="rl-link" href={podDetailHref("app", r.id, r.podId)}>{r.displayName ?? r.name}</a> },
    ...podEnvCols<ApplicationRow>(),
    { key: "farm", label: "Farm", value: (r) => r.farmName, render: (r) => (r.farmId && can("capacity.read") ? <a className="rl-link" href={detailHref("farm", r.farmId)} title={r.farmName ? undefined : r.farmId}>{r.farmName ?? "Unnamed farm"}</a> : r.farmName ?? "–") },
    { key: "enabled", label: "Enabled", value: (r) => (r.enabled == null ? null : r.enabled ? "Yes" : "No") },
    { key: "sessions", label: "Sessions", value: appSessions, num: true },
    { key: "version", label: "Version", value: (r) => r.version, secondary: true },
    { key: "publisher", label: "Publisher", value: (r) => r.publisher, secondary: true },
    { key: "path", label: "Path", value: (r) => r.executablePath, secondary: true },
    { key: "protocol", label: "Protocol", value: (r) => r.defaultDisplayProtocol, secondary: true }
  ];
  return (
    <div className="rl">
      <ListHead title="Applications" onRefresh={() => void load()} onExport={() => exp.current?.()} />
      {error && !rows ? <p className="error banner">{error}</p> : null}
      {!rows ? <Skeleton variant="page" /> : (
        <>
          <div className="rl-charts">
            <Donut title="By farm" slices={topSlices(list.map((a) => a.farmName ?? undefined), true)} onSlice={(k) => setFarm(k === "__other" ? null : k)} />
            <Donut title="Enabled" slices={[{ key: "y", label: "Enabled", count: list.filter((a) => a.enabled !== false).length, color: "#1f9d55" }, { key: "n", label: "Disabled", count: list.filter((a) => a.enabled === false).length, color: "#8a94a6" }]} />
          </div>
          <ListTable id="env.apps" rows={shown} cols={cols} rowKey={(r) => (r.podId ?? "") + "|" + r.id} initialSort={{ key: "name" }} csvName="applications" exportRef={exp}
            tools={farm ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setFarm(null)}>Farm: {farm} ✕</button> : null} />
        </>
      )}
    </div>
  );
}
