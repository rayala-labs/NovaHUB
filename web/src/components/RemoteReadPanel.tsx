import { serverLabel, convertServerStamp } from "../utils/tz";
import { useEffect, useMemo, useState } from "react";
import { fetchSessionProcesses, fetchVmServices } from "../api/client";
import type { RemoteReadResult, VmProcess, VmService } from "../types";
import { ListTable, type Col } from "./ListTable";
import { EndProcess, useHdCanEnd } from "./HelpdeskActions";
import { Skeleton } from "./Skeleton";

/* Processes / Services for a session's VM: Horizon helpdesk process data first, then a WinRM/CIM read with the configured read-only
   credential set. End process only on Horizon rows, with the admin's own Horizon login; WinRM never stops anything. When the VM
   can't be read the reason is shown instead of an empty table. */

const SOURCE = { horizon: "Horizon agent", winrm: "WinRM (read-only)" } as const;

function Reason({ r, what }: { r: RemoteReadResult<unknown>; what: string }) {
  return (
    <div className="rr-reason" role="status">
      <strong>{what} can't be shown{r.computer ? ` for ${r.computer}` : ""}.</strong>
      <span>{r.message ?? "The read failed."}</span>
      {r.notes?.length ? <ul>{r.notes.map((n) => <li key={n}>{n}</li>)}</ul> : null}
    </div>
  );
}

function useRead<T>(key: string, load: () => Promise<RemoteReadResult<T>>) {
  const [r, setR] = useState<RemoteReadResult<T> | undefined>(undefined);
  const [n, setN] = useState(0);
  useEffect(() => {
    let live = true;
    setR(undefined);
    load().then((x) => live && setR(x)).catch((e) => live && setR({ ok: false, status: "Error", message: e instanceof Error ? e.message : String(e), rows: [] }));
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, n]);
  return [r, () => setN((x) => x + 1)] as const;
}

function Head({ r, q, setQ, refresh, count }: { r: RemoteReadResult<unknown>; q: string; setQ: (s: string) => void; refresh: () => void; count: number }) {
  return (
    <div className="rr-head">
      <input className="rr-search" type="search" placeholder="Search name, PID, user…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" />
      <span className="muted small">{count} of {r.rows.length}{r.source ? ` · ${SOURCE[r.source]}` : ""}{r.computer ? ` · ${r.computer}` : ""}{r.windowsSessionId != null ? ` · Windows session ${r.windowsSessionId}` : ""}</span>
      <button type="button" className="btn btn--ghost btn--sm" onClick={refresh}>Refresh</button>
    </div>
  );
}

const match = (q: string, vals: unknown[]) => !q || vals.some((v) => v != null && String(v).toLowerCase().includes(q));

export function SessionProcesses({ sessionId, machine, user, podId, endCtx }: { sessionId: string; machine?: string | null; user?: string | null; podId?: string | null;
  endCtx?: Parameters<typeof EndProcess>[0]["ctx"] }) {
  const [r, refresh] = useRead<VmProcess>(`${sessionId}|${machine}|${podId}`, () => fetchSessionProcesses(sessionId, { machine, user, podId }));
  const [q, setQ] = useState("");
  const canEnd = useHdCanEnd() && !!endCtx && r?.source === "horizon";
  const rows = useMemo(() => (r?.rows ?? []).filter((x) => match(q.toLowerCase(), [x.name, x.processId, x.user, x.path])), [r, q]);
  if (!r) return <Skeleton rows={5} />;
  if (!r.ok) return <><Reason r={r} what="Processes" /><button type="button" className="btn btn--ghost btn--sm" onClick={refresh}>Try again</button></>;
  const tz = r.timeZoneLabel ?? serverLabel();
  const cols: Col<VmProcess>[] = [
    { key: "name", label: "Process", value: (x) => x.name },
    { key: "pid", label: "PID", value: (x) => x.processId, num: true },
    { key: "cpu", label: "CPU %", value: (x) => x.cpu ?? null, num: true },
    { key: "mem", label: "Memory (MB)", value: (x) => x.memoryMb ?? null, num: true },
    { key: "start", label: "Started", value: (x) => (x.startCt ? convertServerStamp(/\s[A-Z]{2,4}$/.test(x.startCt.trim()) ? x.startCt.trim() : `${x.startCt.trim()} ${tz}`) : null) },
    { key: "user", label: "User", value: (x) => x.user ?? null },
    { key: "path", label: "Path", value: (x) => x.path ?? null, secondary: true },
    ...(canEnd ? [{ key: "end", label: "", width: 56, value: () => null, render: (x: VmProcess) => <EndProcess p={x} ctx={endCtx!} /> } as Col<VmProcess>] : [])
  ];
  return (
    <div className="rr">
      <Head r={r} q={q} setQ={setQ} refresh={refresh} count={rows.length} />
      <ListTable id="hdk.rr.procs" rows={rows} cols={cols} rowKey={(x) => String(x.processId)} initialSort={{ key: "cpu", desc: true }} csvName="processes" empty={q ? "No process matches the search." : "No processes in this session."} />
    </div>
  );
}

export function VmServices({ machineId, machine }: { machineId: string; machine?: string | null }) {
  const [r, refresh] = useRead<VmService>(`${machineId}|${machine}`, () => fetchVmServices(machineId, machine));
  const [q, setQ] = useState("");
  const [state, setState] = useState<"all" | "Running" | "Stopped">("all");
  const rows = useMemo(() => (r?.rows ?? []).filter((x) => (state === "all" || x.state === state) && match(q.toLowerCase(), [x.name, x.displayName, x.account, x.processId])), [r, q, state]);
  if (!r) return <Skeleton rows={5} />;
  if (!r.ok) return <><Reason r={r} what="Services" /><button type="button" className="btn btn--ghost btn--sm" onClick={refresh}>Try again</button></>;
  const cols: Col<VmService>[] = [
    { key: "display", label: "Service", value: (x) => x.displayName || x.name },
    { key: "name", label: "Name", value: (x) => x.name },
    { key: "state", label: "State", value: (x) => x.state, render: (x) => <span className={"sv-pill sv-pill--" + (x.state === "Running" ? "ok" : x.startMode === "Auto" ? "warn" : "unknown")}>{x.state}</span> },
    { key: "mode", label: "Start type", value: (x) => x.startMode },
    { key: "account", label: "Log on as", value: (x) => x.account },
    { key: "pid", label: "PID", value: (x) => x.processId || null, num: true, secondary: true }
  ];
  return (
    <div className="rr">
      <Head r={r} q={q} setQ={setQ} refresh={refresh} count={rows.length} />
      <div className="hd-seg rr-seg" role="tablist" aria-label="Service state">
        {(["all", "Running", "Stopped"] as const).map((k) => <button key={k} type="button" role="tab" aria-selected={state === k} className={state === k ? "is-on" : ""} onClick={() => setState(k)}>{k === "all" ? "All" : k}</button>)}
      </div>
      <ListTable id="hdk.rr.svcs" rows={rows} cols={cols} rowKey={(x) => x.name} initialSort={{ key: "display" }} csvName={"services-" + (machine ?? machineId)} empty="No service matches." />
    </div>
  );
}
