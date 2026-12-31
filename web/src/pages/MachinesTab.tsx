/** The Machines tab on a Desktop Pool / RDS Farm: every machine with a state pill, state chips that filter (including "Problems"),
 * search, sortable columns; double-click or Enter opens the machine. Read-only. */
import { useEffect, useMemo, useState } from "react";
import { fetchComponentMachines, type PoolMachineRow } from "../api/client";
import { ListTable, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { detailHref } from "../nav";
import { hdHref, userHref } from "../utils/sessionLinks";

const pillCls = (r: PoolMachineRow) => `es-pill ${r.level === "ok" ? "is-ok" : r.level === "down" ? "is-down" : r.level === "warn" ? "is-warn" : "is-off"}`;
const PROBLEMS = "Problems";

export function MachinesTab({ kind, id }: { kind: "pool" | "farm"; id: string }) {
  const [data, setData] = useState<{ rows: PoolMachineRow[]; counts: { status: string; count: number }[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [chip, setChip] = useState<string | null>(null);
  const [q, setQ] = useState("");
  useEffect(() => {
    let stop = false;
    fetchComponentMachines(kind, id).then((r) => !stop && setData(r)).catch((e: Error) => !stop && setError(e.message));
    return () => { stop = true; };
  }, [kind, id]);
  const open = (r: PoolMachineRow) => (kind === "farm" ? detailHref("rds", r.id) : hdHref("machine", r.id));
  const cols = useMemo<Col<PoolMachineRow>[]>(() => [
    { key: "name", label: kind === "farm" ? "RDS host" : "Machine", value: (r) => r.name, render: (r) => <a className="rl-link" href={open(r)}>{r.name}</a> },
    { key: "status", label: "State", value: (r) => r.status, render: (r) => <span className={pillCls(r)} title={r.state ?? undefined}>{r.status}</span> },
    ...(kind === "pool"
      ? [{ key: "user", label: "User", value: (r: PoolMachineRow) => r.user, render: (r: PoolMachineRow) => (r.user ? <a className="rl-link" href={userHref(r.user) ?? undefined}>{r.user}</a> : "–") } as Col<PoolMachineRow>,
         { key: "host", label: "ESXi host", value: (r: PoolMachineRow) => r.host } as Col<PoolMachineRow>,
         { key: "ds", label: "Datastore", value: (r: PoolMachineRow) => r.datastore, secondary: true } as Col<PoolMachineRow>]
      : [{ key: "sessions", label: "Sessions", num: true, value: (r: PoolMachineRow) => r.sessions, render: (r: PoolMachineRow) => (r.sessions == null ? "–" : r.maxSessions ? `${r.sessions} / ${r.maxSessions}` : String(r.sessions)) } as Col<PoolMachineRow>]),
    { key: "agent", label: "Agent", value: (r) => r.agentVersion },
    { key: "session", label: "Session", value: (r) => (r.user ? "Open" : null), render: (r) => (r.user && kind === "pool" ? <a className="rl-link" href={userHref(r.user) ?? undefined}>Open</a> : "–") }
  ], [kind]); // eslint-disable-line react-hooks/exhaustive-deps
  if (error) return <div className="card muted small">{error}</div>;
  if (!data) return <Skeleton rows={6} />;
  const all = data.rows ?? [];
  const problems = all.filter((r) => r.level === "down" || r.level === "warn").length;
  const term = q.trim().toLowerCase();
  const rows = all.filter((r) => (!chip || (chip === PROBLEMS ? r.level === "down" || r.level === "warn" : r.status === chip))
    && (!term || [r.name, r.user, r.host, r.agentVersion, r.status].some((v) => (v ?? "").toLowerCase().includes(term))));
  const chips = [{ status: "All", count: all.length }, ...(problems ? [{ status: PROBLEMS, count: problems }] : []), ...(data.counts ?? [])];
  return (
    <>
      <div className="mt-chips" role="toolbar" aria-label="Filter by state">
        {chips.map((c) => {
          const on = (c.status === "All" && !chip) || chip === c.status;
          return (
            <button key={c.status} type="button" className={`mt-chip${on ? " is-on" : ""}`} aria-pressed={on} onClick={() => setChip(c.status === "All" || on ? null : c.status)}>
              {c.status} <b>{c.count.toLocaleString()}</b>
            </button>
          );
        })}
        <input className="input mt-search" type="search" placeholder="Search machines" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search machines" />
      </div>
      <ListTable id={`cp.machines.${kind}`} rows={rows} cols={cols} rowKey={(r) => r.id} initialSort={{ key: "name" }} csvName={`${kind}-machines`} rowHref={open}
        empty={all.length ? "No machines match." : "No machines in this " + (kind === "farm" ? "farm." : "pool.")} />
    </>
  );
}
