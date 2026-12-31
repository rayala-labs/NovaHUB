import { useCallback, useEffect, useMemo, useState } from "react";
import { fetchReachCapacity } from "../api/client";
import type {
  ReachCapacityPod,
  ReachCapacityResponse,
  ReachDatastoreRow,
  ReachFarmRow,
  ReachFlag,
  ReachImageRef,
  ReachLevel,
  ReachList,
  ReachPoolRow,
  ReachProblemMachine,
  ReachRdsHostRow
} from "../api/reachTypes";
import { navigateTo } from "../navBus";

/** "pools" and "farms" (Farms plus their RDS hosts) are the Infrastructure tabs; "provisioning" and "rds" serve old links. */
export type CapacityView = "machines" | "provisioning" | "pools" | "farms" | "rds" | "datastores";

const TITLES: Record<CapacityView, string> = {
  machines: "Problem machines",
  provisioning: "Pools & Farms",
  rds: "RDS hosts",
  pools: "Desktop Pools",
  farms: "RDS Farms",
  datastores: "Datastores"
};

const WORD: Record<ReachLevel, string> = { ok: "OK", warn: "Warn", down: "Down", unknown: "-" };

function levelPill(level?: ReachLevel | null): string {
  if (level === "ok") return "pill pill--ok";
  if (level === "warn") return "pill pill--warn";
  if (level === "down") return "pill pill--error";
  return "pill";
}

const RANK: Record<ReachLevel, number> = { down: 3, warn: 2, unknown: 1, ok: 0 };

function dash(v?: string | number | null): string {
  return v == null || v === "" ? "-" : String(v);
}

function pct(v?: number | null): string {
  return v == null ? "-" : `${Math.round(v * 10) / 10}%`;
}

function gb(v?: number | null): string {
  if (v == null) return "-";
  return v >= 1024 ? `${(v / 1024).toFixed(1)} TB` : `${Math.round(v)} GB`;
}

function stateText(s?: string | null): string {
  return s ? s.replace(/_/g, " ").toLowerCase() : "-";
}

function Flags({ flags }: { flags: ReachFlag[] }) {
  if (!flags.length) return <span className="muted">-</span>;
  return (
    <span className="cap-flags">
      {flags.map((f) => (
        <span key={f.code} className={`infra-chip infra-chip--${f.level === "unknown" ? "none" : f.level}`}>
          {f.label}
        </span>
      ))}
    </span>
  );
}

function Img({ img, part }: { img?: ReachImageRef | null; part: "vm" | "snap" }) {
  if (!img) return <span className="muted">-</span>;
  const name = part === "vm" ? img.parentVm : img.snapshot;
  const id = part === "vm" ? img.parentVmId : img.snapshotId;
  if (!name && !id) return <span className="muted">-</span>;
  return (
    <span title={id ?? undefined} className={name ? undefined : "muted"}>
      {name ?? id}
    </span>
  );
}

type PodRow<T> = { pod: ReachCapacityPod; row: T };

function collect<T>(pods: ReachCapacityPod[], pick: (p: ReachCapacityPod) => ReachList<T>): PodRow<T>[] {
  const out: PodRow<T>[] = [];
  for (const pod of pods) for (const row of pick(pod).items ?? []) out.push({ pod, row });
  return out;
}

function ListNotes<T>({ pods, pick, label }: { pods: ReachCapacityPod[]; pick: (p: ReachCapacityPod) => ReachList<T>; label: string }) {
  const notes = pods
    .map((pod) => ({ pod, list: pick(pod) }))
    .filter(({ pod, list }) => pod.availability === "not-connected" || list.availability !== "ok" || list.note || list.verify);
  if (!notes.length) return null;
  return (
    <ul className="cap-notes small">
      {notes.map(({ pod, list }) => {
        const cls =
          list.availability === "error" ? "infra-note infra-note--error" : list.availability === "not-permitted" ? "infra-note infra-note--not-permitted" : "infra-note";
        const text =
          pod.availability === "not-connected"
            ? pod.note ?? "Not connected. Connect this Pod in Settings."
            : list.note ?? (list.availability === "ok" ? null : "Not available.");
        return (
          <li key={pod.podId} className={cls}>
            <strong>{pod.podName}</strong> {label}: {text ?? `${list.items.length} read`}
            {list.verify && list.sourcePath ? (
              <span className="muted" title="Unverified endpoint">
                {" "}
                (verify: {list.sourcePath.split("?")[0]})
              </span>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

function matches(filter: string, parts: (string | number | null | undefined)[]): boolean {
  const f = filter.trim().toLowerCase();
  if (!f) return true;
  return parts.filter((x) => x != null).join(" ").toLowerCase().includes(f);
}

function sortByLevel<T extends { level: ReachLevel }>(rows: PodRow<T>[]): PodRow<T>[] {
  return [...rows].sort((a, b) => RANK[b.row.level] - RANK[a.row.level]);
}

function openMachine(m: ReachProblemMachine) {
  navigateTo({ tab: "machines", machineFocus: { id: m.id, name: m.name } });
}

function MachinesTable({ rows }: { rows: PodRow<ReachProblemMachine>[] }) {
  return (
    <div className="table-wrap">
      <table className="data-table cap-table">
        <thead>
          <tr>
            <th>Pod</th>
            <th>Machine</th>
            <th>State</th>
            <th>Pool</th>
            <th>Host</th>
            <th>vCenter</th>
            <th>OS</th>
            <th>Agent</th>
            <th>Maint</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map(({ pod, row: m }) => (
            <tr key={`${pod.podId}:${m.id}`}>
              <td>{pod.podName}</td>
              <td>{m.name}</td>
              <td>
                <span className={levelPill(m.level)}>{stateText(m.state)}</span>
              </td>
              <td>{dash(m.pool ?? m.poolId)}</td>
              <td>{dash(m.host)}</td>
              <td>{dash(m.vCenter)}</td>
              <td>{dash(m.os)}</td>
              <td>{dash(m.agentVersion)}</td>
              <td>{m.maintenance ? "Yes" : "-"}</td>
              <td>
                <button
                  type="button"
                  className="btn btn--ghost cap-btn"
                  disabled={!m.canOpenDetail}
                  title={m.canOpenDetail ? "Open Machine detail" : "Not available on this pod"}
                  onClick={() => openMachine(m)}
                >
                  Open
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function PoolsTable({ rows }: { rows: PodRow<ReachPoolRow>[] }) {
  return (
    <div className="table-wrap">
      <table className="data-table cap-table">
        <thead>
          <tr>
            <th>Pod</th>
            <th>Desktop Pool</th>
            <th>Status</th>
            <th>Type</th>
            <th>Provisioning</th>
            <th>Image</th>
            <th>Snapshot</th>
            <th>Pending</th>
            <th>Last error</th>
            <th title="Free share of machines (floating Pools)">Free</th>
            <th>Problem</th>
            <th>Flags</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ pod, row: p }) => (
            <tr key={`${pod.podId}:${p.id}`}>
              <td>{pod.podName}</td>
              <td title={p.id}>{p.name}</td>
              <td>
                <span className={levelPill(p.level)}>{WORD[p.level]}</span>
              </td>
              <td>{[p.type, p.source].filter(Boolean).join(" / ").toLowerCase().replace(/_/g, " ") || "-"}</td>
              <td>{p.provisioningEnabled == null ? "-" : p.provisioningEnabled ? "On" : "Off"}</td>
              <td>
                <Img img={p.image} part="vm" />
              </td>
              <td>
                <Img img={p.image} part="snap" />
              </td>
              <td>
                {p.pendingImage ? <Img img={p.pendingImage} part="snap" /> : null}
                {p.imageState ? <span className="muted small"> {stateText(p.imageState)}</span> : p.pendingImage ? null : <span className="muted">-</span>}
              </td>
              <td className="cap-error" title={p.lastError ?? undefined}>
                {p.lastError ? (
                  <>
                    {p.lastError}
                    {p.lastErrorCt ? <span className="muted small"> {p.lastErrorCt}</span> : null}
                  </>
                ) : (
                  <span className="muted">-</span>
                )}
              </td>
              <td title={p.machines != null ? `${p.sessions ?? "-"} sessions on ${p.machines} machines` : undefined}>{pct(p.freePercent)}</td>
              <td>{dash(p.problemMachines)}</td>
              <td>
                <Flags flags={p.flags} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FarmsTable({ rows }: { rows: PodRow<ReachFarmRow>[] }) {
  return (
    <div className="table-wrap">
      <table className="data-table cap-table">
        <thead>
          <tr>
            <th>Pod</th>
            <th>RDS Farm</th>
            <th>Status</th>
            <th>Provisioning</th>
            <th>Image</th>
            <th>Snapshot</th>
            <th>Pending</th>
            <th>Last error</th>
            <th>Hosts</th>
            <th title="RDS hosts not on the Farm snapshot">Off snapshot</th>
            <th>Sessions</th>
            <th>Flags</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ pod, row: f }) => (
            <tr key={`${pod.podId}:${f.id}`}>
              <td>{pod.podName}</td>
              <td title={f.id}>{f.name}</td>
              <td>
                <span className={levelPill(f.level)}>{WORD[f.level]}</span>
              </td>
              <td>{f.provisioningEnabled == null ? "-" : f.provisioningEnabled ? "On" : "Off"}</td>
              <td>
                <Img img={f.image} part="vm" />
              </td>
              <td>
                <Img img={f.image} part="snap" />
              </td>
              <td>
                {f.pendingImage ? <Img img={f.pendingImage} part="snap" /> : null}
                {f.imageState ? <span className="muted small"> {stateText(f.imageState)}</span> : f.pendingImage ? null : <span className="muted">-</span>}
              </td>
              <td className="cap-error" title={f.lastError ?? undefined}>
                {f.lastError ? (
                  <>
                    {f.lastError}
                    {f.lastErrorCt ? <span className="muted small"> {f.lastErrorCt}</span> : null}
                  </>
                ) : (
                  <span className="muted">-</span>
                )}
              </td>
              <td>{f.hosts}</td>
              <td>{f.hostsOnOtherSnapshot || "-"}</td>
              <td>{dash(f.sessions)}</td>
              <td>
                <Flags flags={f.flags} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RdsTable({ rows, max }: { rows: PodRow<ReachRdsHostRow>[]; max: number }) {
  return (
    <div className="table-wrap">
      <table className="data-table cap-table">
        <thead>
          <tr>
            <th>Pod</th>
            <th>RDS host</th>
            <th>Farm</th>
            <th>State</th>
            <th title={`Warn at or above ${max}%`}>Load</th>
            <th>Sessions</th>
            <th>CPU</th>
            <th>Memory</th>
            <th>Load pref.</th>
            <th>Snapshot</th>
            <th>Agent</th>
            <th>Flags</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ pod, row: h }) => (
            <tr key={`${pod.podId}:${h.id}`}>
              <td>{pod.podName}</td>
              <td>{h.name}</td>
              <td>{dash(h.farm ?? h.farmId)}</td>
              <td>
                <span className={levelPill(h.level)}>{stateText(h.state)}</span>
              </td>
              <td title={h.loadSource ? `From ${h.loadSource}` : undefined}>
                <span className="cap-bar" aria-hidden="true">
                  <span className={`cap-bar__fill cap-bar__fill--${(h.loadPercent ?? 0) >= max ? "warn" : "ok"}`} style={{ width: `${Math.min(100, Math.max(0, h.loadPercent ?? 0))}%` }} />
                </span>
                {pct(h.loadPercent)}
              </td>
              <td>
                {dash(h.sessions)}
                {h.maxSessions != null ? <span className="muted"> / {h.maxSessions}</span> : null}
              </td>
              <td>{pct(h.cpuPercent)}</td>
              <td>{pct(h.memoryPercent)}</td>
              <td>{h.loadPreference ? stateText(h.loadPreference) : "-"}</td>
              <td title={h.snapshotId ?? undefined}>
                {h.snapshot ?? h.snapshotId ?? "-"}
                {h.snapshotDrift ? <span className="infra-chip infra-chip--warn cap-inline">drift</span> : null}
              </td>
              <td>{dash(h.agentVersion)}</td>
              <td>
                <Flags flags={h.flags} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DatastoreTable({ rows, min }: { rows: PodRow<ReachDatastoreRow>[]; min: number }) {
  return (
    <div className="table-wrap">
      <table className="data-table cap-table">
        <thead>
          <tr>
            <th>Pod</th>
            <th>Datastore</th>
            <th>vCenter</th>
            <th>Type</th>
            <th>Capacity</th>
            <th>Free</th>
            <th title={`Warn below ${min}%`}>Free %</th>
            <th>Status</th>
            <th>Used by</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ pod, row: d }) => (
            <tr key={`${pod.podId}:${d.id}`}>
              <td>{pod.podName}</td>
              <td title={d.id}>{d.name}</td>
              <td>{dash(d.vCenter)}</td>
              <td>{dash(d.type)}</td>
              <td>{gb(d.capacityGb)}</td>
              <td>{gb(d.freeGb)}</td>
              <td>
                <span className={levelPill(d.level)}>{pct(d.freePercent)}</span>
              </td>
              <td>{dash(d.status)}</td>
              <td className="cap-usedby" title={d.usedBy.join(", ")}>
                {d.usedBy.length ? d.usedBy.join(", ") : <span className="muted">-</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ReachCapacityPanel({ view }: { view: CapacityView }) {
  const [data, setData] = useState<ReachCapacityResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [podId, setPodId] = useState("all");
  const [filter, setFilter] = useState("");
  const [issuesOnly, setIssuesOnly] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      setData(await fetchReachCapacity());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load capacity");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const pods = useMemo(() => (data?.pods ?? []).filter((p) => podId === "all" || p.podId === podId), [data, podId]);
  const keep = useCallback(<T extends { level: ReachLevel }>(r: PodRow<T>) => !issuesOnly || r.row.level === "warn" || r.row.level === "down", [issuesOnly]);

  const machines = useMemo(
    () => collect(pods, (p) => p.problemMachines).filter((r) => matches(filter, [r.pod.podName, r.row.name, r.row.state, r.row.pool, r.row.host, r.row.vCenter])),
    [pods, filter]
  );
  const poolRows = useMemo(
    () => sortByLevel(collect(pods, (p) => p.pools).filter(keep).filter((r) => matches(filter, [r.pod.podName, r.row.name, r.row.image?.parentVm, r.row.image?.snapshot, r.row.lastError, ...r.row.flags.map((f) => f.label)]))),
    [pods, filter, keep]
  );
  const farmRows = useMemo(
    () => sortByLevel(collect(pods, (p) => p.farms).filter(keep).filter((r) => matches(filter, [r.pod.podName, r.row.name, r.row.image?.parentVm, r.row.image?.snapshot, r.row.lastError, ...r.row.flags.map((f) => f.label)]))),
    [pods, filter, keep]
  );
  const rdsRows = useMemo(
    () => sortByLevel(collect(pods, (p) => p.rdsHosts).filter(keep).filter((r) => matches(filter, [r.pod.podName, r.row.name, r.row.farm, r.row.state]))),
    [pods, filter, keep]
  );
  const dsRows = useMemo(
    () => sortByLevel(collect(pods, (p) => p.datastores).filter(keep).filter((r) => matches(filter, [r.pod.podName, r.row.name, r.row.vCenter, ...r.row.usedBy]))),
    [pods, filter, keep]
  );

  const t = data?.totals;
  const th = data?.thresholds;
  const empty = (n: number, what: string) => (n === 0 && !busy ? <p className="small infra-empty">No {what}{filter || issuesOnly ? " match the filter" : ""}.</p> : null);

  return (
    <div className="panel infra-page cap-panel">
      <div className="panel__toolbar">
        <h2 className="panel__title">{TITLES[view]}</h2>
        {t ? (
          <span className="cap-totals small">
            <span className={t.problemMachines ? (t.problemMachinesDown ? "pill pill--error" : "pill pill--warn") : "pill pill--ok"} title="Problem machines across Pods">
              {t.problemMachines} problem machines
            </span>
            <span className={t.poolsFlagged + t.farmsFlagged ? "pill pill--warn" : "pill pill--ok"}>{t.poolsFlagged + t.farmsFlagged} Pools/Farms flagged</span>
            <span className={t.rdsHostsHot ? "pill pill--warn" : "pill pill--ok"}>{t.rdsHostsHot} RDS hosts</span>
            <span className={t.datastoresLow ? "pill pill--warn" : "pill pill--ok"}>{t.datastoresLow} datastores</span>
          </span>
        ) : null}
        {data ? <span className="muted small">Updated {data.generatedAtCt}</span> : null}
        <div className="panel__actions">
          <select className="input cap-select" value={podId} onChange={(e) => setPodId(e.target.value)} aria-label="Pod">
            <option value="all">All Pods</option>
            {(data?.pods ?? []).map((p) => (
              <option key={p.podId} value={p.podId}>
                {p.podName}
                {p.availability === "not-connected" ? " (not connected)" : ""}
              </option>
            ))}
          </select>
          <input className="input" placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />
          {view !== "machines" ? (
            <label className="small cap-check">
              <input type="checkbox" checked={issuesOnly} onChange={(e) => setIssuesOnly(e.target.checked)} /> Issues only
            </label>
          ) : null}
          <button type="button" className="btn btn--primary" onClick={() => void load()} disabled={busy}>
            {busy ? "Refreshing." : "Refresh"}
          </button>
        </div>
      </div>
      {error ? <div className="error banner">{error}</div> : null}

      {view === "machines" ? (
        <>
          <ListNotes pods={pods} pick={(p) => p.problemMachines} label="machines" />
          <MachinesTable rows={machines} />
          {empty(machines.length, "problem machines")}
        </>
      ) : null}

      {view === "pools" ? (
        <>
          <ListNotes pods={pods} pick={(p) => p.pools} label="Desktop Pools" />
          <PoolsTable rows={poolRows} />
          {empty(poolRows.length, "Desktop Pools")}
        </>
      ) : null}

      {view === "farms" ? (
        <>
          <h3 className="cap-h">
            RDS Farms<span className="muted infra-count"> {farmRows.length}</span>
          </h3>
          <ListNotes pods={pods} pick={(p) => p.farms} label="RDS Farms" />
          <FarmsTable rows={farmRows} />
          {empty(farmRows.length, "RDS Farms")}
          <h3 className="cap-h">
            RDS hosts<span className="muted infra-count"> {rdsRows.length}</span>
          </h3>
          <ListNotes pods={pods} pick={(p) => p.rdsHosts} label="RDS hosts" />
          <RdsTable rows={rdsRows} max={th?.rdsHostLoadPercentMax ?? 90} />
          {empty(rdsRows.length, "RDS hosts")}
        </>
      ) : null}

      {view === "provisioning" ? (
        <>
          <h3 className="cap-h">
            Desktop Pools<span className="muted infra-count"> {poolRows.length}</span>
          </h3>
          <ListNotes pods={pods} pick={(p) => p.pools} label="Desktop Pools" />
          <PoolsTable rows={poolRows} />
          {empty(poolRows.length, "Desktop Pools")}
          <h3 className="cap-h">
            RDS Farms<span className="muted infra-count"> {farmRows.length}</span>
          </h3>
          <ListNotes pods={pods} pick={(p) => p.farms} label="RDS Farms" />
          <FarmsTable rows={farmRows} />
          {empty(farmRows.length, "RDS Farms")}
        </>
      ) : null}

      {view === "rds" ? (
        <>
          <ListNotes pods={pods} pick={(p) => p.rdsHosts} label="RDS hosts" />
          <RdsTable rows={rdsRows} max={th?.rdsHostLoadPercentMax ?? 90} />
          {empty(rdsRows.length, "RDS hosts")}
        </>
      ) : null}

      {view === "datastores" ? (
        <>
          <ListNotes pods={pods} pick={(p) => p.datastores} label="datastores" />
          <DatastoreTable rows={dsRows} min={th?.datastoreFreePercentMin ?? 10} />
          {empty(dsRows.length, "datastores")}
        </>
      ) : null}

      {th ? (
        <p className="muted small infra-foot">
          Times in{" "}
          {data?.timeZoneLabel}.
        </p>
      ) : null}
    </div>
  );
}
