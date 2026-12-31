import { useEffect, useState } from "react";
import { fetchImportedAlarms } from "../api/client";
import type { ImportedAlarms as ImportedAlarmsData } from "../api/client";

const KIND: Record<string, string> = { pool: "Pool", farm: "Farm", rdsserver: "RDS host", connectionserver: "Connection Server", eventdb: "Events DB",
  vcenter: "vCenter", uag: "UAG", gateway: "Gateway", pod: "Pod", site: "Site", app: "App", ge: "Global entitlement", host: "Host", reach: "Horizon Reach" };

/** Alarm history imported from Horizon Reach (one row per object, type and day). Read-only; never part of the live list. */
export function ImportedAlarms({ embedded = false }: { embedded?: boolean }) {
  const [open, setOpen] = useState(embedded);
  const [days, setDays] = useState(30);
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const [data, setData] = useState<ImportedAlarmsData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    let live = true;
    const t = window.setTimeout(() => {
      fetchImportedAlarms({ days, kind, q: q.trim() })
        .then((d) => { if (live) { setData(d); setError(null); } })
        .catch((e) => { if (live) setError(e instanceof Error ? e.message : "Failed to load"); });
    }, 250);
    return () => { live = false; window.clearTimeout(t); };
  }, [open, days, kind, q]);

  const body = open ? (
        <>
          <div className="panel__actions imported-alarms__bar">
            <select className="input" value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Imported window">
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
              <option value={365}>Last year</option>
              <option value={0}>All</option>
            </select>
            <select className="input" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Object type">
              <option value="">All types</option>
              {Object.entries(data?.counts ?? {}).map(([k, n]) => <option key={k} value={k}>{`${KIND[k] ?? k} (${n})`}</option>)}
            </select>
            <input className="input" placeholder="Filter" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          {error ? <div className="error banner">{error}</div> : null}
          {data && data.total === 0 ? <p className="small infra-empty">Nothing imported{days ? " in this window" : ""}.</p> : null}
          {data && data.episodes.length ? (
            <div className="table-wrap">
              <table className="data-table cap-table">
                <thead>
                  <tr><th>Level</th><th>Day</th><th>Pod</th><th>Type</th><th>Object</th><th>Alarm</th><th>First</th><th>Last</th><th>Cleared</th><th className="num">Rows</th></tr>
                </thead>
                <tbody>
                  {data.episodes.map((e) => (
                    <tr key={e.key}>
                      <td><span className={e.level === "down" ? "pill pill--error" : "pill pill--warn"}>{e.level === "down" ? "Down" : "Warn"}</span></td>
                      <td>{e.day}</td>
                      <td>{e.pod ?? <span className="muted">-</span>}</td>
                      <td>{KIND[e.kind] ?? e.kind}</td>
                      <td>{e.object}</td>
                      <td className="cap-usedby">{e.message}</td>
                      <td>{e.firstCt}</td>
                      <td>{e.lastCt}</td>
                      <td>{e.clearedCt ?? (e.active ? <span className="muted">open at import</span> : <span className="muted">-</span>)}</td>
                      <td className="num">{e.rows}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
          {data && data.total > data.episodes.length ? <p className="muted small">Showing the newest {data.episodes.length} of {data.total.toLocaleString()}.</p> : null}
          {data ? <p className="muted small">Imported {data.fromCt ?? "-"} – {data.toCt ?? "-"}. Times in {data.timeZoneLabel}; days are UTC.</p> : null}
        </>
      ) : null;
  if (embedded) return <div className="imported-alarms imported-alarms--tab">{body}</div>;
  return (
    <details className="imported-alarms" onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary className="small"><b>Imported from Horizon Reach</b>{data ? <span className="muted"> · {data.total.toLocaleString()} episodes</span> : null}</summary>
      {body}
    </details>
  );
}
