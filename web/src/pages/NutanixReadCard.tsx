import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useCan } from "../appAuthContext";
import { fmtIso } from "../utils/tz";

type Row = { name: string; host: string; monitored: boolean; clusters: number; hosts: number; vms: number; readAt?: string | null; error?: string | null; stopped?: boolean; notes: string[] };
type View = { enabled: boolean; readIntervalSeconds: number; timeoutSeconds: number; prismCentrals: Row[] };

const msgOf = (e: unknown) => (e instanceof Error ? e.message : "Failed");

/** Settings > Monitored components > Prism Central: the read-only read (clusters, AHV hosts, VMs, storage, alerts). */
export function NutanixReadCard() {
  const write = useCan()("monitoring.components.write");
  const [v, setV] = useState<View | null>(null);
  const [f, setF] = useState<View | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    api<View>("/api/app/nutanix").then((n) => { setV(n); setF(n); }).catch((e: unknown) => setMsg({ ok: false, text: msgOf(e) }));
  }, []);

  async function run(kind: "save" | "read") {
    if (!f) return;
    setBusy(kind);
    setMsg(null);
    try {
      const n = kind === "save"
        ? await api<View>("/api/app/nutanix", { method: "PUT", body: JSON.stringify({ enabled: f.enabled, readIntervalSeconds: f.readIntervalSeconds, timeoutSeconds: f.timeoutSeconds }) })
        : await api<View>("/api/app/nutanix/read", { method: "POST" });
      setV(n);
      setF(n);
      const bad = n.prismCentrals.filter((x) => x.monitored && x.error);
      const sum = (k: "clusters" | "hosts" | "vms") => n.prismCentrals.reduce((a, x) => a + x[k], 0);
      setMsg(kind === "save" ? { ok: true, text: "Saved" }
        : bad.length ? { ok: false, text: bad.map((x) => `${x.name}: ${x.error}`).join(" · ") }
          : { ok: true, text: `${sum("clusters")} clusters, ${sum("hosts")} hosts, ${sum("vms")} VMs` });
    } catch (e) {
      setMsg({ ok: false, text: msgOf(e) });
    } finally {
      setBusy(null);
    }
  }

  if (!f || !v) return msg ? <div className="card muted small">{msg.text}</div> : null;
  const dirty = f.enabled !== v.enabled || f.readIntervalSeconds !== v.readIntervalSeconds || f.timeoutSeconds !== v.timeoutSeconds;
  const failing = v.enabled && v.prismCentrals.some((x) => x.monitored && x.error);
  return (
    <div className="card mon-compact" style={{ marginBottom: 12 }}>
      <div className="mon-compact__head">
        <h3 className="st-card__title" style={{ margin: 0 }}>Prism Central read</h3>
        <span className="mon-status">
          <span className={"mon-dot mon-dot--" + (failing ? "bad" : v.enabled ? "ok" : "")} />
          {failing ? "Failed" : v.enabled ? "On" : "Off"}
        </span>
      </div>
      <div className="vc-read__bar">
        <label className="mon-form__check">
          <input type="checkbox" checked={f.enabled} disabled={!write} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> On
        </label>
        <label>
          <span className="muted small">Interval (s)</span>
          <input className="input" type="number" min={60} max={3600} value={f.readIntervalSeconds} disabled={!write} onChange={(e) => setF({ ...f, readIntervalSeconds: Number(e.target.value) })} />
        </label>
        <label>
          <span className="muted small">Timeout (s)</span>
          <input className="input" type="number" min={5} max={60} value={f.timeoutSeconds} disabled={!write} onChange={(e) => setF({ ...f, timeoutSeconds: Number(e.target.value) })} />
        </label>
        {write ? (
          <>
            <button type="button" className="btn btn--primary btn--sm" disabled={!!busy || !dirty} onClick={() => void run("save")}>{busy === "save" ? "Saving…" : "Save"}</button>
            <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy || !v.enabled || !v.prismCentrals.length} onClick={() => void run("read")}>{busy === "read" ? "Reading…" : "Read now"}</button>
          </>
        ) : null}
      </div>
      {v.prismCentrals.length ? (
        <div className="table-wrap">
          <table className="data-table mon-components">
            <thead>
              <tr>
                <th style={{ width: "26%" }}>Prism Central</th>
                <th style={{ width: "80px" }}>Clusters</th>
                <th style={{ width: "70px" }}>Hosts</th>
                <th style={{ width: "70px" }}>VMs</th>
                <th style={{ width: "180px" }}>Last read</th>
                <th style={{ width: "auto" }}>Status</th>
              </tr>
            </thead>
            <tbody>
              {v.prismCentrals.map((x) => (
                <tr key={x.host} className={x.monitored ? undefined : "is-muted"}>
                  <td className="mon-components__name" title={x.host}>{x.name}</td>
                  <td>{x.clusters}</td>
                  <td>{x.hosts}</td>
                  <td>{x.vms}</td>
                  <td>{x.readAt ? fmtIso(x.readAt) : "–"}</td>
                  <td className="vc-read__status" title={[x.error, ...x.notes].filter(Boolean).join("\n") || undefined}>
                    <span className="mon-status">
                      <span className={"mon-dot mon-dot--" + (!v.enabled || !x.monitored ? "" : x.error ? "bad" : x.readAt ? "ok" : "")} />
                      {!x.monitored ? "Not monitored" : !v.enabled ? "Off" : x.error ? x.error : x.readAt ? (x.notes.length ? "Read, partly" : "Read") : "Not read yet"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {msg ? <div className={`mon-dlg__test ${msg.ok ? "is-ok" : "is-bad"}`} role="status"><span>{msg.text}</span></div> : null}
    </div>
  );
}
