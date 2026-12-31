import { useEffect, useState } from "react";
import { fetchAlarmThresholds, resetAlarmThresholds, saveAlarmThresholds } from "../api/client";
import type { AlarmThresholdsResponse, ReachThresholds } from "../api/reachTypes";

type Field = { key: keyof ReachThresholds; label: string; unit: string; min: number; max: number; step: number };

const FIELDS: Field[] = [
  { key: "certWarnDays", label: "Certificate warning (amber) at or under", unit: "days", min: 1, max: 365, step: 1 },
  { key: "licenseWarnDays", label: "License warning (amber) at or under", unit: "days", min: 1, max: 365, step: 1 },
  { key: "expiryCriticalDays", label: "Expiry critical (red) at or under", unit: "days", min: 1, max: 365, step: 1 },
  { key: "datastoreFreePercentMin", label: "Datastore free space under", unit: "%", min: 0, max: 100, step: 0.5 },
  { key: "poolAvailablePercentMin", label: "Pool available capacity under", unit: "%", min: 0, max: 100, step: 0.5 },
  { key: "rdsHostLoadPercentMax", label: "RDS host load at or above", unit: "%", min: 1, max: 100, step: 1 },
  { key: "rdsHostCpuPercentMax", label: "RDS host CPU at or above", unit: "%", min: 1, max: 100, step: 1 },
  { key: "rdsHostMemoryPercentMax", label: "RDS host memory at or above", unit: "%", min: 1, max: 100, step: 1 },
  { key: "serverCpuWarnPercent", label: "Server CPU amber at or above", unit: "%", min: 1, max: 100, step: 1 },
  { key: "serverCpuCriticalPercent", label: "Server CPU red at or above", unit: "%", min: 1, max: 100, step: 1 },
  { key: "serverMemoryWarnPercent", label: "Server memory amber at or above", unit: "%", min: 1, max: 100, step: 1 },
  { key: "serverMemoryCriticalPercent", label: "Server memory red at or above", unit: "%", min: 1, max: 100, step: 1 },
  { key: "sustainSamples", label: "Sustained for", unit: "polls", min: 2, max: 20, step: 1 }
];

type Draft = Record<keyof ReachThresholds, string>;

function toDraft(t: ReachThresholds): Draft {
  return {
    certWarnDays: String(t.certWarnDays),
    licenseWarnDays: String(t.licenseWarnDays),
    expiryCriticalDays: String(t.expiryCriticalDays ?? 7),
    datastoreFreePercentMin: String(t.datastoreFreePercentMin),
    poolAvailablePercentMin: String(t.poolAvailablePercentMin),
    rdsHostLoadPercentMax: String(t.rdsHostLoadPercentMax),
    rdsHostCpuPercentMax: String(t.rdsHostCpuPercentMax ?? 90),
    rdsHostMemoryPercentMax: String(t.rdsHostMemoryPercentMax ?? 90),
    serverCpuWarnPercent: String(t.serverCpuWarnPercent ?? 80),
    serverCpuCriticalPercent: String(t.serverCpuCriticalPercent ?? 90),
    serverMemoryWarnPercent: String(t.serverMemoryWarnPercent ?? 80),
    serverMemoryCriticalPercent: String(t.serverMemoryCriticalPercent ?? 90),
    sustainSamples: String(t.sustainSamples ?? 3)
  };
}

/** Alarm / health thresholds (saved in the local alarm store; applies to Infrastructure + the poller). */
export function AlarmThresholdsCard() {
  const [data, setData] = useState<AlarmThresholdsResponse | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  function take(r: AlarmThresholdsResponse) {
    setData(r);
    setDraft(toDraft(r.effective));
  }

  useEffect(() => {
    fetchAlarmThresholds()
      .then(take)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load thresholds"));
  }, []);

  async function save() {
    if (!draft) return;
    const body: Partial<ReachThresholds> = {};
    for (const f of FIELDS) {
      const v = Number(draft[f.key]);
      if (draft[f.key].trim() === "" || !Number.isFinite(v) || v < f.min || v > f.max) {
        setError(`${f.label}: enter ${f.min}-${f.max} ${f.unit}.`);
        return;
      }
      body[f.key] = f.step === 1 ? Math.round(v) : v;
    }
    setBusy(true);
    try {
      take(await saveAlarmThresholds(body));
      setMsg("Saved. Applies at the next alarm poll.");
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setBusy(false);
    }
  }

  async function reset() {
    setBusy(true);
    try {
      take(await resetAlarmThresholds());
      setMsg("Thresholds reset to defaults.");
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Reset failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card design-b-card">
      <h3 style={{ marginTop: 0 }}>Alarm thresholds</h3>
      <p className="muted small" style={{ margin: "0 0 6px" }}>
        {data?.overridden && data.updatedCt ? `Last changed ${data.updatedCt}${data.updatedBy ? ` by ${data.updatedBy}` : ""}.` : "Defaults."}
      </p>
      {error ? <div className="error banner">{error}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}
      {draft && data ? (
        <table className="data-table alarm-thresholds">
          <tbody>
            {FIELDS.map((f) => (
              <tr key={f.key}>
                <td>{f.label}</td>
                <td>
                  <input
                    className="input alarm-thresholds__input"
                    type="number"
                    min={f.min}
                    max={f.max}
                    step={f.step}
                    value={draft[f.key]}
                    disabled={!data.canEdit || busy}
                    onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })}
                    aria-label={f.label}
                  />{" "}
                  <span className="muted small">{f.unit}</span>
                </td>
                <td className="muted small">default {data.defaults[f.key]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {data && !data.canEdit ? <p className="muted small">Read-only.</p> : null}
      <div className="panel__actions">
        <button type="button" className="btn btn--primary" disabled={busy || !data?.canEdit} onClick={() => void save()}>
          Save thresholds
        </button>
        <button type="button" className="btn btn--ghost" disabled={busy || !data?.canEdit || !data?.overridden} onClick={() => void reset()}>
          Reset to defaults
        </button>
      </div>
    </div>
  );
}
