import { useEffect, useMemo, useState } from "react";
import { fetchAlarmChecks, fetchAlarmThresholds, saveAlarmChecks, saveAlarmThresholds } from "../api/client";
import type { AlarmChecksResponse, AlarmThresholdsResponse, ReachThresholds } from "../api/reachTypes";
import { Skeleton } from "../components/Skeleton";

/** check id -> inline threshold (key, unit, bounds). */
const INLINE: Record<string, { key: keyof ReachThresholds; unit: string; min: number; max: number }> = {
  "connection-server:cert": { key: "certWarnDays", unit: "days", min: 1, max: 365 },
  "gateway:cert": { key: "certWarnDays", unit: "days", min: 1, max: 365 },
  "virtual-center:cert": { key: "certWarnDays", unit: "days", min: 1, max: 365 },
  "uag:cert": { key: "certWarnDays", unit: "days", min: 1, max: 365 },
  "license:expiry": { key: "licenseWarnDays", unit: "days", min: 1, max: 365 },
  "cert-tls:cert": { key: "certWarnDays", unit: "days", min: 1, max: 365 },
  "datastore:free-space": { key: "datastoreFreePercentMin", unit: "% free", min: 0, max: 100 },
  "pool:low-capacity": { key: "poolAvailablePercentMin", unit: "% free", min: 0, max: 100 },
  "rds-host:load": { key: "rdsHostLoadPercentMax", unit: "% load", min: 1, max: 100 },
  "rds-host:cpu": { key: "rdsHostCpuPercentMax", unit: "% CPU", min: 1, max: 100 },
  "rds-host:memory": { key: "rdsHostMemoryPercentMax", unit: "% memory", min: 1, max: 100 },
  "connection-server:cpu": { key: "serverCpuCriticalPercent", unit: "% CPU red", min: 1, max: 100 },
  "connection-server:memory": { key: "serverMemoryCriticalPercent", unit: "% memory red", min: 1, max: 100 },
  "esxi-host:cpu": { key: "serverCpuCriticalPercent", unit: "% CPU red", min: 1, max: 100 },
  "esxi-host:memory": { key: "serverMemoryCriticalPercent", unit: "% memory red", min: 1, max: 100 }
};
/** Amber levels and the sustained-poll count shared by the server CPU / memory checks. */
const SERVER_EXTRA: { key: keyof ReachThresholds; label: string; unit: string; min: number; max: number; dflt: number }[] = [
  { key: "serverCpuWarnPercent", label: "CPU amber at", unit: "%", min: 1, max: 100, dflt: 80 },
  { key: "serverMemoryWarnPercent", label: "Memory amber at", unit: "%", min: 1, max: 100, dflt: 80 },
  { key: "sustainSamples", label: "Sustained for", unit: "polls", min: 2, max: 20, dflt: 3 }
];

export function AlarmSettings({ sub }: { sub?: string }) {
  if (sub === "notifications") { location.replace("#/monitoring"); return null; }
  return <AlarmConfiguration />;
}

function Threshold({ value, unit, min, max, disabled, onSave }: { value: number; unit: string; min: number; max: number; disabled: boolean; onSave: (v: number) => Promise<void> }) {
  const [v, setV] = useState(String(value));
  useEffect(() => setV(String(value)), [value]);
  const commit = () => {
    const n = Number(v);
    if (v.trim() === "" || !Number.isFinite(n) || n < min || n > max) return setV(String(value));
    if (n !== value) void onSave(n);
  };
  return (
    <span className="as-th">
      <input type="number" inputMode="decimal" min={min} max={max} value={v} disabled={disabled} aria-label={unit}
        onChange={(e) => setV(e.target.value)} onBlur={commit} onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()} />
      <span className="muted small">{unit}</span>
    </span>
  );
}

function AlarmConfiguration() {
  const [checks, setChecks] = useState<AlarmChecksResponse | null>(null);
  const [th, setTh] = useState<AlarmThresholdsResponse | null>(null);
  const [group, setGroup] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    fetchAlarmChecks().then(setChecks, (e) => setError(e instanceof Error ? e.message : String(e)));
    fetchAlarmThresholds().then(setTh, () => setTh(null));
  }, []);
  const groups = useMemo(() => {
    const m = new Map<string, AlarmChecksResponse["checks"]>();
    for (const c of checks?.checks ?? []) m.set(c.group, [...(m.get(c.group) ?? []), c]);
    return [...m.entries()];
  }, [checks]);
  const cur = groups.find(([g]) => g === group) ?? groups[0];
  const canEdit = !!checks?.canEdit;
  const off = new Set((checks?.checks ?? []).filter((c) => !c.enabled && !c.lockedByConfig).map((c) => c.id));
  async function toggle(id: string) {
    const next = new Set(off);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setBusy(id);
    try {
      setChecks(await saveAlarmChecks([...next].sort()));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setBusy(null);
    }
  }
  async function saveTh(key: keyof ReachThresholds, v: number) {
    setBusy(key);
    try {
      setTh(await saveAlarmThresholds({ [key]: v }));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setBusy(null);
    }
  }
  if (!checks) return error ? <div className="error banner">{error}</div> : <Skeleton rows={8} />;
  return (
    <div className="as">
      {error ? <div className="error banner">{error}</div> : null}
      <div className="as-grid">
        <nav className="as-list" aria-label="Component types">
          {groups.map(([g, list]) => {
            const on = list.filter((c) => !c.lockedByConfig && !off.has(c.id)).length;
            return (
              <button key={g} type="button" className={`as-list__i${cur?.[0] === g ? " is-active" : ""}`} aria-current={cur?.[0] === g} onClick={() => setGroup(g)}>
                <span>{g}</span><span className="muted small">{on}/{list.length}</span>
              </button>
            );
          })}
        </nav>
        <section className="as-pane panel" aria-label={cur?.[0]}>
          <div className="panel__head">{cur?.[0]}</div>
          {(cur?.[1] ?? []).map((c) => {
            const on = !c.lockedByConfig && !off.has(c.id);
            const t = INLINE[c.id];
            return (
              <div key={c.id} className="as-row">
                <label className="as-sw" title={c.lockedByConfig ? "Off in appsettings (Reach:Alarms:DisabledChecks)" : c.id}>
                  <input type="checkbox" role="switch" checked={on} disabled={!canEdit || !!busy || c.lockedByConfig} onChange={() => void toggle(c.id)} />
                  <span className="as-sw__track" aria-hidden="true" />
                  <span>{c.label}</span>
                </label>
                {t && th ? <Threshold value={Number(th.effective[t.key])} unit={t.unit} min={t.min} max={t.max} disabled={!th.canEdit || !!busy || !on} onSave={(v) => saveTh(t.key, v)} /> : null}
              </div>
            );
          })}
          {th && (cur?.[1] ?? []).some((c) => /:(cpu|memory)$/.test(c.id) && !c.id.startsWith("rds-host")) ? SERVER_EXTRA.map((x) => (
            <div key={x.key} className="as-row">
              <span className="as-sw as-sw--label"><span>{x.label}</span></span>
              <Threshold value={Number(th.effective[x.key] ?? x.dflt)} unit={x.unit} min={x.min} max={x.max} disabled={!th.canEdit || !!busy} onSave={(v) => saveTh(x.key, v)} />
            </div>
          )) : null}
          {cur?.[0] === "Expiry" && th ? (
            <div className="as-row">
              <span className="as-sw as-sw--label"><span>Critical (red) when fewer than</span></span>
              <Threshold value={Number(th.effective.expiryCriticalDays ?? 7)} unit="days" min={1} max={365} disabled={!th.canEdit || !!busy} onSave={(v) => saveTh("expiryCriticalDays", v)} />
            </div>
          ) : null}
          {checks.updatedCt ? <div className="as-foot muted small">Changed {checks.updatedCt}{checks.updatedBy ? ` · ${checks.updatedBy}` : ""}</div> : null}
        </section>
      </div>
    </div>
  );
}
