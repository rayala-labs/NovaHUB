import { useEffect, useMemo, useState } from "react";
import { Skeleton } from "../components/Skeleton";
import { fetchAlarmChecks, saveAlarmChecks } from "../api/client";
import type { AlarmChecksResponse } from "../api/reachTypes";

/** Turn individual alarm checks on or off. Off = no new alarms; open ones clear on the next poll. */
export function AlarmChecksCard() {
  const [data, setData] = useState<AlarmChecksResponse | null>(null);
  const [off, setOff] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  function take(r: AlarmChecksResponse) {
    setData(r);
    setOff(new Set(r.checks.filter((c) => !c.enabled && !c.lockedByConfig).map((c) => c.id)));
  }
  useEffect(() => {
    fetchAlarmChecks()
      .then(take)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load alarm checks"));
  }, []);

  const groups = useMemo(() => {
    const m = new Map<string, AlarmChecksResponse["checks"]>();
    for (const c of data?.checks ?? []) m.set(c.group, [...(m.get(c.group) ?? []), c]);
    return [...m.entries()];
  }, [data]);
  const saved = new Set((data?.checks ?? []).filter((c) => !c.enabled && !c.lockedByConfig).map((c) => c.id));
  const dirty = saved.size !== off.size || [...off].some((x) => !saved.has(x));

  async function save() {
    setBusy(true);
    try {
      take(await saveAlarmChecks([...off].sort()));
      setMsg("Saved. Applies at the next alarm poll.");
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setBusy(false);
    }
  }

  const total = data?.checks.length ?? 0;
  const enabled = (data?.checks ?? []).filter((c) => !c.lockedByConfig && !off.has(c.id)).length;
  return (
    <div className="card design-b-card" style={{ marginTop: 12 }}>
      <h3 style={{ marginTop: 0 }}>Alarm checks</h3>
      <p className="muted small" style={{ margin: "0 0 6px" }}>
        {data ? `${enabled} of ${total} on.` : <Skeleton variant="inline" />}
        {data?.updatedCt ? ` Last changed ${data.updatedCt}${data.updatedBy ? ` by ${data.updatedBy}` : ""}.` : ""}
      </p>
      {error ? <div className="error banner">{error}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}
      <div className="hd-checks">
        {groups.map(([g, list]) => (
          <fieldset key={g} className="hd-checks__group">
            <legend>{g}</legend>
            {list.map((c) => {
              const on = !c.lockedByConfig && !off.has(c.id);
              return (
                <label key={c.id} className="hd-checks__item" title={c.lockedByConfig ? "Turned off in appsettings (Reach:Alarms:DisabledChecks)" : c.id}>
                  <input
                    type="checkbox"
                    checked={on}
                    disabled={!data?.canEdit || busy || c.lockedByConfig}
                    onChange={() => {
                      const n = new Set(off);
                      if (n.has(c.id)) n.delete(c.id);
                      else n.add(c.id);
                      setOff(n);
                    }}
                  />
                  <span>{c.label}</span>
                </label>
              );
            })}
          </fieldset>
        ))}
      </div>
      {data && !data.canEdit ? <p className="muted small">Read-only.</p> : null}
      <div className="panel__actions">
        <button type="button" className="btn btn--primary" disabled={busy || !data?.canEdit || !dirty} onClick={() => void save()}>
          Save checks
        </button>
        <button type="button" className="btn btn--ghost" disabled={busy || !data?.canEdit || off.size === 0} onClick={() => setOff(new Set())}>
          Turn all on
        </button>
      </div>
    </div>
  );
}
