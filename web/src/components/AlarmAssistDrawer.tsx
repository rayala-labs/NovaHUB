/* Alarm runbook and blast radius drawer. */
import { useEffect, useState } from "react";
import { fetchAlarmContext } from "../api/client";
import type { AlarmRow } from "../api/reachTypes";
import { StatusIcon } from "./ListTable";

type Ctx = Awaited<ReturnType<typeof fetchAlarmContext>>;

export function AlarmAssistDrawer({
  alarm, canAck, busy, onAck, onSnooze, onClose
}: {
  alarm: AlarmRow; canAck: boolean; busy: boolean;
  onAck: () => void; onSnooze: () => void; onClose: () => void;
}) {
  const [ctx, setCtx] = useState<Ctx | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setCtx(null); setErr(null);
    fetchAlarmContext(alarm.id)
      .then((d) => live && setCtx(d))
      .catch((e) => live && setErr(e instanceof Error ? e.message : String(e)));
    return () => { live = false; };
  }, [alarm.id]);
  const a = ctx?.alarm ?? alarm;
  const rb = ctx?.runbook;
  const blast = ctx?.blast;
  return (
    <div className="ig-back" onClick={onClose}>
      <aside className="mon-drawer al-assist" role="dialog" aria-label="Alarm" onClick={(e) => e.stopPropagation()}>
        <div className="ig-dlg__head" style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <StatusIcon level={a.state === "cleared" ? "ok" : a.level} />
          <span style={{ flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={a.message}>{a.message}</span>
          <button type="button" className="btn btn--ghost btn--sm" onClick={onClose} aria-label="Close">✕</button>
        </div>
        <div className="mon-drawer__row muted small">
          <span>{a.podName}</span>
          <span>{a.objectName}</span>
          <span>{a.code}</span>
          <span>{a.duration}</span>
        </div>
        {a.state === "open" ? (
          <div className="mon-drawer__actions">
            {canAck && !a.ackBy ? <button type="button" className="btn btn--primary btn--sm" disabled={busy} onClick={onAck}>Ack</button> : null}
            {a.ackBy ? <span className="muted small">Ack {a.ackBy}</span> : null}
            <button type="button" className="btn btn--ghost btn--sm" onClick={onSnooze}>Snooze 4h</button>
          </div>
        ) : null}
        {err ? <p className="ig-err" role="alert">{err}</p> : null}
        {!ctx && !err ? <p className="muted small">Loading…</p> : null}
        {rb ? (
          <>
            <h4>{rb.title}</h4>
            <ol className="al-assist__checks">
              {rb.checks.map((c) => <li key={c}>{c}</li>)}
            </ol>
            {rb.links.length ? (
              <div className="mon-drawer__actions">
                {rb.links.map((l) => <a key={l.href + l.label} className="rl-link" href={l.href}>{l.label}</a>)}
              </div>
            ) : null}
          </>
        ) : null}
        {blast ? (
          <>
            <h4>Blast radius</h4>
            <div className="mon-drawer__row muted small">
              <span>Same object: {blast.sameObject}</span>
              <span>Pod open: {blast.podOpen}</span>
            </div>
            {blast.relatedAlarms.length ? (
              <ul className="al-assist__list">
                {blast.relatedAlarms.map((r) => (
                  <li key={r.id}>
                    <StatusIcon level={r.level} />
                    {r.href ? <a className="rl-link" href={r.href} title={r.message}>{r.objectName}</a> : <span title={r.message}>{r.objectName}</span>}
                    <span className="muted small">{r.code}</span>
                  </li>
                ))}
              </ul>
            ) : <p className="muted small">No related open alarms</p>}
            {blast.peers.length ? (
              <>
                <h4>Peers</h4>
                <ul className="al-assist__list">
                  {blast.peers.map((p) => (
                    <li key={`${p.kind}:${p.id}`}>
                      {p.level ? <StatusIcon level={p.level} /> : <span className="al-assist__dot" />}
                      {p.href ? <a className="rl-link" href={p.href}>{p.name}</a> : <span>{p.name}</span>}
                      <span className="muted small">{p.kind}</span>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
          </>
        ) : null}
      </aside>
    </div>
  );
}
