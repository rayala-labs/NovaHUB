import { useEffect, useState } from "react";
import { api } from "../api/client";
import { hashFor } from "../nav";
import { StatusPageComponentSelect, TYPES, useStatusPageComponents, type TargetType } from "./MonitoringPicker";
import { LABEL } from "./monitoringUi";

/** Custom Monitoring tiles. Source LoginVSI = the test's own Monitoring mapping (sent after each scored result); Manual = a status set here. */
export type CustomTile = { key: string; source: "lvsi" | "manual"; name: string; componentId: string; groupId?: string | null; publish: boolean;
  testId?: string; testName?: string | null; mode?: "every" | "pass_only"; failStatus?: string | null;
  assetTag?: string | null; status?: string; message?: string; sentStatus?: string | null; sentResult?: string | null; sentReason?: string | null; sentCt?: string | null };
type LeTestRow = { id: string; name?: string | null; statusPageComponentId?: string | null };

export const STATUSES = ["operational", "degraded_performance", "partial_outage", "major_outage"];
export const LVSI_HREF = hashFor({ page: "monitoring", tab: "lvsi" });
export const customOf = (all: CustomTile[] | undefined, gid: string, primary: string) => (all ?? []).filter((t) => (t.groupId || primary) === gid);
export const customFeed = (t: CustomTile) => t.source === "lvsi" ? (t.mode === "pass_only" ? "Each pass" : "Each result") : "Manual";
export const customUrl = (key: string) => `/api/reach/notify/custom-tiles/${encodeURIComponent(key)}`;

export function CustomTileForm({ t, groups, groupId, onSave, onCancel, onType }: {
  t?: CustomTile | null; groups: { id: string; name: string }[]; groupId?: string; onSave: (body: Record<string, unknown>) => void; onCancel: () => void;
  onType?: (type: TargetType) => void;
}) {
  const edit = !!t;
  const [source, setSource] = useState<"lvsi" | "manual">(t?.source ?? "lvsi");
  const [tests, setTests] = useState<LeTestRow[] | null>(null);
  const [testErr, setTestErr] = useState<string | null>(null);
  const [testId, setTestId] = useState(t?.testId ?? "");
  const [gid, setGid] = useState(t?.groupId || groupId || groups[0]?.id || "");
  const [cid, setCid] = useState(t?.componentId ?? "");
  const [name, setName] = useState(t?.name ?? "");
  const [publish, setPublish] = useState(t?.publish ?? false);
  const [mode, setMode] = useState(t?.mode ?? "every");
  const [fail, setFail] = useState(t?.failStatus ?? "");
  const [status, setStatus] = useState(t?.status ?? "operational");
  const [message, setMessage] = useState(t?.message ?? "");
  const comps = useStatusPageComponents();
  useEffect(() => { api<{ tests: LeTestRow[] }>("/api/app/le").then((r) => setTests(r.tests)).catch((e: Error) => { setTests([]); setTestErr(e.message); }); }, []);
  const [typed, setTyped] = useState(false);
  const all = comps.list?.items ?? [];
  const inGroup = all.filter((c) => !c.groupId || !gid || c.groupId === gid);
  const list = comps.list ? { ...comps.list, items: inGroup.length ? inGroup : all } : null;
  const self = source === "lvsi" && testId ? "lvsi:" + testId : t?.key;
  const free = (tests ?? []).filter((x) => !x.statusPageComponentId || x.id === testId);
  const ok = !!name.trim() && /^[A-Za-z0-9_-]{4,64}$/.test(cid) && (source === "manual" || !!testId);
  const submit = () => onSave(source === "lvsi"
    ? { source, testId, name: name.trim(), componentId: cid, groupId: gid || null, publish, mode, failStatus: fail || null }
    : { source, name: name.trim(), componentId: cid, groupId: gid || null, publish, status, message: message.trim() });
  return <form className="cp-form" onSubmit={(ev) => { ev.preventDefault(); if (ok) submit(); }}>
    {!edit ? <label>Type<select aria-label="Type" value="custom" onChange={(ev) => { if (ev.target.value !== "custom") onType?.(ev.target.value as TargetType); }}>
      {TYPES.filter((x) => x.key !== "gdesktop").map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
      <option value="custom">Custom</option></select></label> : null}
    <label>Source<select aria-label="Source" value={source} disabled={edit} onChange={(ev) => setSource(ev.target.value as "lvsi" | "manual")}>
      <option value="lvsi">LoginVSI test</option><option value="manual">Manual status</option></select></label>
    {source === "lvsi" ? <>
      <label>LoginVSI test<select aria-label="LoginVSI test" value={testId} disabled={edit || !tests} onChange={(ev) => setTestId(ev.target.value)}>
        <option value="">{!tests ? "Loading…" : free.length ? "Select a test…" : "No unmapped tests"}</option>
        {free.map((x) => <option key={x.id} value={x.id}>{x.name || x.id.slice(0, 8)}</option>)}</select>
        {testErr ? <span className="error small" role="alert">{testErr}</span> : null}</label>
      <label>Send on<select aria-label="Send on" value={mode} onChange={(ev) => setMode(ev.target.value as "every" | "pass_only")}>
        <option value="every">Every result</option><option value="pass_only">Pass only</option></select></label>
      <label>On fail<select aria-label="On fail" value={fail} onChange={(ev) => setFail(ev.target.value)}>
        <option value="">Auto (3 fails)</option>{STATUSES.slice(1).map((x) => <option key={x} value={x}>{LABEL[x]}</option>)}</select></label>
    </> : <>
      <label>Status<select aria-label="Status" value={status} onChange={(ev) => setStatus(ev.target.value)}>{STATUSES.map((x) => <option key={x} value={x}>{LABEL[x]}</option>)}</select></label>
      <label>Message<input aria-label="Message" value={message} maxLength={280} onChange={(ev) => setMessage(ev.target.value)} /></label>
    </>}
    {groups.length > 1 ? <label>Component<select aria-label="Component" value={gid} onChange={(ev) => { setGid(ev.target.value); setCid(""); }}>{groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}</select></label> : null}
    <div className="cp-field"><span className="cp-field__label">Monitoring component</span>
      {edit && t?.componentId ? <span className="cp-monitoring"><code>{t.componentId}</code></span>
        : <span className="cp-mon-wrap">
          {typed ? <input aria-label="Tile ID" value={cid} placeholder="Tile ID from Monitoring" pattern="[A-Za-z0-9_-]{4,64}" maxLength={64} onChange={(ev) => setCid(ev.target.value.trim())} />
            : <StatusPageComponentSelect value={cid} self={self} list={list} busy={comps.busy} refresh={comps.refresh} onChange={(id, n) => { setCid(id); if (n) setName(n); }} />}
          <label className="cp-inline"><input type="checkbox" checked={typed} onChange={(ev) => { setTyped(ev.target.checked); setCid(""); }} /> Enter Tile ID</label></span>}</div>
    {edit && t?.assetTag ? <div className="cp-field"><span className="cp-field__label">Asset tag</span><span className="cp-mon-wrap"><code>{t.assetTag}</code></span></div> : null}
    {edit ? <label>Name<input aria-label="Name" value={name} readOnly aria-readonly="true" /></label>
      : <label>Name<input aria-label="Name" value={name} maxLength={80} required onChange={(ev) => setName(ev.target.value)} /></label>}
    <div className="cp-field"><span className="cp-field__label">Publish to Monitoring</span>
      <span className="cp-mon-wrap"><label className="cp-inline"><input type="checkbox" aria-label="Publish to Monitoring" checked={publish} onChange={(ev) => setPublish(ev.target.checked)} /> On</label></span></div>
    <span className="cp-actions"><button type="submit" className="btn btn--sm btn--primary" disabled={!ok}>{edit ? "Save" : "Add"}</button>
      <button type="button" className="btn btn--ghost btn--sm" onClick={onCancel}>Cancel</button></span>
  </form>;
}
