import { useEffect, useMemo, useRef, useState } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { inArea } from "../utils/areaHealth";
import { envOfPod } from "../scope";
import { acknowledgeAlarm, fetchAlarms, fetchImportedAlarms, fetchMachines, peek } from "../api/client";
import { runMachineVerb } from "../components/HelpdeskActions";
import { ImportedAlarms } from "./ImportedAlarms";
import type { AlarmListResponse, AlarmRow } from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { Activity } from "../charts/Activity";
import { Donut, type Slice } from "../charts/Donut";
import { AlarmAssistDrawer } from "../components/AlarmAssistDrawer";
import { ListHead, ListTable, StatusIcon, type Col } from "../components/ListTable";
import { Skeleton } from "../components/Skeleton";
import { ViewTabs } from "../components/Sidebar";
import { alarmQueue, alarmScope, disabledObjects, QUEUE_LABEL, SCOPE_LABEL, type AlarmQueue, type AlarmScope } from "../lib/alarmQueue";
import { detailHref, podDetailHref, type DetailKind } from "../nav";
import type { MachineRow } from "../types";
import { poll, same } from "../utils/poll";
import { REFRESH_MS, useEntities, useReachData } from "../utils/reachData";

const KIND_DETAIL: Record<string, DetailKind> = {
  pod: "pod", "connection-server": "cs", cs: "cs", uag: "uag", gateway: "uag", pool: "pool", farm: "farm", "rds-host": "rds", rds: "rds",
  datastore: "datastore", "virtual-center": "vcenter", vcenter: "vcenter", "esxi-host": "esxi", esxi: "esxi"
};
const KIND_LABEL: Record<string, string> = {
  pod: "Pod", "connection-server": "Connection Server", cs: "Connection Server", uag: "UAG", gateway: "UAG", pool: "Pool", farm: "Farm",
  "rds-host": "RDS Host", rds: "RDS Host", datastore: "Datastore", "virtual-center": "vCenter", vcenter: "vCenter", "esxi-host": "ESXi Host", esxi: "ESXi Host",
  "prism-central": "Prism Central", "nutanix-cluster": "Nutanix Cluster", "ahv-host": "AHV Host", "nutanix-storage": "Storage Container", "nutanix-alert": "Prism Alert",
  certificate: "Certificate", machine: "Machine", session: "Session"
};
const nice = (k: string) => KIND_LABEL[k] ?? k.replace(/[-_]/g, " ").replace(/^./, (c) => c.toUpperCase());
const count = (xs: string[]): Slice[] => {
  const m = new Map<string, number>();
  for (const x of xs) m.set(x, (m.get(x) ?? 0) + 1);
  return [...m.entries()].map(([key, n]) => ({ key, label: nice(key), count: n }));
};

// ---- app-local snooze (this browser only; nothing is sent to Horizon) ----
const SNOOZE_KEY = "hd.web.alarmSnooze";
const SCOPE_KEY = "hd.alarms.scope";
type ScopeFilter = AlarmScope | "all";
function readSnooze(): Record<string, number> {
  try {
    const all = JSON.parse(localStorage.getItem(SNOOZE_KEY) ?? "{}") as Record<string, number>;
    const now = Date.now();
    return Object.fromEntries(Object.entries(all).filter(([, t]) => t > now));
  } catch {
    return {};
  }
}
function readScope(preset?: string): ScopeFilter {
  if (preset === "env") return "pools";
  // Alarms always lands on Infra (preset infra, bare Active, or unknown).
  if (preset === "infra" || !preset) return "infra";
  try {
    const s = localStorage.getItem(SCOPE_KEY);
    if (s === "infra" || s === "pools" || s === "all") return s;
  } catch { /* ignore */ }
  return "infra";
}
function writeScope(s: ScopeFilter) {
  try { localStorage.setItem(SCOPE_KEY, s); } catch { /* ignore */ }
}

function useAlarmList(state: "open" | "cleared", hours?: number, enabled = true) {
  const fetcher = () => fetchAlarms({ state, hours });
  const [a, setA] = useState<AlarmListResponse | undefined>(() => (state === "open" ? peek(fetchAlarms) : undefined));
  const [err, setErr] = useState<string | null>(null);
  const load = async () => {
    try {
      const r = await fetcher();
      setA((p) => same(p, r));
      setErr(null);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };
  useEffect(() => {
    if (!enabled) return;
    void load();
    return poll(() => void load(), REFRESH_MS);
  }, [state, hours, enabled]); // eslint-disable-line react-hooks/exhaustive-deps
  return { a, err, load };
}

const PRESET: Record<string, (a: AlarmRow) => boolean> = {
  down: (a) => a.level === "down",
  warn: (a) => a.level === "warn",
  restricted: (a) => envOfPod(a.podName) === "Restricted",
  "standard": (a) => envOfPod(a.podName) === "Standard",
  // The top-bar Infra / Env chips open Alarms filtered to their area
  infra: (a) => inArea("infra", a),
  env: (a) => inArea("env", a)
};
/** An Env preset is the pod's stored Env name. */
const presetOf = (p: string) => PRESET[p] ?? ((a: AlarmRow) => envOfPod(a.podName).toLowerCase() === decodeURIComponent(p).toLowerCase());

export function AlarmsPage({ initialTab = "active", preset }: { initialTab?: "active" | "recent"; preset?: string }) {
  const [tab, setTab] = useState<"active" | "recent" | "reach">(initialTab);
  const active = useAlarmList("open");
  const recent = useAlarmList("cleared", 24, tab === "recent");
  // The Horizon Reach tab shows only once something has been imported (all time, one row is enough to know)
  const [reachTotal, setReachTotal] = useState(0);
  useEffect(() => { fetchImportedAlarms({ days: 0, limit: 1 }).then((r) => setReachTotal(r?.total ?? 0)).catch(() => undefined); }, []);
  const [cat, setCat] = useState<string | null>(null);
  const [type, setType] = useState<string | null>(null);
  // Infra vs Pools. Clicking Alarms lands on Infra + Act now.
  const [queue, setQueue] = useState<AlarmQueue | "all">("now");
  const [scope, setScope] = useState<ScopeFilter>(() => readScope(preset));
  useEffect(() => {
    if (preset === "infra" || !preset) {
      setScope("infra");
      setQueue("now");
    } else if (preset === "env") {
      setScope("pools");
    }
  }, [preset]);
  const [snooze, setSnooze] = useState(readSnooze);
  const [mine, setMine] = useState(false);
  const [busy, setBusy] = useState<number | null>(null);
  const [assist, setAssist] = useState<AlarmRow | null>(null);
  const exportRef = useRef<(() => void) | null>(null);
  const list = tab === "recent" ? recent : active;
  // Area presets are handled by Scope; keep severity/Env name presets.
  const pf = preset && preset !== "infra" && preset !== "env" ? presetOf(preset) : undefined;
  const open = (list.a?.alarms ?? []).filter((x) => (tab !== "active" || !snooze[String(x.id)]) && (!pf || pf(x)));
  const scoped = tab === "active" && scope !== "all" ? open.filter((x) => alarmScope(x) === scope) : open;
  const off = useMemo(() => disabledObjects(tab === "active" ? scoped : []), [scoped, tab]);
  const qOf = (x: AlarmRow) => alarmQueue(x, off);
  const inQueue = tab === "active" && queue !== "all" ? scoped.filter((x) => qOf(x) === queue) : scoped;
  const me = active.a?.me ?? null;
  const isMine = (x: AlarmRow) => !!me && !!x.ackBy && x.ackBy.toLowerCase() === me.toLowerCase();
  const rows = inQueue.filter((x) => (!cat || x.category === cat) && (!type || nice(x.code) === type) && (!mine || isMine(x)));
  const qCount = (q: AlarmQueue | "all") => (q === "all" ? scoped.length : scoped.filter((x) => qOf(x) === q).length);
  const scopeCount = (s: ScopeFilter) => (s === "all" ? open.length : open.filter((x) => alarmScope(x) === s).length);
  const pickScope = (s: ScopeFilter) => { setScope(s); writeScope(s); };
  const ack = async (r: AlarmRow) => {
    setBusy(r.id);
    try {
      await acknowledgeAlarm(r.id);
      await active.load();
    } finally {
      setBusy(null);
    }
  };
  const doSnooze = (r: AlarmRow, h: number) => {
    const next = { ...readSnooze(), [String(r.id)]: Date.now() + h * 3_600_000 };
    localStorage.setItem(SNOOZE_KEY, JSON.stringify(next));
    setSnooze(next);
  };
  const canAck = !!active.a?.canAcknowledge;
  const cols = useMemo<Col<AlarmRow>[]>(() => [
    { key: "lv", label: "Type", width: 44, value: (r) => (r.level === "down" ? 0 : r.level === "warn" ? 1 : 2), render: (r) => <StatusIcon level={r.state === "cleared" ? "ok" : r.level} /> },
    { key: "t", label: "Time", value: (r) => (tab === "active" ? r.firstSeenCt : r.clearedCt ?? r.lastSeenCt) },
    { key: "pod", label: "Pod", value: (r) => r.podName, render: (r) => <a className="rl-link" href={detailHref("pod", r.podId)}>{r.podName}</a> },
    {
      key: "src", label: "Source", value: (r) => r.objectName,
      render: (r) => (KIND_DETAIL[r.objectKind] && r.objectId ? <a className="rl-link" href={detailHref(KIND_DETAIL[r.objectKind], r.objectId)}>{r.objectName}</a> : r.objectName)
    },
    { key: "msg", label: "Message", value: (r) => r.message, render: (r) => (
      <button type="button" className="rl-linkbtn al-msg" title={r.message} onClick={() => setAssist(r)}>{r.message}</button>
    ) },
    { key: "q", label: "Queue", value: (r) => QUEUE_LABEL[qOf(r)], secondary: queue !== "all" },
    { key: "kind", label: "Kind", value: (r) => nice(r.objectKind), secondary: true },
    { key: "cat", label: "Category", value: (r) => nice(r.category), secondary: true },
    { key: "dur", label: "Duration", value: (r) => r.duration, secondary: true },
    { key: "seen", label: "Seen", value: (r) => r.seenCount, num: true, secondary: true },
    {
      key: "ack", label: "Ack", value: (r) => r.ackBy ?? (r.state === "open" ? "Guide Snooze" : ""),
      render: (r) => (
        <span className="al-acts">
          <button type="button" className="rl-linkbtn" onClick={() => setAssist(r)}>Guide</button>
          {r.ackBy ? <span className="muted small" title={r.ackCt ?? ""}>{r.ackBy}</span> : r.state === "open" ? (
            <>
              {canAck ? <button type="button" className="rl-linkbtn" disabled={busy === r.id} onClick={() => void ack(r)}>Ack</button> : null}
              <button type="button" className="rl-linkbtn" title="Hide for 4 hours in this browser" onClick={() => doSnooze(r, 4)}>Snooze</button>
            </>
          ) : null}
        </span>
      )
    }
  ], [tab, canAck, busy, queue, off]); // eslint-disable-line react-hooks/exhaustive-deps
  const snoozed = Object.keys(snooze).length;
  const emptyActive = scope === "infra" && queue === "now" ? "No infra alarms to act on"
    : scope === "pools" && queue === "now" ? "No pool alarms to act on"
    : queue === "now" ? "Nothing to act on"
    : queue === "today" ? "Nothing due today"
    : queue === "config" ? "No config alarms"
    : scope === "infra" ? "No infra alarms"
    : scope === "pools" ? "No pool alarms"
    : "No active alarms.";
  return (
    <div className="rl">
      <ListHead title="Alarms" onRefresh={() => { if (tab === "recent") void recent.load(); else if (tab === "active") void active.load(); }} onExport={() => exportRef.current?.()} />
      <div className="rl-charts rl-charts--3 rl-charts--alarms">
        <div className="rl-wide"><Activity prefix="pod:" metrics={[{ key: "alarms", label: "Open alarms" }]} title="Open alarms" height={190} /></div>
        <Donut title="Alarm Categories" slices={count(inQueue.map((x) => x.category))} onSlice={(k) => setCat(k === cat ? null : k)} size={150} />
        <Donut title="Alarm Types" slices={count(inQueue.map((x) => nice(x.code)))} onSlice={(k) => setType(k === type ? null : k)} size={150} />
      </div>
      <ViewTabs small label="Alarms" active={tab} onPick={(t) => setTab(t as typeof tab)} tabs={[
        { id: "active", label: "Active", count: active.a ? active.a.alarms.filter((x) => !snooze[String(x.id)]).length : null },
        { id: "recent", label: "Recent", count: recent.a ? recent.a.alarms.length : null },
        ...(reachTotal ? [{ id: "reach", label: "Imported from Reach", count: reachTotal, title: "Alarm history imported from Horizon Reach (read-only)" }] : []),
      ]} />
      {tab === "active" ? (
        <div className="hd-tabs-row">
          <div className="hd-seg" role="group" aria-label="Scope">
            {(["infra", "pools", "all"] as const).map((s) => (
              <button key={s} type="button" aria-pressed={scope === s} className={scope === s ? "is-active" : ""} onClick={() => pickScope(s)}>
                {SCOPE_LABEL[s]}{list.a ? ` (${scopeCount(s)})` : ""}
              </button>
            ))}
          </div>
          <div className="hd-seg" role="group" aria-label="Work">
            {(["now", "today", "config", "all"] as const).map((q) => (
              <button key={q} type="button" aria-pressed={queue === q} className={queue === q ? "is-active" : ""} onClick={() => setQueue(q)}>
                {q === "all" ? "All" : QUEUE_LABEL[q]}{list.a ? ` (${qCount(q)})` : ""}
              </button>
            ))}
          </div>
        </div>
      ) : null}
      {tab === "reach" ? <ImportedAlarms embedded /> : list.err && !list.a ? <div className="error banner">{list.err}</div> : !list.a ? <Skeleton rows={8} /> : (
        <ListTable id={`alarms.${tab}`} rows={rows} cols={cols} rowKey={(r) => String(r.id)} initialSort={{ key: "lv" }} csvName={`alarms-${tab}`} exportRef={exportRef}
          empty={tab === "active" ? emptyActive : "No alarms cleared in the last 24 hours."}
          tools={<>
            {cat ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setCat(null)}>Category: {nice(cat)} ✕</button> : null}
            {type ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => setType(null)}>Type: {type} ✕</button> : null}
            {me ? <button type="button" className={`btn btn--sm ${mine ? "btn--primary" : "btn--ghost"}`} aria-pressed={mine} onClick={() => setMine(!mine)}>Mine: ({inQueue.filter(isMine).length})</button> : null}
            {tab === "active" && snoozed ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => { localStorage.removeItem(SNOOZE_KEY); setSnooze({}); }}>{snoozed} snoozed ✕</button> : null}
          </>} />
      )}
      {assist ? (
        <AlarmAssistDrawer
          alarm={assist}
          canAck={canAck}
          busy={busy === assist.id}
          onAck={() => void ack(assist).then(() => { void active.load(); })}
          onSnooze={() => { doSnooze(assist, 4); setAssist(null); }}
          onClose={() => setAssist(null)}
        />
      ) : null}
    </div>
  );
}

type PM = ReturnType<typeof useEntities>["problems"][number] & { dns?: string; mtype?: string };
const PM_VERBS = [
  { id: "restart", label: "Restart" },
  { id: "reset", label: "Reset" },
  { id: "recover", label: "Recover" },
] as const;

export function ProblemMachinesPage() {
  const can = useCan();
  const { data, reload } = useReachData({ infra: true, capacity: true });
  const e = useEntities(data);
  const [machines, setMachines] = useState<MachineRow[] | undefined>(() => (can("helpdesk.read") ? peek(fetchMachines) : undefined));
  const [sel, setSel] = useState<Set<string>>(() => new Set());
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const canAct = can("helpdesk.actions");
  useEffect(() => {
    if (!can("helpdesk.read")) return;
    let live = true;
    const load = () => fetchMachines().then((m) => live && setMachines((p) => same(p, m))).catch(() => undefined);
    void load();
    const stop = poll(() => void load(), REFRESH_MS);
    return () => { live = false; stop(); };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const exportRef = useRef<(() => void) | null>(null);
  const byId = useMemo(() => new Map((machines ?? []).map((m) => [m.id, m])), [machines]);
  const rows: PM[] = e.problems.map((p) => {
    const m = byId.get(p.id);
    return { ...p, dns: m?.dnsName, mtype: m?.type };
  });
  const rowKey = (r: PM) => r.podId + r.id;
  const toggle = (k: string) => setSel((cur) => { const n = new Set(cur); n.has(k) ? n.delete(k) : n.add(k); return n; });
  const toggleAll = () => setSel((cur) => cur.size === rows.length ? new Set() : new Set(rows.map(rowKey)));
  const run = async (verb: string) => {
    const picked = rows.filter((r) => sel.has(rowKey(r)));
    if (!picked.length || !canAct) return;
    const label = PM_VERBS.find((v) => v.id === verb)?.label ?? verb;
    if (!await confirmDialog({ title: `${label} ${picked.length} machine${picked.length === 1 ? "" : "s"}?`, ok: label, danger: true })) return;
    setBusy(true); setMsg(null);
    runMachineVerb(verb, label, picked.map((r) => ({ id: r.id, name: r.name, poolName: r.pool, podId: r.podId, podName: r.podName })))
      .then((r) => { if (r) { setMsg(`${label}: ${r.ok} of ${r.requested} ok`); setSel(new Set()); void reload(); } })
      .catch((err: Error) => setMsg(err.message))
      .finally(() => setBusy(false));
  };
  const vc = (name?: string | null) => e.vcenters.find((r) => (r.name ?? "").toLowerCase() === (name ?? "").toLowerCase());
  const cols: Col<PM>[] = [
    ...(canAct ? [{
      key: "pick", label: "", width: 36,
      value: (r: PM) => (sel.has(rowKey(r)) ? 1 : 0),
      render: (r: PM) => <input type="checkbox" checked={sel.has(rowKey(r))} aria-label={`Select ${r.name}`} onChange={() => toggle(rowKey(r))} />,
    } as Col<PM>] : []),
    { key: "st", label: "", width: 36, value: (r) => (r.level === "down" ? 0 : 1), render: (r) => <StatusIcon level={r.level} /> },
    { key: "name", label: "Name", value: (r) => r.name, render: (r) => (can("helpdesk.read") ? <a className="rl-link" href={podDetailHref("machine", r.id, r.podId)}>{r.name}</a> : r.name) },
    { key: "dns", label: "DNS", value: (r) => r.dns },
    { key: "agent", label: "Agent Version", value: (r) => r.agentVersion },
    { key: "state", label: "State", value: (r) => (r.maintenance ? "Maintenance" : r.state) },
    { key: "type", label: "Type", value: (r) => r.mtype?.replace(/_/g, " ").toLowerCase() },
    { key: "os", label: "OS", value: (r) => r.os },
    { key: "vc", label: "vCenter", value: (r) => r.vCenter, render: (r) => { const v = vc(r.vCenter); return v ? <a className="rl-link" href={detailHref("vcenter", v.id ?? v.name)}>{r.vCenter}</a> : r.vCenter ?? "–"; } },
    { key: "pool", label: "Pool / Farm", value: (r) => r.pool, render: (r) => (r.poolId ? <a className="rl-link" href={detailHref("pool", r.poolId)}>{r.pool ?? r.poolId}</a> : r.pool ?? "–") },
    { key: "pod", label: "Pod", value: (r) => r.podName, render: (r) => <a className="rl-link" href={detailHref("pod", r.podId)}>{r.podName}</a> },
    { key: "host", label: "ESXi Host", value: (r) => r.host, secondary: true }
  ];
  const tools = canAct && rows.length ? (
    <div className="rl-bulk">
      <label><input type="checkbox" checked={sel.size > 0 && sel.size === rows.length} onChange={toggleAll} /> {sel.size || 0} selected</label>
      {PM_VERBS.map((v) => (
        <button key={v.id} type="button" className="btn btn--sm" disabled={busy || !sel.size} onClick={() => run(v.id)}>{v.label}</button>
      ))}
      {msg ? <span className="small muted" role="status">{msg}</span> : null}
    </div>
  ) : null;
  return (
    <div className="rl">
      <ListHead title="Problem Machines" onRefresh={() => void reload()} onExport={() => exportRef.current?.()} />
      <div className="rl-charts rl-charts--1"><Activity prefix="pod:" ids={e.pods.map((p) => p.id)} metrics={[{ key: "problems", label: "Problem Machines", step: true }]} title="Problem machines" /></div>
      {!data.capacity ? <Skeleton rows={8} /> : (
        <ListTable id="list.problem-machines" rows={rows} cols={cols} rowKey={rowKey} initialSort={{ key: "st" }} csvName="problem-machines" exportRef={exportRef} empty="No problem machines." tools={tools} />
      )}
    </div>
  );
}
