import { useEffect, useState, type ReactNode } from "react";
import { siteOf } from "../utils/sites";
import { api, fetchHistory } from "../api/client";
import type { HistoryPoint } from "../api/reachTypes";
import { StatusIcon, type Col } from "../components/ListTable";
import { Sparkline } from "../components/StatStrip";
import { detailHref } from "../nav";
import { desktopTotals, type Entities, type Pod } from "../utils/reachData";
import { RolePill } from "./monitoringUi";

/** Per-pod extras: site role, 4 h sessions sparkline, latest alarm count. All read from existing endpoints.
 *  Open alarms split critical / warning per pod (hub.db). */
export type PodExtras = { role: Record<string, string>; spark: Record<string, HistoryPoint[]>; alarms: Record<string, number | null>;
  split: Record<string, { down: number; warn: number }> | null };

export function usePodExtras(on: boolean, tick: unknown): PodExtras {
  const [x, setX] = useState<PodExtras>({ role: {}, spark: {}, alarms: {}, split: null });
  useEffect(() => {
    if (!on) return;
    let live = true;
    Promise.all([
      fetchHistory({ prefix: "pod:", hours: 4 }).then((r) => r.series, () => []),
      api<{ sites?: { name: string; role: string }[] }>("/api/reach/notify").then((r) => r.sites ?? [], () => []),
      api<{ alarms?: { podId?: string | null; level?: string | null }[] }>("/api/reach/alarms?state=open").then((r) => r.alarms ?? null, () => null),
    ]).then(([series, sites, open]) => {
      if (!live) return;
      const spark: PodExtras["spark"] = {}, alarms: PodExtras["alarms"] = {}, role: PodExtras["role"] = {};
      let split: PodExtras["split"] = null;
      if (open) {
        split = {};
        for (const a of open) {
          if (!a.podId || (a.level !== "down" && a.level !== "warn")) continue;
          const s = (split[a.podId.toLowerCase()] ??= { down: 0, warn: 0 });
          s[a.level]++;
        }
      }
      for (const s of series) {
        const m = /^pod:(.+):(sessions|alarms)$/.exec(s.name);
        if (!m) continue;
        if (m[2] === "sessions") spark[m[1]] = s.points;
        else alarms[m[1]] = s.points.length ? s.points[s.points.length - 1].v : null;
      }
      for (const s of sites) role[s.name.toLowerCase()] = s.role;
      setX({ role, spark, alarms, split });
    });
    return () => { live = false; };
  }, [on, tick]);
  return x;
}

// A Connection Server counts up when it reports a healthy status (r.up); cert / replication problems show as the tooltip.
const isUp = (r: any) => (typeof r.up === "boolean" ? r.up : r.level === "ok");
const ok = (xs: { level?: string | null }[]) => `${xs.filter(isUp).length}/${xs.length}`;
const why = (xs: any[]) => xs.flatMap((r) => (r.reasons ?? []).map((t: string) => `${r.name}: ${t}`)).join("\n") || undefined;
const verOf = (d?: string | null) => /v(\d+(?:\.\d+)+)/.exec(d ?? "")?.[1] ?? null;

function facts(p: Pod, e: Entities) {
  const cs = e.cs.filter((c) => c.podId === p.id);
  const uag = e.gatewaysAll.filter((g: any) => g.podId === p.id || g.podName === p.name);
  const vc = e.vcenters.filter((v) => v.podId === p.id);
  const esxi = e.esxi.filter((h: any) => h.podId === p.id);
  const pools = e.pools.filter((x: any) => x.podId === p.id || (x.podName && x.podName === p.name)); // Pools carry the pod name when podId differs
  const problems = e.problems.filter((m) => m.podId === p.id || m.podName === p.name).length;
  const version = cs.map((c: any) => c.version ?? verOf(c.detail)).find(Boolean) ?? null;
  return { cs, uag, vc, esxi, pools, problems, desk: desktopTotals(pools as any), version };
}

export const roleOf = (p: Pod, x: PodExtras) => x.role[(p.siteName ?? p.siteKey ?? "").toLowerCase()] ?? null;
const splitOf = (p: Pod, x: PodExtras) => x.split?.[p.id.toLowerCase()] ?? (x.split ? { down: 0, warn: 0 } : null);
const WORD: Record<string, string> = { ok: "Healthy", warn: "Warning", down: "Critical" };
const SHORT: Record<string, string> = { ok: "OK", warn: "Warn", down: "Crit" };
const healthText = (p: Pod) => (p.health ? (p.level === "ok" ? "Health rules OK" : p.health.text) : "");
const groupLevel = (xs: { level?: string | null }[]) => (!xs.length ? "unknown" : xs.some((r) => r.level === "down") ? "down" : xs.some((r) => r.level === "warn" || !isUp(r)) ? "warn" : "ok");
const n0 = (v: number | null | undefined) => (v == null ? "–" : v.toLocaleString());

function Ring({ level, score }: { level: string; score: number | null | undefined }) {
  const r = 24, known = level === "ok" || level === "warn" || level === "down";
  return (
    <div className="pc-ringbox">
      <svg className="pc-ring" viewBox="0 0 60 60" width={60} height={60} role="img" aria-label={`Health ${WORD[level] ?? "No data"}`}>
        <circle cx={30} cy={30} r={r} fill="none" stroke={known ? (level === "down" ? "var(--bad)" : level === "warn" ? "var(--warn)" : "var(--ok)") : "var(--rule)"} strokeWidth={6} />
        <text x={30} y={34} textAnchor="middle" className="pc-ring__t">{SHORT[level] ?? "–"}</text>
      </svg>
      <span className="pc-k">Score {score ?? "–"}</span>
    </div>
  );
}

function Fact({ label, level, value, title }: { label: string; level?: string; value: ReactNode; title?: string }) {
  return (
    <span title={title}>
      <span className="pc-k">{label}</span>
      <span className="pc-fv">{level ? <span className={`hd-tree__dot hd-tree__dot--${level}`} aria-hidden="true" /> : null}{value}</span>
    </span>
  );
}

export function PodCards({ pods, e, x, lastPoll }: { pods: Pod[]; e: Entities; x: PodExtras; lastPoll: string | null }) {
  return (
    <div className="pc-grid">
      {pods.map((p) => {
        const f = facts(p, e), role = roleOf(p, x), al = x.alarms[p.id], sp = splitOf(p, x), why_ = healthText(p);
        const used = f.desk.usedPercent;
        return (
          <a key={p.id} className={`card pc-card pc-card--${p.level}`} href={detailHref("pod", p.id)}>
            <div className="pc-head">
              <StatusIcon level={p.level} /><span className="pc-name">{p.name}</span>
              {role ? <RolePill role={role} /> : null}<span className="pill">{p.env}</span>
            </div>
            <div className={`pc-why pc-why--${p.level}`} title={why_ || undefined}>{WORD[p.level] ?? "No data"}{why_ && p.level !== "ok" ? `: ${why_}` : why_ ? ` · ${why_}` : ""}</div>
            <div className="pc-body">
              <Ring level={p.level} score={p.score} />
              <div className="pc-sess"><span className="pc-k">Sessions</span><span className="pc-v">{n0(p.sessions)}</span>
                {x.spark[p.id]?.length > 1 ? <Sparkline points={x.spark[p.id]} width={110} height={24} /> : <span className="pc-k">No 4 h data yet</span>}</div>
            </div>
            <div className="pc-desk" title={`Desktops in use ${n0(f.desk.inUse)} of ${n0(f.desk.machines)}`}>
              <div className="pc-desk__row"><span className="pc-k">Desktops used</span><span>{n0(f.desk.inUse)} / {n0(f.desk.machines)}{used != null ? ` · ${Math.round(used)}%` : ""}</span></div>
              <div className="pc-bar"><span className={`pc-bar__fill${used != null && used >= 90 ? " pc-bar__fill--hot" : ""}`} style={{ width: `${Math.max(0, Math.min(100, used ?? 0))}%` }} /></div>
            </div>
            <div className="pc-facts">
              <Fact label="CS" level={groupLevel(f.cs)} value={ok(f.cs)} title={why(f.cs)} />
              <Fact label="UAG" level={groupLevel(f.uag)} value={ok(f.uag)} />
              <Fact label="vCenter" level={groupLevel(f.vc)} value={ok(f.vc)} />
              <Fact label="ESXi" level={groupLevel(f.esxi)} value={ok(f.esxi)} />
              <Fact label="Problems" level={f.problems ? "warn" : "ok"} value={n0(f.problems)} />
              <Fact label="Alarms" value={sp ? <><b className="pc-n--down">{sp.down}</b> / <b className="pc-n--warn">{sp.warn}</b></> : al ?? "–"}
                title={sp ? `${sp.down} critical, ${sp.warn} warning` : undefined} />
            </div>
            <div className="pc-foot pc-k">Last poll {lastPoll ?? "–"}</div>
          </a>
        );
      })}
    </div>
  );
}

export { siteOf };

export function podCols(e: Entities, x: PodExtras, lastPoll: string | null): Col<Pod>[] {
  const F = new Map(e.pods.map((p) => [p.id, facts(p, e)]));
  const f = (p: Pod) => F.get(p.id)!;
  const anyRole = e.pods.some((p) => roleOf(p, x)); // No empty Role column
  const cols: Col<Pod>[] = [
    { key: "status", label: "", value: (r) => ({ down: 0, warn: 1, ok: 2 } as Record<string, number>)[r.level ?? ""] ?? 3, render: (r) => <StatusIcon level={r.level} />, width: 36 },
    { key: "name", label: "Pod", value: (r) => r.name, render: (r) => <a className="rl-link" href={detailHref("pod", r.id)}>{r.name}</a> },
    { key: "role", label: "Role", value: (r) => roleOf(r, x) ?? "", render: (r) => { const ro = roleOf(r, x); return ro ? <RolePill role={ro} /> : "–"; } },
    { key: "env", label: "Env", value: (r) => r.env },
    // Site of the pod; Environment has no separate Sites page
    { key: "site", label: "Site", value: (r) => siteOf(r) },
    { key: "health", label: "Health", value: (r) => WORD[r.level] ?? "No data",
      render: (r) => { const t = healthText(r); return <span className="pc-cellwhy" title={t || undefined}>{WORD[r.level] ?? "No data"}{t && r.level !== "ok" ? `: ${t}` : ""}</span>; } },
    { key: "score", label: "Score", value: (r) => r.score, num: true, secondary: true },
    { key: "sessions", label: "Sessions", value: (r) => r.sessions, num: true },
    { key: "used", label: "Used %", value: (r) => f(r).desk.usedPercent, num: true, render: (r) => (f(r).desk.usedPercent == null ? "–" : `${Math.round(f(r).desk.usedPercent!)}%`) },
    { key: "cs", label: "CS", value: (r) => f(r).cs.length, render: (r) => <span title={why(f(r).cs)}>{ok(f(r).cs)}</span>, num: true },
    { key: "uags", label: "UAG", value: (r) => f(r).uag.length, render: (r) => ok(f(r).uag), num: true },
    { key: "pools", label: "Pools", value: (r) => f(r).pools.length, num: true },
    { key: "problems", label: "Problems", value: (r) => f(r).problems, num: true },
    { key: "crit", label: "Critical", value: (r) => splitOf(r, x)?.down ?? null, num: true },
    { key: "alarms", label: "Alarms", value: (r) => (x.split ? (splitOf(r, x)!.down + splitOf(r, x)!.warn) : x.alarms[r.id] ?? null), num: true },
    { key: "version", label: "Version", value: (r) => f(r).version ?? "–" },
    { key: "poll", label: "Last poll", value: () => lastPoll ?? "–", secondary: true },
  ];
  return anyRole ? cols : cols.filter((c) => c.key !== "role");
}
