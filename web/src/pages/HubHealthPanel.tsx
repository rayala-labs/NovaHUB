import { useEffect, useState } from "react";
import { api, createSupportBundle } from "../api/client";
import { useCan } from "../appAuthContext";
import { ListTable, StatusIcon, type Col } from "../components/ListTable";
import { StatStrip } from "../components/StatStrip";
import { usePageActions } from "../utils/pageActions";

type Level = "ok" | "warn" | "down";
type HealthRow = { key: string; label: string; level: Level; value: string; detail: string | null; note: string | null; fix?: string; href?: string };
type RouteTiming = { route: string; count: number; p50: number; p95: number; max: number; kb: number };
type Job = { name: string; lastCt: string; lastMs: number; ok: boolean; runs: number; maxMs: number | null; busyMs: number; fails: number; error: string | null };
type Proc = { pid: number; version: string; commit?: string | null; python: string; host: string; rssMb: number | null; cpuPct: number | null; cores: number; threads: number; uptimeS: number | null; dataDir: string; logDir: string | null };
type LogGroup = { level: string; logger: string; message: string; count: number; first: string; last: string };
type Logs = { hours: number; warnings: number; errors: number; groups: number; rows: LogGroup[] };
export type HubHealthView = {
  rows: HealthRow[]; generatedCt: string; requests?: { routes: RouteTiming[]; requests: number; loopLag?: { p95: number; max: number } | null };
  jobs?: Job[]; process?: Proc; compliance?: { ms: number; rows: number; cves: number }; logs?: Logs;
};

const msLevel = (ms: number): Level => (ms >= 3000 ? "down" : ms >= 800 ? "warn" : "ok");
const RANK: Record<Level, number> = { down: 0, warn: 1, ok: 2 };
const secs = (ms: number) => (ms >= 10_000 ? `${Math.round(ms / 1000).toLocaleString()} s` : ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms.toLocaleString()} ms`);
const uptime = (s: number | null) => (s == null ? "—" : s >= 86400 ? `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h` : s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min` : `${Math.floor(s / 60)} min`);

function jump(href: string) {
  if (href.startsWith("#/")) window.location.hash = href.slice(1);
  else document.getElementById(href.slice(1))?.scrollIntoView({ behavior: "smooth", block: "start" });
}

const CHECK_COLS: Col<HealthRow>[] = [
  { key: "status", label: "", value: (r) => RANK[r.level], render: (r) => <StatusIcon level={r.level} />, width: 36 },
  { key: "label", label: "Check", value: (r) => r.label, render: (r) => <strong>{r.label}</strong> },
  { key: "value", label: "Value", value: (r) => r.value },
  { key: "detail", label: "Detail", value: (r) => r.detail ?? "" },
  { key: "note", label: "Note", value: (r) => r.note ?? "" },
  { key: "fix", label: "Open", value: (r) => r.fix ?? "", render: (r) => (r.fix && r.href ? <button type="button" className="btn btn--ghost btn--sm" onClick={() => jump(r.href!)}>{r.fix}</button> : null) }
];

const JOB_COLS: Col<Job>[] = [
  { key: "status", label: "", value: (r) => (r.fails ? 0 : r.ok ? 2 : 1), render: (r) => <StatusIcon level={!r.ok ? "down" : r.fails ? "warn" : "ok"} />, width: 36 },
  { key: "name", label: "Job", value: (r) => r.name },
  { key: "last", label: "Last run", value: (r) => r.lastCt },
  { key: "lastMs", label: "Last", value: (r) => r.lastMs, render: (r) => secs(r.lastMs), num: true },
  { key: "maxMs", label: "Longest 1 h", value: (r) => r.maxMs ?? null, render: (r) => (r.maxMs == null ? "—" : secs(r.maxMs)), num: true },
  { key: "runs", label: "Runs 1 h", value: (r) => r.runs, num: true },
  { key: "busyMs", label: "Busy 1 h", value: (r) => r.busyMs, render: (r) => secs(r.busyMs), num: true },
  { key: "fails", label: "Failed 1 h", value: (r) => r.fails, num: true },
  { key: "error", label: "Last error", value: (r) => r.error ?? "" }
];

const ROUTE_COLS: Col<RouteTiming>[] = [
  { key: "status", label: "", value: (r) => RANK[msLevel(r.p95)], render: (r) => <StatusIcon level={msLevel(r.p95)} />, width: 36 },
  { key: "route", label: "Route", value: (r) => r.route, render: (r) => <span className="mono">{r.route}</span> },
  { key: "count", label: "Count", value: (r) => r.count, num: true },
  { key: "p50", label: "p50", value: (r) => r.p50, render: (r) => secs(r.p50), num: true },
  { key: "p95", label: "p95", value: (r) => r.p95, render: (r) => secs(r.p95), num: true },
  { key: "max", label: "Max", value: (r) => r.max, render: (r) => secs(r.max), num: true },
  { key: "kb", label: "KB", value: (r) => r.kb, num: true }
];

const LOG_COLS: Col<LogGroup>[] = [
  { key: "status", label: "", value: (r) => (r.level === "WARNING" ? 1 : 0), render: (r) => <StatusIcon level={r.level === "WARNING" ? "warn" : "down"} />, width: 36 },
  { key: "count", label: "Count", value: (r) => r.count, num: true },
  { key: "last", label: "Last", value: (r) => r.last },
  { key: "first", label: "First", value: (r) => r.first, secondary: true },
  { key: "logger", label: "Source", value: (r) => r.logger.replace(/^hhd\./, "") },
  { key: "message", label: "Message", value: (r) => r.message }
];

export function HubHealthPanel() {
  const can = useCan();
  const admin = can("settings.write");
  const bundleOk = can("users.manage");
  const [h, setH] = useState<HubHealthView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const load = () => api<HubHealthView>("/api/about/health").then((v) => { setH(v); setErr(null); }).catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  useEffect(() => { void load(); }, []);
  usePageActions({ onRefresh: () => void load() });

  const run = async (key: string, fn: () => Promise<string>) => {
    setBusy(key);
    setMsg(null);
    try { setMsg(await fn()); void load(); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); } finally { setBusy(null); }
  };

  const rows = h?.rows ?? [];
  const worst = rows.reduce<Level>((w, r) => (RANK[r.level] < RANK[w] ? r.level : w), "ok");
  const p = h?.process;
  const lag = h?.requests?.loopLag;
  const slow = (h?.requests?.routes ?? []).filter((r) => r.p95 >= 5000).length;
  const jobs = h?.jobs ?? [];
  const fails = jobs.reduce((n, j) => n + j.fails, 0);

  return (
    <div className="hh">
      {err ? <div className="error banner">{err}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}
      <StatStrip stats={[
        { label: "Overall", value: worst === "ok" ? "Healthy" : worst === "warn" ? "Degraded" : "Down", level: worst, sub: h?.generatedCt },
        { label: "Event loop p95", value: lag ? `${lag.p95.toLocaleString()} ms` : "—", level: lag ? (lag.p95 >= 1000 ? "down" : lag.p95 >= 200 ? "warn" : "ok") : "unknown", sub: lag ? `max ${secs(lag.max)}` : undefined },
        { label: "Slow routes", value: slow, level: slow ? "warn" : "ok", sub: `${(h?.requests?.requests ?? 0).toLocaleString()} requests · 1 h` },
        { label: "Background failures", value: fails, level: fails ? "warn" : "ok", sub: `${jobs.length} jobs · 1 h` },
        { label: "Memory", value: p?.rssMb != null ? `${p.rssMb.toLocaleString()} MB` : "—", sub: p?.cpuPct != null ? `CPU ${p.cpuPct}% · ${p.cores} cores` : undefined },
        { label: "Uptime", value: uptime(p?.uptimeS ?? null), sub: p ? `v${p.version}` : undefined }
      ]} />

      <section className="pr-table">
        <h3 className="pr-table__title">Checks</h3>
        <ListTable id="hh.checks" rows={rows} cols={CHECK_COLS} rowKey={(r) => r.key} initialSort={{ key: "status" }} />
      </section>

      <section className="pr-table" id="hh-jobs">
        <h3 className="pr-table__title">Background work</h3>
        <ListTable id="hh.jobs" rows={jobs} cols={JOB_COLS} rowKey={(r) => r.name} initialSort={{ key: "busyMs", desc: true }} empty="No runs yet." />
      </section>

      <section className="pr-table" id="hh-requests">
        <h3 className="pr-table__title">Slowest requests</h3>
        <ListTable id="hh.routes" rows={h?.requests?.routes ?? []} cols={ROUTE_COLS} rowKey={(r) => r.route} initialSort={{ key: "p95", desc: true }} empty="No requests yet." />
      </section>

      {h?.logs ? (
        <section className="pr-table">
          <h3 className="pr-table__title">{`Log warnings · ${h.logs.hours} h · ${h.logs.errors.toLocaleString()} errors · ${h.logs.warnings.toLocaleString()} warnings`}</h3>
          <ListTable id="hh.logs" rows={h.logs.rows} cols={LOG_COLS} rowKey={(r) => `${r.level}|${r.logger}|${r.first}|${r.message}`} initialSort={{ key: "status" }} empty="None." />
        </section>
      ) : null}

      <div className="hh-bottom">
        {p ? (
          <section className="pr-table hh-proc">
            <h3 className="pr-table__title">Process</h3>
            <dl className="hh-kv">
              <dt>Host</dt><dd>{p.host}</dd>
              <dt>Version</dt><dd>{p.version}{p.commit ? ` · ${p.commit}` : ""}</dd>
              <dt>PID</dt><dd>{p.pid}</dd>
              <dt>Python</dt><dd>{p.python}</dd>
              <dt>Threads</dt><dd>{p.threads}</dd>
              {h?.compliance ? (<><dt>Compliance view</dt><dd>{`${secs(h.compliance.ms)} · ${h.compliance.rows} items · ${h.compliance.cves} CVEs`}</dd></>) : null}
              <dt>Data</dt><dd className="mono">{p.dataDir}</dd>
              {p.logDir ? (<><dt>Logs</dt><dd className="mono">{p.logDir}</dd></>) : null}
            </dl>
          </section>
        ) : null}
        {admin || bundleOk ? (
          <section className="pr-table hh-fix">
            <h3 className="pr-table__title">Troubleshoot</h3>
            <div className="hh-fix__btns">
              {admin ? (
                <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy}
                  onClick={() => void run("cache", async () => { await api("/api/about/health/clear-cache", { method: "POST" }); return "Cached views cleared."; })}>
                  {busy === "cache" ? "Clearing…" : "Clear cached views"}
                </button>
              ) : null}
              {bundleOk ? (
                <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy}
                  onClick={() => void run("bundle", async () => { const b = await createSupportBundle(1, true); return `${b.name} · ${(b.bytes / 1_048_576).toFixed(1)} MB`; })}>
                  {busy === "bundle" ? "Creating…" : "Support bundle · 24 h"}
                </button>
              ) : null}
              <button type="button" className="btn btn--ghost btn--sm" onClick={() => jump("#/settings/backup")}>Data retention</button>
              <button type="button" className="btn btn--ghost btn--sm" onClick={() => jump("#/settings/components/cs")}>Connection Servers</button>
            </div>
          </section>
        ) : null}
      </div>
    </div>
  );
}
