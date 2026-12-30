import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import { ListTable, StatusIcon, type Col } from "../components/ListTable";
import { usePageActions } from "../utils/pageActions";

type Row = { at: string; level: string; logger: string; message: string };
type LogView = { rows: Row[]; files: string[]; loggers: { name: string; count: number }[]; lines: number; truncated: boolean; generatedCt: string };

const AREAS: [string, string][] = [
  ["", "All"],
  ["hhd.alarms", "Poll"],
  ["hhd.reach", "Connection Servers"],
  ["hhd.horizon", "Horizon API"],
  ["hhd.slow", "Slow requests"],
  ["hhd.vcenter-direct", "vCenter"],
  ["hhd.nutanix", "Nutanix"],
  ["hhd.dell-ome", "Dell OME"],
  ["hhd.components", "Components"],
  ["hhd.notify", "Monitoring / Teams"],
  ["uvicorn.access", "Requests"]
];
const LINES = [200, 500, 1000, 2000, 5000];
const lvl = (l: string) => (l === "ERROR" || l === "CRITICAL" ? "down" : l === "WARNING" ? "warn" : "ok");

const COLS: Col<Row>[] = [
  { key: "status", label: "", value: (r) => (r.level === "ERROR" || r.level === "CRITICAL" ? 0 : r.level === "WARNING" ? 1 : 2), render: (r) => <StatusIcon level={lvl(r.level)} />, width: 36 },
  { key: "at", label: "Time", value: (r) => r.at, width: 150 },
  { key: "level", label: "Level", value: (r) => r.level, width: 90 },
  { key: "logger", label: "Source", value: (r) => r.logger.replace(/^hhd\./, ""), width: 150 },
  { key: "message", label: "Message", value: (r) => r.message, render: (r) => <span className="hl-msg mono" title={r.message}>{r.message.split("\n", 1)[0]}{r.message.includes("\n") ? " …" : ""}</span> }
];

export function HubLogsPanel() {
  const [level, setLevel] = useState("");
  const [area, setArea] = useState("");
  const [q, setQ] = useState("");
  const [lines, setLines] = useState(500);
  const [live, setLive] = useState(true);
  const [v, setV] = useState<LogView | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const qs = useMemo(() => {
    const p = new URLSearchParams({ lines: String(lines) });
    if (level) p.set("level", level);
    if (area) p.set("logger", area);
    if (q.trim()) p.set("q", q.trim());
    if (area === "uvicorn.access") p.set("access", "1");
    return p.toString();
  }, [level, area, q, lines]);
  const seq = useRef(0);
  const load = () => {
    const n = ++seq.current;
    setBusy(true);
    return api<LogView>(`/api/about/logs?${qs}`)
      .then((r) => { if (n === seq.current) { setV(r); setErr(null); } })
      .catch((e) => { if (n === seq.current) setErr(e instanceof Error ? e.message : String(e)); })
      .finally(() => { if (n === seq.current) setBusy(false); });
  };
  useEffect(() => { const t = setTimeout(() => void load(), q ? 300 : 0); return () => clearTimeout(t); }, [qs]);
  useEffect(() => {
    if (!live) return;
    const t = setInterval(() => void load(), 10_000);
    return () => clearInterval(t);
  }, [live, qs]);
  usePageActions({ onRefresh: () => void load() });

  const rows = v?.rows ?? [];
  const warn = rows.filter((r) => r.level === "WARNING").length;
  const bad = rows.filter((r) => r.level === "ERROR" || r.level === "CRITICAL").length;

  return (
    <div className="hl">
      {err ? <div className="error banner">{err}</div> : null}
      <div className="hl-bar">
        <select className="input" value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Level">
          <option value="">All levels</option>
          <option value="WARNING">Warnings + errors</option>
          <option value="ERROR">Errors</option>
        </select>
        <select className="input" value={area} onChange={(e) => setArea(e.target.value)} aria-label="Source">
          {AREAS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
        </select>
        <input className="input hl-search" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search" aria-label="Search" />
        <select className="input" value={lines} onChange={(e) => setLines(Number(e.target.value))} aria-label="Lines">
          {LINES.map((n) => <option key={n} value={n}>{`${n.toLocaleString()} lines`}</option>)}
        </select>
        <label className="hl-live"><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> Live · 10 s</label>
        <a className="btn btn--ghost btn--sm hl-dl" href={`/api/about/logs.txt?${qs}`}>Download</a>
      </div>
      <section className="pr-table">
        <h3 className="pr-table__title">{v ? `Service log · ${rows.length.toLocaleString()} lines · ${bad} errors · ${warn} warnings · ${v.generatedCt}${busy ? " · reading…" : ""}` : "Service log"}</h3>
        <ListTable id="hh.logview" rows={rows} cols={COLS} rowKey={(r) => `${r.at}|${r.logger}|${r.message.slice(0, 80)}|${rows.indexOf(r)}`} fold={100} initialSort={{ key: "at", desc: true }}
          rowClass={(r) => (r.level === "ERROR" || r.level === "CRITICAL" ? "hl-row--err" : r.level === "WARNING" ? "hl-row--warn" : undefined)}
          empty={v ? "No lines match." : "Reading the log…"} />
      </section>
    </div>
  );
}
