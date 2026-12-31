import { useEffect, useMemo, useState } from "react";
import { ViewTabs } from "../components/Sidebar";
import { api } from "../api/client";
import { BRANDING } from "../branding";
import { useCan } from "../appAuthContext";
import { HubHealthPanel } from "./HubHealthPanel";
import { HubLogsPanel } from "./HubLogsPanel";
import { hashQuery } from "../nav";
import { safeExternalUrl } from "../utils/externalUrl";
import "../styles/about.css";

type Area = { id: string; label: string; detail: string };
type GuideStep = { id: string; title: string; body: string };
type Runbook = { id: string; title: string; steps: string[]; notes: string[] };
type AboutInfo = {
  product: string;
  description: string;
  version: string;
  commit?: string | null;
  repoUrl: string;
  team: string;
  org: string;
  pods: string[];
  areas: Area[];
  guide?: GuideStep[];
  runbooks?: Runbook[];
  apiNote?: string;
};
type ApiEp = {
  id: string;
  method: string;
  path: string;
  permission?: string | null;
  group: string;
  summary: string;
  auth: boolean;
  query?: { name: string; example?: string }[];
};
type Catalog = { baseUrl: string; auth: string; endpoints: ApiEp[] };

type Tab = "overview" | "guide" | "api" | "health" | "logs";

export function AboutPage() {
  const [tab, setTab] = useState<Tab>(() => hashQuery().get("tab") === "guide" ? "guide" : "overview");
  const can = useCan();
  const canHealth = can("reach.config.read") || can("settings.write");
  const canLogs = can("settings.write");
  const [info, setInfo] = useState<AboutInfo | null>(null);
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [catalogError, setCatalogError] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [epId, setEpId] = useState<string>("health");
  const [query, setQuery] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const repoUrl = safeExternalUrl(info?.repoUrl, ["github.com"]);

  useEffect(() => {
    let stop = false;
    void (async () => {
      setErr(null);
      const [aboutResult, catalogResult] = await Promise.allSettled([
        api<AboutInfo>("/api/about"),
        api<Catalog>("/api/about/api-catalog")
      ]);
      if (stop) return;
      if (aboutResult.status === "fulfilled") setInfo(aboutResult.value);
      else setErr(aboutResult.reason instanceof Error ? aboutResult.reason.message : "Failed to load About");
      if (catalogResult.status === "fulfilled") setCatalog(catalogResult.value);
      else setCatalogError(true);
    })();
    return () => { stop = true; };
  }, []);

  useEffect(() => {
    const id = hashQuery().get("runbook");
    if (tab !== "guide" || !info || !id) return;
    const frame = requestAnimationFrame(() => document.getElementById(`runbook-${id}`)?.scrollIntoView({ block: "start" }));
    return () => cancelAnimationFrame(frame);
  }, [info, tab]);

  const ep = useMemo(() => catalog?.endpoints.find((e) => e.id === epId) ?? null, [catalog, epId]);

  useEffect(() => {
    if (!ep) return;
    const next: Record<string, string> = {};
    for (const q of ep.query ?? []) next[q.name] = q.example ?? "";
    setQuery(next);
    setResult(null);
    setStatus(null);
  }, [ep?.id]);

  const builtUrl = useMemo(() => {
    if (!ep) return "";
    const qs = Object.entries(query).filter(([, v]) => v.trim()).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v.trim())}`).join("&");
    return qs ? `${ep.path}?${qs}` : ep.path;
  }, [ep, query]);

  async function run() {
    if (!ep) return;
    setBusy(true); setResult(null); setStatus(null); setErr(null);
    try {
      const data = await api<unknown>(builtUrl);
      setStatus("200");
      setResult(JSON.stringify(data, null, 2));
    } catch (e) {
      const ex = e as Error & { status?: number };
      setStatus(ex.status != null ? String(ex.status) : "error");
      setResult(ex.message || "Request failed");
    } finally { setBusy(false); }
  }

  const groups = useMemo(() => {
    const m = new Map<string, ApiEp[]>();
    for (const e of catalog?.endpoints ?? []) {
      const list = m.get(e.group) ?? [];
      list.push(e);
      m.set(e.group, list);
    }
    return [...m.entries()];
  }, [catalog]);

  return (
    <div className="about-page">
      {err ? <div className="error banner">{err}</div> : null}

      <section className="about-hero">
        <div className="about-hero__mark" aria-hidden="true" />
        <div className="about-hero__copy">
          <h1 className="about-hero__title">{info?.product ?? BRANDING.product}</h1>
          <p className="about-hero__tag">{info?.description ?? BRANDING.tagline}</p>
          <div className="about-hero__meta">
            <span className="about-chip">Version {info?.version ?? "—"}</span>
            {info?.commit ? <span className="about-chip about-chip--muted">{info.commit}</span> : null}
            <span className="about-chip about-chip--muted">{info?.org ?? "—"} · {info?.team ?? "—"}</span>
            {repoUrl ? <a className="about-chip about-chip--link" href={repoUrl} target="_blank" rel="noopener noreferrer">GitHub ↗</a> : null}
          </div>
        </div>
      </section>

      <ViewTabs label="About" active={tab} onPick={(id) => setTab(id as Tab)} tabs={([
        ["overview", "Overview"],
        ["guide", "Guide"],
        ["api", "API"],
        ...(canHealth ? [["health", "Health"]] : []),
        ...(canLogs ? [["logs", "Logs"]] : [])
      ] as [Tab, string][]).map(([id, label]) => ({ id, label }))} />

      {tab === "overview" ? (
        <div className="about-grid">
          <section className="about-card">
            <h2 className="about-card__h">What it covers</h2>
            <ul className="about-areas">
              {(info?.areas ?? []).map((a) => (
                <li key={a.id}>
                  <span className="about-areas__label">{a.label}</span>
                  <span className="about-areas__detail">{a.detail}</span>
                </li>
              ))}
            </ul>
          </section>
          <section className="about-card">
            <h2 className="about-card__h">Pods</h2>
            <div className="about-pods">
              {(info?.pods ?? []).map((p) => (
                <span key={p} className="about-pod">{p}</span>
              ))}
              {info && !info.pods?.length ? <span className="muted">None configured</span> : null}
            </div>
            <h2 className="about-card__h" style={{ marginTop: 16 }}>Stack</h2>
            <ul className="about-stack">
              <li>Python 3.12 FastAPI backend</li>
              <li>React + TypeScript web UI</li>
              <li>Windows service · HTTPS</li>
            </ul>
          </section>
        </div>
      ) : null}

      {tab === "guide" ? (
        <div className="about-guide-page">
          <section className="about-card about-card--wide">
            <h2 className="about-card__h">Operator guide</h2>
            <ol className="about-guide">
              {(info?.guide ?? []).map((g, i) => (
                <li key={g.id}>
                  <span className="about-guide__n">{i + 1}</span>
                  <div>
                    <div className="about-guide__title">{g.title}</div>
                    <div className="about-guide__body">{g.body}</div>
                  </div>
                </li>
              ))}
            </ol>
          </section>
          {(info?.runbooks ?? []).map((r) => (
            <section className="about-card about-card--wide about-runbook" id={`runbook-${r.id}`} key={r.id}>
              <h2 className="about-card__h">{r.title}</h2>
              <ol className="about-runbook__steps">
                {r.steps.map((step, i) => <li key={i}><span>{i + 1}</span><div>{step}</div></li>)}
              </ol>
              <h3 className="about-runbook__heading">Configuration notes</h3>
              <ul className="about-runbook__notes">
                {r.notes.map((note, i) => <li key={i}>{note}</li>)}
              </ul>
            </section>
          ))}
        </div>
      ) : null}

      {tab === "api" ? (
        <div className="about-api">
          <section className="about-card">
            <h2 className="about-card__h">Pull APIs</h2>
            {catalogError ? <div className="error banner">API catalog unavailable.</div> : null}
            <p className="muted about-api__note">{info?.apiNote ?? catalog?.auth}</p>
            {groups.map(([g, eps]) => (
              <div key={g} className="about-api__group">
                <div className="about-api__group-h">{g}</div>
                <ul className="about-api__list">
                  {eps.map((e) => (
                    <li key={e.id}>
                      <button type="button" className={"about-api__ep" + (e.id === epId ? " is-on" : "")} onClick={() => setEpId(e.id)}>
                        <span className="about-api__method">{e.method}</span>
                        <span className="about-api__path">{e.path}</span>
                        <span className="about-api__sum">{e.summary}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </section>

          <section className="about-card">
            <h2 className="about-card__h">API builder</h2>
            {!ep ? <p className="muted">Select an endpoint.</p> : (
              <>
                <div className="about-builder__line">
                  <span className="about-api__method">{ep.method}</span>
                  <code className="about-builder__url">{builtUrl}</code>
                </div>
                {ep.permission ? <p className="muted">Permission: {ep.permission}</p> : <p className="muted">No sign-in required</p>}
                {(ep.query ?? []).map((q) => (
                  <label key={q.name} className="about-builder__field">
                    <span>{q.name}</span>
                    <input value={query[q.name] ?? ""} onChange={(e) => setQuery((prev) => ({ ...prev, [q.name]: e.target.value }))} />
                  </label>
                ))}
                <div className="about-builder__actions">
                  <button type="button" className="btn btn--primary btn--sm" disabled={busy} onClick={() => void run()}>Run</button>
                  {status ? <span className="about-builder__status">HTTP {status}</span> : null}
                </div>
                {result ? <pre className="about-builder__out">{result}</pre> : null}
              </>
            )}
          </section>
        </div>
      ) : null}

      {tab === "health" ? <HubHealthPanel /> : null}
      {tab === "logs" && canLogs ? <HubLogsPanel /> : null}
    </div>
  );
}
