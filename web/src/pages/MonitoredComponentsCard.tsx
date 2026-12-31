import { ctStamp } from "../utils/ct";
import { confirmDialog } from "../components/ConfirmHost";
import { hashQuery } from "../nav";
import { api } from "../api/client";
import { useEffect, useState } from "react";
import {
  createMonitoredComponent,
  deleteCredentialSet,
  deleteMonitoredComponent,
  exportComponentsUrl,
  fetchMonitoredComponents,
  importComponents,
  saveCredentialSet,
  testMonitoredComponent,
  updateMonitoredComponent
} from "../api/client";
import type { ComponentInput, ComponentKind, CredentialKind, CredentialSet, ImportResult, MonitoredComponent, MonitoredComponentsResponse } from "../api/reachTypes";
import { StatStrip } from "../components/StatStrip";
import { untrustComponentCertificate, fetchInfraTree, fetchFederationPods, peek } from "../api/client";
import type { FederationPod, InfraTreeItem } from "../api/reachTypes";
import { fetchCollectors, type CollectorPod, type CollectorSettings } from "../api/client";
import { CollectorPanel } from "./CollectorPanel";
import { CsCertificatesPanel } from "./CsCertificatesPanel";
import { ComponentDialog, ComponentStatus, KIND_CFG, TrustDialog, type Draft } from "./ComponentDialog";

const KIND_LABEL = Object.fromEntries(Object.entries(KIND_CFG).map(([k, v]) => [k, v.label])) as Record<ComponentKind, string>;
const KINDS: ComponentKind[] = ["uag", "vcenter", "nutanix", "cs"];

function toDraft(c: MonitoredComponent): Draft {
  return {
    id: c.id, kind: c.kind, name: c.name, host: c.host, port: String(c.port), pod: c.pod ?? "", env: c.env,
    account: c.credentialSetId ? String(c.credentialSetId) : c.username ? "own" : "", username: c.username ?? "", password: "", enabled: c.enabled, caBundle: c.caBundle ?? "",
    pinned: c.pinned ?? null, certState: c.certState ?? null
  };
}
const blank = (kind: ComponentKind, port: number, set?: CredentialSet): Draft =>
  ({ kind, name: "", host: "", port: String(port), pod: "", env: "", account: set ? String(set.id) : "", username: "", password: "", enabled: true, caBundle: "" });
/** "host", "host:port" or "https://host:port/..." -> host only (the port has its own field). */
const hostOnly = (v: string) => v.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
const err = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback);

/**
 * Settings > Monitored components. `view` is the second-row tab: all, uag, vcenter, cs or credentials.
 * Passwords are encrypted on the server and never sent back; "Test" is one read-only GET; every change is audited.
 */
/** `compact`: Settings › General per-type table (title, + Add, Edit, Delete; no stats, import or export). */
/** Status for one row. A poll that read the component after its last manual Test is newer evidence than that Test, so it wins. */
function liveState(c: Pick<MonitoredComponent, "lastTestCt" | "lastTestOk" | "lastTestNote" | "lastPolledCt" | "pollState" | "pollCt" | "pollNote" | "pollActive">): { level: "ok" | "bad" | "na"; label: string; title?: string } {
  const test = c.lastTestCt ? `Last Test ${c.lastTestCt}: ${c.lastTestOk ? "OK" : c.lastTestNote ?? "failed"}` : "Not tested yet";
  // A Connection Server's own poll state from the last cycle.
  const hm = (t?: string | null) => t?.match(/(\d{1,2}:\d{2}(?:\s?[AP]M)?)/i)?.[1] ?? "";
  if (c.pollState === "polling") return { level: "ok", label: `Polling ${hm(c.pollCt)}`.trim(), title: `${c.pollCt ?? ""}. ${test}` };
  if (c.pollState === "failed") return { level: "bad", label: `Poll failed${c.pollNote ? ` (${c.pollNote})` : ""}`, title: `${c.pollCt ?? ""}. ${test}` };
  if (c.pollState === "standby") return { level: "na", label: "Standby", title: c.pollActive ? `Pod read from ${c.pollActive}` : test };
  if (c.lastPolledCt && (!c.lastTestCt || c.lastPolledCt > c.lastTestCt)) return { level: "ok", label: "Polling", title: `Read by the poller ${c.lastPolledCt}. ${test}` };
  if (!c.lastTestCt) return { level: "na", label: "Not tested", title: test };
  return { level: c.lastTestOk ? "ok" : "bad", label: c.lastTestOk ? "OK" : "Failed", title: test };
}

export function MonitoredComponentsCard({ view = "all", compact = false }: { view?: string; compact?: boolean } = {}) {
  const [data, setData] = useState<MonitoredComponentsResponse | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [trustFor, setTrustFor] = useState<{ id: number; name: string } | null>(null);
  /** Horizon-known components of this kind (sidebar tree) that are not onboarded yet, shown with an Onboard action. */
  const [tree, setTree] = useState<InfraTreeItem[] | null>(() => flatTree(peek(fetchInfraTree)));
  useEffect(() => { void fetchInfraTree().then((t) => setTree(flatTree(t))).catch(() => undefined); }, []);
  const [fed, setFed] = useState<FederationPod[] | null>(() => peek(fetchFederationPods)?.pods ?? null);
  useEffect(() => { void fetchFederationPods().then((r) => setFed(r.pods)).catch(() => undefined); }, []);

  /** Which Monitoring components each server feeds, and whether it is sent to Monitoring (Settings › Monitoring node toggles). */
  const [monitoring, setStatusPage] = useState<Record<string, { key: string; tile: string; send: boolean }[]> | null>(null);
  const [statusPageSend, setStatusPageSend] = useState<boolean | null>(null);
  const loadStatusPage = () =>
    api<{ tiles: { key: string; name: string; nodes: { name: string; send: boolean }[] }[] }>("/api/reach/notify")
      .then((v) => {
        const m: Record<string, { key: string; tile: string; send: boolean }[]> = {};
        for (const t of v.tiles) for (const n of t.nodes) (m[n.name.toLowerCase()] ??= []).push({ key: `${t.key}|${n.name}`, tile: t.name, send: n.send });
        setStatusPage(m);
      })
      .catch(() => setStatusPage(null));
  useEffect(() => {
    void loadStatusPage();
  }, []);
  const statusPageOf = (c: { name: string; host: string }) => (monitoring ? monitoring[c.name.toLowerCase()] ?? monitoring[c.host.split(".")[0].toLowerCase()] ?? [] : []);
  // One primary collector per Horizon environment; individual Connection Servers are health members, not collection rows.
  const [col, setCol] = useState<CollectorSettings | null>(null);
  const [colKey, setColKey] = useState(0);
  const loadCol = () => fetchCollectors().then((c) => { setCol(c); setColKey((k) => k + 1); }).catch(() => setCol(null));
  const load = () => {
    void loadCol();
    return fetchMonitoredComponents()
      .then(setData)
      .catch((e) => setError(err(e, "Couldn't load monitored components")));
  };
  useEffect(() => {
    void load();
  }, []);

  const canEdit = !!data?.canEdit;
  const sets = data?.credentialSets ?? [];
  const accts = sets.filter((s) => s.kind !== "apikey");
  const kindFilter = KINDS.includes(view as ComponentKind) ? (view as ComponentKind) : null;
  const rows = (data?.components ?? []).filter((c) => !kindFilter || c.kind === kindFilter);
  const horizonEnvironments = col?.pods ?? [];
  const showComponentRows = kindFilter !== "cs";
  const short = (v?: string | null) => (v ?? "").toLowerCase().split(".")[0];
  const onboarded = new Set(rows.flatMap((c) => [short(c.name), short(c.host)]));
  type Known = { id: string; name: string; host: string; pod?: string | null; env?: string; credentialSetId?: number | null; via?: string | null };
  const fromTree: Known[] = kindFilter ? (tree ?? []).filter((i) => kindOf(i.kind) === kindFilter && !onboarded.has(short(i.name))).map((i) => ({ id: String(i.id), name: i.name, host: i.name, pod: i.pod, env: (i as { envName?: string }).envName })) : [];
  // Connection Servers of every federation pod that are not onboarded, from the polled CS's federation.
  const treeNames = new Set(fromTree.map((i) => short(i.name)));
  const fromFed: Known[] = kindFilter === "cs" ? (fed ?? []).flatMap((p) => p.connectionServers
    .filter((x) => !onboarded.has(short(x.name)) && !treeNames.has(short(x.name)))
    .map((x) => ({ id: `f-${p.id}-${x.name}`, name: x.name, host: hostOnly(x.address || x.name) || x.name, pod: p.name, env: p.env, credentialSetId: p.credentialSetId, via: p.viaHost }))) : [];
  const pods = data?.pods ?? [];
  // A Horizon-reported row takes its ENV from its pod, and its credential from the pod's onboarded Connection Server (vCenter / UAG
  // health comes through that server's monitor API).
  const allComps = data?.components ?? [];
  const podCs = (pod?: string | null) => {
    const p = (pod ?? "").toLowerCase();
    if (!p) return [];
    // the pod name typed on the CS row, or the CS that Horizon lists under this pod in the sidebar tree
    const csInPod = new Set((tree ?? []).filter((t) => kindOf(t.kind) === "cs" && (t.pod ?? "").toLowerCase() === p).map((t) => short(t.name)));
    return allComps.filter((c) => c.kind === "cs" && c.enabled && ((c.pod ?? "").toLowerCase() === p || csInPod.has(short(c.name)) || csInPod.has(short(c.host))));
  };
  const known: Known[] = [...fromTree, ...fromFed].map((i) => {
    const fp = pods.find((p) => p.name.toLowerCase() === (i.pod ?? "").toLowerCase());
    const cs = podCs(i.pod)[0];
    return { ...i, env: fp?.env ?? i.env, credentialSetId: i.credentialSetId ?? cs?.credentialSetId ?? null, via: i.via ?? cs?.name ?? null };
  });
  const credOf = (i: Known) => {
    const set = sets.find((x) => x.id === i.credentialSetId);
    const cs = podCs(i.pod)[0];
    const name = set?.name ?? cs?.credentialSetName ?? (cs?.username || null);
    return name ? `${name}${i.via ? ` (via ${i.via})` : ""}` : "–";
  };
  const viaWhy = (i: Known) => kindFilter === "cs"
    ? "Found through the pod; not onboarded"
    : `Health from ${i.via ?? i.pod ?? "the pod"}; not onboarded`;
  const envRows = data?.environments ?? [];
  const envNames = envRows.map((e) => e.name);
  const nameOf = (id?: number | null, fallback?: string | null) => (data?.components ?? []).find((x) => x.id === id)?.name ?? fallback ?? "another row";
  /** The tooltip names the matching row and why (same host, address, CS id, or pod + name). */
  const dupTitle = (c: { duplicateOf?: number | null; duplicateOfName?: string | null; duplicateWhy?: string | null }) =>
    `Same Connection Server as ${nameOf(c.duplicateOf, c.duplicateOfName)}${c.duplicateWhy ? ` (${c.duplicateWhy})` : ""}`;
  /** Type-specific defaults come from KIND_CFG (server overrides for UAG / vCenter ports). */
  const port = (k: ComponentKind) => (k === "uag" ? data?.defaultUagPort ?? KIND_CFG.uag.defaultPort : k === "vcenter" ? data?.defaultVCenterPort ?? KIND_CFG.vcenter.defaultPort : k === "nutanix" ? data?.defaultNutanixPort ?? KIND_CFG.nutanix.defaultPort : KIND_CFG[k].defaultPort);
  const addServer = (p: CollectorPod) => {
    const podNames = new Set([p.podId, p.podName].map((x) => x.toLowerCase()));
    const podRows = rows.filter((c) => c.kind === "cs" && podNames.has((c.podFound ?? c.pod ?? "").toLowerCase()));
    const source = podRows.find((c) => short(c.host) === short(p.primary) || short(c.name) === short(p.primary)) ?? podRows[0];
    const set = sets.find((s) => s.id === source?.credentialSetId) ?? (accts.length === 1 ? accts[0] : undefined);
    setDraft({ ...blank("cs", port("cs"), set), pod: p.podName, env: p.env ?? source?.env ?? envNames[0] ?? "" });
  };
  const testServer = (c: MonitoredComponent) => void run("test-" + c.id, async () => `${c.name}: ${(await testMonitoredComponent(c.id)).test.message}`, "Test failed");
  const toggleServer = (c: MonitoredComponent) => void run("toggle-" + c.id, async () => {
    await updateMonitoredComponent(c.id, {
      name: c.name, url: `${c.host}:${c.port}`, pod: c.pod, env: c.kind === "cs" && c.envSource === "user" ? c.env : undefined,
      username: c.username, enabled: !c.enabled
    });
    return `${c.name} ${c.enabled ? "disabled" : "enabled"}.`;
  }, "Change failed");
  const removeServer = async (c: MonitoredComponent) => {
    if (!await confirmDialog(`Remove Connection Server ${c.name} (${c.host})? Its saved password is deleted too.`)) return;
    if (draft?.id === c.id) setDraft(null);
    void run("del-" + c.id, async () => (await deleteMonitoredComponent(c.id), `${c.name} removed.`), "Remove failed");
  };

  async function run(key: string, f: () => Promise<string>, fail: string) {
    setBusy(key);
    try {
      setMsg(await f());
      setError(null);
      await load();
    } catch (e) {
      setError(err(e, fail));
    } finally {
      setBusy(null);
    }
  }

  useEffect(() => {
    if (!draft) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setDraft(null);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [!!draft]); // eslint-disable-line react-hooks/exhaustive-deps

  /** Save the dialog; with test = true keep it open and run the one read-only GET against what was saved. */
  async function save(test = false) {
    if (!draft) return;
    const host = hostOnly(draft.host);
    if (!host) return setError("Name / FQDN is required.");
    if (draft.port && !/^\d{1,5}$/.test(draft.port.trim())) return setError("Port must be a number.");
    if (!draft.pod && !KIND_CFG[draft.kind].podOptional && pods.length) return setError("Pick the pod this component belongs to.");
    const url = `${host}:${draft.port.trim() || port(draft.kind)}`;
    const name = draft.name.trim() || host.split(".")[0].toUpperCase();
    const own = draft.account === "own";
    const setId = draft.account && !own ? Number(draft.account) : 0;
    const body: ComponentInput = {
      kind: draft.kind, name, url, pod: draft.pod.trim() || null, env: draft.id ? undefined : draft.env, // Env is picked only on Add / Onboard
      username: own ? draft.username.trim() || null : null, password: own ? draft.password || null : null,
      clearPassword: !own, enabled: draft.enabled, credentialSetId: setId, caBundle: draft.caBundle.trim() || null
    };
    await run(
      "save",
      async () => {
        const saved = draft.id ? await updateMonitoredComponent(draft.id, body) : await createMonitoredComponent(body);
        const feeds = draft.id ? statusPageOf({ name: draft.name, host }) : [];
        if (statusPageSend !== null && feeds.length && feeds.some((f) => f.send !== statusPageSend)) {
          await api("/api/reach/notify/settings", { method: "PUT", body: JSON.stringify({ nodes: Object.fromEntries(feeds.map((f) => [f.key, statusPageSend])) }) });
          await loadStatusPage();
        }
        if (!test) {
          setDraft(null);
          return `${saved.name} ${draft.id ? "saved" : "added"}.`;
        }
        const t = (await testMonitoredComponent(saved.id)).test;
        setDraft({ ...toDraft(saved), test: t.message, testOk: t.ok, certState: t.certState ?? saved.certState ?? null });
        return `${saved.name} saved. Test: ${t.message}`;
      },
      "Save failed"
    );
  }

  if (view === "credentials") return <CredentialSets sets={sets} canEdit={canEdit} supported={!!data?.passwordsSupported} onChanged={load} />;

  const failing = rows.filter((c) => c.enabled && liveState(c).level === "bad").length;
  const untested = rows.filter((c) => c.enabled && liveState(c).level === "na").length;
  const addKinds = kindFilter ? [kindFilter] : KINDS;

  return (
    <div className={"card design-b-card" + (compact ? " mon-compact" : "")} id={compact ? undefined : "monitored-components"}>
      {compact ? (
        <div className="mon-compact__head">
          <h3 className="st-card__title">{kindFilter === "cs" ? "Horizon environments" : kindFilter ? KIND_CFG[kindFilter].plural : "Components"}</h3>
          {canEdit && kindFilter ? <button type="button" className="btn btn--primary btn--sm" disabled={!!busy} onClick={() => setDraft(blank(kindFilter, port(kindFilter), accts.length === 1 ? accts[0] : undefined))}>+ Add</button> : null}
        </div>
      ) : null}
      {compact ? null : <StatStrip
        stats={kindFilter === "cs" ? [
          { label: "Environments", value: horizonEnvironments.length },
          { label: "Primary collectors", value: horizonEnvironments.filter((p) => !!p.primary).length, level: "ok" },
          { label: "Poll failed", value: horizonEnvironments.filter((p) => p.lastPoll && !p.lastPoll.ok).length, level: horizonEnvironments.some((p) => p.lastPoll && !p.lastPoll.ok) ? "down" : "ok" },
          { label: "Connection Servers", value: horizonEnvironments.reduce((n, p) => n + p.servers.length, 0) },
          { label: "Last check", value: data?.lastCheckCt?.replace(/^.* (\d{1,2}:\d{2}.*)$/, "$1") ?? "–", sub: data ? `every ${Math.round(data.pollIntervalSeconds / 60)} min` : undefined }
        ] : [
          { label: "Components", value: rows.length + known.length, sub: known.length ? `${known.length} from Horizon` : undefined },
          { label: "Monitored", value: rows.filter((c) => c.enabled).length, level: "ok", sub: known.length ? `+${known.length} via Connection Server` : undefined },
          { label: "Last test failed", value: failing, level: failing ? "down" : "ok" },
          { label: "Not tested", value: untested, level: untested ? "warn" : undefined },
          { label: "Last check", value: data?.lastCheckCt?.replace(/^.* (\d{1,2}:\d{2}.*)$/, "$1") ?? "–", sub: data ? `every ${Math.round(data.pollIntervalSeconds / 60)} min` : undefined }
        ]}
      />}
      {compact ? null : <div className="mon-toolbar">
        {canEdit
          ? addKinds.map((k) => (
              <button key={k} type="button" className="btn btn--primary btn--sm" disabled={!!busy} onClick={() => setDraft(blank(k, port(k), accts.length === 1 ? accts[0] : undefined))}>
                + Add {k === "cs" ? "connection server" : KIND_LABEL[k]}
              </button>
            ))
          : null}
        <span className="hd-topbar__spacer" />
        <a className="btn btn--ghost btn--sm" href={exportComponentsUrl("csv")} download title="No passwords are exported">
          Export CSV
        </a>
        <a className="btn btn--ghost btn--sm" href={exportComponentsUrl("json")} download title="No passwords are exported">
          Export JSON
        </a>
        {canEdit ? (
          <button type="button" className="btn btn--ghost btn--sm" onClick={() => setImportOpen((v) => !v)} aria-expanded={importOpen}>
            Import
          </button>
        ) : null}
      </div>}
      {error ? <div className="error banner">{error}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}
      {importOpen ? <ImportPanel onDone={() => void load()} /> : null}

      {draft ? (
        <ComponentDialog
          draft={draft}
          setDraft={setDraft}
          pods={pods}
          sets={sets}
          passwordsSupported={!!data?.passwordsSupported}
          busy={busy}
          envs={envNames}
          onSave={(t) => void save(t)}
          onClose={() => setDraft(null)}
          onTrust={() => draft.id && setTrustFor({ id: draft.id, name: draft.name })}
          onUntrust={() => draft.id && void run("untrust", async () => {
            const c = await untrustComponentCertificate(draft.id!);
            setDraft({ ...draft, pinned: null, certState: null });
            return `${c.name}: trust removed.`;
          }, "Remove trust failed")}
          extra={draft.id ? (() => {
            const cur = (data?.components ?? []).find((x) => x.id === draft.id);
            const dupe = cur?.duplicateOf ? <p className="mon-dlg__wide"><span className="pill pill--warn" title={dupTitle(cur)}>Duplicate</span></p> : null;
            const feeds = statusPageOf({ name: draft.name, host: hostOnly(draft.host) });
            const on = statusPageSend ?? feeds.every((f) => f.send);
            return <>{dupe}{feeds.length ? (
              <label className="mon-form__check mon-dlg__wide" title={"Monitoring components: " + feeds.map((f) => f.tile).join(", ")}>
                <input type="checkbox" checked={on} onChange={(e) => setStatusPageSend(e.target.checked)} /> Publish to Monitoring
                <span className="muted small"> {feeds.map((f) => f.tile).join(", ")}</span>
              </label>
            ) : <p className="muted small mon-dlg__wide">Not part of any Monitoring component{monitoring ? "" : " (Monitoring settings not readable)"}.</p>}</>;
          })() : null}
        />
      ) : null}
      {trustFor ? (
        <TrustDialog
          id={trustFor.id}
          name={trustFor.name}
          onClose={() => setTrustFor(null)}
          onChanged={(c, m) => {
            setTrustFor(null);
            setMsg(m);
            if (draft?.id === c.id) setDraft({ ...draft, pinned: c.pinned ?? null, certState: c.certState ?? null, test: null, testOk: null });
            void load();
          }}
        />
      ) : null}

      {showComponentRows && (rows.length || known.length) ? (
        <div className="table-wrap">
          <table className="data-table mon-components">
            <thead>
              <tr>
                <th>Name</th>
                <th>Pod</th>
                {compact ? null : <th>Env</th>}
                <th>Credential set</th>
                <th>Status</th>
                {canEdit ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id} className={c.enabled ? undefined : "is-muted"}>
                  <td className="mon-components__name" title={`${c.host}:${c.port}`}>
                    {c.name}
                    {statusPageOf(c).some((f) => !f.send) ? <span className="pill pill--warn" style={{ marginLeft: 6 }} title={"Ignored for: " + statusPageOf(c).filter((f) => !f.send).map((f) => f.tile).join(", ")}>Ignored for Monitoring</span> : null}
                    <span className="mon-components__kind">{c.enabled ? c.kindLabel : `${c.kindLabel} · off`}</span>
                    {c.duplicateOf ? <span className="pill pill--warn" style={{ marginLeft: 6 }} title={dupTitle(c)}>Duplicate</span> : null}
                  </td>
                  <td title={c.pod ?? c.podFound ?? undefined}>{c.pod ?? c.podFound ?? "–"}{c.podKnown === false ? <span className="pill pill--warn" style={{ marginLeft: 6 }} title="Not an onboarded pod. Edit and pick one.">check pod</span> : null}</td>
                  {compact ? null : <td>{c.env || "—"}</td>}
                  <td className="small mon-components__cred">{c.credentialSetName ?? (c.username ? `${c.username}${c.hasPassword ? "" : " (no password)"}` : "–")}</td>
                  <td className="small" title={c.lastPolledCt ? `Last polled ${ctStamp(c.lastPolledCt)}` : "Not polled yet"}>
                    <ComponentStatus c={c} state={liveState(c)} canEdit={canEdit} onTrust={(x) => setTrustFor({ id: x.id, name: x.name })} />
                  </td>
                  {canEdit ? (
                    <td>
                      <div className="mon-components__actions">
                        {compact ? null : <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} title="One read-only GET" onClick={() => void run("test-" + c.id, async () => `${c.name}: ${(await testMonitoredComponent(c.id)).test.message}`, "Test failed")}>
                          {busy === "test-" + c.id ? "Testing…" : "Test"}
                        </button>}
                        <button type="button" className="btn btn--ghost btn--sm" disabled={!!busy} onClick={() => { setStatusPageSend(null); setDraft(toDraft(c)); }}>
                          Edit
                        </button>
                        {compact ? null : <button
                          type="button"
                          className="btn btn--ghost btn--sm"
                          disabled={!!busy}
                          onClick={() => void run("toggle-" + c.id, async () => (await updateMonitoredComponent(c.id, { name: c.name, url: `${c.host}:${c.port}`, pod: c.pod, env: c.kind === "cs" && c.envSource === "user" ? c.env : undefined, username: c.username, enabled: !c.enabled }), `${c.name} ${c.enabled ? "off" : "on"}.`), "Change failed")}
                        >
                          {c.enabled ? "Disable" : "Enable"}
                        </button>}
                        <button
                          type="button"
                          className="btn btn--danger btn--sm"
                          disabled={!!busy}
                          onClick={async () => {
                            if (!await confirmDialog(`Delete ${c.kindLabel} ${c.name} (${c.host})? Its saved password is deleted too.`)) return;
                            if (draft?.id === c.id) setDraft(null);
                            void run("del-" + c.id, async () => (await deleteMonitoredComponent(c.id), `${c.name} deleted.`), "Delete failed");
                          }}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  ) : null}
                </tr>
              ))}
              {known.map((i) => (
                <tr key={"h-" + i.id}>
                  <td className="mon-components__name" title={i.via ? `${i.host} · listed by ${i.via}` : i.host}>{i.name}</td>
                  <td>{i.pod ?? "–"}</td>
                  {compact ? null : <td>{i.env ?? "–"}</td>}
                  <td className="small mon-components__cred">{credOf(i)}</td>
                  <td className="small"><span className="spill spill-none" title={viaWhy(i)}><i />{!i.via ? "From Horizon" : "Via Connection Server"}</span></td>
                  {canEdit ? <td><div className="mon-components__actions"><button type="button" className="btn btn--ghost btn--sm" disabled={!!busy || !kindFilter}
                    onClick={() => {
                      if (!kindFilter) return;
                      // Prefill Pod and Env from the federation's pod this server was reported by.
                      const fp = (data?.pods ?? []).find((p) => p.name.toLowerCase() === (i.pod ?? "").toLowerCase());
                      // The credential set of the Connection Server whose federation listed this one
                      // A UAG is read with its own account (a set named UAG...), not the Connection Server's set it is listed under
                      const set = (kindFilter === "uag" ? accts.find((a) => /uag/i.test(a.name)) : accts.find((a) => a.id === i.credentialSetId)) ?? (accts.length === 1 ? accts[0] : undefined);
                      const b = blank(kindFilter, port(kindFilter), set);
                      setDraft({ ...b, name: i.name, host: i.host, pod: fp?.name ?? i.pod ?? "", env: fp?.env ?? i.env ?? b.env });
                    }}>Onboard</button></div></td> : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : showComponentRows && data && !draft ? (
        <div className="mon-empty">
          <strong>No {kindFilter ? KIND_LABEL[kindFilter] : "components"} added yet.</strong>
          {canEdit && !sets.length ? <a href="#/settings/components/credentials">Add a read-only service account first</a> : null}
        </div>
      ) : null}

      {kindFilter === "cs" && col && !compact ? <CollectorPanel key={colKey} col={col} canEdit={canEdit}
        onSaved={(c, m) => { setCol(c); setColKey((k) => k + 1); setMsg(m); }} onError={setError}
        serverActions={{ components: rows.filter((c) => c.kind === "cs"), actionBusy: busy, onAdd: addServer,
          onEdit: (c) => { setStatusPageSend(null); setDraft(toDraft(c)); }, onTest: testServer, onToggle: toggleServer, onDelete: (c) => void removeServer(c) }} /> : null}
      {kindFilter === "cs" && !compact ? <CsCertificatesPanel canEdit={canEdit} onSaved={setMsg} onError={setError} /> : null}

      {data && !canEdit ? <p className="muted small">Read only.</p> : null}
    </div>
  );
}

function ImportPanel({ onDone }: { onDone: () => void }) {
  const [text, setText] = useState("");
  const [res, setRes] = useState<ImportResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function go(dryRun: boolean) {
    setBusy(true);
    try {
      const r = await importComponents(text, dryRun);
      setRes(r);
      setError(null);
      if (!dryRun) onDone();
    } catch (e) {
      setError(err(e, "Import failed"));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="mon-form" aria-label="Import components">
      <textarea
        className="input mono"
        rows={5}
        value={text}
        onChange={(e) => (setText(e.target.value), setRes(null))}
        placeholder={"kind,name,url,pod,env,enabled,credentialSet\nuag,UAG01,uag01.example.com:9443,Pod-A,Prod,true,UAG monitoring"}
        aria-label="CSV or JSON"
      />
      {error ? <div className="error banner">{error}</div> : null}
      {res ? (
        <p className="small">
          {res.dryRun ? "Preview · " : "Imported · "}
          {res.created} new, {res.updated} updated, {res.failed} failed.
          {res.lines.filter((l) => l.error).slice(0, 5).map((l) => (
            <span key={l.line} className="error small" style={{ display: "block" }}>
              Line {l.line}: {l.error}
            </span>
          ))}
        </p>
      ) : null}
      <div className="panel__actions">
        <button type="button" className="btn btn--ghost btn--sm" disabled={busy || !text.trim()} onClick={() => void go(true)}>
          Preview
        </button>
        <button type="button" className="btn btn--primary btn--sm" disabled={busy || !res?.dryRun || res.failed > 0} onClick={() => void go(false)} title="Preview first">
          Import
        </button>
      </div>
    </div>
  );
}

type CredDraft = { id: number | null; kind: CredentialKind; name: string; username: string; password: string; hasSecret: boolean };
const CRED_KIND_LABEL: Record<CredentialKind, string> = { account: "Account", apikey: "API key / token" };

/** Saved credentials, used later by components (accounts) and Monitoring (API key / token). Secrets are never sent back. */
function CredentialSets({ sets, canEdit, supported, onChanged }: { sets: CredentialSet[]; canEdit: boolean; supported: boolean; onChanged: () => void }) {
  // Monitoring > Connection "Add key" opens here with the API key form ready (the key goes only into this secure input).
  const [draft, setDraft] = useState<CredDraft | null>(null);
  useEffect(() => {
    const open = () => {
      if (!canEdit || hashQuery().get("add") !== "apikey") return;
      setDraft({ id: null, kind: "apikey", name: "Monitoring API key", username: "", password: "", hasSecret: false });
      history.replaceState(null, "", location.hash.split("?")[0]);
    };
    open();
    window.addEventListener("hashchange", open);
    return () => window.removeEventListener("hashchange", open);
  }, [canEdit]);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function act(f: () => Promise<string>) {
    setBusy(true);
    try {
      setMsg(await f());
      setError(null);
      onChanged();
    } catch (e) {
      setError(err(e, "Change failed"));
    } finally {
      setBusy(false);
    }
  }
  const isKey = draft?.kind === "apikey";
  const canSave = !!draft && !!draft.name.trim() && (isKey ? draft.hasSecret || !!draft.password.trim() : !!draft.username.trim());
  const uses = (s: CredentialSet) => {
    const n = s.usedByComponents ?? s.usedBy - (s.usedFor?.length ?? 0);
    return [n ? `${n} component${n === 1 ? "" : "s"}` : null, ...(s.usedFor ?? [])].filter(Boolean).join(", ") || "–";
  };
  return (
    <div className="card design-b-card">
      <div className="mon-toolbar">
        {canEdit ? (
          <>
            <button type="button" className="btn btn--primary btn--sm" onClick={() => setDraft({ id: null, kind: "account", name: "", username: "", password: "", hasSecret: false })}>
              + Add account
            </button>
            <button type="button" className="btn btn--ghost btn--sm" onClick={() => setDraft({ id: null, kind: "apikey", name: "", username: "", password: "", hasSecret: false })}>
              + Add API key / token
            </button>
          </>
        ) : null}
      </div>
      {error ? <div className="error banner">{error}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}
      {draft ? (
        <div className="mon-form" role="form" aria-label="Credential set">
          <div className="mon-form__grid">
            <label>
              <span className="muted small">Type</span>
              <select className="input" value={draft.kind} disabled={draft.id !== null} onChange={(e) => setDraft({ ...draft, kind: e.target.value as CredentialKind })}>
                <option value="account">Account (username + password)</option>
                <option value="apikey">API key / token</option>
              </select>
            </label>
            <label>
              <span className="muted small">Name</span>
              <input className="input" value={draft.name} maxLength={80} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder={isKey ? "Monitoring API key" : "UAG monitoring"} autoFocus />
            </label>
            <label>
              <span className="muted small">{isKey ? "Account (optional)" : "Username"}</span>
              <input className="input" value={draft.username} autoComplete="off" onChange={(e) => setDraft({ ...draft, username: e.target.value })} placeholder={isKey ? "e.g. Monitoring app" : undefined} />
            </label>
            <label>
              <span className="muted small">{isKey ? "API key / token" : "Password"}{draft.id && draft.hasSecret ? " (blank = keep)" : ""}</span>
              <input className="input" type="password" autoComplete="new-password" disabled={!supported} value={draft.password} onChange={(e) => setDraft({ ...draft, password: e.target.value })} />
            </label>
          </div>
          <div className="panel__actions">
            <button
              type="button"
              className="btn btn--primary"
              disabled={busy || !canSave}
              onClick={() =>
                void act(async () => {
                  await saveCredentialSet(draft.id, { name: draft.name.trim(), username: draft.username.trim(), password: draft.password || null, kind: draft.kind });
                  setDraft(null);
                  return `${draft.name.trim()} saved.`;
                })
              }
            >
              Save
            </button>
            <button type="button" className="btn btn--ghost" onClick={() => setDraft(null)}>
              Cancel
            </button>
          </div>
        </div>
      ) : null}
      {sets.length ? (
        <table className="data-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Type</th>
              <th>Username</th>
              <th>Secret</th>
              <th>Used by</th>
              <th>Updated</th>
              {canEdit ? <th /> : null}
            </tr>
          </thead>
          <tbody>
            {sets.map((s) => (
              <tr key={s.id}>
                <td>{s.name}</td>
                <td><span className="pill">{CRED_KIND_LABEL[s.kind ?? "account"]}</span></td>
                <td>{s.username || "–"}</td>
                <td>{s.hasPassword ? <span className="pill pill--ok">{s.kind === "apikey" ? "Key saved ••••" : "Saved ••••"}</span> : <span className="pill">None</span>}</td>
                <td>{uses(s)}</td>
                <td className="small">{s.updatedCt}</td>
                {canEdit ? (
                  <td>
                    <div className="mon-components__actions">
                      <button type="button" className="btn btn--ghost btn--sm"
                        onClick={() => setDraft({ id: s.id, kind: s.kind ?? "account", name: s.name, username: s.username, password: "", hasSecret: s.hasPassword })}>
                        Edit
                      </button>
                      <button
                        type="button"
                        className="btn btn--danger btn--sm"
                        disabled={busy || s.usedBy > 0}
                        title={s.usedBy > 0 ? `In use by ${uses(s)}: point them elsewhere first` : undefined}
                        onClick={async () => await confirmDialog(`Delete credential set ${s.name}?`) && void act(async () => (await deleteCredentialSet(s.id), `${s.name} deleted.`))}
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="mon-empty">
          <strong>No credential sets.</strong>
        </div>
      )}
    </div>
  );
}

/** Sidebar infrastructure tree → flat item list. */
function flatTree(t?: { envs?: { id?: string; label?: string; types?: { items?: InfraTreeItem[] }[] }[] } | null): (InfraTreeItem & { envName?: string })[] | null {
  if (!t?.envs) return null;
  // Keep each item's environment (the tree groups items by env), so Horizon-reported rows show their ENV.
  return t.envs.flatMap((e) => (e.types ?? []).flatMap((ty) => (ty.items ?? []).map((i) => ({ ...i, envName: e.label || e.id }))));
}
function kindOf(k: string): string {
  const v = k.toLowerCase();
  return v.startsWith("vc") || v === "vcenter" ? "vcenter" : v.startsWith("uag") || v === "gateway" ? "uag" : v === "cs" || v.startsWith("connection") ? "cs" : v;
}
