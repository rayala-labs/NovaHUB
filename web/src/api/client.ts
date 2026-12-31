import type {
  ApplicationRow,
  FarmRow,
  AuthSession,
  ConnectionServerInfo,
  EntitlementSummary,
  GroupCatalogResult,
  MachineRow,
  Person,
  PoolRow,
  RemoteProcess,
  RemoteReadResult,
  VmProcess,
  VmService,
  SessionRow
} from "../types";
import { setEnvironments, setKnownPods } from "../scope";
import { publishEnvCount } from "../utils/envCounts";
import { convertTree, setServerZone, userZone, zoneVersion } from "../utils/tz";

export type LoginPayload = {
  server: string;
  domain?: string;
  username: string;
  password: string;
};

/* Speed: every GET still goes to the server (which answers from its cache, with ETags so unchanged data is a 304), but the
   last good body per URL is kept here so a page can paint it at once (peek) while the request is in flight. Identical
   bodies keep the same object, so React skips re-rendering when a poll brings nothing new. Sign-in endpoints aren't kept. */
type Entry = { text: string; value: unknown };
const MAX_ENTRIES = 150;
const lastGood = new Map<string, Entry>();
const inflight = new Map<string, Promise<unknown>>();
const UNCACHED = /^\/api\/(auth|app\/auth|me)\b/;
let capturing = false;
let capturedPath: string | null = null;

/** The last response for the GET a fetch helper would make, without making it. Use with helpers that return api() as-is. */
export function peek<T>(call: () => Promise<T>): T | undefined {
  capturing = true;
  capturedPath = null;
  try {
    void call().catch(() => undefined);
  } finally {
    capturing = false;
  }
  const p = capturedPath;
  capturedPath = null;
  return p ? (lastGood.get(p)?.value as T | undefined) : undefined;
}

export function clearApiCache() {
  lastGood.clear();
}

/** The GETs the current page made (for the header Refresh scope) and when their data was read. Reset on navigation. */
const pageGets = new Map<string, number>();
export function resetPageGets() {
  pageGets.clear();
}
export function pageGetPaths(): string[] {
  return [...pageGets.keys()];
}
/** Oldest data time among this page's reads (ms), or null before the first read. */
export function pageDataAt(): number | null {
  const v = [...pageGets.values()];
  return v.length ? Math.min(...v) : null;
}
function notePageGet(path: string, res: Response) {
  if (/^\/api\/(me|auth|app\/auth|refresh)\b/.test(path)) return;
  const age = Number(res.headers.get("X-HHD-Cache-Age") ?? 0);
  pageGets.set(path, Date.now() - (Number.isFinite(age) && age > 0 ? age * 1000 : 0));
  if (pageGets.size > 80) pageGets.delete(pageGets.keys().next().value as string);
}

async function send<T>(path: string, init: RequestInit | undefined, keep: boolean): Promise<T> {
  const res = await fetch(path, {
    credentials: "include",
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...((init?.method ?? "GET").toUpperCase() !== "GET" ? { "X-Hub-Request": "1" } : {}),
      ...(init?.headers ?? {})
    }
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({} as Record<string, unknown>));
    // App sign-in gate: session ended / expired / password change needed -> App.tsx re-checks status.
    if ((res.status === 401 && (body as any).appSignIn) || (res.status === 403 && (body as any).mustChangePassword)) {
      lastGood.clear();
      window.dispatchEvent(new CustomEvent("hhd:app-auth-changed"));
    }
    const msg =
      (typeof (body as any).error === "string" && (body as any).error) ||
      (typeof (body as any).errorMessage === "string" && (body as any).errorMessage) ||
      (typeof (body as any).message === "string" && (body as any).message) ||
      `Request failed (${res.status})`;
    throw Object.assign(new Error(msg), { body, status: res.status });
  }
  if ((init?.method ?? "GET").toUpperCase() === "GET") notePageGet(path, res);
  const hz = res.headers.get("X-Hub-Zone");
  if (hz) setServerZone(hz.split(" ")[0], hz.split(" ")[1] ?? "");
  if (!keep) return convertTree(await res.json()) as T;
  const text = zoneVersion() + "|" + userZone() + "|" + (await res.text());
  const prev = lastGood.get(path);
  if (prev && prev.text === text) return prev.value as T;
  const value = convertTree(JSON.parse(text.slice(text.indexOf("|", text.indexOf("|") + 1) + 1))) as T;
  lastGood.delete(path);
  lastGood.set(path, { text, value });
  if (lastGood.size > MAX_ENTRIES) lastGood.delete(lastGood.keys().next().value as string);
  return value;
}

export type ManualRefresh = { mode: "MANUAL"; scope: string; refreshed: number; also: string[]; failed: string[]; ms: number; atCt: string | null; nextInSec: number; note: string; sent: false };
/** On-demand, read-only re-read of this page's scope (server rate limit: 1 per 15 s per scope). Never sends anything. */
export function manualRefresh(scope: string, paths: string[]) {
  return api<ManualRefresh>("/api/refresh", { method: "POST", body: JSON.stringify({ scope, paths }) });
}

export function api<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  const keep = method === "GET" && !UNCACHED.test(path);
  if (capturing) {
    capturedPath = keep ? path : null;
    return new Promise<T>(() => undefined);
  }
  if (method === "POST" && /^\/api\/(auth|app\/auth)\/(logout|login)/.test(path)) lastGood.clear();
  if (!keep) return send<T>(path, init, false);
  const running = inflight.get(path);
  if (running) return running as Promise<T>;
  const p = send<T>(path, init, true).finally(() => inflight.delete(path));
  inflight.set(path, p);
  return p;
}

export async function fetchMe(): Promise<AuthSession> {
  const data = await api<{
    authenticated: boolean;
    displayName?: string;
    server?: string;
    domain?: string;
    username?: string;
    mode?: string;
    configured?: boolean;
    hint?: string | null;
    settingsHref?: string | null;
  }>("/api/auth/me");
  return {
    displayName: data.displayName ?? data.username ?? "service account",
    server: data.server ?? "",
    domain: data.domain,
    username: data.username,
    mode: data.mode,
    configured: data.configured,
    hint: data.hint ?? null,
    settingsHref: data.settingsHref ?? null
  };
}

export async function fetchSessions(includeCpa = false): Promise<SessionRow[]> {
  return api<SessionRow[]>(`/api/sessions?includeCpa=${includeCpa ? "true" : "false"}`);
}

export async function searchPeople(q: string, max = 50): Promise<Person[]> {
  return api<Person[]>(`/api/users/search?q=${encodeURIComponent(q)}&max=${max}`);
}

/** One table row per entitlement (backend-merged grants, scope, pool and status). */
export type EntitlementRow = { id: string; name: string; type: "Desktop" | "Application"; scope: string; direct: boolean; groups: string[]; granted: string;
  pool?: string | null; poolId?: string | null; poolKind?: "pool" | "farm" | null; enabled?: boolean | null; kind?: string };
export async function fetchPersonEntitlements(person: Person): Promise<{
  entitlements: EntitlementSummary[];
  rows?: EntitlementRow[];
  podId?: string | null;
  podName?: string | null;
  note?: string;
  groupSidCount?: number;
  vdiRdsGroups?: string[];
  vdiRdsCount?: number;
  groupNameCount?: number;
}> {
  const params = new URLSearchParams();
  if (person.loginName) params.set("loginName", person.loginName);
  if (person.displayName) params.set("displayName", person.displayName);
  if (person.domain) params.set("domain", person.domain);
  if (person.group) params.set("isGroup", "true");
  return api("/api/users/" + encodeURIComponent(person.id) + "/entitlements?" + params.toString());
}

export async function fetchServerCatalog(): Promise<ConnectionServerInfo[]> {
  return api<ConnectionServerInfo[]>("/api/settings/servers");
}

/** Sign-in defaults served by the API (appsettings / prefs.json site.*). */
export type RuntimeCapability = { available: boolean; reason?: string };
export type RuntimeCapabilities = { capabilities: Record<string, RuntimeCapability> };

export type ClientConfig = {
  defaultDomain?: string;
  defaultServer?: string;
  uagEntryHost?: string;
  version?: string;
  phase?: number;
  /** Hosting environment (Production / Development), additive in client-config. */
  environment?: string;
  /** ScreenConnect links in Help Desk (Settings › General has a URL and it is on). */
  screenConnect?: boolean;
  /** Server-owned host capability contract; missing means legacy Windows Hub behavior. */
  runtime?: RuntimeCapabilities;
};

export async function fetchClientConfig(): Promise<ClientConfig> {
  return api<ClientConfig>("/api/settings/client-config");
}

export async function fetchMachines(): Promise<MachineRow[]> {
  const rows = await api<MachineRow[]>("/api/machines");
  publishEnvCount("machines", rows.length);
  return rows;
}

export async function fetchPools(): Promise<PoolRow[]> {
  return api<PoolRow[]>("/api/pools");
}

export async function fetchApplications(): Promise<ApplicationRow[]> {
  const rows = await api<ApplicationRow[]>("/api/applications");
  publishEnvCount("applications", rows.length);
  return rows;
}

export async function fetchFarms(): Promise<FarmRow[]> {
  return api<FarmRow[]>("/api/farms");
}

export async function fetchRemoteProcesses(sessionId: string): Promise<RemoteProcess[]> {
  return api<RemoteProcess[]>(`/api/sessions/${encodeURIComponent(sessionId)}/processes`);
}

/** Read-only. Horizon helpdesk process data first, then a WinRM read of the session's VM. */
export async function fetchSessionProcesses(sessionId: string, q: { machine?: string | null; user?: string | null; podId?: string | null }): Promise<RemoteReadResult<VmProcess>> {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v) p.set(k, v);
  return api(`/api/sessions/${encodeURIComponent(sessionId)}/processes?${p}`);
}

export async function fetchVmServices(machineId: string, machine?: string | null): Promise<RemoteReadResult<VmService>> {
  return api(`/api/machines/${encodeURIComponent(machineId || "-")}/services?machine=${encodeURIComponent(machine ?? "")}`);
}

/** Help Desk actions run with the signed-in admin's own Horizon login (unlocked once, 15 min idle), never the read-only service account. */
export type HdStatus = { unlocked: boolean; user?: string | null; idleMinutes: number; secondsLeft?: number; enabled: boolean; canAct: boolean; domainAccount: boolean;
  pods: { podId?: string | null; podName?: string | null; host: string; ok?: boolean; error?: string | null }[] };
export type HdResult = { verb: string; label: string; requested: number; ok: number; results: { id: string; name?: string | null; ok: boolean; error?: string | null; verified?: string | null }[] };
export type HdTarget = { id: string; user?: string | null; machine?: string | null; name?: string | null; pool?: string | null };
export type HdLogRow = { id: number; at_utc: number; atCt: string; actor: string; pod_name?: string | null; verb: string; label: string; target_kind: string; target_id: string;
  target_name?: string | null; user_name?: string | null; machine?: string | null; pool?: string | null; detail?: string | null; result: string; error?: string | null; ms?: number | null; verified?: string | null };
export type HdTemplate = { id: number; label: string; text: string; severity: string };
const post = <T,>(path: string, b: unknown) => api<T>(path, { method: "POST", body: JSON.stringify(b) });
export const hdStatus = () => api<HdStatus>("/api/helpdesk/login");
export const hdUnlock = (password: string) => post<HdStatus>("/api/helpdesk/login", { password });
export const hdLock = () => post<{ unlocked: false }>("/api/helpdesk/lock", {});
/** Server switch; only a local Administrator may change it. */
export type HdSwitch = { enabled: boolean; source: "hub" | "config"; changedBy: string | null; changedCt: string | null; canChange: boolean };
export const hdSwitch = () => api<HdSwitch>("/api/app/admin/helpdesk-actions");
export const hdSetSwitch = (enabled: boolean) => api<HdSwitch>("/api/app/admin/helpdesk-actions", { method: "PUT", body: JSON.stringify({ enabled }) });
export const hdSession = (verb: string, podId: string | null | undefined, podName: string | null | undefined, sessions: HdTarget[], extra?: { message: string; severity: string }) =>
  post<HdResult>(`/api/helpdesk/session/${encodeURIComponent(verb)}`, { podId, podName, sessions, ...extra });
export const hdMachine = (verb: string, podId: string | null | undefined, podName: string | null | undefined, machines: HdTarget[]) =>
  post<HdResult>(`/api/helpdesk/machine/${encodeURIComponent(verb)}`, { podId, podName, machines });
export const hdUnassign = (podId: string | null | undefined, podName: string | null | undefined, machine: HdTarget, users: { id: string; name?: string | null }[]) =>
  post<HdResult>("/api/helpdesk/machine-unassign", { podId, podName, machine, users });
export const hdEndProcess = (p: { podId?: string | null; podName?: string | null; sessionId: string; processId: number; createTime?: number | null; name: string; user?: string | null; machine?: string | null }) =>
  post<HdResult>("/api/helpdesk/process-end", p);
export const hdFixStuck = (podId: string | null | undefined, podName: string | null | undefined, session: HdTarget) =>
  post<{ fixed: boolean; steps: { verb: string; label: string; ok: boolean; error?: string | null; verified?: string | null }[] }>("/api/helpdesk/fix-stuck", { podId, podName, session });
export function hdActions(q: { hours?: number; user?: string | null; machine?: string | null; actor?: string | null } = {}) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v) p.set(k, String(v));
  return api<{ rows: HdLogRow[]; timeZoneLabel?: string }>(`/api/helpdesk/actions?${p}`);
}
/** Assign user, entitlements, RDS hosts (Horizon) and AD unlock / FSLogix handles (the admin's AD credentials). */
type PodArg = string | null | undefined;
export type HdPrincipal = { id: string; name?: string | null };
export type HdEntKind = "desktop" | "application" | "global-desktop" | "global-application";
export const hdAssign = (podId: PodArg, podName: PodArg, machine: HdTarget, users: HdPrincipal[]) =>
  post<HdResult>("/api/helpdesk/machine-assign", { podId, podName, machine, users });
export const hdEntitlement = (op: "add" | "remove", podId: PodArg, podName: PodArg, kind: HdEntKind, resource: { id: string; name?: string | null }, principals: HdPrincipal[]) =>
  post<HdResult>(`/api/helpdesk/entitlement/${op}`, { podId, podName, kind, resource, principals });
export const hdRds = (op: "enable" | "disable", podId: PodArg, podName: PodArg, hosts: { id: string; name?: string | null; farm?: string | null }[]) =>
  post<HdResult>(`/api/helpdesk/rds/${op}`, { podId, podName, hosts });
export const hdAdUnlock = (sid: string, user: string, domain?: string | null) => post<HdResult>("/api/helpdesk/ad-unlock", { sid, user, domain });
export type HdVhd = { path: string; name: string; length: number; lastWrite: string; locked: boolean; status?: string | null; error?: string | null;
  handles: { id: number; path: string; user: string; locks: number }[]; clients: { client: string; host: string | null; user?: string | null }[] };
export type HdFslogix = { status?: string | null; message?: string | null; path?: string | null; vhds: HdVhd[] };
export const hdFslogixCheck = (sam: string, sid: string | null | undefined, hasSession: boolean) => post<HdFslogix>("/api/helpdesk/fslogix/check", { sam, sid, hasSession });
export const hdFslogixClose = (path: string, user: string) => post<HdResult>("/api/helpdesk/fslogix/close", { path, user });
export const hdTemplates = () => api<{ templates: HdTemplate[] }>("/api/helpdesk/templates");
export const hdSaveTemplate = (t: Partial<HdTemplate>) => post<{ id: number; templates: HdTemplate[] }>("/api/helpdesk/templates", t);
export const hdDeleteTemplate = (id: number) => api<{ templates: HdTemplate[] }>(`/api/helpdesk/templates/${id}`, { method: "DELETE" });

export async function fetchEvents(hours = 24, userSid?: string): Promise<import("../types").AuditEventRow[]> {
  const q = new URLSearchParams({ hours: String(hours) });
  if (userSid) q.set("userSid", userSid);
  return api<import("../types").AuditEventRow[]>(`/api/events?${q}`);
}

export async function fetchInfrastructure(): Promise<any[]> {
  return api<any[]>("/api/infrastructure");
}

export async function fetchDemShare(): Promise<any> {
  return api<any>("/api/shares/dem");
}

export async function fetchFsLogixShare(): Promise<any> {
  return api<any>("/api/shares/fslogix");
}

export async function searchGroups(q: string, max = 50): Promise<Person[]> {
  return api<Person[]>(`/api/users/groups/search?q=${encodeURIComponent(q)}&max=${max}`);
}

export async function fetchGroupsCatalog(): Promise<GroupCatalogResult> {
  return api<GroupCatalogResult>("/api/users/groups/catalog");
}

export async function fetchUserDemProfile(sam: string, sid?: string): Promise<any> {
  const q = new URLSearchParams({ sam });
  if (sid) q.set("sid", sid);
  return api(`/api/users/profile/dem?${q}`);
}

export async function fetchUserFsLogixProfile(sam: string, sid?: string, hasSession?: boolean): Promise<any> {
  const q = new URLSearchParams({ sam });
  if (sid) q.set("sid", sid);
  if (hasSession) q.set("hasSession", "true");
  return api(`/api/users/profile/fslogix?${q}`);
}

export async function fetchSharesSettings(): Promise<any> {
  return api("/api/settings/shares");
}

export async function saveSharesSettings(body: Record<string, unknown>): Promise<any> {
  return api("/api/settings/shares", { method: "PUT", body: JSON.stringify(body) });
}

export async function resetSharesSettings(): Promise<any> {
  return api("/api/settings/shares", { method: "DELETE" });
}

export async function fetchCpa(): Promise<any> {
  return api("/api/cpa");
}

export async function fetchSessionDetail(row: import("../types").SessionRow): Promise<import("../types").SessionDetail> {
  const params = new URLSearchParams();
  if (row.isRemote && row.podId) params.set("podId", row.podId);
  if (row.userName) params.set("userName", row.userName);
  if (row.userId) params.set("userId", row.userId);
  if (row.machineName) params.set("machineName", row.machineName);
  if (row.machineId) params.set("machineId", row.machineId);
  if (row.protocol) params.set("protocol", row.protocol);
  if (row.clientName) params.set("clientName", row.clientName);
  if (row.clientAddress) params.set("clientAddress", row.clientAddress);
  if (row.clientOs) params.set("clientOs", row.clientOs);
  if (row.clientVersion) params.set("clientVersion", row.clientVersion);
  if (row.gatewayHost) params.set("gatewayHost", row.gatewayHost);
  if (row.gatewayAddress) params.set("gatewayAddress", row.gatewayAddress);
  if (row.desktopName) params.set("desktopName", row.desktopName);
  if (row.poolName) params.set("poolName", row.poolName);
  if (row.desktopPoolId) params.set("desktopPoolId", row.desktopPoolId);
  if (row.sessionState) params.set("sessionState", row.sessionState);
  if (row.disconnectTime) params.set("disconnectTime", row.disconnectTime);
  for (const k of ["gatewayLocation", "gatewayDomain", "podName", "agentVersion", "sessionType"] as const) { const v = row[k]; if (v) params.set(k, v); }
  const q = params.toString() ? "?" + params.toString() : "";
  return api(`/api/sessions/${encodeURIComponent(row.id)}/detail${q}`);
}

export async function fetchSessionDiagnostics(sessionId: string, podId?: string | null): Promise<import("../types").SlowSessionDiagnostic> {
  const q = podId ? `?podId=${encodeURIComponent(podId)}` : "";
  return api(`/api/sessions/${encodeURIComponent(sessionId)}/diagnostics${q}`);
}

export type ScreenConnectLaunch = {
  mode: "guid" | "search"; url: string; clientGuid?: string | null; machineName?: string | null;
  links?: Partial<Record<"join" | "backstage" | "general" | "timeline" | "messages" | "commands" | "notes" | "search", string>> | null;
};

export async function launchScreenConnect(sessionId: string, machineName?: string, podId?: string | null, userName?: string | null): Promise<ScreenConnectLaunch> {
  return api(`/api/sessions/${encodeURIComponent(sessionId)}/screenconnect`, {
    method: "POST",
    body: JSON.stringify({ machineName: machineName ?? null, podId: podId ?? null, userName: userName ?? null })
  });
}

export async function launchScreenConnectMachine(machineName: string, podId?: string | null, userName?: string | null): Promise<ScreenConnectLaunch> {
  return api("/api/screenconnect/machine", { method: "POST", body: JSON.stringify({ machineName, podId: podId ?? null, userName: userName ?? null }) });
}

export type ScreenConnectSettings = { enabled: boolean; baseUrl: string; group: string };

export async function fetchScreenConnectSettings(): Promise<ScreenConnectSettings> {
  return api<ScreenConnectSettings>("/api/settings/screenconnect");
}

export async function saveScreenConnectSettings(v: Partial<ScreenConnectSettings>): Promise<ScreenConnectSettings & { ok: boolean }> {
  return api("/api/settings/screenconnect", { method: "PUT", body: JSON.stringify(v) });
}

export async function fetchFsLogixRedirections(): Promise<any> {
  return api("/api/shares/fslogix/redirections");
}

export async function diagnoseFsLogixOpenFiles(path: string): Promise<any> {
  const q = new URLSearchParams({ path });
  return api(`/api/users/profile/fslogix/openfiles?${q}`);
}

export async function fetchAdConnectivity(domain?: string): Promise<import("../types").AdConnectivity> {
  const q = domain ? `?domain=${encodeURIComponent(domain)}` : "";
  return api(`/api/ad/connectivity${q}`);
}

export async function probeAdHealth(body: {
  sid: string;
  dn?: string;
  domainHint?: string;
  machineNames?: string[];
}): Promise<import("../types").AdHealthReport> {
  return api("/api/users/ad-health", { method: "POST", body: JSON.stringify(body) });
}


export async function fetchHousekeepingSummary(
  product: "dem" | "fslogix",
  opts?: { annotateAd?: boolean; maxFolders?: number }
): Promise<import("../types").HousekeepingSummary> {
  const q = new URLSearchParams();
  if (opts?.annotateAd === false) q.set("annotateAd", "false");
  if (opts?.maxFolders) q.set("maxFolders", String(opts.maxFolders));
  const qs = q.toString();
  const path = qs
    ? `/api/shares/${product}/housekeeping/summary?${qs}`
    : `/api/shares/${product}/housekeeping/summary`;
  return api(path);
}

export async function fetchPoolDetail(poolId: string): Promise<import("../types").PoolDetail> {
  return api("/api/pools/" + encodeURIComponent(poolId) + "/detail");
}

export async function fetchApplicationDetail(applicationId: string): Promise<import("../types").ApplicationDetail> {
  return api("/api/applications/" + encodeURIComponent(applicationId) + "/detail");
}
export async function fetchMachineDetail(machineId: string): Promise<import("../types").MachineDetail> {
  return api("/api/machines/" + encodeURIComponent(machineId) + "/detail");
}

// ---- Stored environments (Env filter, Connection Server and pod forms) ----
export type EnvironmentRow = { name: string; builtin: boolean; used: number };
export type EnvironmentsResponse = { environments: EnvironmentRow[]; pods: { name: string; env: string }[] };
export async function fetchEnvironments(): Promise<EnvironmentsResponse> {
  const r = await api<EnvironmentsResponse>("/api/monitoring/environments");
  setEnvironments(r?.environments?.map((e) => e.name), r?.pods);
  return r;
}
export async function createEnvironment(name: string): Promise<EnvironmentsResponse> {
  const r = await api<EnvironmentsResponse>("/api/monitoring/environments", { method: "POST", body: JSON.stringify({ name }) });
  setEnvironments(r?.environments?.map((e) => e.name));
  return r;
}
export async function renameEnvironment(name: string, to: string): Promise<EnvironmentsResponse> {
  const r = await api<EnvironmentsResponse>(`/api/monitoring/environments/${encodeURIComponent(name)}`, { method: "PUT", body: JSON.stringify({ name: to }) });
  setEnvironments(r?.environments?.map((e) => e.name));
  return r;
}
export async function deleteEnvironment(name: string): Promise<EnvironmentsResponse> {
  const r = await api<EnvironmentsResponse>(`/api/monitoring/environments/${encodeURIComponent(name)}`, { method: "DELETE" });
  setEnvironments(r?.environments?.map((e) => e.name));
  return r;
}
export async function setPodEnvironment(pod: string, env: string): Promise<unknown> {
  const r = await api<unknown>(`/api/monitoring/pods/${encodeURIComponent(pod)}`, { method: "PUT", body: JSON.stringify({ env }) });
  setEnvironments(null, [{ name: pod, env }]);
  return r;
}

// ---- Health and infrastructure reads ----
export async function fetchReachInfrastructure(): Promise<import("./reachTypes").ReachInfraResponse> {
  const r = await api<import("./reachTypes").ReachInfraResponse>("/api/reach/infrastructure");
  setKnownPods(r?.pods);
  return r;
}

/** Environment status line per pod (health.summary or infrastructure.read). GET-only. */
export async function fetchEnvironmentStatus() {
  const r = await api<import("./reachTypes").EnvironmentStatus>("/api/reach/status");
  setKnownPods(r?.pods);
  return r;
}

/** Problem machines, Pools/Farms provisioning + image, RDSH load, datastores (GET-only). */
export async function fetchReachCapacity() {
  const r = await api<import("./reachTypes").ReachCapacityResponse>("/api/reach/capacity");
  setKnownPods(r?.pods);
  return r;
}

/** Session insights (GET-only). */
export async function fetchReachClients() {
  return api<import("./reachTypes").ReachClientsResponse>("/api/reach/clients");
}

export type RelayNode = {
  id: string; name: string; mode: "outbound" | "pull"; environment?: string | null; status: string;
  machine?: string | null; version?: string | null; capabilities: string[]; keyFingerprint: string;
  lastSeenUtc?: number | null; queueDepth: number; createdUtc: number; approvedUtc?: number | null;
};
export type RelayAssignment = {
  id: number; relay_id: string; environment?: string | null; component_id?: number | null;
  profile: string; enabled: number; updated_utc: number; updated_by: string;
};
export type RelayView = { schemaVersion: string; canManage: boolean; relays: RelayNode[]; assignments: RelayAssignment[] };
export const fetchRelays = () => api<RelayView>("/api/relay");
export const createRelayEnrollment = (value: { name: string; mode: string; environment?: string | null }) =>
  api<{ id: string; code: string; expiresUtc: number; name: string; mode: string; environment?: string | null; hubSha256?: string | null }>(
    "/api/relay/enrollments", { method: "POST", body: JSON.stringify(value) });
export const approveRelay = (id: string) => api<RelayView>(`/api/relay/${encodeURIComponent(id)}/approve`, { method: "POST" });
export const revokeRelay = (id: string) => api<RelayView>(`/api/relay/${encodeURIComponent(id)}/revoke`, { method: "POST" });
export const deleteRelay = (id: string) => api<RelayView>(`/api/relay/${encodeURIComponent(id)}`, { method: "DELETE" });
export const saveRelayAssignment = (value: { relayId: string; profile: string; componentId?: number; environment?: string; enabled?: boolean }) =>
  api<RelayView>("/api/relay/assignments", { method: "PUT", body: JSON.stringify(value) });
export const fetchRelayInstallerInfo = () =>
  api<{ available: boolean; package?: { name: string; bytes: number; sha256: string; version: string; signed: boolean } | null }>("/api/relay/installer-info");
export const fetchSessionFlowHistory = (hours = 48) =>
  api<import("./reachTypes").SessionFlowHistory>(`/api/reach/session-flow/history?hours=${Math.max(1, Math.round(hours))}`);
export const fetchSessionFlowSnapshot = (at: number) =>
  api<import("./reachTypes").SessionFlowSnapshot>(`/api/reach/session-flow/history?at=${Math.round(at)}`);
export async function fetchReachLogon() {
  return api<import("./reachTypes").ReachLogonResponse>("/api/reach/logon");
}
// ---- Trends, forecast and history views (all GET) ----
export const fetchLogonTrends = (pool?: string) =>
  api<import("./reachTypes").LogonTrendsResponse>(`/api/reach/logon/trends${pool ? `?pool=${encodeURIComponent(pool)}` : ""}`);
export const fetchForecast = (kind: "pool" | "vcenter", id: string, days = 30) =>
  api<import("./reachTypes").ForecastResponse>(`/api/reach/forecast?kind=${kind}&id=${encodeURIComponent(id)}&days=${days}`);
export const fetchForecastSummary = (days = 30) => api<import("./reachTypes").ForecastSummary>(`/api/reach/forecast?days=${days}`);
export const fetchCapacityModel = (scope?: { env?: string; pod?: string }, hours = 24 * 30) => {
  const q = new URLSearchParams({ hours: String(hours) });
  if (scope?.env && scope.env !== "all") q.set("env", scope.env);
  if (scope?.pod && scope.pod !== "all") q.set("pod", scope.pod);
  return api<import("./reachTypes").CapacityModel>(`/api/reach/capacity-model?${q.toString()}`);
};
export const fetchGlobalSearch = (text: string, scope?: { env?: string; pod?: string }, signal?: AbortSignal) => {
  const q = new URLSearchParams({ q: text, limit: "20" });
  if (scope?.env && scope.env !== "all") q.set("env", scope.env);
  if (scope?.pod && scope.pod !== "all") q.set("pod", scope.pod);
  return api<import("./reachTypes").GlobalSearchResponse>(`/api/reach/search?${q.toString()}`, { signal });
};
export const fetchExpiry = () => api<import("./reachTypes").ExpiryResponse>("/api/reach/expiry");
export const fetchPodUsageMonthly = (months = 12, target = 95) =>
  api<import("./reachTypes").PodUsageMonthlyResponse>(`/api/reach/pod-usage-monthly?months=${months}&target=${target}`);
export const fetchChanges = (hours = 24) => api<import("./reachTypes").ChangesResponse>(`/api/reach/changes?hours=${hours}`);
export const fetchUserTimeline = (user: string, hours = 168, sid?: string, refresh = false) =>
  api<import("./reachTypes").UserTimelineResponse>(`/api/users/timeline?user=${encodeURIComponent(user)}&hours=${hours}${sid ? `&sid=${encodeURIComponent(sid)}` : ""}${refresh ? "&refresh=true" : ""}`);
export async function fetchReachUag() {
  return api<import("./reachTypes").ReachUagResponse>("/api/reach/uag");
}
/** One UAG's System and Horizon settings (GETs to the UAG admin API; host must be in the monitored list). */
export async function fetchReachUagDetail(host: string) {
  return api<import("./reachTypes").ReachUagDetail>("/api/reach/uag/detail?host=" + encodeURIComponent(host));
}
/** Stored metric history (score, sessions, alarms, UAG/vCenter up). */
export async function fetchHistory(opts: { series?: string[]; prefix?: string; hours?: number }) {
  const q = new URLSearchParams();
  if (opts.series?.length) q.set("series", opts.series.join(","));
  if (opts.prefix) q.set("prefix", opts.prefix);
  if (opts.hours) q.set("hours", String(opts.hours));
  return api<import("./reachTypes").HistoryResponse>("/api/reach/history?" + q.toString());
}
/** Settings > Monitored components. Writes go to this app's own store only (audited), never to a UAG or vCenter. */
export async function fetchMonitoredComponents() {
  return api<import("./reachTypes").MonitoredComponentsResponse>("/api/monitoring/components");
}
export async function createMonitoredComponent(body: import("./reachTypes").ComponentInput) {
  return api<import("./reachTypes").MonitoredComponent>("/api/monitoring/components", { method: "POST", body: JSON.stringify(body) });
}
export async function updateMonitoredComponent(id: number, body: import("./reachTypes").ComponentInput) {
  return api<import("./reachTypes").MonitoredComponent>(`/api/monitoring/components/${id}`, { method: "PUT", body: JSON.stringify(body) });
}
export async function deleteMonitoredComponent(id: number) {
  return api<import("./reachTypes").MonitoredComponent>(`/api/monitoring/components/${id}`, { method: "DELETE" });
}
export async function testMonitoredComponent(id: number) {
  return api<{ component: import("./reachTypes").MonitoredComponent; test: import("./reachTypes").ComponentTestResult }>(
    `/api/monitoring/components/${id}/test`, { method: "POST" });
}
/** View & trust. Reads the certificate the component presents; trust pins exactly that SHA-256 (audited). */
export async function fetchComponentCertificate(id: number) {
  return api<import("./reachTypes").ComponentCertificate>(`/api/monitoring/components/${id}/certificate`);
}
export async function trustComponentCertificate(id: number, sha256: string) {
  return api<import("./reachTypes").MonitoredComponent>(`/api/monitoring/components/${id}/trust`, { method: "POST", body: JSON.stringify({ sha256 }) });
}
export async function untrustComponentCertificate(id: number) {
  return api<import("./reachTypes").MonitoredComponent>(`/api/monitoring/components/${id}/trust`, { method: "DELETE" });
}
/** The local pools of one Global Entitlement across the federation, from the last poll. */
export async function fetchGeLocalPools(id: string, kind?: string, pools?: string[]) {
  const q = new URLSearchParams({ id });
  if (kind) q.set("kind", kind);
  if (pools?.length) q.set("pools", pools.slice(0, 200).join(","));
  return api<import("./reachTypes").GeLocalPoolsResponse>("/api/reach/ge-local-pools?" + q.toString());
}
export async function fetchImageChanges(pools: string[], days = 30) {
  const q = new URLSearchParams({ days: String(days), pools: pools.slice(0, 200).join(",") });
  return api<import("./reachTypes").ReachImageChangesResponse>("/api/reach/image-changes?" + q.toString());
}
export async function fetchReachGlobalSessions() {
  return api<import("./reachTypes").ReachGlobalSessionsResponse>("/api/reach/global-sessions");
}


// ---- Live alarms (local store; acknowledge + thresholds are local writes, never Horizon) ----
export function alarmQuery(opts: { state?: string; pod?: string; hours?: number; format?: string; kind?: string; object?: string }): string {
  const q = new URLSearchParams();
  if (opts.kind) q.set("kind", opts.kind);
  if (opts.object) q.set("object", opts.object);
  if (opts.format) q.set("format", opts.format);
  if (opts.state) q.set("state", opts.state);
  if (opts.pod && opts.pod !== "all") q.set("pod", opts.pod);
  if (opts.hours) q.set("hours", String(opts.hours));
  const s = q.toString();
  return s ? "?" + s : "";
}

export async function fetchAlarms(opts: { state?: string; pod?: string; hours?: number; kind?: string; object?: string } = {}) {
  return api<import("./reachTypes").AlarmListResponse>("/api/reach/alarms" + alarmQuery(opts));
}

export async function acknowledgeAlarm(id: number, note?: string) {
  return api<import("./reachTypes").AlarmRow>(`/api/reach/alarms/${id}/ack`, {
    method: "POST",
    body: JSON.stringify({ note: note || null })
  });
}

/** Runbook + blast radius (hub.db + poller snapshot only). */
export async function fetchAlarmContext(id: number) {
  return api<{
    alarm: import("./reachTypes").AlarmRow;
    runbook: { title: string; checks: string[]; links: { label: string; href: string }[]; matched: string };
    blast: {
      sameObject: number; podOpen: number;
      relatedAlarms: { id: number; level: string; code: string; message: string; objectKind: string; objectId: string; objectName: string; podId: string; podName: string; href: string | null }[];
      peers: { kind: string; id: string; name: string; podId?: string; href: string | null; level?: string; status?: string; freePercent?: number; sessions?: number; state?: string }[];
    };
  }>(`/api/reach/alarms/${id}/context`);
}

export function alarmSnapshotUrl(format: "json" | "csv", opts: { state?: string; pod?: string; hours?: number } = {}): string {
  return "/api/reach/alarms/snapshot" + alarmQuery({ ...opts, format });
}

export async function fetchAlarmThresholds() {
  return api<import("./reachTypes").AlarmThresholdsResponse>("/api/reach/alarms/thresholds");
}

export async function saveAlarmThresholds(body: Partial<import("./reachTypes").ReachThresholds>) {
  return api<import("./reachTypes").AlarmThresholdsResponse>("/api/reach/alarms/thresholds", {
    method: "PUT",
    body: JSON.stringify(body)
  });
}

/** Every federation pod seen by polling, monitored or not. */
export async function fetchFederationPods() {
  return api<import("./reachTypes").FederationPodsResponse>("/api/monitoring/federation-pods");
}
export async function fetchInfraTree() {
  return api<import("./reachTypes").InfraTreeResponse>("/api/infrastructure/tree");
}
export async function fetchUserPrefs() {
  return api<import("./reachTypes").UserPrefs>("/api/me/prefs");
}
/** Version and short commit, same source as /api/health. */
export async function fetchHealth() {
  return api<{ status: string; version: string; commit?: string | null }>("/api/health");
}
export async function saveUserPrefs(p: import("./reachTypes").UserPrefs) {
  return api<import("./reachTypes").UserPrefs>("/api/me/prefs", { method: "PUT", body: JSON.stringify(p) });
}
export async function saveCredentialSet(id: number | null, body: { name: string; username: string; password?: string | null; kind?: import("./reachTypes").CredentialKind }) {
  return api<import("./reachTypes").CredentialSet>(id ? `/api/monitoring/credential-sets/${id}` : "/api/monitoring/credential-sets", {
    method: id ? "PUT" : "POST",
    body: JSON.stringify(body)
  });
}
export async function deleteCredentialSet(id: number) {
  return api<import("./reachTypes").CredentialSet>(`/api/monitoring/credential-sets/${id}`, { method: "DELETE" });
}
export async function importComponents(text: string, dryRun: boolean) {
  return api<import("./reachTypes").ImportResult>("/api/monitoring/components/import", { method: "POST", body: JSON.stringify({ text, dryRun }) });
}
export function exportComponentsUrl(format: "csv" | "json") {
  return "/api/monitoring/components/export?format=" + format;
}

export async function resetAlarmThresholds() {
  return api<import("./reachTypes").AlarmThresholdsResponse>("/api/reach/alarms/thresholds", { method: "DELETE" });
}
/** Component page data (last poll + monitored components, never a live Horizon call). */
export async function fetchComponent(kind: string, id: string) {
  return api<import("./reachTypes").ComponentDetail>(`/api/reach/components/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`);
}

export type ReportKind = "sessions" | "capacity" | "availability" | "alarms" | "licence" | "expiry";
/** Reports built from stored history only (never calls Horizon). */
export async function fetchReport(kind: ReportKind, days: number) {
  return api<Record<string, any>>(`/api/reach/reports/${kind}?days=${days}`);
}

export type PeriodKind = "license" | "peak" | "unique" | "uag" | "capacity" | "availability" | "alarms" | "pool" | "pod" | "gapp";
export type PeriodPreset = "this-month" | "last-month" | "30d" | "60d" | "90d" | "180d" | "365d" | "12m" | "ytd" | "custom";
/** Period reports (stored history only; CT days; previous equal window for deltas). */
export async function fetchPeriodReport(kind: PeriodKind, q: { preset: PeriodPreset; start?: string; end?: string; pods?: string[]; uags?: string[]; target?: string }) {
  const p = new URLSearchParams({ preset: q.preset });
  if (q.target) p.set("target", q.target);
  if (q.preset === "custom" && q.start && q.end) { p.set("start", q.start); p.set("end", q.end); }
  if (q.pods?.length) p.set("pods", q.pods.join(","));
  if (q.uags?.length) p.set("uags", q.uags.join(","));
  return api<import("./reachTypes").PeriodReport>(`/api/reach/period-reports/${kind}?${p.toString()}`);
}
export function fetchLicensing() {
  return api<{ licensedCcu: number | null }>("/api/settings/licensing");
}
export function saveLicensing(licensedCcu: number | null) {
  return api<{ ok: boolean; licensedCcu: number | null }>("/api/settings/licensing", { method: "PUT", body: JSON.stringify({ licensedCcu }) });
}

export function fetchAlarmChecks() {
  return api<import("./reachTypes").AlarmChecksResponse>("/api/reach/alarms/checks");
}

export function saveAlarmChecks(disabled: string[]) {
  return api<import("./reachTypes").AlarmChecksResponse>("/api/reach/alarms/checks", {
    method: "PUT",
    body: JSON.stringify({ disabled })
  });
}

export type NotifyTile = { n: number; key: string; name: string; componentId: string; pool?: boolean; assumed: boolean; status: string | null; raw: string | null; summary: string | null; wouldPost: unknown; url: string | null };
export type NotifyView = {
  enabled: boolean; source: string; mode: string; sending: boolean; note: string;
  monitoring: { baseUrl: string; pageId: string; pageName: string; debouncePolls: number };
  teams: { enabled: boolean; webhook: string };
  lastRunUtc: string | null; tiles: NotifyTile[]; recorded: { channel: string; url: string; body: unknown }[];
  examples: { url: string; body: unknown }[];
};

/** Read-only view of the staged Monitoring / Teams notifier (nothing is sent from this app). */
export async function fetchNotifications() {
  return api<NotifyView>("/api/notifications");
}

/** Every machine in a pool, or every RDS host in a farm (read-only). */
export type PoolMachineRow = { id: string; name: string; state?: string | null; status: string; level: import("./reachTypes").ReachLevel; user?: string | null;
  agentVersion?: string | null; host?: string | null; datastore?: string | null; lastChangeCt?: string | null; sessions?: number | null; maxSessions?: number | null };
export async function fetchComponentMachines(kind: "pool" | "farm", id: string) {
  return api<{ rows: PoolMachineRow[]; counts: { status: string; count: number }[]; truncated: boolean; note: string | null }>(
    `/api/reach/components/${kind}/${encodeURIComponent(id)}/machines`);
}

/** Alarm history imported from Horizon Reach, one row per object, type and UTC day (never in the live list). */
export type ImportedAlarm = {
  key: string; day: string; kind: string; object: string; pod: string | null; site: string | null; code: string; level: "down" | "warn"; message: string;
  firstCt: string | null; lastCt: string | null; clearedCt: string | null; active: boolean; rows: number; ticks: number | null;
};
export type ImportedAlarms = { timeZoneLabel: string; days: number; total: number; counts: Record<string, number>; fromCt: string | null; toCt: string | null; episodes: ImportedAlarm[] };
export function fetchImportedAlarms(p: { days?: number; kind?: string; q?: string; limit?: number } = {}) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v !== undefined && v !== "") qs.set(k, String(v));
  return api<ImportedAlarms>(`/api/reach/alarms/imported${qs.toString() ? "?" + qs.toString() : ""}`);
}

/* Settings › Backup & restore › Nova Hub (Administrator only). */
export type BackupStatus = {
  version: string; schema: number; host: string; tls: boolean; pending: boolean; minPassphrase: number; extension: string; service: boolean;
  last: null | { state: string; sourceHost?: string; appVersion?: string; fromSchema?: number; toSchema?: number; appliedUtc?: string; stagedBy?: string; credentials?: number; backup?: string; error?: string; notes?: string[] };
};
export type BackupTable = { table: string; backup: number; current: number; inBackup: boolean; replaced: boolean };
export type BackupPlan = {
  appVersion: string; schemaVersion: number; thisVersion: string; thisSchema: number; migrate: boolean; sourceHost: string; createdUtc: string; createdBy: string;
  tables: BackupTable[]; conflicts: string[]; notInBackup: string[]; credentials: number; unreadableCredentials: number; settings: boolean; tls: boolean; tlsKey: boolean; tlsSame: boolean;
};
export type BackupSource = { file?: string; path?: string };
export function fetchBackupStatus() {
  return api<BackupStatus>("/api/settings/backup");
}
export async function exportBackup(passphrase: string, confirm: string): Promise<{ name: string; sha256: string }> {
  const res = await fetch("/api/settings/backup/export", { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-Hub-Request": "1" }, body: JSON.stringify({ passphrase, confirm }) });
  if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error || `Request failed (${res.status})`);
  const name = /filename="?([^";]+)"?/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? "NovaHub.hubbackup";
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  return { name, sha256: res.headers.get("x-backup-sha256") ?? "" };
}
/** Settings › Backup & restore › Support bundle (zip of logs, health and masked settings; admin only). */
export async function createSupportBundle(days: number, settings: boolean): Promise<{ name: string; bytes: number; notes: number }> {
  const res = await fetch("/api/settings/support-bundle", { method: "POST", credentials: "include", headers: { "Content-Type": "application/json", "X-Hub-Request": "1" }, body: JSON.stringify({ days, settings }) });
  if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error || `Request failed (${res.status})`);
  const name = /filename="?([^";]+)"?/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? "NovaHub-support.zip";
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  return { name, bytes: blob.size, notes: Number(res.headers.get("x-bundle-notes") ?? 0) };
}
export function uploadBackup(f: File) {
  return uploadTo("/api/settings/backup/upload", f);
}
/** Streams the file body (no multipart) to the Hub's import temp folder; the Hub deletes it after one dry run or import. */
async function uploadTo(url: string, f: File): Promise<{ file: string; size: number }> {
  if (f.size > 2 * 1024 ** 3) throw new Error("The file is larger than 2 GB.");
  const res = await fetch(url, { method: "POST", credentials: "include", headers: { "Content-Type": "application/octet-stream", "X-File-Name": f.name, "X-Hub-Request": "1" }, body: f });
  if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error || `Upload failed (${res.status})`);
  return res.json();
}
export function backupDryRun(src: BackupSource, passphrase: string) {
  return api<BackupPlan>("/api/settings/backup/dry-run", { method: "POST", body: JSON.stringify({ ...src, passphrase }) });
}
/* Settings › Backup & restore › Data retention. Nothing is purged automatically; manual purge only (admin, audited). */
export type RetentionSet = { key: string; label: string; rows: number; oldestUtc: string | null; newestUtc: string | null };
export type RetentionStatus = { dbBytes: number; sets: RetentionSet[]; historyRetentionDays: number; alarmRetentionDays: number };
export type PurgeResult = { set: string; label: string; rows: number; cutoffUtc: string; dryRun: boolean; backup: string | null };
export function fetchRetention() {
  return api<RetentionStatus>("/api/settings/retention");
}
export function purgeData(set: string, cut: { before?: string; days?: number }, dryRun: boolean) {
  return api<PurgeResult>("/api/settings/retention/purge", { method: "POST", body: JSON.stringify({ set, ...cut, dryRun, confirm: !dryRun }) });
}
export function restoreBackup(src: BackupSource, passphrase: string) {
  return api<{ restart: string; tls: string; sourceHost: string }>("/api/settings/backup/restore", { method: "POST", body: JSON.stringify({ ...src, passphrase }) });
}

/* Settings › Certificate (local Administrator only, enforced server-side). */
export type TlsCert = {
  subject: string;
  issuer: string;
  sans: string[];
  notBefore: string;
  notAfter: string;
  thumbprint: string;
  selfSigned: boolean;
  daysLeft?: number;
  friendlyName?: string;
  hasPrivateKey?: boolean;
  keyAlgorithm?: string;
  serverAuth?: boolean;
  chainTrusted?: boolean;
  chainStatus?: string;
};
export type TlsCheck = { id: string; label: string; level: "ok" | "warn" | "error"; detail: string };
export type TlsChangeStatus = {
  id?: string;
  state: "queued" | "applying" | "restarting" | "applied" | "rolledBack" | "failed";
  source?: string;
  thumbprint?: string;
  previousThumbprint?: string;
  subject?: string;
  requestedBy?: string;
  requestedAt?: string;
  updatedAt?: string;
  message?: string;
};
export type TlsView = {
  https: boolean;
  certificate: TlsCert | null;
  chainLength?: number;
  error?: string;
  hosts: { host: string; fqdn: string; address: string };
  status: TlsChangeStatus | null;
};
export type TlsChoice = { source: "store"; thumbprint: string } | { source: "pfx"; pfx: string; password: string };
export function fetchTls() {
  return api<TlsView>("/api/app/admin/tls");
}
export function fetchTlsStore() {
  return api<{ certificates: TlsCert[] }>("/api/app/admin/tls/store");
}
export function checkTls(choice: TlsChoice) {
  return api<{ certificate: TlsCert; checks: TlsCheck[]; canApply: boolean }>("/api/app/admin/tls/check", { method: "POST", body: JSON.stringify(choice) });
}
export function applyTls(choice: TlsChoice) {
  return api<{ status: TlsChangeStatus }>("/api/app/admin/tls/apply", { method: "POST", body: JSON.stringify(choice) });
}

// One primary collector per pod (Settings › Monitored components › Connection Servers).
export type CollectorServer = { host: string; role: "primary" | "acting" | "secondary"; failures: number; lastCheck: { ms: number; ok: boolean; why?: string | null } | null };
export type CollectorPod = {
  podId: string; podName: string; primary: string | null; pinned: boolean; acting: string | null;
  failedOver: { from: string; to: string; sinceMs: number } | null;
  inventorySeconds: number; monitorSeconds: number; secondarySeconds: number; failoverAfter: number; custom: string[]; servers: CollectorServer[];
  env?: string | null; lastPoll?: { ms: number; ok: boolean } | null;
};
export type CollectorSettings = {
  global: { inventorySeconds: number; monitorSeconds: number; secondarySeconds: number; failoverAfter: number };
  bounds: { minSeconds: number; maxSeconds: number; minFailover: number; maxFailover: number };
  pods: CollectorPod[]; unassigned: string[];
};
export type CollectorInput = Partial<{ primary: string | null; pinned: boolean; inventorySeconds: number | null; monitorSeconds: number | null; secondarySeconds: number | null; failoverAfter: number | null }>;
export async function fetchCollectors() {
  return api<CollectorSettings>("/api/monitoring/collectors");
}
export async function saveCollector(pod: string, body: CollectorInput) {
  return api<CollectorSettings>(`/api/monitoring/collectors/${encodeURIComponent(pod)}`, { method: "PUT", body: JSON.stringify(body) });
}

// Connection Server certificates Horizon calls not valid (VIP certificates): read by Hub, accepted once by an administrator.
export type CsCertServer = { name: string; pod: string; horizonValid?: boolean; state: "pending" | "ok" | "failed"; checkedAgoS: number | null; error: string | null };
export type CsCertificate = { sha256: string; sans: string[]; issuer: string; notAfter: number | null; accepted: { by: string | null; atMs: number | null } | null; servers: CsCertServer[] };
export type CsCertificates = { probe: boolean; configured: string[]; certificates: CsCertificate[]; unread: CsCertServer[]; nowMs: number };
export async function fetchCsCertificates() {
  return api<CsCertificates>("/api/monitoring/cs-certificates");
}
export async function acceptCsCertificate(sha256: string, accept: boolean) {
  return api<CsCertificates>(`/api/monitoring/cs-certificates/${accept ? "accept" : "remove"}`, { method: "POST", body: JSON.stringify({ sha256 }) });
}
/** Sessions per pod from the primary collector's poll (cache) or read now through each pod's acting primary (live). */
export type PodSessionInfo = { podId: string | null; podName: string; env?: string | null; state: "cache" | "ok" | "timeout" | "error" | "none"; count: number; ms?: number; via?: string | null; cachedAt?: number | null; fallback?: string | null; detail?: string | null };
export type PodSessions = { sessions: SessionRow[]; pods: PodSessionInfo[]; mode: "cache" | "live"; complete: boolean };
export async function fetchPodSessions(mode: "cache" | "live", pods: string[] = []): Promise<PodSessions> {
  const q = new URLSearchParams({ mode });
  if (pods.length) q.set("pods", pods.join(","));
  return api<PodSessions>(`/api/reach/pod-sessions?${q}`);
}
