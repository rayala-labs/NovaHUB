/** Page ids. The sidebar (nav.ts) groups them; "infrastructure" is kept as an alias for Health. */
export type TabId =
  | "dashboard"
  | "my-dashboards"
  | "alarms"
  | "problem-machines"
  | "health"
  | "capacity"
  | "uags"
  | "global"
  | "clients"
  | "helpdesk-home"
  | "sessions"
  | "users"
  | "groups"
  | "machines"
  | "pools"
  | "applications"
  | "farms"
  | "events"
  | "infrastructure"
  | "dem-config"
  | "fslogix"
  | "helpdesk"
  | "reports"
  | "settings"
  | "overview"
  | "esxi-hosts"
  | "connection-servers"
  | "vcenters"
  | "nutanix"
  | "global-desktops"
  | "global-apps"
  | "clusters"
  | "datastores"
  | "environment"
  | "monitoring"
  | "about";

export type AuthSession = {
  displayName: string;
  server: string;
  domain?: string;
  username?: string;
  /** "service": Horizon is read with the credential-set service account; nobody signs in to Horizon in the browser. */
  mode?: string;
  configured?: boolean;
  /** Admin-only quiet hint when no credential set is assigned yet. */
  hint?: string | null;
  settingsHref?: string | null;
};

export type ConnectionServerInfo = {
  url: string;
  label: string;
  isRestricted: boolean;
  isUat: boolean;
  notes?: string;
};

export type SessionRow = {
  id: string;
  userName?: string;
  userId?: string;
  userDisplayName?: string; // From the SID table (hub.db)
  userUpn?: string;
  userUnresolved?: boolean;
  desktopName?: string;
  machineName?: string;
  poolName?: string;
  sessionState?: string;
  sessionType?: string;
  clientName?: string;
  agentVersion?: string;
  startTime?: string;
  disconnectTime?: string;
  brokeringTime?: string;
  podName?: string;
  podId?: string;
  isRemote?: boolean;
  farmId?: string;
  rdsServerId?: string;
  desktopPoolId?: string;
  globalEntitlement?: string;
  protocol?: string;
  duration?: string;
  idle?: string;
  clientAddress?: string;
  clientVersion?: string;
  clientOs?: string;
  gatewayHost?: string;
  gatewayAddress?: string;
  /** security_gateway_data.location (EXTERNAL / INTERNAL) and domain_name. */
  gatewayLocation?: string | null;
  gatewayDomain?: string | null;
  machineId?: string | null;
};

export type Person = {
  id: string;
  loginName?: string;
  name?: string;
  displayName?: string;
  domain?: string;
  email?: string;
  phone?: string;
  group?: boolean;
  description?: string;
};

export type EntitlementSummary = {
  kind: string;
  id: string;
  name?: string;
  displayName?: string;
  directMatch: boolean;
  sourcePath: string;
  matchedVia?: string;
};

export type GroupCatalogEntry = {
  id: string;
  name?: string;
  displayName?: string;
  domain?: string;
  loginName?: string;
  globalEntitlements: string[];
  isVdiRds: boolean;
};

export type GroupCatalogResult = {
  groups: GroupCatalogEntry[];
  resolveFailures: number;
  skippedUserSids: number;
  skippedUnknown: number;
  note?: string;
  elapsedMs?: number;
  sidCount?: number;
  cacheHits?: number;
  parallelism?: number;
};

export type RemoteProcess = {
  processId: number;
  name?: string;
  createTime?: number;
  cpu?: number;
  memory?: number;
  disk?: number;
  commandLine?: string;
};

export type SlowDiagFinding = { area: string; value: string; assessment: string };

export type SlowSessionDiagnostic = {
  headline: string;
  uxScore?: number | null;
  uxLabel?: string | null;
  meaning: string;
  nextStep: string;
  findings: SlowDiagFinding[];
  /** Raw numbers for the session tiles (null = not reported). */
  values?: SessionMetricValues | null;
  /** [time, value] samples per metric from the broker's historical data. */
  series?: Partial<Record<SessionMetricKey, [number, number][]>> | null;
  collectedAtMs?: number | null;
  source?: string | null;
  unavailable?: SessionMetricKey[];
};
export type SessionMetricKey = "latencyMs" | "jitterMs" | "jitterTxMs" | "jitterRxMs"
  | "packetLossPct" | "packetLossUplinkPct" | "packetLossDownlinkPct"
  | "bandwidthKbps" | "bandwidthUplinkKbps" | "bandwidthDownlinkKbps"
  | "fps" | "cpuPct" | "memPct" | "diskIops";
export type SessionMetricValues = Partial<Record<SessionMetricKey, number | null>> & { protocol?: string | null; encoder?: string | null };

export type CpaPod = {
  id: string;
  name?: string;
  siteId?: string;
  localPod: boolean;
  description?: string;
  authState?: string;
  brokerUrl?: string;
  authError?: string;
};

export type CpaFederation = {
  guid?: string;
  name?: string;
  localPodId?: string;
  status?: string;
  pods: CpaPod[];
};

/** localStorage keys - never store passwords */
export const LS_LAST_SERVER = "hd.web.lastServer";
export const LS_LAST_DOMAIN = "hd.web.lastDomain";
export const LS_LAST_USERNAME = "hd.web.lastUsername";
export const LS_REMEMBER = "hd.web.rememberMe";

export type MachineRow = {
  id: string;
  userDisplayName?: string;
  userUpn?: string;
  userUnresolved?: boolean;
  /** Every pod is read; rows carry their pod and env */
  podId?: string;
  podName?: string;
  env?: string;
  restricted?: boolean;
  name?: string;
  dnsName?: string;
  state?: string;
  type?: string;
  operatingSystem?: string;
  desktopPoolId?: string;
  userName?: string;
  agentVersion?: string;
  poolName?: string;
  inMaintenanceMode?: boolean;
  hostName?: string;
  powerState?: string;
  operatingSystemArchitecture?: string;
  agentBuildNumber?: string;
  vcenterPath?: string;
  pairingState?: string;
  messageSecurityMode?: string;
};

export type MachineDetail = {
  machine: MachineRow;
  memoryDisplay?: string | null;
  diskDisplay?: string | null;
  networkDisplay?: string | null;
  connectionServers?: string[] | null;
  activeSessionCount?: number | null;
  note?: string | null;
  sessions?: { id?: string | null; userId?: string | null; userName?: string | null; clientName?: string | null; clientType?: string | null; protocol?: string | null; sessionState?: string | null; sessionType?: string | null; startTime?: string | null }[] | null;
  networks?: string[] | null;
  vCenterId?: string | null;
  vCenterName?: string | null;
  vmMoref?: string | null;
  vcInstanceUuid?: string | null;
  cpuCount?: number | null;
  assignedUsers?: { id: string; name?: string | null }[] | null;
};

export type PoolRow = {
  id: string;
  name?: string;
  displayName?: string;
  type?: string;
  source?: string;
  enabled?: string;
  maximumCount?: number;
  userAssignment?: string;
  sessionType?: string;
  description?: string;
  provisioningStatus?: string;
  deleteInProgress?: boolean;
  cloudManaged?: boolean;
};

export type ApplicationRow = {
  id: string;
  /** Every pod is read; rows carry their pod and env */
  podId?: string;
  podName?: string;
  env?: string;
  restricted?: boolean;
  name?: string;
  displayName?: string;
  farmId?: string;
  executablePath?: string;
  enabled?: boolean;
  farmName?: string;
  description?: string;
  publisher?: string;
  version?: string;
  categoryFolderName?: string;
  defaultDisplayProtocol?: string;
};

export type FarmRow = {
  id: string;
  /** Every pod is read; rows carry their pod and env */
  podId?: string;
  podName?: string;
  env?: string;
  restricted?: boolean;
  name?: string;
  displayName?: string;
  type?: string;
  source?: string;
  enabled?: boolean;
  rdsServerCount?: number;
  maximumSessions?: number;
  description?: string;
};

export type AdHealthCheck = {
  name: string;
  severity: string;
  detail: string;
  status?: string;
};

export type AdHealthReport = {
  probed: boolean;
  domainController?: string;
  userDn?: string;
  error?: string;
  checks: AdHealthCheck[];
  probedAtUtc: string;
  worstSeverity: string;
  summary: string;
};

export type AdConnectivity = {
  healthy: boolean;
  domain?: string;
  domainController?: string;
  defaultNamingContext?: string;
  error?: string;
  probedAtUtc: string;
  severity: string;
  detail?: string;
  operatorIdentity?: string;
};

export type CpaPodLoginResult = {
  ok: boolean;
  podId: string;
  podName?: string;
  baseUrl?: string;
  authState: string;
  failureKind?: string;
  statusCode: number;
  errorMessage?: string;
  resolvedPodId?: string;
  resolvedPodName?: string;
};


export type HousekeepingSampleRow = {
  folderName: string;
  path: string;
  sam?: string;
  sid?: string;
  adStatus: string;
  isStaged: boolean;
  disabledRecent?: boolean;
  disabledDays?: number | null;
  lastWriteUtc?: string;
};

export type HousekeepingSummary = {
  product: string;
  status: string;
  message: string;
  roots: string[];
  totalFolders: number;
  enabledCount: number;
  disabledCount: number;
  notFoundCount: number;
  lookupFailedCount: number;
  disabledLast30Count: number;
  stagedCount: number;
  filteredOut?: number;
  truncated?: boolean;
  annotateAd?: boolean;
  scannedAtUtc: string;
  elapsedMs?: number;
  sampleRows: HousekeepingSampleRow[];
};

export const LS_RECENT_PEOPLE = "hd.web.recentPeople";
export const LS_PINNED_PEOPLE = "hd.web.pinnedPeople";
export const LS_SESSION_FILTER = "hd.web.sessionFilter";

/** Help Desk action allowlist for User Activity. */
export const HELPDESK_ACTION_TYPES = [
  "RESET_DESKTOP",
  "LOGOFF_SESSION",
  "DISCONNECT_SESSION",
  "SEND_MESSAGE",
  "END_REMOTE_PROCESS",
  "END_REMOTE_APPLICATION",
  "RESTART_DESKTOP"
] as const;

export type AuditEventRow = {
  id?: string;
  time?: string;
  module?: string;
  eventType?: string;
  severity?: string;
  message?: string;
  userName?: string;
  userId?: string;
  machineName?: string;
  deskPoolName?: string;
  pod?: string;
  podId?: string;
  timeMs?: number;
};
export type SessionConnectivity = {
  summary: string;
  clientName?: string;
  clientAddress?: string;
  clientOs?: string;
  clientVersion?: string;
  protocol?: string;
  gatewayHost?: string;
  gatewayAddress?: string;
  pathHint?: string;
  /** external / internal (security_gateway_data.location), gateway (no location reported) or direct. */
  pathKind?: "external" | "internal" | "gateway" | "direct" | null;
  gatewayLocation?: string | null;
  gatewayDomain?: string | null;
  connectionServer?: string | null;
  podName?: string | null;
  agentVersion?: string | null;
  sessionType?: string | null;
};

export type ObservationHop = {
  kind: string;
  label: string;
  name?: string | null;
  status: string;
  source: string;
  atMs?: number | null;
  ageSeconds?: number | null;
  confidence: string;
  metrics: Record<string, unknown>;
  missing?: string | null;
};

export type ExperienceScoreComponent = {
  name: string;
  weight: number;
  value?: number | null;
  reason: string;
  available: boolean;
};

export type SessionObservation = {
  version: string;
  collectedAtMs: number;
  completeness: number;
  missing: string[];
  hops: ObservationHop[];
  score: {
    version: string;
    value?: number | null;
    band: "Good" | "Fair" | "Poor" | "Insufficient data";
    confidence: "high" | "medium" | "low";
    components: ExperienceScoreComponent[];
  };
  hints: Array<{
    severity: "critical" | "warning" | "info";
    evidence: string;
    cause: string;
    nextCheck: string;
    action?: string | null;
  }>;
  lastMile: {
    source: string;
    atMs?: number | null;
    ageSeconds?: number | null;
    confidence: "high" | "medium" | "low";
    client: { name?: string | null; address?: string | null; os?: string | null; version?: string | null };
    path: { gateway?: string | null; location?: string | null; connectionServer?: string | null; protocol?: string | null };
    quality: Record<string, string | number | null | undefined>;
    disconnect: { state?: string | null; at?: string | null; reason?: string | null };
    missing: string[];
  };
  logon?: {
    available: boolean;
    source: string;
    totalSeconds?: number | null;
    level?: "ok" | "warn" | "down" | "unknown" | null;
    segments: Array<{ key: string; label: string; seconds?: number | null }>;
    missing?: string | null;
  };
};

export type SessionDetail = {
  sessionId: string;
  connectivity: SessionConnectivity;
  metrics?: SlowSessionDiagnostic | null;
  topProcesses?: RemoteProcess[];
  note?: string;
  fsLogix?: {
    product?: string;
    status?: string;
    message?: string;
    path?: string;
    entries?: Array<Record<string, unknown>>;
    extra?: unknown;
  } | null;
  openFilesDiagnose?: {
    status?: string;
    message?: string;
    rows?: Array<Record<string, unknown>>;
  } | null;
  machineDetail?: MachineDetail | null;
  observation?: SessionObservation | null;
};

export type PoolCapacity = {
  totalMachines: number;
  connected: number;
  available: number;
  disconnected: number;
  maintenance: number;
  error: number;
  provisioning: number;
  poweredOn: number;
  poweredOff: number;
  activeSessions: number;
};

export type EntitlementPrincipal = {
  sid: string;
  name?: string | null;
  kind?: string | null;
};

export type GlobalEntitlementInfo = {
  id?: string | null;
  name?: string | null;
  displayName?: string | null;
  scope?: string | null;
  defaultDisplayProtocol?: string | null;
  description?: string | null;
};

export type GeSiblingPool = {
  id?: string | null;
  label?: string | null;
  type?: string | null;
  source?: string | null;
  connected?: number | null;
  totalMachines?: number | null;
  defaultProto?: string | null;
  description?: string | null;
};

export type AgeMemberPool = {
  id?: string | null;
  displayName?: string | null;
  name?: string | null;
  publisher?: string | null;
  version?: string | null;
  enabled?: boolean | null;
  farmName?: string | null;
  farmId?: string | null;
  executablePath?: string | null;
  isCurrent?: boolean;
};

export type PoolDetail = {
  pool: PoolRow;
  capacity: PoolCapacity;
  entitlementCount?: number | null;
  defaultDisplayProtocol?: string | null;
  allowedDisplayProtocols?: string | null;
  powerPolicy?: string | null;
  sessionType?: string | null;
  multiSessionPerUser?: string | null;
  disconnectTimeoutPolicy?: string | null;
  deleteAfterLogoff?: string | null;
  allowUserReset?: string | null;
  htmlAccess?: boolean | null;
  globalEntitlementId?: string | null;
  globalEntitlementName?: string | null;
  sampleMachines?: Array<Record<string, unknown>>;
  note?: string | null;
  entitlementPrincipals?: EntitlementPrincipal[];
  globalEntitlement?: GlobalEntitlementInfo | null;
  geSiblingPools?: GeSiblingPool[];
  geSiblingSummary?: string | null;
};

export type ApplicationDetail = {
  application: ApplicationRow;
  description?: string | null;
  publisher?: string | null;
  version?: string | null;
  categoryFolderName?: string | null;
  defaultDisplayProtocol?: string | null;
  allowUserToChooseProtocol?: boolean | null;
  htmlAccess?: boolean | null;
  cloudManaged?: boolean | null;
  entitlementCount?: number | null;
  inventoryPath?: string | null;
  note?: string | null;
  applicationGlobalEntitlement?: GlobalEntitlementInfo | null;
  ageMemberPools?: AgeMemberPool[];
  ageMemberSummary?: string | null;
  entitlementPrincipals?: EntitlementPrincipal[];
};

/** Read-only process / service rows from Horizon or the session's VM (WinRM). */
export type VmProcess = { processId: number; name?: string; cpu?: number | null; memoryMb?: number | null; startCt?: string | null; user?: string | null; path?: string | null; createTime?: number | null };
export type VmService = { name: string; displayName?: string; state?: string; startMode?: string; account?: string; processId?: number };
export type RemoteReadResult<T> = {
  ok: boolean; status: string; message?: string | null; source?: "horizon" | "winrm"; computer?: string | null; rows: T[];
  account?: string; windowsSessionId?: number | null; notes?: string[]; timeZoneLabel?: string;
};
