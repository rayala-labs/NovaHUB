// Types for /api/reach/*. Field names match the server models.
export type ReachLevel = "ok" | "warn" | "down" | "unknown";
export type ReachAvailability = "ok" | "not-available" | "not-permitted" | "error" | "not-connected" | "not-configured";

export interface ReachSubStatus {
  name: string;
  status?: string | null;
  level: ReachLevel;
}

export interface ReachRow {
  kind: string;
  /** Connection Servers: the server itself reports a healthy status; reasons = why the row is not OK. */
  up?: boolean; reasons?: string[];
  id?: string | null;
  name: string;
  status?: string | null;
  level: ReachLevel;
  detail?: string | null;
  subs?: ReachSubStatus[] | null;
  certExpiresCt?: string | null;
  certDaysLeft?: number | null;
  certLevel?: ReachLevel | null;
  certNote?: string | null;
  /** Ignored by an operator (Settings > Ignored items); scored OK, hidden unless Show ignored. */
  ignored?: { reason: string; by?: string | null; at?: number | null; until?: number | null } | null;
  sessions?: number | null;
  group?: string | null;
  /** ESXi hosts: short name of the vCenter that lists the host. */
  vCenter?: string | null;
  /** ESXi hosts: from the read-only Horizon monitor data when it carries them. */
  /** Connection Servers (monitor v4+): peak and tunnel connections. */
  connectionsPeak?: number | null;
  tunnelSessions?: number | null;
  metrics?: { cpuPercent?: number | null; memoryPercent?: number | null; cpuCores?: number | null; memoryGb?: number | null; vmCount?: number | null; maintenance?: boolean | null } | null;
  /** Connection Servers: structured version, Windows services and replication counts; metricsNote when CPU / memory have no source. */
  version?: string | null; build?: string | null; services?: { name: string; status?: string | null; level: ReachLevel }[] | null;
  servicesOk?: number | null; servicesTotal?: number | null; replOk?: number | null; replTotal?: number | null; metricsNote?: string | null; lastUpdatedCt?: string | null;
  /** Gateways (monitor/gateways): sessions by protocol, gateway type and address. */
  blast?: number | null; pcoip?: number | null; tunnel?: number | null; gatewayType?: string | null; address?: string | null; internal?: boolean | null;
}

export interface ReachSection {
  kind: string;
  label: string;
  availability: ReachAvailability;
  note?: string | null;
  level: ReachLevel;
  rows: ReachRow[];
  sourcePath?: string | null;
  verify: boolean;
  linkedDashboardUrl?: string | null;
}

export interface ReachLicense {
  availability: ReachAvailability;
  note?: string | null;
  level: ReachLevel;
  edition?: string | null;
  mode?: string | null;
  usageModel?: string | null;
  expiresCt?: string | null;
  daysLeft?: number | null;
  health?: string | null;
  supportExpiresCt?: string | null;
  linkedDashboardUrl?: string | null;
}

export interface ReachPod {
  podId?: string | null;
  podName: string;
  local: boolean;
  scope: ReachAvailability;
  broker?: string | null;
  siteKey?: string | null;
  siteName?: string | null;
  siteId?: string | null;
  restricted?: boolean | null;
  env?: string | null;
  healthScore?: number | null;
  level: ReachLevel;
  /** Pod Health from the Health rules (absent until the pod is scored). */
  health?: { level: ReachLevel; status?: string | null; text: string; reasons: PodHealthReason[] } | null;
  sessions?: number | null;
  note?: string | null;
  sections: ReachSection[];
  license?: ReachLicense | null;
  linkedDashboardUrl?: string | null;
}

export type PodHealthReason = { key?: string; label: string; statusLabel: string; summary: string; level: ReachLevel; code?: string | null };

export interface ReachThresholds {
  certWarnDays: number;
  licenseWarnDays: number;
  /** Red (critical) under this many days for certificates and the licence. */
  expiryCriticalDays?: number;
  datastoreFreePercentMin: number;
  poolAvailablePercentMin: number;
  rdsHostLoadPercentMax: number;
  rdsHostCpuPercentMax: number;
  rdsHostMemoryPercentMax: number;
  /** Connection Server / ESXi host CPU and memory, amber and red, raised only after sustainSamples polls in a row. */
  serverCpuWarnPercent?: number;
  serverCpuCriticalPercent?: number;
  serverMemoryWarnPercent?: number;
  serverMemoryCriticalPercent?: number;
  sustainSamples?: number;
}

export interface ReachInfraResponse {
  generatedAtCt: string;
  timeZoneLabel: string;
  healthScore?: number | null;
  level: ReachLevel;
  pods: ReachPod[];
  thresholds: ReachThresholds;
  linkedDashboardUrl?: string | null;
}

// ---- Capacity (problem machines, provisioning, RDSH load, datastores) ----
export type ReachFlag = { code: string; label: string; level: ReachLevel };
export type ReachImageRef = { parentVmId?: string | null; parentVm?: string | null; snapshotId?: string | null; snapshot?: string | null };

export type ReachList<T> = {
  availability: ReachAvailability;
  note?: string | null;
  level: ReachLevel;
  sourcePath?: string | null;
  verify: boolean;
  truncated: boolean;
  items: T[];
};

export type ReachProblemMachine = {
  id: string;
  name: string;
  state?: string | null;
  level: ReachLevel;
  poolId?: string | null;
  pool?: string | null;
  host?: string | null;
  vCenter?: string | null;
  os?: string | null;
  agentVersion?: string | null;
  maintenance: boolean;
  canOpenDetail: boolean;
};

export type ReachPoolRow = {
  id: string;
  name: string;
  type?: string | null;
  source?: string | null;
  assignment?: string | null;
  enabled?: boolean | null;
  provisioningEnabled?: boolean | null;
  level: ReachLevel;
  flags: ReachFlag[];
  image?: ReachImageRef | null;
  pendingImage?: ReachImageRef | null;
  imageState?: string | null;
  lastError?: string | null;
  lastErrorCt?: string | null;
  vCenter?: string | null;
  machines?: number | null;
  sessions?: number | null;
  freePercent?: number | null;
  problemMachines?: number | null;
  datastores: string[];
  availableMachines?: number | null; connected?: number | null; disconnected?: number | null; maxMachines?: number | null; spareMachines?: number | null;
  globalEntitlementId?: string | null;
};

export type ReachFarmRow = {
  id: string;
  name: string;
  type?: string | null;
  enabled?: boolean | null;
  provisioningEnabled?: boolean | null;
  level: ReachLevel;
  flags: ReachFlag[];
  image?: ReachImageRef | null;
  pendingImage?: ReachImageRef | null;
  imageState?: string | null;
  lastError?: string | null;
  lastErrorCt?: string | null;
  vCenter?: string | null;
  hosts: number;
  hostsOnOtherSnapshot: number;
  sessions?: number | null;
  datastores: string[];
};

export type ReachRdsHostRow = {
  id: string;
  name: string;
  farmId?: string | null;
  farm?: string | null;
  state?: string | null;
  enabled?: boolean | null;
  level: ReachLevel;
  flags: ReachFlag[];
  loadPercent?: number | null;
  loadSource?: string | null;
  loadPreference?: string | null;
  sessions?: number | null;
  maxSessions?: number | null;
  cpuPercent?: number | null;
  memoryPercent?: number | null;
  snapshotId?: string | null;
  snapshot?: string | null;
  snapshotDrift: boolean;
  agentVersion?: string | null;
};

export type ReachDatastoreRow = {
  id: string;
  name: string;
  vCenter?: string | null;
  type?: string | null;
  capacityGb?: number | null;
  freeGb?: number | null;
  freePercent?: number | null;
  level: ReachLevel;
  status?: string | null;
  usedBy: string[];
};

export type ReachCapacityPod = {
  podId: string;
  podName: string;
  local: boolean;
  availability: string;
  broker?: string | null;
  siteKey?: string | null;
  siteName?: string | null;
  siteId?: string | null;
  restricted?: boolean | null;
  env?: string | null;
  level: ReachLevel;
  note?: string | null;
  linkedDashboardUrl?: string | null;
  problemMachines: ReachList<ReachProblemMachine>;
  pools: ReachList<ReachPoolRow>;
  farms: ReachList<ReachFarmRow>;
  rdsHosts: ReachList<ReachRdsHostRow>;
  datastores: ReachList<ReachDatastoreRow>;
};

export type ReachCapacityTotals = {
  problemMachines: number;
  problemMachinesDown: number;
  poolsFlagged: number;
  farmsFlagged: number;
  rdsHostsHot: number;
  datastoresLow: number;
};

export type ReachCapacityResponse = {
  generatedAtCt: string;
  timeZoneLabel: string;
  level: ReachLevel;
  thresholds: ReachThresholds;
  totals: ReachCapacityTotals;
  pods: ReachCapacityPod[];
};


// ---- Live alarms ----
export type AlarmState = "open" | "cleared" | "all";

export type AlarmRow = {
  id: number;
  state: "open" | "cleared";
  level: ReachLevel;
  peakLevel: ReachLevel;
  podId: string;
  podName: string;
  category: string;
  objectKind: string;
  objectId: string;
  objectName: string;
  code: string;
  message: string;
  firstSeenCt: string;
  lastSeenCt: string;
  clearedCt?: string | null;
  duration: string;
  seenCount: number;
  ackBy?: string | null;
  ackCt?: string | null;
  ackNote?: string | null;
  firstSeenMs?: number | null;
  clearedMs?: number | null;
  maintenance?: { id: number; change: string; state: string }[];
};

export type AlarmPoller = {
  enabled: boolean;
  state: "starting" | "disabled" | "waiting" | "running" | "ok" | "error" | string;
  reason?: string | null;
  account?: string | null;
  credentialSource?: string | null;
  servers: number;
  intervalSeconds: number;
  lastRunCt?: string | null;
  lastRunOk?: boolean | null;
  lastError?: string | null;
  lastRunPods?: number | null;
  nextRunCt?: string | null;
  databasePath: string;
};

export type AlarmCounts = { open: number; down: number; warn: number; unacknowledged: number; clearedLast24h: number };

export type AlarmListResponse = {
  generatedAtCt: string;
  timeZoneLabel: string;
  state: AlarmState;
  poller: AlarmPoller;
  thresholds: ReachThresholds;
  counts: AlarmCounts;
  canAcknowledge: boolean;
  me?: string | null;
  truncated: boolean;
  alarms: AlarmRow[];
};

export type AlarmThresholdsResponse = {
  effective: ReachThresholds;
  defaults: ReachThresholds;
  overridden: boolean;
  updatedBy?: string | null;
  updatedCt?: string | null;
  canEdit: boolean;
};

// Session insights.
export interface ReachCount { key: string; label: string; count: number; percent: number; level: ReachLevel; sub?: string | null; ip?: string | null; gwKind?: string; tag?: string | null }
export interface ReachClientVersionRow { clientType: string; version: string; count: number; level: ReachLevel; minVersion?: string | null }
export interface ReachClientMix {
  sessions: number; protocols: ReachCount[]; clientTypes: ReachCount[]; states: ReachCount[]; gateways: ReachCount[];
  versions: ReachClientVersionRow[]; outdatedClients: number;
}
export interface ReachClientsPod {
  podId: string; podName: string; local: boolean; availability: ReachAvailability; broker?: string | null; level: ReachLevel;
  note?: string | null; sourcePath?: string | null; truncated: boolean; mix?: ReachClientMix | null;
}
export interface ReachClientsResponse {
  generatedAtCt: string; timeZoneLabel: string; level: ReachLevel; minClientVersions: Record<string, string>; total: ReachClientMix; pods: ReachClientsPod[];
}
export interface SessionFlowHistoryPoint { ts: number; sessions: number; pods: number }
export interface SessionFlowHistory {
  from: number; to: number; retentionHours: number; points: SessionFlowHistoryPoint[];
}
export interface SessionFlowSnapshot {
  ts: number; total: ReachClientMix; pods: ReachClientsPod[];
}
export interface ReachLogonSegment { key: string; label: string; seconds?: number | null }
export interface ReachLogonRow {
  sessionId?: string | null; user?: string | null; timeCt?: string | null; eventType?: string | null; totalSeconds?: number | null; level: ReachLevel; segments: ReachLogonSegment[];
}
export interface ReachSegmentAverage { key: string; label: string; averageSeconds?: number | null; p90Seconds?: number | null; samples: number }
export interface ReachLogonPod {
  podId: string; podName: string; local: boolean; availability: ReachAvailability; note?: string | null; level: ReachLevel; sourcePath?: string | null;
  rows: ReachLogonRow[]; averages: ReachSegmentAverage[];
}
export interface ReachLogonResponse {
  generatedAtCt: string; timeZoneLabel: string; configured: boolean; note?: string | null; missing: string[];
  warnSeconds: number; downSeconds: number; lookbackHours: number; pods: ReachLogonPod[];
}
export interface ReachUagRow {
  name: string; site?: string | null; host?: string | null; availability: ReachAvailability; level: ReachLevel; status?: string | null; statusReason?: string | null;
  sessions?: number | null; authenticatedSessions?: number | null; sessionLimit?: number | null; protocols: ReachCount[]; note?: string | null;
  services?: ReachUagService[] | null; pod?: string | null; env?: string | null; source?: string | null; componentId?: number | null; adminUrl?: string | null;
}
/** UAG edge service (Horizon, Blast, PCoIP, Tunnel, UDP Tunnel) from monitor/stats. */
export interface ReachUagService {
  key: string; label: string; status?: string | null; statusLabel: string; level: ReachLevel; reason?: string | null; sessions?: number | null;
}
export interface ReachField { label: string; value: string }
export interface ReachUagDetail {
  generatedAtCt: string; timeZoneLabel: string; appliance: ReachUagRow; system: ReachField[]; horizon: ReachField[]; note?: string | null; sourceNote?: string | null;
  /** Each edge service's health (monitor/stats + config/edgeservice). */
  edgeServices?: { key: string; label: string; status: string; level: ReachLevel; secondary: string | null; reason: string | null; sessions: number | null }[];
  /** Auth line, the UAG's own session total, and the Horizon edge service details. */
  edgeSummary?: { auth: string | null; idp: string | null; total: number | null; sessionLimit: number | null; details: ReachField[] };
}
export interface ReachUagResponse {
  generatedAtCt: string; timeZoneLabel: string; configured: boolean; note?: string | null; missing: string[]; level: ReachLevel; appliances: ReachUagRow[];
}
export interface ReachGePodCount { podId: string; podName: string; sessions: number }
export interface ReachGeRow {
  id: string; name: string; kind: string; sessions: number; connected: number; disconnected: number; byPod: ReachGePodCount[]; protocols: ReachCount[];
  poolIds?: string[];
  /** The GE's sessions are found by local pool (desktop GE) or by application pool on the session's pod (application GE). */
  sessionPools?: string[];
  sessionApps?: { podId?: string | null; podName?: string | null; names: string[] }[];
  /** Env of each member Pod (server side), the Pods' names, and the local pools' capacity. */
  envs?: string[]; env?: string | null; podNames?: string[];
  capacity?: { pools: number; pods: number; machines?: number | null; available?: number | null; inUse?: number | null; usedPercent?: number | null; problemMachines?: number | null } | null;
}
/** One local pool of a Global Entitlement (desktop pool, or application pool on a farm), from the last poll. */
export interface GeLocalPool {
  kind: "pool" | "farm"; id: string; name: string; poolId?: string; pod: string; podId: string; env?: string | null; type?: string | null; state?: string | null;
  enabled?: boolean | null; machines?: number | null; available?: number | null; inUse?: number | null; usedPercent?: number | null;
  connected?: number | null; disconnected?: number | null; problemMachines?: number | null; maxMachines?: number | null; spareMachines?: number | null;
  image?: ReachImageRef | null; pendingImage?: ReachImageRef | null; imageState?: string | null; imageFingerprint?: string | null; imageDrift?: boolean;
  level: ReachLevel; health: string[];
}
export interface GeLocalPoolTotals {
  machines?: number | null; available?: number | null; inUse?: number | null; usedPercent?: number | null; connected?: number | null; disconnected?: number | null;
  problemMachines?: number | null; maxMachines?: number | null; spareMachines?: number | null; pools: number; pods: number; level: ReachLevel;
}
export interface GeLocalPoolsResponse {
  id: string; rows: GeLocalPool[]; totals: GeLocalPoolTotals; envs: string[]; podsPolled: number; membershipKnown: boolean;
  imageDrift: boolean; imageVariants: number; updatedCt?: string | null;
}
export interface ReachImageChange {
  id: number; poolKey: string; poolId: string; poolName?: string | null; podId?: string | null; podName?: string | null; changedMs: number; changed?: string | null;
  beforeParentVmId?: string | null; beforeSnapshotId?: string | null; afterParentVmId?: string | null; afterSnapshotId?: string | null;
  kpis24h: Record<string, { before: number | null; after: number | null }>;
}
export interface ReachImageChangesResponse { rows: ReachImageChange[]; count: number; days: number; generatedAt?: string | null }
export interface ReachGePodStatus { podId: string; podName: string; availability: ReachAvailability; note?: string | null; sessions: number; env?: string | null }
export interface ReachGeFederation {
  key: string; label: string; restricted: boolean; env?: string | null; availability: ReachAvailability; note?: string | null; broker?: string | null; level: ReachLevel;
  sessions: number; sessionsWithoutEntitlement: number; truncated: boolean; pods: ReachGePodStatus[]; entitlements: ReachGeRow[];
}
export interface ReachGlobalSessionsResponse {
  generatedAtCt: string; timeZoneLabel: string; restrictedConfigured: boolean; missing: string[]; federations: ReachGeFederation[];
}

/** /api/reach/status: one line per pod for the help desk banner (health.summary). */
export type EnvironmentPodStatus = {
  podId: string;
  podName: string;
  siteKey?: string | null;
  siteName?: string | null;
  siteId?: string | null;
  restricted?: boolean | null;
  env?: string | null;
  level: ReachLevel;
  scope: string;
  sessions?: number | null;
  summary: string;
};
export type EnvironmentStatus = {
  generatedAtCt: string;
  timeZoneLabel: string;
  level: ReachLevel;
  pods: EnvironmentPodStatus[];
};

// ---- Settings > Monitored components, history ----
export type ComponentKind = "uag" | "vcenter" | "cs" | "nutanix";
export interface MonitoredComponent {
  id: number; kind: ComponentKind; kindLabel: string; name: string; url: string; host: string; port: number; pod?: string | null; env: string;
  username?: string | null; hasPassword: boolean; enabled: boolean; updatedCt: string; updatedBy?: string | null;
  lastTestCt?: string | null; lastTestOk?: boolean | null; lastTestNote?: string | null;
  credentialSetId?: number | null; credentialSetName?: string | null; caBundle?: string | null; lastPolledCt?: string | null;
  /** false = the saved Pod isn't an onboarded pod (legacy value); null = no pod. */
  podKnown?: boolean | null;
  /** The trusted (pinned) certificate and its state. */
  pinned?: { sha256: string; by?: string | null; atCt?: string | null; subject?: string | null } | null;
  certState?: "pinned" | "changed" | "untrusted" | null;
  /** Pod found by polling, where the Env came from, last poll of this Connection Server, probable duplicate. */
  podFound?: string | null; envSource?: "user" | "auto" | null;
  pollState?: "polling" | "failed" | "standby" | null; pollCt?: string | null; pollNote?: string | null; pollActive?: string | null;
  duplicateOf?: number | null; duplicateOfName?: string | null; duplicateWhy?: string | null;
}
export interface OnboardedPod { name: string; env: string }
export interface ComponentCertificate {
  componentId: number; host: string; port: number; subject: string; issuer: string; sans: string[]; notBeforeCt?: string | null; notAfterCt?: string | null;
  serial?: string | null; sha256: string; sha256Display: string; selfSigned: boolean; verifyError?: string | null; trusted: boolean; changed: boolean; pinnedSha256?: string | null;
}
/** kind "apikey" = API key / token (secret only, e.g. the Monitoring API key); "account" = username + password. */
export type CredentialKind = "account" | "apikey";
export interface CredentialSet { id: number; name: string; kind?: CredentialKind; username: string; hasPassword: boolean; updatedCt: string; updatedBy?: string | null; usedBy: number;
  usedByComponents?: number; usedFor?: string[] }
export interface ImportResult { created: number; updated: number; failed: number; dryRun: boolean; lines: { line: number; name?: string | null; result: string; error?: string | null }[] }
export interface InfraTreeItem { kind: string; id: string; name: string; level: ReachLevel; alarms: number; pod?: string | null; detail?: string | null; fqdn?: string | null }
export interface InfraTreeType { id: string; label: string; tab: string; level: ReachLevel; alarms: number; total: number; items: InfraTreeItem[]; note?: string | null }
export interface InfraTreeEnv { id: string; label: string; level: ReachLevel; alarms: number; types: InfraTreeType[] }
export interface InfraTreeResponse { updatedCt?: string | null; pollerData: boolean; envs: InfraTreeEnv[] }
export interface UserPrefs { sidebarMode?: "collapsed" | "expanded" | "icons" | null; sidebarOpen?: string[] | null; startPage?: string | null; timeZone?: string | null; welcomeDone?: boolean | null }
export interface MonitoredComponentsResponse {
  generatedAtCt: string; timeZoneLabel: string; canEdit: boolean; passwordsSupported: boolean; passwordMethod: string; passwordNote?: string | null;
  checkerState: string; checkerReason?: string | null; lastCheckCt?: string | null; nextCheckCt?: string | null; pollIntervalSeconds: number;
  defaultUagPort: number; defaultVCenterPort: number; defaultNutanixPort?: number; components: MonitoredComponent[]; credentialSets?: CredentialSet[] | null; pods?: OnboardedPod[] | null;
  environments?: { name: string; builtin: boolean; used: number }[] | null;
}
export interface ComponentInput {
  kind?: ComponentKind; name: string; url: string; pod?: string | null; env?: string | null; username?: string | null;
  password?: string | null; clearPassword?: boolean; enabled?: boolean; credentialSetId?: number | null; caBundle?: string | null;
}
export interface ComponentTestResult { ok: boolean; level: ReachLevel; message: string; httpStatus?: number | null; url: string; certState?: MonitoredComponent["certState"] }
export interface HistoryPoint { t: number; v: number; min?: number | null; max?: number | null }
export interface HistorySeries { name: string; resolution: "raw" | "hourly"; points: HistoryPoint[] }
export interface HistoryResponse {
  generatedAtCt: string; timeZoneLabel: string; enabled: boolean; hours: number; rawRetentionHours: number; retentionDays: number; series: HistorySeries[];
}

/** One component page (GET /api/reach/components/{kind}/{id}). */
export interface ComponentStat { label: string; value: string; level?: ReachLevel | null; sub?: string | null; hint?: string | null }
export interface ComponentHealth { label: string; level: ReachLevel; code: string }
export interface ComponentConfig { title: string; rows: { label: string; value: string }[] }
export interface ComponentMemberRow { cells: string[]; level?: ReachLevel | null; kind?: string | null; id?: string | null }
export interface ComponentMembers { title: string; columns: string[]; rows: ComponentMemberRow[]; truncated: boolean; note?: string | null }
export interface ComponentDetail {
  detailError?: string | null;
  kind: string; id: string; name: string; level: ReachLevel; pod?: string | null; podId?: string | null; env?: string | null;
  updatedCt?: string | null; pollerData: boolean; sessionField?: string | null; sessionValues: string[];
  /** GE only: local pool ids / per-pod application pools whose sessions belong to it, and where the Details counts come from. */
  sessionPools?: string[]; sessionApps?: { podId?: string | null; podName?: string | null; names: string[] }[]; sessionSource?: string | null; historyPrefix?: string | null; activitySource?: string | null;
  overview: ComponentStat[]; health: ComponentHealth[]; config: ComponentConfig[]; members: ComponentMembers | null;
  /** Per-service health rows (CS services, replication, Events DB, SAML, TrueSSO, AD, certificate; vCenter). */
  serviceHealth?: import("../components/ServiceHealth").ServiceHealthRow[];
  openAlarms: number; links: { label: string; url: string }[];
  /** Pod only. Health from the Health rules: the reason and the failing rules. */
  healthWhy?: string; healthReasons?: PodHealthReason[];
  /** Dell OME match for an ESXi host. Absent on other kinds. */
  ome?: {
    state: "off" | "unread" | "unmatched" | "ok" | string;
    level?: ReachLevel | null; status?: string | null; serviceTag?: string | null; model?: string | null;
    power?: string | null; connection?: string | null; idracAddress?: string | null; idracUrl?: string | null;
    source?: string | null; ageMin?: number | null; error?: string | null; lastError?: string | null; firmwareError?: string | null;
    firmware: { name: string; version: string; installed?: string | null; level: ReachLevel }[];
  } | null;
  /** CS CPU / memory (null with a one-line reason when no source reports them) and extra tables (services, replication, pod services). */
  metrics?: {
    cpuPercent: number | null; memoryPercent: number | null; note: string | null;
    cpuLevel?: ReachLevel | null; memoryLevel?: ReachLevel | null;
    warnPercent?: number; criticalPercent?: number; memoryWarnPercent?: number; memoryCriticalPercent?: number; sustainSamples?: number;
  } | null;
  tables?: ComponentMembers[];
}

export type AlarmCheck = { id: string; label: string; group: string; enabled: boolean; lockedByConfig: boolean };
export type AlarmChecksResponse = { checks: AlarmCheck[]; updatedBy: string | null; updatedCt: string | null; canEdit: boolean };

// ---- Trends and history views ----
export type LogonTrendPoint = { t: number; timeCt: string; p50: number | null; p95: number | null; n: number };
export type LogonTrendPool = { poolId: string | null; pool: string; count: number; p50: number | null; p95: number | null; max: number | null; slow: number; points: LogonTrendPoint[] };
export type LogonSlowUser = {
  user: string; count: number; worstSeconds: number | null; medianSeconds: number | null; worstCt: string | null; lastCt: string | null;
  pool: string | null; poolId: string | null; machine: string | null; sessionId: string | null; level: ReachLevel;
};
export type LogonTrendsResponse = {
  configured: boolean; missing: string[]; lookbackHours: number; bucket: "hour" | "day"; pool: string | null; warnSeconds: number; downSeconds?: number;
  overall: { count: number; p50: number | null; p95: number | null; slow: number }; pools: LogonTrendPool[]; slowest: LogonSlowUser[];
  note: string | null; limits: string; podNotes?: { podName: string; note: string }[]; generatedAtCt?: string; timeZoneLabel?: string;
};
export type ForecastMetric = {
  metric: string; label: string; unit: string; direction: "up" | "down"; status: "ok" | "short" | "none" | "flat"; note: string | null;
  points: number; spanDays: number; current?: number; method?: string; slopePerDay?: number; r2?: number; trend?: "rising" | "falling" | "stable";
  daysToLimit?: number | null; daysToWarn?: number | null; limit?: number | null; warn?: number | null; fullCt?: string;
  history?: HistoryPoint[]; projected?: HistoryPoint[];
};
export type ForecastResponse = { kind: "pool" | "vcenter"; id: string; name: string; pod: string | null; lookbackDays: number; generatedCt: string; historyEnabled: boolean; metrics: ForecastMetric[] };
export type ForecastRow = {
  kind: "pool" | "vcenter"; id: string; name: string; pod: string | null; metric: string; label: string; status: ForecastMetric["status"];
  current: number | null; slopePerDay: number | null; daysToLimit: number | null; fullCt: string | null; note: string | null;
};
export type ForecastSummary = { lookbackDays: number; rows: ForecastRow[]; forecastable: number; total: number; note: string | null };
export type CapacityModel = {
  generatedAtMs: number; hours: number; cpuTarget: number; memoryTarget: number; assumptions: string[];
  clusters: Array<{
    podId: string; pod: string; cluster: string; hosts: number; activeHosts: number; maintenanceHosts: number; measuredHosts: number;
    status: string; confidence: string; reserveCpuHost?: string | null; reserveMemoryHost?: string | null;
    cpuAfterFailure?: number | null; memoryAfterFailure?: number | null; additionalVmEquivalent?: number | null; missing: string[];
  }>;
  pools: Array<{
    podId: string; pod: string; poolId: string; pool: string; currentSessions?: number | null; p95Sessions?: number | null;
    currentMachines?: number | null; maxMachines?: number | null; additionalSessionsAtP95?: number | null; confidence: string; missing: string[];
  }>;
};
export type GlobalSearchResult = {
  kind: "session" | "machine" | "pod" | "cs" | "uag" | "vcenter" | "esxi" | "pool" | "farm" | "datastore";
  id: string; label: string; detail?: string | null;
  podId?: string | null; pod?: string | null; env?: string | null;
};
export type GlobalSearchResponse = {
  query: string; source: "local-index"; results: GlobalSearchResult[];
};
export type ExpiryItem = {
  kind: "cs" | "uag" | "vcenter" | "esxi" | "license"; typeLabel: string; id: string; name: string; pod: string | null; podId: string; host: string | null;
  expiresCt: string | null; daysLeft: number | null; source: string | null; note: string | null; level: ReachLevel; checkedCt?: string;
  key?: string | null; owner?: string | null; env?: string | null; certName?: string | null;
};
export type ExpiryRunwayItem = {
  key: string | null; name: string; typeLabel: string; kind: string; daysLeft: number; level: ReachLevel;
  owner?: string | null; env?: string | null; pod?: string | null; expiresCt?: string | null;
};
export type ExpiryResponse = {
  generatedCt: string; criticalDays: number; certWarnDays: number; licenseWarnDays: number; items: ExpiryItem[];
  counts: { red: number; amber: number; green: number; unknown: number };
  soonest: { name: string; typeLabel: string; daysLeft: number; level: ReachLevel } | null;
  runway?: ExpiryRunwayItem[];
  pollerData: boolean; checking: boolean; lastTlsReadCt: string | null; tlsProbe: boolean;
};
export type PodUsageMonthlyRow = {
  podId: string; name: string; env: string | null;   values: (number | null)[];
  details?: ({ sessions: number; machines: number; at?: number } | null)[];
  latest: number | null; prev: number | null; delta: number | null;
  livePct: number | null; liveSessions: number; liveMachines: number;
};
export type MonthlyKpiRow = {
  values: (number | null)[]; target: number | null; actual: number | null; delta: number | null;
};
export type PodUsageMonthlyResponse = {
  generatedCt: string; target: number;
  months: { key: string; label: string }[];
  pods: PodUsageMonthlyRow[];
  monthActual: number | null; monthDelta: number | null;
  kpis?: { criticalAlarms?: MonthlyKpiRow; peakSessions?: MonthlyKpiRow; uniqueUsers?: MonthlyKpiRow };
};
export type ChangeCategory = "image" | "pool" | "maintenance" | "config" | "settings" | "alarm";
export type ChangeItem = {
  id: string; category: ChangeCategory; categoryLabel: string; t: number; timeCt: string; title: string; by: string | null; object: string | null;
  pool: string | null; machine: string | null; pod: string | null; source: string; eventType: string | null; severity: string | null;
  detail?: unknown; alarmId?: number; objectKind?: string | null; objectId?: string | null;
};
export type ChangesResponse = {
  hours: number; fromCt: string; toCt: string; items: ChangeItem[]; counts: Record<ChangeCategory, number>;
  categories: { id: ChangeCategory; label: string }[]; horizonNote: string | null; truncated: boolean;
  maintenance: { id: number; start: number; end: number; change: string; component: string; node?: string | null; state: string }[];
};
export type TimelineKind = "logon" | "logoff" | "disconnect" | "reconnect" | "error" | "session" | "duration" | "action" | "alarm" | "maintenance" | "image" | "event";
export type TimelineItem = {
  id: string; kind: TimelineKind; kindLabel: string; t: number; timeCt: string; title: string; eventType: string | null; severity: string | null;
  machine: string | null; pool: string | null; pod: string | null; sessionId: string | null; client: string | null; clientVersion?: string | null;
  protocol: string | null; seconds: number | null; level?: ReachLevel; source: string; machineId?: string | null; clientOs?: string | null;
};
export type UserTimelineResponse = {
  user: string; hours: number; fromCt: string; toCt: string; items: TimelineItem[]; counts: Record<string, number>;
  kinds: { id: TimelineKind; label: string }[]; notes?: string[]; liveRefreshed?: boolean;
};

/** One period report (tiles → charts → table). */
export type PeriodTile = { label: string; value: number | string | null; unit?: string; sub?: string | null; level?: string | null; good?: "up" | "down";
  delta?: number | null; deltaPct?: number | null; previous?: number | string | null };
export type PeriodChart =
  | { type: "bars"; title: string; unit?: string; x: string[]; stacked?: boolean; limit?: number | null; limitLabel?: string; series: { key: string; label: string; values: (number | null)[]; line?: boolean; tone?: string }[] }
  | { type: "heatmap"; title: string; rows: string[]; cols: string[]; values: (number | null)[][] }
  | { type: "hbars"; title: string; unit?: string; min?: number; bars: { label: string; value: number; linkKind?: string; linkId?: string }[] }
  | { type: "util"; title: string; bars: { label: string; peak: number; seats: number | null; pct: number | null; level: string | null; linkKind?: string; linkId?: string }[] };
export type AvailRow = { name: string; linkKind: string; linkId: string; type: string; site: string; availability: number; outages: number; downtimeMin: number;
  polls: number; lastOutageCt: string | null; level: string; timeline?: ("ok" | "warn" | "down" | "none")[];
  outageList: { startCt: string | null; endCt: string | null; minutes: number }[] };
export type PeriodColumn = { key: string; label: string; num?: boolean; unit?: string; link?: string; delta?: boolean; width?: number; hint?: string };
export type PeriodTable = { title: string; columns: PeriodColumn[]; rows: Record<string, any>[]; sort?: { key: string; desc?: boolean } };
export type PeriodReport = {
  kind: string; preset: string; from: string; to: string; previousFrom: string; previousTo: string; hasPrevious?: boolean; days: number; question: string; source: string;
  historyNote: string | null; note?: string | null; upperBoundNote?: string | null; historyEnabled: boolean; zone: string;
  tiles: PeriodTile[]; charts: PeriodChart[]; table?: PeriodTable; tables?: PeriodTable[]; licensedCcu?: number | null;
  availability?: { rows: AvailRow[]; strip: "hour" | "day"; stripFrom: string; stripTo: string };
  targets?: { pools?: { id: string; name: string; pod: string; podId: string }[]; ges?: { id: string; name: string; pools: number }[];
    apps?: { id: string; name: string; pools: number; pods: number }[] };
  target?: { kind: "pool" | "ge"; id: string; name: string; sub: string | null; localPools: number | null } | null;
};

/** A pod of a polled CS's CPA federation (stored after each poll). */
export interface FederationPod {
  id: string; name: string; siteId?: string | null; siteName?: string | null; env: string; viaHost?: string | null;
  credentialSetId?: number | null; monitored: boolean; monitoredBy: string[]; connectionServers: { name: string; address?: string | null }[];
}
export interface FederationPodsResponse { pods: FederationPod[]; envs: Record<string, { pods: number; monitored: number }> }
