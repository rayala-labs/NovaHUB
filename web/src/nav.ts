import { ENVIRONMENT_LABEL, HELP_DESK_LABEL } from "./branding";
import type { TabId } from "./types";
import { sitesRedirect } from "./utils/sites";

/** Navigation: the grouped sidebar with collapsible groups. A page gets horizontal tabs only when it has several views. Every page
 * and tab carries the permission(s) that show it, so custom roles get a sensible subset; the server still enforces every call. */
export type NavTab = {
  id: string;
  label: string;
  permission?: string | string[];
  /** Second tab row inside this tab. */
  subs?: NavTab[];
  /** Secondary: shown under '⋯ More' instead of the main row. */
  more?: boolean;
  /** A routed view with no tab button (Help Desk user / session / machine views). */
  hidden?: boolean;
  /** Page heading when it should differ from the short nav label. */
  title?: string;
};
export type NavItem = {
  id: TabId;
  label: string;
  /** Permission(s) that show the entry (any one is enough). */
  permission?: string | string[];
  tabs?: NavTab[];
  /** Optional deep tree in the sidebar: Env > these infrastructure types > objects. */
  tree?: string[];
  /** Only tree objects of this kind (the vCenters type carries both vCenters and ESXi hosts). */
  treeKind?: string;
};
export type NavGroup = { id: string; label: string; items: NavItem[] };

const HD = "helpdesk.read";
const INFRA = "infrastructure.read";
const CAP = "capacity.read";
const INS = "insights.read";

// Mirrored by GET /api/meta/tabs in backend/hhd/routes/horizon.py (same groups, page ids and order).
// Reports, Overview and Environment list their views as plain indented sidebar children (no in-page tab row); Infrastructure pages
// expand into their servers with health dots.
export const NAV: NavGroup[] = [
  {
    id: "monitor",
    label: "",
    items: [
      { id: "dashboard", label: "Dashboard", permission: INFRA },
      // Saved dashboards built only from data Hub already stores (no Connection Server calls).
      { id: "my-dashboards", label: "My dashboards", permission: [INFRA, CAP, "alarms.read", INS] },
      {
        id: "alarms",
        label: "Alarms",
        permission: "alarms.read",
        // Changes = one timeline of Horizon changes, app settings changes and alarm markers.
        tabs: [
          { id: "active", label: "Alarms" },
          { id: "changes", label: "Changes" }
        ]
      },
      { id: "problem-machines", label: "Problem Machines", permission: CAP }
    ]
  },
  {
    id: "reports",
    label: "",
    items: [
      {
        id: "reports",
        label: "Reports",
        permission: INFRA,
        tabs: [
          { id: "license", label: "License Usage" },
          { id: "peak", label: "Peak Usage" },
          { id: "unique", label: "Peak Unique Users" },
          { id: "pool", label: "Pool Usage" },
          { id: "app-usage", label: "Global App Usage" },
          { id: "pod-usage", label: "Pod Usage" },
          { id: "uag", label: "Peak UAG Usage", permission: INS },
          { id: "users", label: "User Activity", permission: "users.export" },
          { id: "hardware", label: "Hardware" },
          { id: "capacity", label: "Capacity", more: true },
          { id: "availability", label: "Availability", more: true },
          { id: "alarms", label: "Alarms", permission: "alarms.read", more: true },
          // Certificates (CS, UAG, vCenter, ESXi) + Horizon license, sorted by days left.
          // #/expiry, #/reports/expiry and #/reports/licence open it.
          { id: "certificates", label: "Certificates & Licenses", more: true }
        ]
      }
    ]
  },
  {
    id: "overview",
    label: "",
    items: [
      {
        id: "overview",
        label: "Overview",
        // Summary views only. Lists with their own home (gateways, clusters, datastores, RDS hosts, global entitlements) redirect there (see
        // resolve()).
        permission: [INFRA, INS],
        tabs: [
          // Service accounts is a view of Directory & Services; a service account opens there (?account=).
          { id: "services", label: "Directory & Services", permission: INFRA, subs: [{ id: "status", label: "Services" }, { id: "service-accounts", label: "Service accounts" }] },
          { id: "clients", label: "Clients & Protocols", permission: INS },
          { id: "logon", label: "Logon Timing", permission: INS },
          { id: "critical-pools", label: "Critical Pools", permission: INS },
          { id: "capacity-wall", label: "Capacity Wall", permission: INS },
          { id: "kpis", label: "VDI KPIs", permission: INFRA }
        ]
      }
    ]
  },
  {
    // One collapsible 'Infrastructure' header in the sidebar; each page expands into its servers.
    id: "infrastructure",
    label: "Infrastructure",
    items: [
      { id: "vcenters", label: "vCenters", permission: INFRA, tree: ["vcenters"], treeKind: "vcenter" },
      { id: "clusters", label: "Clusters", permission: INFRA },
      { id: "esxi-hosts", label: "ESXi Hosts", permission: INFRA, tree: ["vcenters"], treeKind: "esxi" },
      { id: "datastores", label: "Datastores", permission: CAP },
      {
        id: "nutanix",
        label: "Nutanix",
        permission: INFRA,
        tabs: [
          { id: "clusters", label: "Clusters", title: "Nutanix clusters" },
          { id: "hosts", label: "AHV Hosts" },
          { id: "vms", label: "VMs", title: "Nutanix VMs" },
          { id: "storage", label: "Storage", title: "Storage containers" },
          { id: "alerts", label: "Alerts", title: "Prism alerts" }
        ]
      },
      { id: "connection-servers", label: "Connection Servers", permission: INFRA, tree: ["connection-servers"] },
      // One UAGs page = Connection Server-reported gateways (monitor/gateways) + UAG admin API data.
      { id: "uags", label: "UAGs", permission: [INFRA, INS], tree: ["uags"] }
    ]
  },
  {
    id: "resources",
    label: "",
    items: [
      {
        id: "environment",
        label: ENVIRONMENT_LABEL,
        permission: [INFRA, CAP, INS, HD],
        tabs: [
          { id: "pods", label: "Pods", permission: INFRA },
          { id: "pools", label: "Desktop Pools", permission: CAP },
          { id: "farms", label: "Farms", permission: CAP },
          // AD groups entitled to pools and farms; a group opens here (?group=).
          { id: "entitled-groups", label: "Entitled Groups", permission: INFRA },
          { id: "rds-hosts", label: "RDS Hosts", permission: CAP },
          { id: "applications", label: "Applications", permission: HD },
          { id: "machines", label: "Machines", permission: HD },
          { id: "global-desktops", label: "Global Desktops", permission: INS },
          { id: "global-apps", label: "Global Apps", permission: INS },
          { id: "dem", label: "DEM", permission: HD, more: true },
          { id: "fslogix", label: "FSLogix", permission: HD, more: true }
        ]
      }
    ]
  },
  {
    // Monitoring (status page + Teams) is its own sidebar entry. Settings > Monitoring addresses open it (see resolve()).
    // Staged: sending stays off by default; nothing leaves the server until Sending and a component are both on.
    id: "monitoring",
    label: "",
    items: [
      {
        id: "monitoring",
        label: "Monitoring",
        permission: ["reach.config.read", "settings.write"],
        tabs: [
          { id: "status", label: "Status" },
          { id: "health", label: "Environment Health" },
          { id: "tiles", label: "Components" },
          { id: "schedule", label: "Schedule" },
          { id: "maintenance", label: "Maintenance" },
          { id: "lvsi", label: "LoginVSI" },
          { id: "compliance", label: "Compliance" },
          { id: "connection", label: "Configuration", title: "Monitoring configuration" }
        ]
      }
    ]
  },
  {
    id: "bottom",
    label: "",
    items: [
      {
        id: "helpdesk",
        label: HELP_DESK_LABEL,
        permission: HD,
        // One lookup page; the user / session / machine views open from its results (no tab bar).
        tabs: [
          { id: "lookup", label: "Lookup", hidden: true },
          { id: "accounts", label: "Users", hidden: true },
          { id: "actions", label: "Action log", hidden: true },
          { id: "user", label: "User", hidden: true },
          { id: "session", label: "Session", hidden: true },
          { id: "machine", label: "Machine", hidden: true }
        ]
      },
      {
        id: "settings",
        label: "Settings",
        tabs: [
          {
            id: "alarms",
            label: "Alarms",
            permission: "alarms.read",
            subs: [{ id: "configuration", label: "Alarm configuration" }, { id: "ignored", label: "Ignored items" }]
          },
          {
            id: "components",
            label: "Monitored components",
            permission: ["reach.config.read", "monitoring.components.write"],
            subs: [
              { id: "cs", label: "Horizon environments" },
              { id: "uag", label: "UAGs" },
              { id: "vcenter", label: "vCenters" },
              { id: "nutanix", label: "Prism Central" },
              { id: "svcaccounts", label: "Service accounts" },
              { id: "eventsdb", label: "Events DB" },
              { id: "dellome", label: "Dell OME" },
              { id: "relays", label: "Relays", permission: "relay.read" },
              { id: "push", label: "Push targets" },
              { id: "credentials", label: "Credential sets", permission: "monitoring.components.write" }
            ]
          },
          {
            id: "access",
            label: "Access control",
            subs: [
              { id: "users", label: "Users", permission: "users.manage" },
              { id: "roles", label: "Roles", permission: ["roles.manage", "users.manage"] },
              { id: "groups", label: "Domains & groups", permission: "users.manage" },
              { id: "oidc", label: "Microsoft Entra ID", permission: "users.manage" },
              { id: "lockouts", label: "Lockouts", permission: "users.manage" },
              { id: "audit", label: "Audit log", permission: "audit.read" },
              { id: "me", label: "My password" }
            ]
          },
          {
            id: "backup",
            label: "Backup & restore",
            permission: "users.manage"
          },
          { id: "certificate", label: "Certificate", permission: "users.manage" },
          { id: "ha", label: "High availability", permission: "users.manage" },
          { id: "general", label: "General", permission: "settings.write" }
        ]
      },
      { id: "about", label: "About" }
    ]
  }
];

export const ALL_ITEMS: NavItem[] = NAV.flatMap((g) => g.items);
export const HOME: TabId = "dashboard";

const ok = (perm: string | string[] | undefined, can: (p: string) => boolean) =>
  !perm || (Array.isArray(perm) ? perm : [perm]).some(can);

/** Tabs of a page this user may open. */
export function tabsFor(item: NavItem, can: (p: string) => boolean): NavTab[] {
  return (item.tabs ?? []).filter((t) => ok(t.permission, can));
}

/** Sub tabs of a tab that this user may open. */
export function subsFor(tab: NavTab | undefined, can: (p: string) => boolean): NavTab[] {
  return (tab?.subs ?? []).filter((s) => ok(s.permission, can));
}

export function allowed(item: NavItem, can: (p: string) => boolean): boolean {
  if (!ok(item.permission, can)) return false;
  return !item.tabs || tabsFor(item, can).length > 0;
}

/** Sidebar for this user: pages they have a permission for, empty groups dropped. Works for custom roles too. */
export function navFor(can: (p: string) => boolean): NavGroup[] {
  return NAV.map((g) => ({ ...g, items: g.items.filter((i) => allowed(i, can)) })).filter((g) => g.items.length > 0);
}

export function groupOf(page: TabId): string | undefined {
  return NAV.find((g) => g.items.some((i) => i.id === page))?.id;
}

/**
 * Home page from permissions, not role names: health first (Dashboard) for anyone who can read
 * infrastructure health; otherwise the help desk home; otherwise the first page they can open.
 */
export function homeFor(can: (p: string) => boolean): TabId {
  for (const id of ["dashboard", "helpdesk"] as TabId[]) {
    const it = findItem(id);
    if (it && allowed(it, can)) return id;
  }
  return navFor(can)[0]?.items[0]?.id ?? "settings";
}

/** Old addresses and where they open now, so bookmarks keep working. */
type Legacy = { page: TabId; tab?: string; sub?: string };
const ENV_TABS = ["pods", "sites", "pools", "farms", "entitled-groups", "rds-hosts", "applications", "machines", "global-desktops", "global-apps", "dem", "fslogix"];
/** Where a help desk address opens: resources under Environment, people and lookups under Help Desk. */
export function deskRoute(view?: string, sub?: string): Legacy {
  if (view && ENV_TABS.includes(view)) return { page: "environment", tab: view };
  if (view === "user" || view === "session" || view === "machine") return { page: "helpdesk", tab: view, sub };
  if (view === "accounts" || view === "actions") return { page: "helpdesk", tab: view };
  // Keep the query (#/helpdesk/lookup/<q>); without it every session is listed.
  return { page: "helpdesk", tab: "lookup", sub: view === "lookup" ? sub : undefined };
}
const LEGACY: Record<string, (tab?: string, sub?: string) => Legacy> = {
  "helpdesk-home": () => ({ page: "helpdesk" }),
  expiry: () => ({ page: "reports", tab: "certificates" }),
  sessions: () => deskRoute("sessions"),
  users: () => deskRoute("users"),
  groups: () => deskRoute("groups"),
  machines: () => deskRoute("machines"),
  applications: () => deskRoute("applications"),
  events: () => deskRoute("events"),
  pools: () => deskRoute("pools"),
  farms: () => deskRoute("farms"),
  "dem-config": () => deskRoute("dem"),
  fslogix: () => deskRoute("fslogix"),
  global: () => ({ page: "environment", tab: "global-desktops" }),
  // Active Directory addresses; their detail ids are rewritten to ?account= / ?group= by legacyHash().
  directory: (tab) => (tab === "entitled-groups" || tab === "group" ? { page: "environment", tab: "entitled-groups" } : { page: "overview", tab: "services", sub: "service-accounts" }),
  clients: (tab) => ({ page: "overview", tab: tab === "logon" ? "logon" : "clients" }),
  health: (tab) => (tab === "connection-servers" || tab === "vcenters" ? { page: tab } : { page: "environment", tab: "pods" }),
  sites: () => ({ page: "environment", tab: "pods" }),
  "global-desktops": () => ({ page: "environment", tab: "global-desktops" }),
  "global-apps": () => ({ page: "environment", tab: "global-apps" }),
  capacity: (tab) => (tab === "datastores" ? { page: "datastores" } : { page: "environment", tab: tab === "rds" ? "rds-hosts" : tab === "farms" ? "farms" : "pools" }),
  infrastructure: (tab, sub) => {
    switch (tab) {
      case "uags":
        return { page: "uags" };
      case "pools":
      case "farms":
        return { page: "environment", tab };
      case "datastores":
        return { page: "datastores" };
      case "connection-servers":
      case "vcenters":
        return { page: tab };
      case "global":
        return { page: "environment", tab: "global-desktops" };
      case "clients":
        return { page: "overview", tab: sub === "logon" ? "logon" : "clients" };
      default:
        return { page: "environment", tab: "pods" };
    }
  },
  helpdesk: (tab, sub) => {
    // #/helpdesk/machines/pools and #/helpdesk/<lookup|user|session|machine>[/<id>]
    if (tab === "machines" && (sub === "pools" || sub === "farms")) return deskRoute(sub);
    if (tab === "profiles") return deskRoute(sub === "fslogix" ? "fslogix" : "dem");
    return deskRoute(tab, sub);
  }
};
const TAB_ALIASES: Partial<Record<TabId, Record<string, [string, string?]>>> = {
  // Horizon / UAG Connections open the Monitored components list filtered by kind.
  settings: { import: ["backup"], thresholds: ["alarms", "configuration"], horizon: ["components", "cs"], uag: ["components", "uag"] },
  // The Sessions report address opens Peak Usage.
  reports: { sessions: ["peak"], licence: ["certificates"], expiry: ["certificates"] },
  // Recent alarms are inside the Alarms tab (#/alarms/active/recent).
  alarms: { recent: ["active", "recent"], history: ["active", "recent"] },
  // #/monitoring/board and #/monitoring/overview open Environment Health.
  monitoring: { board: ["health"], overview: ["health"] }
};

export function findItem(id: string): NavItem | undefined {
  return ALL_ITEMS.find((i) => i.id === id) ?? (LEGACY[id] ? ALL_ITEMS.find((i) => i.id === LEGACY[id]().page) : undefined);
}

/** Address bar: #/<page>[/<tab>[/<sub>]]. `sub` is the second tab row (Settings > Access control > Roles). */
export type Route = { page: TabId; tab?: string; sub?: string };

const SERVICES: Route = { page: "overview", tab: "services", sub: "status" };
/** The list page for a pod Health Check (infra section kind) or a Horizon health component code. */
const HEALTH_ROUTE: Record<string, Route> = {
  "connection-server": { page: "connection-servers" }, CONNECTION_SERVER: { page: "connection-servers" },
  gateway: { page: "uags" }, GATEWAY: { page: "uags" },
  "virtual-center": { page: "vcenters" }, VIRTUAL_CENTER: { page: "vcenters" },
  "esxi-host": { page: "esxi-hosts" }, ESX_HOST: { page: "esxi-hosts" },
  DATASTORE: { page: "datastores" },
  "prism-central": { page: "nutanix" }, "nutanix-cluster": { page: "nutanix" }, "ahv-host": { page: "nutanix", tab: "hosts" },
  "nutanix-storage": { page: "nutanix", tab: "storage" }, "nutanix-alert": { page: "nutanix", tab: "alerts" },
  RDS_SERVER: { page: "environment", tab: "rds-hosts" },
  POD: { page: "environment", tab: "pods" },
  "ad-domain": SERVICES, AD_DOMAIN: SERVICES, saml: SERVICES, SAML_AUTHENTICATOR: SERVICES,
  "true-sso": SERVICES, TRUE_SSO: SERVICES, "events-db": SERVICES, EVENT_DATABASE: SERVICES,
};
export function healthHref(code?: string | null): string | null {
  const r = code ? HEALTH_ROUTE[code] ?? HEALTH_ROUTE[code.toUpperCase()] : undefined;
  return r ? hashFor(r) : null;
}

/** Overview lists that duplicate another page, and where each opens. */
export const OVERVIEW_MOVED: Record<string, Route> = {
  sites: { page: "environment", tab: "pods" },
  pods: { page: "environment", tab: "pods" },
  gateways: { page: "uags" },
  uags: { page: "uags" },
  clusters: { page: "clusters" },
  datastores: { page: "datastores" },
  "rds-hosts": { page: "environment", tab: "rds-hosts" },
  "global-entitlements": { page: "environment", tab: "global-desktops" },
  "connection-servers": { page: "connection-servers" },
  vcenters: { page: "vcenters" },
  hosts: { page: "esxi-hosts" }
};

/** Legacy monitoring sub tabs → Monitoring. how / rules / polls land on Status. */
const STATUS_PAGE_OLD: Record<string, string> = { tiles: "tiles", how: "status", rules: "status", polls: "status" };

function resolve(page: string, tab?: string, sub?: string, depth = 0): Route | null {
  if (page === "monitoring" && tab === "configuration") return { page: "monitoring", tab: "connection" };
  if (page === "monitoring" && tab === "confirm") return { page: "monitoring", tab: "status" };
  // Health rules, Component history and How it works have no page of their own.
  if (page === "monitoring" && (tab === "rules" || tab === "polls" || tab === "how")) return { page: "monitoring", tab: "status" };
  if (page === "settings" && (tab === "notifications" || tab === "monitoring")) return { page: "monitoring", tab: STATUS_PAGE_OLD[sub ?? ""] ?? "status" };
  if (page === "alarms" && tab === "problem-machines") return { page: "problem-machines" };  if (page === "overview" && tab && OVERVIEW_MOVED[tab]) return OVERVIEW_MOVED[tab];
  if (page === "settings" && tab === "components" && sub === "all") return { page: "settings", tab: "components", sub: "cs" };
  const direct = ALL_ITEMS.find((i) => i.id === page);
  if (LEGACY[page] && depth < 3 && (!direct || page === "helpdesk")) {
    const l = LEGACY[page](tab, sub);
    if (l.page !== page || page === "helpdesk") {
      if (l.page === "helpdesk" && page === "helpdesk") return finish(direct!, l.tab, l.sub);
      return resolve(l.page, l.tab, l.sub, depth + 1);
    }
  }
  if (!direct) return null;
  const alias = tab ? TAB_ALIASES[direct.id]?.[tab] : undefined;
  return alias ? finish(direct, alias[0], alias[1] ?? sub) : finish(direct, tab, sub);
}
function finish(item: NavItem, tab?: string, sub?: string): Route {
  const t = item.tabs?.some((x) => x.id === tab) ? tab : item.tabs?.[0]?.id;
  return { page: item.id, tab: t, sub: t === tab ? sub : undefined };
}

/** "#/capacity/farms" -> { page: "capacity", tab: "farms" }. Old ids ("#/capacity/rds", "#/infrastructure/uags") still work. */
export function parseHash(hash: string, home: TabId = HOME): Route {
  let parts: string[];
  try {
    parts = hash.replace(/^#\/?/, "").split("?")[0].split("/").filter(Boolean).map(decodeURIComponent);
  } catch {
    return { page: home };
  }
  return (parts[0] && resolve(parts[0], parts[1], parts[2])) || { page: home };
}

/** #/directory/... addresses, rewritten to where they open (keeps the account / group). Null when nothing to rewrite. */
export function legacyHash(hash: string): string | null {
  const st = sitesRedirect(hash); // The Sites address opens Pods (?site=)
  if (st) return st;
  const m = /^#\/?directory(?:\/([^/?]+))?(?:\/([^/?]+))?/.exec(hash);
  if (!m) return null;
  if (m[1] === "account" && m[2]) return "#/overview/services/service-accounts?account=" + m[2];
  if (m[1] === "group" && m[2]) return "#/environment/entitled-groups?group=" + m[2];
  const r = LEGACY.directory(m[1]);
  return hashFor(r);
}
export const accountHref = (key: string) => "#/overview/services/service-accounts?account=" + encodeURIComponent(key);
export const groupHref = (sid: string) => "#/environment/entitled-groups?group=" + encodeURIComponent(sid);

/** Query part of the hash (#/page?level=down): list filters set by drill-down links. */
export function hashQuery(hash: string = window.location.hash): URLSearchParams {
  const i = hash.indexOf("?");
  return new URLSearchParams(i < 0 ? "" : hash.slice(i + 1));
}

/** hashFor plus a filter query. */
export function hashWith(route: Route, q: Record<string, string | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v) u.set(k, v);
  const s = u.toString();
  return hashFor(route) + (s ? "?" + s : "");
}

export function hashFor(route: Route): string {
  const r = resolve(route.page, route.tab, route.sub) ?? { page: HOME };
  const item = findItem(r.page);
  const first = item?.tabs?.[0]?.id;
  const tab = r.tab && (r.tab !== first || r.sub) ? "/" + encodeURIComponent(r.tab) : "";
  return "#/" + r.page + tab + (r.sub ? "/" + encodeURIComponent(r.sub) : "");
}

/** The tab to show: the one asked for when allowed, else the first allowed tab. */
export function pickTab(item: NavItem, tab: string | undefined, can: (p: string) => boolean): string | undefined {
  const tabs = tabsFor(item, can);
  return tabs.some((t) => t.id === tab) ? tab : tabs[0]?.id;
}

// ---- Component detail pages. Address bar: #/c/<kind>/<id>[/<tab>] (id and tab URI-encoded). ----
export type DetailKind = "pod" | "cs" | "uag" | "vcenter" | "esxi" | "cluster" | "pool" | "farm" | "rds" | "datastore" | "ge" | "app" | "machine";
export type DetailRoute = { kind: DetailKind; id: string; tab?: string };

/** Which sidebar entry stays lit, and which permission opens the page (the server enforces it again). */
export const DETAIL_KINDS: Record<DetailKind, { label: string; parent: TabId; parentTab?: string; permission: string }> = {
  pod: { label: "Pod", parent: "environment", parentTab: "pods", permission: "infrastructure.read" },
  cs: { label: "Connection Server", parent: "connection-servers", permission: "infrastructure.read" },
  vcenter: { label: "vCenter Server", parent: "vcenters", permission: "infrastructure.read" },
  esxi: { label: "ESXi host", parent: "esxi-hosts", permission: "infrastructure.read" },
  cluster: { label: "Cluster", parent: "clusters", permission: "infrastructure.read" },
  uag: { label: "Unified Access Gateway", parent: "uags", permission: "insights.read" },
  pool: { label: "Desktop Pool", parent: "environment", parentTab: "pools", permission: "capacity.read" },
  farm: { label: "RDS Farm", parent: "environment", parentTab: "farms", permission: "capacity.read" },
  rds: { label: "RDS host", parent: "overview", parentTab: "rds-hosts", permission: "capacity.read" },
  datastore: { label: "Datastore", parent: "overview", parentTab: "datastores", permission: "capacity.read" },
  ge: { label: "Global Entitlement", parent: "overview", parentTab: "global-entitlements", permission: "insights.read" },
  // Application and machine detail pages (one pod's object; ?pod= picks the pod when ids repeat)
  app: { label: "Application", parent: "environment", parentTab: "applications", permission: "helpdesk.read" },
  machine: { label: "Machine", parent: "environment", parentTab: "machines", permission: "helpdesk.read" }
};

/** A detail link for one pod's object. */
export function podDetailHref(kind: DetailKind, id: string, podId?: string | null, tab?: string): string {
  return detailHref(kind, id, tab) + (podId ? "?pod=" + encodeURIComponent(podId) : "");
}

export function parseDetail(hash: string): DetailRoute | null {
  const parts = hash.replace(/^#\/?/, "").split("?")[0].split("/").filter(Boolean);
  if (parts[0] !== "c" || parts.length < 3) return null;
  const kind = parts[1] as DetailKind;
  if (!DETAIL_KINDS[kind]) return null;
  try {
    return { kind, id: decodeURIComponent(parts[2]), tab: parts[3] ? decodeURIComponent(parts[3]) : undefined };
  } catch {
    return null;
  }
}

/** Horizontal tabs on a component page: Summary, the type's own list, then Sessions / Activity / Alarms / Config where they apply. */
export const MEMBER_TAB: Partial<Record<DetailKind, string>> = {
  pod: "Connection Servers", vcenter: "Hosts", uag: "LB members", datastore: "Used by", ge: "Pods"
};
const SESSION_KINDS: DetailKind[] = ["pod", "uag", "pool", "farm", "rds", "ge"];
/** Every infrastructure component detail page gets one Services tab (shared ServiceHealthCard layout). */
export const SERVICE_KINDS: DetailKind[] = ["cs", "uag", "vcenter", "esxi"];
const NO_HISTORY: DetailKind[] = ["esxi", "ge"];
/** Old tab ids still open the right tab. */
export const TAB_ALIAS: Record<string, string> = { hosts: "members", history: "alarms", edge: "services" };

/** Pool/Farm "members" links open Machines. */
export const resolveTab = (kind: DetailKind, tab?: string) => (tab === "members" && (kind === "pool" || kind === "farm") ? "machines" : tab ? TAB_ALIAS[tab] ?? tab : tab);

export function detailTabs(kind: DetailKind, canSessions = true, can: (p: string) => boolean = () => true): NavTab[] {
  if (kind === "cluster") return [{ id: "hosts", label: "Hosts" }, { id: "issues", label: "Issues" }, { id: "settings", label: "Settings" }];
  return [
    { id: "summary", label: "Details" },
    // Every local pool (or farm) of a Global Entitlement across the federation's pods.
    ...(kind === "ge" ? [{ id: "localpools", label: "Local Pools" }] : []),
    ...(MEMBER_TAB[kind] ? [{ id: "members", label: MEMBER_TAB[kind]! }] : []),
    // Every machine in a pool / RDS host in a farm; "Problems" is a filter chip there.
    ...(kind === "pool" || kind === "farm" ? [{ id: "machines", label: "Machines" }] : []),
    // AD groups entitled to this pool / farm; each opens in Environment › Entitled Groups.
    ...((kind === "pool" || kind === "farm" || kind === "ge") && can(INFRA) ? [{ id: "entitlements", label: "Entitlements" }] : []),
    ...(SERVICE_KINDS.includes(kind) ? [{ id: "services", label: "Services" }] : []),
    ...(kind === "esxi" ? [{ id: "issues", label: "Issues" }, { id: "firmware", label: "Firmware" }] : []),
    ...(canSessions && SESSION_KINDS.includes(kind) ? [{ id: "sessions", label: "Sessions" }] : []),
    ...(NO_HISTORY.includes(kind) ? [] : [{ id: "activity", label: "Activity" }]),
    // Logon duration trends per pool, and capacity forecasts from the stored history.
    ...(kind === "pool" && can(INS) ? [{ id: "logon", label: "Logon" }] : []),
    ...((kind === "pool" && can(CAP)) || (kind === "vcenter" && can(INFRA)) ? [{ id: "forecast", label: "Forecast" }] : []),
    { id: "alarms", label: "Alarms" },
    ...(kind === "ge" ? [] : [{ id: "config", label: "Config" }])
  ];
}

export function detailHref(kind: DetailKind, id: string, tab?: string): string {
  return `#/c/${kind}/${encodeURIComponent(id)}${tab ? "/" + encodeURIComponent(tab) : ""}`;
}

/** Cluster page id is the pod id, a "|", then the cluster name. Split on the first "|". */
export function clusterHref(podId: string, name: string, tab?: string): string {
  return detailHref("cluster", `${podId}|${name}`, tab);
}

export function parseClusterId(id: string): { podId: string; name: string } | null {
  const i = id.indexOf("|");
  if (i <= 0 || i === id.length - 1) return null;
  return { podId: id.slice(0, i), name: id.slice(i + 1) };
}
