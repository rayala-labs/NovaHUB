import { api, clearApiCache } from "./client";

export type AppUserInfo = {
  username: string;
  displayName: string;
  source: "local" | "directory" | "oidc";
  roles: string[];
  permissions: string[];
  mustChangePassword: boolean;
  groups: string[];
  oidcRoles?: string[];
  /** Local account with users.manage. Domain-mapped admins can view local users but never change local credentials. */
  canManageLocalCredentials?: boolean;
  /** Local account with the Administrator role (Settings › Certificate). */
  canManageCertificate?: boolean;
  canManageSso?: boolean;
};

export type AppAuthStatus = {
  setupRequired: boolean;
  setupAllowedHere: boolean;
  signedIn: boolean;
  user: AppUserInfo | null;
  directory: { enabled: boolean; domain?: string };
  oidc: { enabled: boolean; loginUrl: string | null };
  minPasswordLength: number;
  lockout: { maxFailedAttempts: number; lockoutMinutes: number };
};

export type PermissionInfo = { name: string; label: string; group: string; description: string; isChange: boolean };
export type AppRoleRow = { id: string; name: string; description: string; permissions: string[]; builtIn: boolean };
export type AppUserRow = {
  id: number;
  username: string;
  displayName: string;
  roleId: string;
  roleName: string;
  builtIn: boolean;
  enabled: boolean;
  hasPassword: boolean;
  mustChangePassword: boolean;
  lastSignInCt: string | null;
  lockedUntilCt: string | null;
  lockKey: string;
};
export type GroupMapRow = { id: number; group: string; domain: string; roleId: string; roleName: string; createdCt: string; createdBy: string; members?: number | null };
/** One user of a mapped AD group (read from AD as the domain's bind account). */
export type GroupMember = { sam: string; user: string; displayName: string | null; upn: string | null; direct: boolean; disabled: boolean;
  lastSignInCt: string | null; lastSignInUtc: string | null };
export type GroupMembers = { group: string; domain: string; ok: boolean; count?: number | null; error?: string; dn?: string; members: GroupMember[]; truncated?: boolean; readCt?: string; cached?: boolean };
/** One AD domain (Access control > Domains & groups). */
export type DomainRow = DirectoryView & {
  id: number; netbios: string; configuredServers: string[]; locate: boolean; effectiveBaseDn: string; timeoutSeconds: number;
  ready: boolean; isDefault: boolean; source: string;
  /** Bind account (a credential saved in Hub, by reference). */
  bindRef: string; bindAccount: string | null; bindState: string | null; bindRequired: boolean;
};
export type BindOption = { ref: string; label: string; account: string; source: string; hasPassword: boolean };
export type DomainInput = { netbios: string; dnsDomain: string; servers: string[]; locate: boolean; port: number; baseDn: string;
  validateServerCertificate: boolean; enabled: boolean; bindRef: string };
export type DirectoryView = {
  enabled: boolean;
  configuredOn: boolean;
  domain: string;
  dnsDomain: string;
  servers: string[];
  serverSource?: string;
  locatorDc?: string | null;
  site?: string | null;
  port: number;
  baseDn: string;
  validateServerCertificate: boolean;
};
export type DirectoryTest = DirectoryView & { ok: boolean; source: string; located: string[]; locateError?: string | null;
  results: { server: string; ok: boolean; tls: boolean; error?: string; dnsHostName?: string; namingContext?: string;
    bind?: { ok: boolean; account?: string; error?: string; found?: string } }[];
  bindAccount?: string | null; bindError?: string | null };
export type LockoutRow = { principal: string; lockedUntilCt: string; lastFailedCt: string };
export type AuditRow = { id: number; atCt: string; actor: string; action: string; target: string; detail: string };
export type OidcRoleMap = { id: number; entraRole: string; roleId: string; roleName: string; createdCt: string; createdBy: string };
export type OidcConfig = {
  enabled: boolean; tenantId: string; clientId: string; publicBaseUrl: string; certThumbprint: string;
  callbackUrl: string; ready: boolean; updatedUtc: number; updatedBy: string; mappings: OidcRoleMap[];
};

const json = (method: string, body?: unknown): RequestInit => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });

export const appAuth = {
  status: () => api<AppAuthStatus>("/api/app/auth/status"),
  setup: (password: string, confirm: string) => api<{ ok: boolean }>("/api/app/auth/setup", json("POST", { password, confirm })),
  login: (username: string, password: string) =>
    api<{ ok: boolean; mustChangePassword: boolean }>("/api/app/auth/login", json("POST", { username, password })),
  logout: () => (clearApiCache(), fetch("/api/app/auth/logout", { method: "POST", credentials: "include", headers: { "X-Hub-Request": "1" } }).then(() => undefined).catch(() => undefined)),
  changePassword: (currentPassword: string, newPassword: string) =>
    api<{ ok: boolean }>("/api/app/auth/password", json("POST", { currentPassword, newPassword }))
};

export const appAdmin = {
  permissions: () => api<PermissionInfo[]>("/api/app/admin/permissions"),
  roles: () => api<AppRoleRow[]>("/api/app/admin/roles"),
  oidc: () => api<OidcConfig>("/api/app/admin/oidc"),
  saveOidc: (v: Pick<OidcConfig, "enabled" | "tenantId" | "clientId" | "publicBaseUrl" | "certThumbprint">) =>
    api<OidcConfig>("/api/app/admin/oidc", json("PUT", v)),
  testOidc: () => api<{ ok: boolean; issuer: string; certificateSha256: string }>("/api/app/admin/oidc/test", json("POST", {})),
  addOidcRole: (entraRole: string, roleId: string) => api<OidcRoleMap>("/api/app/admin/oidc/roles", json("POST", { entraRole, roleId })),
  deleteOidcRole: (id: number) => api<{ ok: boolean }>(`/api/app/admin/oidc/roles/${id}`, json("DELETE")),
  createRole: (r: { name: string; description: string; permissions: string[] }) => api<AppRoleRow>("/api/app/admin/roles", json("POST", r)),
  updateRole: (id: string, r: { name: string; description: string; permissions: string[] }) =>
    api<AppRoleRow>(`/api/app/admin/roles/${encodeURIComponent(id)}`, json("PUT", r)),
  deleteRole: (id: string) => api<{ ok: boolean }>(`/api/app/admin/roles/${encodeURIComponent(id)}`, json("DELETE")),
  users: () => api<AppUserRow[]>("/api/app/admin/users"),
  createUser: (u: { username: string; displayName: string; roleId: string; password: string; mustChangePassword: boolean }) =>
    api<AppUserRow>("/api/app/admin/users", json("POST", u)),
  updateUser: (id: number, u: { displayName?: string; roleId?: string; enabled?: boolean }) =>
    api<AppUserRow>(`/api/app/admin/users/${id}`, json("PUT", u)),
  resetPassword: (id: number, password: string, mustChangePassword: boolean) =>
    api<AppUserRow>(`/api/app/admin/users/${id}/password`, json("POST", { password, mustChangePassword })),
  deleteUser: (id: number) => api<{ ok: boolean }>(`/api/app/admin/users/${id}`, json("DELETE")),
  lockouts: () => api<LockoutRow[]>("/api/app/admin/lockouts"),
  unlock: (principal: string) => api<{ ok: boolean }>("/api/app/admin/lockouts/unlock", json("POST", { principal })),
  groups: () => api<{ directory: DirectoryView; domains: DomainRow[]; mappings: GroupMapRow[] }>("/api/app/admin/groups"),
  addGroup: (group: string, roleId: string, domain?: string) => api<{ id: number }>("/api/app/admin/groups", json("POST", { group, roleId, domain })),
  addDomain: (d: DomainInput) => api<DomainRow>("/api/app/admin/domains", json("POST", d)),
  updateDomain: (id: number, d: DomainInput) => api<DomainRow>(`/api/app/admin/domains/${id}`, json("PUT", d)),
  deleteDomain: (id: number) => api<{ ok: boolean }>(`/api/app/admin/domains/${id}`, json("DELETE")),
  defaultDomain: (id: number) => api<{ ok: boolean }>(`/api/app/admin/domains/${id}/default`, json("POST", {})),
  testDomain: (id: number) => api<DirectoryTest>(`/api/app/admin/domains/${id}/test`, json("POST", {})),
  bindAccounts: () => api<BindOption[]>("/api/app/admin/bind-accounts"),
  testDirectory: () => api<DirectoryTest>("/api/app/admin/directory/test", json("POST", {})),
  deleteGroup: (id: number) => api<{ ok: boolean }>(`/api/app/admin/groups/${id}`, json("DELETE")),
  groupMembers: (id: number, fresh = false) => api<GroupMembers>(`/api/app/admin/groups/${id}/members${fresh ? "?fresh=1" : ""}`),
  groupMemberCount: (id: number) => api<GroupMembers & { count: number | null }>(`/api/app/admin/groups/${id}/members?count=1`),
  audit: (opts: { limit?: number; before?: number; q?: string; actor?: string; action?: string; advanced?: boolean } = {}) => {
    const p = new URLSearchParams();
    p.set("limit", String(opts.limit ?? 200));
    if (opts.before != null) p.set("before", String(opts.before));
    if (opts.q) p.set("q", opts.q);
    if (opts.actor) p.set("actor", opts.actor);
    if (opts.action) p.set("action", opts.action);
    p.set("advanced", opts.advanced ? "1" : "0");
    return api<AuditRow[]>(`/api/app/admin/audit?${p}`);
  }
};
