"""Who is signed in, what they may do, and the /api gate."""
from __future__ import annotations

from dataclasses import dataclass, replace

from fastapi import Request
from fastapi.responses import JSONResponse

from . import permissions as P
from .sessions import AppPrincipal

EXEMPT = ""
ENDPOINT_CHECKED = "*"
ACCESS_KEY = "hhd_access"


@dataclass
class AppAccess:
    principal: AppPrincipal
    roles: list
    permissions: set

    def has(self, perm: str) -> bool:
        return perm in self.permissions


def required_permission(method: str, path: str) -> str:
    p = (path or "").rstrip("/").lower()
    m = (method or "GET").upper()
    read = m in ("GET", "HEAD")
    if not p.startswith("/api/") and p != "/api":
        return EXEMPT
    if p == "/api/health" and read:
        return EXEMPT
    if p == "/api/settings/client-config" and read:
        return EXEMPT
    if p.startswith("/api/app/auth/") or p == "/api/app/auth":
        return EXEMPT
    if p.startswith("/api/relay/agent/"):
        return EXEMPT  # Relay endpoints authenticate their bounded body with enrollment code or per-Relay HMAC.
    if p.startswith("/api/relay"):
        return ENDPOINT_CHECKED  # Relay control routes enforce relay.read or local-Administrator-only themselves.
    if (p == "/api/ha/role" and read) or (p.startswith("/api/ha/peer/") and m == "POST"):
        return EXEMPT  # load balancer health / node-to-node calls signed with the pair key (routes/ha.py)
    if p.startswith("/api/settings/"):
        return P.SETTINGS_WRITE
    if p.startswith("/api/reach/") or p == "/api/reach" or p.startswith("/api/app/") or p.startswith("/api/dash/") or p.startswith("/api/about"):
        return ENDPOINT_CHECKED
    if read or m == "OPTIONS":
        return P.HELPDESK_READ
    if m == "POST" and p == "/api/users/ad-health":
        return P.HELPDESK_READ
    return P.HELPDESK_ACTIONS


UNAUTH = {"error": "Sign in to Nova Hub first.", "appSignIn": True}
MUST_CHANGE = {"error": "Change your password to continue.", "mustChangePassword": True}


class RoleAuthorizer:
    def __init__(self, sessions, store, horizon_sessions, cookie_name: str, horizon_cookie: str = "hd_sid"):
        self.sessions = sessions
        self.store = store
        self.horizon = horizon_sessions
        self.cookie = cookie_name
        self.horizon_cookie = horizon_cookie

    def session_id(self, request: Request):
        return request.cookies.get(self.cookie)

    def resolve(self, request: Request) -> AppAccess | None:
        st = request.state
        if hasattr(st, ACCESS_KEY):
            return getattr(st, ACCESS_KEY)
        sid = self.session_id(request)
        principal = self.sessions.get(sid)
        access = self.build(principal) if principal else None
        if principal and access is None:
            self.sessions.remove(sid)
        setattr(st, ACCESS_KEY, access)
        return access

    def build(self, principal: AppPrincipal) -> AppAccess | None:
        roles = []
        if principal.is_local:
            user = self.store.get_user(principal.local_user_id) if principal.local_user_id is not None else None
            if not user or not user["enabled"] or not user["hasPassword"]:
                return None
            role = self.store.get_role(user["roleId"])
            if role:
                roles.append(role)
            principal = replace(principal, must_change_password=user["mustChangePassword"], display_name=user["displayName"])
        elif principal.source == "directory":
            matched = {g.lower() for g in principal.matched_groups}
            # A mapping is per (domain, group); only the signed-in user's own domain counts ('' = legacy, any domain).
            pdom = principal.username.split("\\", 1)[0].lower() if "\\" in principal.username else ""
            for m in self.store.group_mappings():
                mdom = (m.get("domain") or "").lower()
                if m["group"].lower() in matched and (not mdom or not pdom or mdom == pdom):
                    role = self.store.get_role(m["roleId"])
                    if role and all(r["id"] != role["id"] for r in roles):
                        roles.append(role)
            if not roles:
                return None
        elif principal.source == "oidc":
            matched = {r.lower() for r in principal.oidc_roles}
            for m in self.store.oidc_role_mappings():
                if m["entraRole"].lower() in matched:
                    role = self.store.get_role(m["roleId"])
                    if role and all(r["id"] != role["id"] for r in roles):
                        roles.append(role)
            if not roles:
                return None
        else:
            return None
        perms = {p for r in roles for p in r["permissions"]}
        return AppAccess(principal, roles, perms)

    def authorize(self, request: Request, permission: str):
        """Returns (outcome, access) with outcome in allowed|unauthenticated|forbidden|mustchange."""
        a = self.resolve(request)
        if a is None:
            return "unauthenticated", None
        if a.principal.must_change_password:
            return "mustchange", a
        if not a.has(permission):
            return "forbidden", a
        return "allowed", a

    def require_any(self, request: Request, *perms: str):
        """Endpoint filter: returns a JSONResponse to stop, or None to continue (and stores the principal)."""
        outcome, access = "forbidden", None
        for p in perms:
            outcome, access = self.authorize(request, p)
            if outcome != "forbidden":
                break
        if outcome == "unauthenticated":
            return JSONResponse(UNAUTH, 401)
        if outcome == "mustchange":
            return JSONResponse(MUST_CHANGE, 403)
        if outcome == "forbidden":
            return JSONResponse({"error": "You don't have permission for this.", "permission": " or ".join(perms)}, 403)
        request.state.app_user = access.principal
        return None


def app_user(request: Request) -> AppPrincipal | None:
    u = getattr(request.state, "app_user", None)
    if u is None:
        a = getattr(request.state, ACCESS_KEY, None)
        u = a.principal if a else None
    return u


def user_view(access: AppAccess) -> dict:
    p = access.principal
    return {"username": p.username, "displayName": p.display_name, "source": p.source,
            "roles": [r["name"] for r in access.roles], "permissions": [x for x in P.ALL if access.has(x)],
            "mustChangePassword": p.must_change_password, "groups": list(p.matched_groups),
            "oidcRoles": list(p.oidc_roles),
            # Only a local account with users.manage may set/reset/enable/disable/delete local accounts (enforced server-side too).
            "canManageLocalCredentials": bool(p.is_local and access.has(P.USERS_MANAGE)),
            # Settings > Certificate: local accounts with the built-in Administrator role (enforced in routes/tls_admin.py).
            "canManageCertificate": bool(p.is_local and any(r.get("id") == "administrator" for r in access.roles)),
            "canManageSso": bool(p.is_local and any(r.get("id") == "administrator" for r in access.roles)),
            "canManageRelays": bool(p.is_local and any(r.get("id") == "administrator" for r in access.roles))}
