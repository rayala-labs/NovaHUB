"""About: product info, operator guide, Hub REST catalog + try helper."""
from __future__ import annotations

from fastapi import APIRouter, Request

from .. import updates as U
from ..security import permissions as P
from ..security.authz import app_user
from ..web import err, ok, unauthorized

router = APIRouter()


def ctx(request):
    return request.app.state.ctx


def _signed_in(request: Request):
    if not app_user(request):
        return unauthorized()
    return None


# Curated read APIs for external tools / API builder (pull data from Hub). Writes stay out of this list.
API_CATALOG = [
    {"id": "health", "method": "GET", "path": "/api/health", "permission": None, "group": "Meta",
     "summary": "Service health, version, commit", "auth": False},
    {"id": "about", "method": "GET", "path": "/api/about", "permission": "signed-in", "group": "Meta",
     "summary": "Product, pods, areas, guide", "auth": True},
    {"id": "api-catalog", "method": "GET", "path": "/api/about/api-catalog", "permission": "signed-in", "group": "Meta",
     "summary": "This catalog (for API builder / MCP)", "auth": True},
    {"id": "hub-health", "method": "GET", "path": "/api/about/health", "permission": "reach.config.read|settings.write", "group": "Meta",
     "summary": "Hub health: checks, background work, slowest requests, process, log warnings", "auth": True},
    {"id": "auth-me", "method": "GET", "path": "/api/auth/me", "permission": "signed-in", "group": "Meta",
     "summary": "Signed-in app user and roles", "auth": True},
    {"id": "tabs", "method": "GET", "path": "/api/meta/tabs", "permission": "helpdesk.read", "group": "Meta",
     "summary": "Nav groups and tab ids", "auth": True},
    {"id": "alarms", "method": "GET", "path": "/api/reach/alarms", "permission": "alarms.read", "group": "Alarms",
     "summary": "Alarms list (query: state, hours)", "auth": True,
     "query": [{"name": "state", "example": "open"}, {"name": "hours", "example": "24"}]},
    {"id": "expiry", "method": "GET", "path": "/api/reach/expiry", "permission": "infrastructure.read", "group": "Reports",
     "summary": "Certificates & licenses runway (days left)", "auth": True},
    {"id": "dashboards", "method": "GET", "path": "/api/dash/dashboards", "permission": "capacity.read|infrastructure.read|alarms.read|insights.read", "group": "Dashboards",
     "summary": "My dashboards list + templates (hub.db + snapshot only)", "auth": True},
    {"id": "infra", "method": "GET", "path": "/api/reach/infrastructure", "permission": "infrastructure.read", "group": "Infrastructure",
     "summary": "Infrastructure snapshot (vCenters, CS, UAGs, …)", "auth": True},
    {"id": "infra-tree", "method": "GET", "path": "/api/infrastructure/tree", "permission": "infrastructure.read", "group": "Infrastructure",
     "summary": "Sidebar infrastructure tree", "auth": True},
    {"id": "sessions", "method": "GET", "path": "/api/sessions", "permission": "helpdesk.read", "group": "Help Desk",
     "summary": "Sessions", "auth": True, "query": [{"name": "includeCpa", "example": "false"}]},
    {"id": "machines", "method": "GET", "path": "/api/machines", "permission": "helpdesk.read", "group": "Help Desk",
     "summary": "Machines", "auth": True},
    {"id": "pools", "method": "GET", "path": "/api/pools", "permission": "capacity.read", "group": "Environment",
     "summary": "Desktop pools", "auth": True},
    {"id": "farms", "method": "GET", "path": "/api/farms", "permission": "capacity.read", "group": "Environment",
     "summary": "RDS farms", "auth": True},
    {"id": "applications", "method": "GET", "path": "/api/applications", "permission": "helpdesk.read", "group": "Environment",
     "summary": "Applications", "auth": True},
    {"id": "monitoring", "method": "GET", "path": "/api/notifications", "permission": "settings.write", "group": "Monitoring",
     "summary": "Monitoring / Teams notifier view (no secrets)", "auth": True},
    {"id": "critical-pools", "method": "GET", "path": "/api/reach/critical-pools", "permission": "insights.read", "group": "Capacity",
     "summary": "Critical Pools capacity", "auth": True},
]


GUIDE = [
    {"id": "sign-in", "title": "Sign in",
     "body": "Use your directory account or a local app account. Roles come from Access control mappings."},
    {"id": "scope", "title": "Env and Pod",
     "body": "The top bar Env / Pod filter narrows lists and alarm badges. Use All to see the full estate."},
    {"id": "dashboard", "title": "Dashboard and Alarms",
     "body": "Dashboard is estate health. Alarms lands on Infra + Act now; switch Scope to Pools or All. Ack and Snooze are on the row."},
    {"id": "infra", "title": "Infrastructure",
     "body": "Connection Servers, UAGs, vCenters and hosts stay listed when unreachable (last-good + age)."},
    {"id": "environment", "title": "Environment",
     "body": "Pods, pools, farms, machines, DEM and FSLogix under Environment."},
    {"id": "helpdesk", "title": "Help Desk",
     "body": "Lookup user, session or machine. Machine/session actions need helpdesk.actions and HelpDesk:Actions:Enabled (off by default)."},
    {"id": "monitoring", "title": "Monitoring",
     "body": "Environment health tiles, rules, LoginVSI. Maintenance: reference, Preview, Start/End; Created by is the signed-in user."},
    {"id": "certs", "title": "Certificates & Licenses",
     "body": "Reports › Certificates & Licenses: runway ≤7/30/60 days, owner, Teams nudge. Alarm thresholds set amber/red days."},
    {"id": "maint", "title": "Change window",
     "body": "Monitoring › Maintenance: reference, Preview (sessions/pools impact), Start/End. Snapshot only — no extra Horizon load."},
    {"id": "pm-bulk", "title": "Problem machines",
     "body": "Multi-select Restart/Reset/Recover when helpdesk.actions is on and HelpDesk:Actions:Enabled is true (default off). Audited."},
    {"id": "settings", "title": "Settings",
     "body": "Monitored components, access control, backup/restore and certificate."},
    {"id": "api", "title": "Hub REST API",
     "body": "Signed-in calls to /api/* pull the same data the UI uses. Open About › API for the catalog and builder. MCP can wrap the same paths."},
]

RUNBOOKS = [
    {
        "id": "entra",
        "title": "Microsoft Entra ID",
        "steps": [
            "In Microsoft Entra admin center, create a Nova Hub app registration for accounts in this organizational directory only. Copy the Directory (tenant) ID and Application (client) ID.",
            "In Nova Hub, open Settings > Access control > Microsoft Entra ID. Copy the generated Web redirect URI to the app registration under Authentication > Add a platform > Web.",
            "Import the client certificate and private key into Local Computer > Personal on the Hub server. Grant NT SERVICE\\NovaHub read access to the private key, then upload the public certificate under Certificates & secrets in Entra.",
            "In the app registration, create enabled app roles for Users/Groups. Under Enterprise applications > Nova Hub > Users and groups, assign each approved user or group to a role.",
            "In Nova Hub, enter the Directory ID, Application ID and certificate thumbprint. Select Save changes, then Test connection.",
            "Map each Entra App role value to a Nova Hub role. The values must match the enabled roles in the app registration.",
            "Enable Microsoft Entra ID sign-in and save. Sign out, select Sign in with Microsoft, confirm the assigned Hub role, and verify the sign-in in Access control > Audit log.",
        ],
        "notes": [
            "The Hub address can remain internal. Microsoft redirects the user's browser and does not require inbound access to Nova Hub.",
            "The Web redirect URI must match exactly, including the HTTPS port. Use the supported DNS name shown when Nova Hub is open.",
            "Do not create a client secret or grant Microsoft Graph permissions. Nova Hub uses certificate authentication and openid/profile scopes.",
            "Keep the built-in local Administrator available as the recovery account and replace the certificate before it expires.",
        ],
    },
]


@router.get("/api/about")
def get_about(request: Request):
    if (r := _signed_in(request)):
        return r
    payload = U.about_payload(ctx(request))
    payload["guide"] = GUIDE
    payload["runbooks"] = RUNBOOKS
    payload["apiNote"] = "Use GET /api/about/api-catalog for pull endpoints. API builder runs as your signed-in session."
    return ok(payload)


@router.get("/api/about/health")
def get_hub_health(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    from ..hubhealth import view
    return ok(view(c, logs=bool((a := c.authz.resolve(request)) and a.has(P.SETTINGS_WRITE))))


def _log_query(request: Request):
    qp = request.query_params
    try:
        lines = int(qp.get("lines") or 500)
    except ValueError:
        lines = 500
    return {"lines": lines, "level": (qp.get("level") or "")[:10], "logger": (qp.get("logger") or "")[:80],
            "q": (qp.get("q") or "")[:200], "access": qp.get("access") == "1"}


def _log_dir(c):
    return getattr(getattr(c, "hosting", None), "log_dir", None)


@router.get("/api/about/logs")
def get_hub_logs(request: Request):
    """The service log in the app (admin only), scrubbed like the support bundle."""
    c = ctx(request)
    if (r := c.authz.require_any(request, P.SETTINGS_WRITE)):
        return r
    from ..hubhealth import log_lines
    d = _log_dir(c)
    if not d:
        return err("No log folder for this process.", 404)
    out = log_lines(d, **_log_query(request))
    out["generatedCt"] = c.clock.format(c.clock.utc_now())
    return ok(out)


@router.get("/api/about/logs.txt")
def get_hub_logs_text(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, P.SETTINGS_WRITE)):
        return r
    from fastapi import Response
    from ..hubhealth import log_lines, log_text
    d = _log_dir(c)
    if not d:
        return err("No log folder for this process.", 404)
    args = _log_query(request)
    rows = log_lines(d, **args)["rows"]
    u = app_user(request)
    c.identity.audit(u.username if u else "unknown", "hub.logs.download", "Nova Hub", f"{len(rows)} lines")
    stamp = c.clock.utc_now().strftime("%Y%m%d-%H%M")
    return Response(log_text(rows).encode("utf-8"), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="nova-hub-log-{stamp}.txt"'})


@router.post("/api/about/health/clear-cache")
def clear_hub_cache(request: Request):
    """Drop cached page views and the Compliance view so the next read is fresh. hub.db and Horizon are untouched."""
    c = ctx(request)
    if (r := c.authz.require_any(request, P.SETTINGS_WRITE)):
        return r
    vc = getattr(c, "view_cache", None)
    if vc is not None:
        vc.invalidate()
    comp = getattr(c, "compliance", None)
    if comp is not None:
        comp.clear_view()
    u = app_user(request)
    c.identity.audit(u.username if u else "unknown", "hub.cache.clear", "Nova Hub", "Page views and Compliance view")
    return ok({"cleared": True})


@router.get("/api/about/api-catalog")
def get_api_catalog(request: Request):
    if (r := _signed_in(request)):
        return r
    return ok({
        "baseUrl": str(request.base_url).rstrip("/"),
        "auth": "HttpOnly session cookie (hd_app) after app sign-in. Same permissions as the UI.",
        "endpoints": API_CATALOG,
    })
