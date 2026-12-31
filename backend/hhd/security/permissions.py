"""Server-side permission names and the built-in role sets."""
from __future__ import annotations

HELPDESK_READ = "helpdesk.read"
HELPDESK_ACTIONS = "helpdesk.actions"
SETTINGS_WRITE = "settings.write"
INFRASTRUCTURE_READ = "infrastructure.read"
HEALTH_SUMMARY = "health.summary"
REACH_CONFIG_READ = "reach.config.read"
ALARMS_READ = "alarms.read"
HEALTH_CHECKS_RUN = "health.checks.run"
ALARMS_ACK = "alarms.acknowledge"
CAPACITY_READ = "capacity.read"
INSIGHTS_READ = "insights.read"
REACH_SETTINGS_WRITE = "reach.settings.write"
COMPONENTS_WRITE = "monitoring.components.write"
USERS_MANAGE = "users.manage"
ROLES_MANAGE = "roles.manage"
AUDIT_READ = "audit.read"
USERS_EXPORT = "users.export"
DASH_CREATE = "dash.create"
DASH_SHARE = "dash.share"
RELAY_READ = "relay.read"

CATALOG = [
    (HELPDESK_READ, "View Help Desk pages", "Help Desk", "Sessions, users, machines, pools, events, DEM and FSLogix views, AD health probes, and Horizon / CPA pod sign-in.", False),
    (HELPDESK_ACTIONS, "Run session and machine actions", "Help Desk", "Disconnect, log off, reset, send message, end process, machine reset/recover/restart, ScreenConnect launch.", True),
    (SETTINGS_WRITE, "Change Help Desk settings", "Help Desk", "Save file share, licensing and status page settings.", True),
    (HEALTH_SUMMARY, "View environment status", "Monitoring", "One status line per pod (OK, warning, down) and open alarm counts. Shown as a banner on the help desk home; no infrastructure pages.", False),
    (INFRASTRUCTURE_READ, "View infrastructure health", "Monitoring", "Reach infrastructure and health score.", False),
    (CAPACITY_READ, "View capacity", "Monitoring", "Pool, farm, and datastore capacity.", False),
    (INSIGHTS_READ, "View session insights", "Monitoring", "Clients and protocols, logon breakdown, UAG health, and Global Entitlement sessions.", False),
    (ALARMS_READ, "View alarms", "Monitoring", "Alarm list, poller status, and snapshots.", False),
    (HEALTH_CHECKS_RUN, "Run health checks now", "Monitoring", "Run check now on Environment Health: an immediate read-only poll of one component or all. Never sends to Teams; rate limited per component (policy.manualCheck).", True),
    (ALARMS_ACK, "Acknowledge alarms", "Monitoring", "Acknowledge an open alarm with a note.", True),
    (DASH_CREATE, "Create dashboards", "Monitoring", "Create, edit, and delete your own dashboards in My dashboards (Hub data only).", True),
    (DASH_SHARE, "Share dashboards", "Monitoring", "Share a dashboard with roles and publish read-only templates.", True),
    (REACH_CONFIG_READ, "View monitoring settings", "Monitoring", "Thresholds and Reach configuration.", False),
    (RELAY_READ, "View Relay status", "Monitoring", "Relay health, version, collection source, assignments and last-seen age. Relay changes remain local-Administrator-only.", False),
    (REACH_SETTINGS_WRITE, "Change alarm thresholds", "Monitoring", "Edit or reset alarm thresholds.", True),
    (COMPONENTS_WRITE, "Manage monitored components", "Monitoring", "Add, edit, turn on or off, test, and remove UAGs, vCenters and Prism Centrals in Settings > Monitored components.", True),
    (USERS_MANAGE, "Manage users", "Administration", "Add, edit, disable, and delete local users; reset passwords; unlock accounts; map AD groups to roles.", True),
    (ROLES_MANAGE, "Manage roles", "Administration", "Create, edit, and delete custom roles.", True),
    (USERS_EXPORT, "Export user activity", "Administration", "The Unique users report and its CSV export (names, sessions, AD groups, apps), and the user activity retention setting.", True),
    (AUDIT_READ, "View audit log", "Administration", "Role, user, group mapping, and sign-in audit entries.", False),
]

ALL = [c[0] for c in CATALOG]
READ_ONLY = [HELPDESK_READ, HEALTH_SUMMARY, INFRASTRUCTURE_READ, REACH_CONFIG_READ, RELAY_READ, ALARMS_READ, CAPACITY_READ, INSIGHTS_READ]
SERVICE_DESK = [HELPDESK_READ, HELPDESK_ACTIONS, HEALTH_SUMMARY]


def catalog_json() -> list[dict]:
    return [{"name": n, "label": l, "group": g, "description": d, "isChange": c} for n, l, g, d, c in CATALOG]


def normalize(names) -> list[str]:
    wanted = {str(n).strip().lower() for n in (names or []) if n and str(n).strip()}
    return [p for p in ALL if p.lower() in wanted]


def unknown(names) -> list[str]:
    known = {p.lower() for p in ALL}
    out: list[str] = []
    seen: set[str] = set()
    for n in names or []:
        if not n or not str(n).strip():
            continue
        t = str(n).strip()
        if t.lower() not in known and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out
