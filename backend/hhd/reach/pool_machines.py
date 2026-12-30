"""Every machine in a Desktop Pool (or RDS host in a Farm), not just the problem ones, as one compact read-only list.
Horizon inventory GETs only; no machine actions."""
from __future__ import annotations

import json
from urllib.parse import quote

from .capacity import short_name
from .core import OK, UNKNOWN, WARN, DOWN, jarr, jbool, jstr  # noqa: F401

MACHINES_PATH = "/rest/inventory/v1/machines"

# Horizon machine state -> the pill the Machines tab shows.
STATE_PILL = {
    "AVAILABLE": ("Available", OK), "CONNECTED": ("Connected", OK), "DISCONNECTED": ("Disconnected", UNKNOWN),
    "MAINTENANCE": ("Maintenance", WARN), "PROVISIONING": ("Provisioning", UNKNOWN), "CUSTOMIZING": ("Provisioning", UNKNOWN),
    "WAITING_FOR_AGENT": ("Provisioning", UNKNOWN), "PROVISIONED": ("Provisioning", UNKNOWN), "IN_PROGRESS": ("Provisioning", UNKNOWN),
    "AGENT_UNREACHABLE": ("Agent unreachable", DOWN), "AGENT_ERROR": ("Error", DOWN), "AGENT_CONFIG_ERROR": ("Error", DOWN), "ERROR": ("Error", DOWN),
    "PROVISIONING_ERROR": ("Error", DOWN), "PROTOCOL_FAILURE": ("Error", DOWN), "DOMAIN_FAILURE": ("Error", DOWN), "INVALID_IP": ("Error", DOWN),
    "ALREADY_USED": ("Error", DOWN), "UNKNOWN": ("Unknown", UNKNOWN), "DELETING": ("Deleting", WARN), "AGENT_DRAIN_MODE": ("Drain mode", WARN),
    "AGENT_DRAIN_UNTIL_RESTART": ("Drain mode", WARN), "UNASSIGNED_USER_CONNECTED": ("Unassigned user", WARN),
    "UNASSIGNED_USER_DISCONNECTED": ("Unassigned user", WARN), "MAINTENANCE_MODE": ("Maintenance", WARN),
}


def pool_filter_path(pool_id):
    f = {"type": "Equals", "name": "desktop_pool_id", "value": pool_id}
    return MACHINES_PATH + "?filter=" + quote(json.dumps(f, separators=(",", ":")), safe="")


def pill(state, maintenance=False):
    if maintenance:
        return STATE_PILL["MAINTENANCE"]
    s = (state or "").strip().upper()
    if not s:
        return ("Unknown", UNKNOWN)
    return STATE_PILL.get(s) or (s.replace("_", " ").lower().capitalize(), UNKNOWN)


def machine_row(m, sid_get=lambda s: None):
    mid = jstr(m, "id") or ""
    uids = jarr(m, "user_ids") or []
    uname = (sid_get(uids[0]) or uids[0]) if uids else None
    state = jstr(m, "state")
    mm = bool(jbool(m, "managed_machine_data.in_maintenance_mode", "in_maintenance_mode"))
    text, lv = pill(state, mm)
    return {"id": mid, "name": jstr(m, "name", "dns_name") or mid, "state": state, "status": text, "level": lv, "user": uname,
            "agentVersion": jstr(m, "agent_version"), "host": short_name(jstr(m, "managed_machine_data.host_name", "host_name")),
            "datastore": ", ".join(jarr(m, "managed_machine_data.storage.datastore_paths") or []) or None,
            "lastChangeCt": None}


def rds_row(h):
    text, lv = pill(h.get("state"))
    if h.get("enabled") is False:
        text, lv = "Disabled", UNKNOWN
    return {"id": h["id"], "name": h["name"], "state": h.get("state"), "status": text, "level": lv if lv != UNKNOWN or text != "Unknown" else h.get("level", UNKNOWN),
            "user": None, "agentVersion": h.get("agentVersion"), "host": None, "datastore": None, "lastChangeCt": None,
            "sessions": h.get("sessions"), "maxSessions": h.get("maxSessions")}


def counts(rows):
    out = {}
    for r in rows:
        out[r["status"]] = out.get(r["status"], 0) + 1
    return [{"status": k, "count": v} for k, v in sorted(out.items(), key=lambda kv: (-kv[1], kv[0]))]
