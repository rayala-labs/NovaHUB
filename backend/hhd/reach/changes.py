"""One change timeline: Horizon audit events that are changes (image pushes, pool edits, maintenance, configuration), this app's own
settings audit, and alarms opening / clearing as markers. Horizon events are read with the signed-in session (GET only)."""
from __future__ import annotations

import datetime as dt
import re

CATS = ("image", "pool", "maintenance", "config", "settings", "alarm")
CAT_LABEL = {"image": "Image push", "pool": "Pool edit", "maintenance": "Maintenance", "config": "Horizon config", "settings": "App settings",
             "alarm": "Alarm"}
_IMAGE = re.compile(r"PUSH_?IMAGE|IMAGE|SNAPSHOT|RECOMPOSE|REBALANCE|PRIMING|PUBLISH", re.I)
_MAINT = re.compile(r"MAINTENANCE|MAINT_MODE", re.I)
_POOL = re.compile(r"DESKTOP|POOL|FARM|ENTITLE|APP(LICATION)?_?(POOL)?_?(ADD|CREATE|DELETE|EDIT|UPDATE|MODIF)", re.I)
_CHANGE = re.compile(r"ADD|ADDED|CREATE|CREATED|DELETE|DELETED|REMOVE|REMOVED|EDIT|EDITED|UPDATE|UPDATED|MODIF|CHANGE|CHANGED|ENABLE|DISABLE|"
                     r"SET|CONFIG|PUSH|RESET|ASSIGN|UNASSIGN|SCHEDUL|CANCEL", re.I)
_SESSIONISH = re.compile(r"AGENT_|BROKER_USER|USER_LOGGED|LOGGED_?IN|LOGGED_?OUT|SESSION|CONNECTED|DISCONNECT|RECONNECT|LOGON|LOGOFF|_LOGIN|_LOGOUT", re.I)


def classify(ev):
    """Category for a Horizon audit event, or None when it isn't a change (logons, session events...)."""
    t = (ev.get("eventType") or "").upper()
    msg = ev.get("message") or ""
    module = (ev.get("module") or "").upper()
    if not t and not msg:
        return None
    if _SESSIONISH.search(t) and not _MAINT.search(t) and not _IMAGE.search(t):
        return None
    if _IMAGE.search(t) or re.search(r"push(ed)? (an )?image|new image|golden image|snapshot", msg, re.I):
        return "image"
    if _MAINT.search(t) or re.search(r"maintenance mode", msg, re.I):
        return "maintenance"
    admin = module in ("ADMIN", "VLSI", "BROKER_ADMIN", "CONFIG", "VC") or t.startswith(("ADMIN_", "VLSI_", "BROKER_ADMIN"))
    if not (_CHANGE.search(t) or (admin and _CHANGE.search(msg))):
        return None
    if _POOL.search(t) or ev.get("deskPoolName"):
        return "pool"
    return "config"


def _ms(v):
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return int(v)
    if isinstance(v, dt.datetime):
        return int((v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)).timestamp() * 1000)
    return None


def build_changes(events, app_audit, alarms, clock, hours, now_ms, horizon_note=None):
    since = now_ms - hours * 3_600_000
    out = []
    for e in events or []:
        cat = classify(e)
        t = e.get("timeMs")
        if cat is None or t is None or t < since:
            continue
        out.append({"id": f"h:{e.get('podId') or 'local'}:{e.get('id')}", "category": cat, "categoryLabel": CAT_LABEL[cat], "t": t,
                    "timeCt": clock.format_ms(t), "title": e.get("message") or e.get("eventType") or "Horizon change", "by": e.get("userName"),
                    "object": e.get("deskPoolName") or e.get("machineName"), "pool": e.get("deskPoolName"), "machine": e.get("machineName"),
                    "pod": e.get("pod"), "source": "Horizon audit", "eventType": e.get("eventType"), "severity": e.get("severity")})
    for a in app_audit or []:
        t = a.get("atUtc")
        t = t * 1000 if t is not None and t < 10**11 else t
        if t is None or t < since:
            continue
        out.append({"id": f"a:{a['id']}", "category": "settings", "categoryLabel": CAT_LABEL["settings"], "t": t, "timeCt": clock.format_ms(t),
                    "title": (a.get("action") or "change").replace(".", " ").replace("_", " ") + (f": {a['target']}" if a.get("target") else ""),
                    "by": a.get("actor"), "object": a.get("target"), "pool": None, "machine": None, "pod": None, "source": "App settings audit",
                    "eventType": a.get("action"), "severity": None, "detail": a.get("detail") or None})
    for a in alarms or []:
        for kind, when in (("opened", a.get("firstSeenUtc")), ("cleared", a.get("clearedUtc"))):
            t = _ms(when)
            if t is None or t < since:
                continue
            out.append({"id": f"al:{a['id']}:{kind}", "category": "alarm", "categoryLabel": CAT_LABEL["alarm"], "t": t, "timeCt": clock.format_ms(t),
                        "title": ("Opened: " if kind == "opened" else "Cleared: ") + (a.get("message") or a.get("objectName") or "alarm"),
                        "by": None, "object": a.get("objectName"), "pool": None, "machine": None, "pod": a.get("podName"), "source": "Alarms",
                        "eventType": kind, "severity": a.get("peakLevel") or a.get("level"), "alarmId": a["id"],
                        "objectKind": a.get("objectKind"), "objectId": a.get("objectId")})
    out.sort(key=lambda x: -x["t"])
    counts = {c: sum(1 for x in out if x["category"] == c) for c in CATS}
    return {"hours": hours, "fromCt": clock.format_ms(since), "toCt": clock.format_ms(now_ms), "items": out[:2000], "counts": counts,
            "categories": [{"id": c, "label": CAT_LABEL[c]} for c in CATS], "horizonNote": horizon_note,
            "truncated": len(out) > 2000}
