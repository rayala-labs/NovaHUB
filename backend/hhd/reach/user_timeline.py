"""Help Desk user timeline: one read-only, newest-first list of a user's logons, logoffs, disconnects / reconnects, errors and logon
durations, with machine, pool, client and protocol where Horizon reports them. Built from audit events (GET), the current sessions and
the Timing Profiler logon rows."""
from __future__ import annotations

import datetime as dt
import re

KINDS = {"logon": "Logon", "logoff": "Logoff", "disconnect": "Disconnect", "reconnect": "Reconnect", "error": "Error", "duration": "Logon duration",
         "session": "Session started", "action": "Help Desk action", "alarm": "Alarm", "maintenance": "Maintenance", "image": "Image change", "other": "Event"}
_RULES = [
    ("reconnect", re.compile(r"RECONNECT", re.I)),
    ("disconnect", re.compile(r"DISCONNECT", re.I)),
    ("error", re.compile(r"FAIL|ERROR|DENIED|REJECT|UNREACHABLE|TIMEOUT|TIMED_OUT|NOT_?ENTITLED|EXPIRED|LOCKED|INVALID", re.I)),
    ("logoff", re.compile(r"LOGGED_?OUT|LOGOFF|LOGOUT|ENDED|SESSION_END|AGENT_ENDED", re.I)),
    ("logon", re.compile(r"LOGGED_?IN|LOGON|LOGIN|CONNECTED|AGENT_CONNECTED|BROKER_USERLOGGEDIN|PENDING", re.I)),
]


def classify(event_type, severity=None, message=None):
    t = event_type or ""
    for kind, rx in _RULES:
        if rx.search(t):
            return kind
    if (severity or "").upper() in ("ERROR", "AUDIT_FAIL", "FATAL"):
        return "error"
    if message and re.search(r"\bfail|error|denied", message, re.I):
        return "error"
    return "other"


def _norm_user(u):
    u = (u or "").strip().lower()
    return u.split("\\")[-1].split("@")[0]


def _ms_of_iso(s):
    if s is None or s == "":
        return None
    if isinstance(s, dt.datetime):
        return int((s if s.tzinfo else s.replace(tzinfo=dt.timezone.utc)).timestamp() * 1000)
    if isinstance(s, (int, float)) or str(s).isdigit():  # Horizon gives start_time as epoch ms
        v = int(s)
        return v if v > 10_000_000_000 else v * 1000
    from ..clock import parse_stamp
    if (ms := parse_stamp(s)) is not None:  # 'yyyy-MM-dd HH:mm LBL' display stamps
        return ms
    try:
        d = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return int(d.timestamp() * 1000)


def _is_user(want, sid, name, user_id):
    """The same user by SID (events carry user_id) or by DOMAIN\\sam / UPN / sam, case-insensitive."""
    if sid and user_id and str(user_id).strip().lower() == sid.lower():
        return True
    return bool(want) and _norm_user(name) == want


def build_user_timeline(user, events, sessions, logons, clock, hours, now_ms, sid=None):
    want = _norm_user(user)
    sid = (sid or "").strip() or None
    since = now_ms - hours * 3_600_000
    out = []
    by_machine = {}
    mine = [s for s in sessions or [] if _is_user(want, sid, s.get("userName"), s.get("userId"))]
    for s in mine:
        if s.get("machineName"):
            by_machine[s["machineName"].lower()] = s
    for e in events or []:
        if (want or sid) and not _is_user(want, sid, e.get("userName"), e.get("userId")):
            continue
        t = e.get("timeMs")
        if t is None or t < since:
            continue
        kind = classify(e.get("eventType"), e.get("severity"), e.get("message"))
        s = by_machine.get((e.get("machineName") or "").lower())
        out.append({"id": f"e:{e.get('podId') or 'local'}:{e.get('id')}", "kind": kind, "kindLabel": KINDS[kind], "t": t, "timeCt": clock.format_ms(t),
                    "title": e.get("message") or e.get("eventType") or "Event", "eventType": e.get("eventType"), "severity": e.get("severity"),
                    "machine": e.get("machineName"), "pool": e.get("deskPoolName"), "pod": e.get("pod"), "sessionId": s.get("id") if s else None,
                    "client": s.get("clientName") if s else None, "protocol": s.get("protocol") if s else None, "seconds": None, "source": "Horizon events"})
    for s in mine:
        t = _ms_of_iso(s.get("startTime"))
        if t is None or t < since:
            continue
        out.append({"id": f"s:{s['id']}", "kind": "session", "kindLabel": KINDS["session"], "t": t, "timeCt": clock.format_ms(t),
                    "title": f"{(s.get('sessionType') or 'Desktop').title()} session on {s.get('machineName') or s.get('desktopName') or 'a machine'}"
                             + (f" ({(s.get('sessionState') or '').lower()})" if s.get("sessionState") else ""),
                    "eventType": s.get("sessionState"), "severity": None, "machine": s.get("machineName"), "pool": s.get("poolName") or s.get("desktopName"),
                    "pod": s.get("podName"), "sessionId": s.get("id"), "client": s.get("clientName"),
                    "clientVersion": s.get("clientVersion"), "clientOs": s.get("clientOs"), "protocol": s.get("protocol"), "seconds": None, "source": "Current sessions"})
    for r in logons or []:
        if want and _norm_user(r.get("user")) != want:
            continue
        t = r.get("timeMs")
        if t is None or t < since or r.get("totalSeconds") is None:
            continue
        out.append({"id": f"l:{r.get('sessionId') or t}", "kind": "duration", "kindLabel": KINDS["duration"], "t": t, "timeCt": clock.format_ms(t),
                    "title": f"Logon took {r['totalSeconds']:.1f} s", "eventType": r.get("eventType"), "severity": r.get("level"),
                    "machine": r.get("machine"), "pool": r.get("pool"), "pod": r.get("podName"), "sessionId": r.get("sessionId"), "client": None,
                    "protocol": None, "seconds": r["totalSeconds"], "level": r.get("level"), "source": "Timing Profiler"})
    # Machine ids (for the Help Desk machine page) from the events or the current sessions, matched by machine name.
    ids = {(s.get("machineName") or "").lower(): s.get("machineId") for s in sessions or [] if s.get("machineName") and s.get("machineId")}
    ids.update({(e.get("machineName") or "").lower(): e.get("machineId") for e in events or [] if e.get("machineName") and e.get("machineId")})
    for x in out:
        x["machineId"] = ids.get((x.get("machine") or "").lower())
    out.sort(key=lambda x: -x["t"])
    counts = {k: sum(1 for x in out if x["kind"] == k) for k in KINDS}
    return {"user": user, "hours": hours, "fromCt": clock.format_ms(since), "toCt": clock.format_ms(now_ms), "items": out[:1000], "counts": counts,
            "kinds": [{"id": k, "label": v} for k, v in KINDS.items()]}


def stored_items(ledger_rows, audit, alarms, maintenance, image_changes, clock, since_ms, pool_name=None):
    """Ledger-first session timeline plus stored hub.db context. No Horizon read."""
    out, scope = [], set()
    pool_name = pool_name or (lambda x: x)
    for r in ledger_rows or []:
        start, end = r.get("from_ms"), r.get("ended_ms")
        pool_id = r.get("pool_id") or r.get("farm_id") or r.get("ge_id")
        pool = pool_name(pool_id) if pool_id else None
        common = {"machine": r.get("machine"), "pool": pool, "pod": r.get("pod_name"), "sessionId": r.get("sid"),
                  "client": r.get("client"), "clientVersion": r.get("client_ver"), "clientOs": r.get("client_os"),
                  "protocol": r.get("protocol"), "seconds": None, "source": "Activity ledger"}
        if start is not None and start >= since_ms:
            out.append({"id": f"ls:{r['pod']}:{r['sid']}", "kind": "session", "kindLabel": KINDS["session"], "t": start,
                        "timeCt": clock.format_ms(start), "title": f"{r.get('kind') or 'Desktop'} session started", "eventType": r.get("state"),
                        "severity": None, **common})
        if end is not None and end >= since_ms:
            out.append({"id": f"le:{r['pod']}:{r['sid']}", "kind": "logoff", "kindLabel": KINDS["logoff"], "t": end,
                        "timeCt": clock.format_ms(end), "title": "Session ended", "eventType": r.get("state"), "severity": None, **common})
        if (r.get("disc_ms") or 0) > 0 and (end or r.get("last_seen_ms") or 0) >= since_ms:
            t = end or r["last_seen_ms"]
            out.append({"id": f"ld:{r['pod']}:{r['sid']}", "kind": "disconnect", "kindLabel": KINDS["disconnect"], "t": t,
                        "timeCt": clock.format_ms(t), "title": f"Disconnected for {round(r['disc_ms'] / 60000)} min", "eventType": "DISCONNECTED",
                        "severity": None, **common})
        scope.update(str(x).lower() for x in (r.get("sid"), r.get("machine"), r.get("pool_id"), r.get("farm_id"), r.get("ge_id"),
                                              r.get("pod"), r.get("pod_name"), r.get("user_sid"), r.get("user_name")) if x)
    for a in audit or []:
        t = a.get("atUtc")
        t = t * 1000 if t is not None and t < 10**11 else t
        action = (a.get("action") or "").lower()
        text = f"{a.get('target') or ''} {a.get('detail') or ''}".lower()
        if t is None or t < since_ms or not action.startswith(("session.", "machine.", "fslogix.", "ad.")) or not any(x in text for x in scope):
            continue
        out.append({"id": f"ha:{a['id']}", "kind": "action", "kindLabel": KINDS["action"], "t": t, "timeCt": clock.format_ms(t),
                    "title": (a.get("action") or "action").replace(".", " ").replace("_", " "), "eventType": a.get("action"), "severity": None,
                    "machine": a.get("target"), "pool": None, "pod": None, "sessionId": None, "client": None, "protocol": None, "seconds": None,
                    "source": "Hub audit", "detail": a.get("detail")})
    for a in alarms or []:
        names = {str(a.get(k) or "").lower() for k in ("objectId", "objectName", "podId", "podName")}
        t = _ms_of_iso(a.get("firstSeenUtc"))
        if t is None or t < since_ms or not names & scope:
            continue
        out.append({"id": f"al:{a['id']}", "kind": "alarm", "kindLabel": KINDS["alarm"], "t": t, "timeCt": clock.format_ms(t),
                    "title": a.get("message") or a.get("objectName") or "Alarm", "eventType": a.get("code"), "severity": a.get("level"),
                    "machine": a.get("objectName"), "pool": None, "pod": a.get("podName"), "sessionId": None, "client": None, "protocol": None,
                    "seconds": None, "source": "Alarms"})
    for w in maintenance or []:
        t = int(w["startUnix"]) * 1000
        if t >= since_ms:
            out.append({"id": f"mw:{w['id']}", "kind": "maintenance", "kindLabel": KINDS["maintenance"], "t": t, "timeCt": clock.format_ms(t),
                        "title": f"{w['change']} · {w['state']}", "eventType": w["state"], "severity": None, "machine": w.get("node"),
                        "pool": None, "pod": None, "sessionId": None, "client": None, "protocol": None, "seconds": None, "source": "Maintenance"})
    for x in image_changes or []:
        t = x["changedMs"]
        if t >= since_ms:
            out.append({"id": f"ic:{x['id']}", "kind": "image", "kindLabel": KINDS["image"], "t": t, "timeCt": clock.format_ms(t),
                        "title": f"{x.get('beforeSnapshotId') or '–'} → {x.get('afterSnapshotId') or '–'}", "eventType": "image-change",
                        "severity": None, "machine": None, "pool": x.get("poolName") or x.get("poolId"), "pod": x.get("podName"),
                        "sessionId": None, "client": None, "protocol": None, "seconds": None, "source": "Image history"})
    return out, scope


def merge_timeline(base, extra):
    by_id = {x["id"]: x for x in [*(base.get("items") or []), *(extra or [])]}
    items = sorted(by_id.values(), key=lambda x: -x["t"])[:1000]
    return {**base, "items": items, "counts": {k: sum(1 for x in items if x["kind"] == k) for k in KINDS},
            "kinds": [{"id": k, "label": v} for k, v in KINDS.items()]}


def resolve_user_sid(user, sessions, people=None):
    """The user's SID from a current session (userId) or the directory (Horizon AD search: id is the objectSid)."""
    want = _norm_user(user)
    for s in sessions or []:
        uid = (s.get("userId") or "").strip()
        if uid.upper().startswith("S-1-") and _norm_user(s.get("userName")) == want:
            return uid
    for p in people or []:
        pid = (p.get("id") or "").strip()
        if pid.upper().startswith("S-1-") and _norm_user(p.get("loginName")) == want:
            return pid
    return None
