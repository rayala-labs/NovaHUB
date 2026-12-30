"""Blast radius: related open alarms + snapshot peers for one alarm. Snapshot / alarm_store only — no CS."""
from __future__ import annotations

from .runbooks import KIND_PAGE, _href

# Related object kinds in the same pod (edges for "also check").
RELATED = {
    "pod": ("connection-server", "gateway", "virtual-center", "esxi-host", "pool", "farm", "datastore"),
    "connection-server": ("connection-server", "gateway", "pod"),
    "gateway": ("gateway", "connection-server", "pod"),
    "virtual-center": ("virtual-center", "esxi-host", "datastore"),
    "esxi-host": ("esxi-host", "virtual-center", "datastore", "machine"),
    "datastore": ("datastore", "virtual-center", "esxi-host", "pool"),
    "pool": ("pool", "machine", "farm", "datastore"),
    "farm": ("farm", "rds-host", "pool"),
    "rds-host": ("rds-host", "farm"),
    "machine": ("machine", "pool", "esxi-host"),
    "license": ("pod", "connection-server"),
}


def _same(a, b):
    return a is not None and b is not None and str(a).lower() == str(b).lower()


def _alarm_sum(a):
    return {
        "id": a.get("id"),
        "level": a.get("level"),
        "code": a.get("code"),
        "message": a.get("message"),
        "objectKind": a.get("objectKind"),
        "objectId": a.get("objectId"),
        "objectName": a.get("objectName"),
        "podId": a.get("podId"),
        "podName": a.get("podName"),
        "href": _href(a.get("objectKind"), a.get("objectId")),
    }


def _peer(kind, oid, name, pod_id=None, extra=None):
    page = KIND_PAGE.get((kind or "").lower())
    row = {"kind": kind, "id": oid, "name": name, "podId": pod_id, "href": _href(kind, oid) if page else None}
    if extra:
        row.update(extra)
    return row


def related_alarms(alarm: dict, open_alarms: list, limit: int = 12) -> list:
    """Open alarms on the same object, then related kinds in the same pod (excluding self)."""
    aid = alarm.get("id")
    kind = (alarm.get("objectKind") or "").lower()
    oid = alarm.get("objectId")
    pod = alarm.get("podId")
    want = set(RELATED.get(kind, (kind,)))
    same_obj, related, rest = [], [], []
    for a in open_alarms:
        if a.get("id") == aid:
            continue
        if _same(a.get("objectId"), oid) and _same(a.get("objectKind"), kind):
            same_obj.append(a)
        elif _same(a.get("podId"), pod) and (a.get("objectKind") or "").lower() in want:
            related.append(a)
        elif _same(a.get("podId"), pod):
            rest.append(a)
    out = same_obj + related + rest
    rank = {"down": 0, "warn": 1}
    out.sort(key=lambda x: (rank.get(x.get("level"), 9), -(x.get("seenCount") or 0)))
    return [_alarm_sum(x) for x in out[:limit]]


def snapshot_peers(alarm: dict, pods: list, limit: int = 16) -> list:
    """Peers from the last poll snapshot for the alarm's pod (configured items stay listed)."""
    kind = (alarm.get("objectKind") or "").lower()
    oid = alarm.get("objectId")
    pod_id = alarm.get("podId")
    pod = next((p for p in pods if _same(p.get("podId"), pod_id)), None)
    if pod is None:
        return []
    out = []
    infra = pod.get("infra") or {}
    cap = pod.get("capacity") or {}

    def rows(section_kind):
        for s in infra.get("sections") or []:
            if (s.get("kind") or "").lower() != section_kind:
                continue
            for r in s.get("rows") or []:
                yield r

    if kind in ("connection-server", "gateway", "virtual-center", "esxi-host"):
        for r in rows(kind):
            rid = r.get("id") or r.get("name")
            if _same(rid, oid) or _same(r.get("name"), oid):
                continue
            out.append(_peer(kind, rid, r.get("name") or rid, pod_id,
                             {"level": r.get("level"), "status": r.get("status")}))
        if kind == "esxi-host":
            for m in (cap.get("problemMachines") or {}).get("items") or []:
                if _same(m.get("host"), alarm.get("objectName")) or _same(m.get("hostId"), oid):
                    out.append(_peer("machine", m.get("id"), m.get("name") or m.get("id"), pod_id,
                                     {"level": m.get("level"), "state": m.get("state")}))
    elif kind == "pool":
        for r in (cap.get("pools") or {}).get("items") or []:
            if _same(r.get("id"), oid):
                continue
            if r.get("level") in ("warn", "down") or (r.get("freePercent") is not None and r["freePercent"] < 20):
                out.append(_peer("pool", r.get("id"), r.get("name") or r.get("id"), pod_id,
                                 {"level": r.get("level"), "freePercent": r.get("freePercent"),
                                  "sessions": r.get("sessions")}))
        for m in (cap.get("problemMachines") or {}).get("items") or []:
            if _same(m.get("poolId"), oid) or _same(m.get("pool"), alarm.get("objectName")):
                out.append(_peer("machine", m.get("id"), m.get("name") or m.get("id"), pod_id,
                                 {"level": m.get("level"), "state": m.get("state")}))
    elif kind == "farm":
        for h in (cap.get("rdsHosts") or {}).get("items") or []:
            if _same(h.get("farmId"), oid) or _same(h.get("farm"), alarm.get("objectName")):
                out.append(_peer("rds-host", h.get("id"), h.get("name") or h.get("id"), pod_id,
                                 {"level": h.get("level")}))
    elif kind == "datastore":
        for r in (cap.get("datastores") or {}).get("items") or []:
            if _same(r.get("id"), oid):
                continue
            if r.get("level") in ("warn", "down"):
                out.append(_peer("datastore", r.get("id"), r.get("name") or r.get("id"), pod_id,
                                 {"level": r.get("level"), "freePercent": r.get("freePercent")}))
    elif kind == "machine":
        pool_id = None
        for m in (cap.get("problemMachines") or {}).get("items") or []:
            if _same(m.get("id"), oid):
                pool_id = m.get("poolId")
                break
        if pool_id:
            out.append(_peer("pool", pool_id, pool_id, pod_id))
            for m in (cap.get("problemMachines") or {}).get("items") or []:
                if _same(m.get("poolId"), pool_id) and not _same(m.get("id"), oid):
                    out.append(_peer("machine", m.get("id"), m.get("name") or m.get("id"), pod_id,
                                     {"level": m.get("level"), "state": m.get("state")}))

    # Always offer the pod
    if pod_id and not any(x.get("kind") == "pod" for x in out):
        out.insert(0, _peer("pod", pod_id, pod.get("podName") or pod_id, pod_id, {"level": pod.get("level")}))
    return out[:limit]


def blast_for(alarm: dict, open_alarms: list, pods: list) -> dict:
    related = related_alarms(alarm, open_alarms)
    peers = snapshot_peers(alarm, pods)
    return {
        "sameObject": sum(1 for a in open_alarms
                          if a.get("id") != alarm.get("id")
                          and _same(a.get("objectId"), alarm.get("objectId"))
                          and _same(a.get("objectKind"), alarm.get("objectKind"))),
        "podOpen": sum(1 for a in open_alarms if _same(a.get("podId"), alarm.get("podId"))),
        "relatedAlarms": related,
        "peers": peers,
    }
