"""Per-pod session rows from the primary collector's poll (the same read that feeds the pod card), plus a live
refresh of one pod through its acting primary Connection Server. Pod Sessions / pool / farm / GE tabs read from here."""
from __future__ import annotations

import asyncio
import threading
import time

from .infra import host_of

GE_KEYS = ("global_desktop_entitlement_id", "global_application_entitlement_id", "global_entitlement_id")
LIVE_TIMEOUT_S = 12.0
MAX_ROWS_PER_POD = 20000

_lock = threading.Lock()
_pods: dict = {}  # pod id (lower) -> {"podId", "podName", "env", "host", "at", "raw"}
_ver = [0]  # bumped on every poll read so the SID resolver knows there are new rows


def _s(x, *keys):
    for k in keys:
        v = x.get(k) if isinstance(x, dict) else None
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def remember(pod_id, pod_name, env, host, items, now=None):
    """Keep the raw session items the poller just read for this pod (replaces the previous read)."""
    if not pod_id:
        return
    with _lock:
        _pods[str(pod_id).lower()] = {"podId": pod_id, "podName": pod_name or pod_id, "env": env, "host": (host or "").lower() or None,
                                      "at": time.time() if now is None else now, "raw": list(items or [])[:MAX_ROWS_PER_POD]}
        _ver[0] += 1


def version():
    return _ver[0]


def clear():
    with _lock:
        _pods.clear()


def known():
    with _lock:
        return [{k: v for k, v in p.items() if k != "raw"} for p in _pods.values()]


def find(key):
    """The cached pod by id or name (case-insensitive), else None."""
    k = (key or "").strip().lower()
    if not k:
        return None
    with _lock:
        p = _pods.get(k) or next((v for v in _pods.values() if str(v["podName"]).lower() == k), None)
        return dict(p) if p else None


def map_rows(raw, pod_id, pod_name, mapper, names=None):
    """Raw inventory sessions -> Session rows stamped with the pod they were read from (+ GE id, pool / farm / host names)."""
    names = names or {}
    out = []
    for it in raw or []:
        r = mapper(it, pod_id, pod_name)
        r["isRemote"] = False
        r["podId"], r["podName"] = pod_id, pod_name
        ge = next((v for v in (_s(it, k) for k in GE_KEYS) if v), None)
        if ge:
            r["globalEntitlement"] = ge
        for fld, kind in (("farmId", "farm"), ("desktopPoolId", "pool")):
            v = r.get(fld)
            if v and str(v).lower() in names.get(kind, {}):
                r["poolName"] = names[kind][str(v).lower()]
                break
        v = r.get("rdsServerId")
        if v and str(v).lower() in names.get("rds", {}):
            r["machineName"] = names["rds"][str(v).lower()]
        out.append(r)
    return out


def counts(rows):
    con = sum(1 for r in rows if str(r.get("sessionState") or "").upper() in ("CONNECTED", "ACTIVE"))
    dis = sum(1 for r in rows if str(r.get("sessionState") or "").upper() == "DISCONNECTED")
    return {"sessions": len(rows), "connected": con, "disconnected": dis}


def acting_server(pod_id, acting, servers, fallback=None):
    """URL of the pod's acting primary Connection Server: the collector's acting host matched to a configured server URL."""
    h = (acting or {}).get(str(pod_id or "").lower()) or fallback
    if not h:
        return None, None
    h = str(h).lower()
    url = next((s for s in servers or [] if (host_of(s) or "").lower() == h), None)
    return url or ("https://" + h), h


async def live_read(read, timeout=LIVE_TIMEOUT_S):
    """Run one pod read with a time limit -> (state ok|timeout|error, result, ms)."""
    t0 = time.monotonic()
    try:
        res = await asyncio.wait_for(read(), timeout)
        return "ok", res, int((time.monotonic() - t0) * 1000)
    except asyncio.TimeoutError:
        return "timeout", None, int((time.monotonic() - t0) * 1000)
    except asyncio.CancelledError:
        raise
    except Exception as ex:  # noqa: BLE001
        return "error:" + (str(ex)[:160] or type(ex).__name__), None, int((time.monotonic() - t0) * 1000)
