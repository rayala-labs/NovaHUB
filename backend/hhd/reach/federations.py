"""Inventory across every monitored pod and every CPA federation.

Each pod is read through its acting primary Connection Server (the service-account session: one signed-in server per pod),
each CPA federation once (one primary per federation), fully paged. Rows carry their pod and env. Global entitlements are
de-duplicated by id inside a federation only, never across federations."""
from __future__ import annotations

import asyncio
import logging

from .core import env_of
from .infra import host_of

log = logging.getLogger("hhd.federations")


async def fed_pods(horizon, server, token):
    """Pod ids (lower case) of this Connection Server's CPA federation; [] when CPA is not set up or can't be read."""
    if not hasattr(horizon, "get_cpa_federation"):
        return []
    try:
        fed = await horizon.get_cpa_federation(server, token)
    except Exception as ex:  # noqa: BLE001
        log.debug("Federation of %s unknown: %s", host_of(server), ex)
        return []
    return sorted({str(p.get("id")).lower() for p in (fed or {}).get("pods") or [] if isinstance(p, dict) and p.get("id")})


def fed_key(ids, own=None, server=None):
    return ("fed:" + ",".join(ids)) if ids else ("pod:" + str(own or host_of(server) or server or "").lower())


async def one_per_federation(horizon, brokers):
    """brokers: [(server, token, podId|None)], primary first. Returns [(server, token, key, podIds)], one broker per federation.
    A broker whose pod is already in a federation read before is skipped (same federation); a standalone pod is its own federation."""
    out, covered = [], set()
    for server, token, pid in brokers:
        if not server or not token:
            continue
        p = (pid or "").lower()
        if p and p in covered:
            continue
        ids = await fed_pods(horizon, server, token)
        k = fed_key(ids, p, server)
        if any(o[2] == k for o in out) or (ids and set(ids) & covered):
            covered.update(ids)
            continue
        covered.update(ids)
        if p:
            covered.add(p)
        out.append((server, token, k, ids))
    return out


def brokers_of(s):
    """(server, token, podId) for the signed-in primary and every signed-in pod (pod_auth_map) of a service-account session."""
    if s is None:
        return []
    prim = getattr(s, "primary_pod", None)
    out = [(s.server, s.access_token, prim[0] if prim and prim[0] and not str(prim[0]).startswith("server:") else None)]
    for pid, a in sorted((getattr(s, "pod_auth_map", None) or {}).items(), key=lambda kv: str(getattr(kv[1], "pod_name", "") or kv[0]).lower()):
        if (getattr(a, "auth_state", "") or "").lower() == "authed" and a.base_url and a.access_token:
            out.append((a.base_url, a.access_token, None if str(pid).startswith("server:") else pid))
    return out


async def per_pod(targets, fn, tag=True):
    """Run fn(server, token) on every connected target in parallel and merge the rows with podId / podName / env / restricted.
    Returns (rows, pods) where pods lists each pod's state and row count (a pod that fails never hides the others)."""
    ts = [t for t in targets if getattr(t, "connected", False)]
    got = await asyncio.gather(*(fn(t.server, t.token) for t in ts), return_exceptions=True)
    rows, pods = [], []
    for t, r in zip(ts, got):
        env = env_of(t.pod_name, t.server)
        info = {"podId": t.pod_id, "podName": t.pod_name, "env": env, "via": (host_of(t.server) or "").lower()}
        if isinstance(r, BaseException):
            pods.append({**info, "state": "error", "count": 0, "detail": type(r).__name__})
            continue
        n = 0
        for x in r or []:
            if isinstance(x, dict):
                rows.append({**x, "podId": t.pod_id, "podName": t.pod_name, "env": env, "restricted": env == "Restricted"} if tag else x)
                n += 1
        pods.append({**info, "state": "ok", "count": n})
    for t in targets:
        if not getattr(t, "connected", False):
            pods.append({"podId": t.pod_id, "podName": t.pod_name, "env": env_of(t.pod_name, None), "state": "not-connected", "count": 0})
    return rows, pods
