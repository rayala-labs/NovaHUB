"""Read-only vCenter Server Appliance (VCSA) REST API client.

Reads appliance health (/api/appliance/health/*), uptime, storage partitions, vmon services and
CPU/memory monitoring stats over port 443 using the same vCenter read-only credential as vc_direct.py.
Falls back to /rest/* for vCenter 6.7 / early 7.0. Never breaks the SOAP host/cluster read."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
from urllib.parse import urlsplit

import httpx

from ..tlstrust import verify_arg
from .core import DOWN, OK, UNKNOWN, WARN

log = logging.getLogger("hhd.vc_appliance")

HEALTH_ITEMS = (
    ("system", "Overall"),
    ("applmgmt", "Appliance management"),
    ("load", "CPU / load"),
    ("mem", "Memory"),
    ("swap", "Swap"),
    ("storage", "Storage"),
    ("database-storage", "Database storage"),
    ("software-packages", "Software packages"),
)

_LEVEL = {"green": OK, "yellow": WARN, "orange": WARN, "red": DOWN, "gray": UNKNOWN}


def health_level(val):
    if not val:
        return UNKNOWN
    return _LEVEL.get(str(val).strip().lower(), UNKNOWN)


def _unwrap(data):
    """vCenter 7/8 /api/* returns values directly; /rest/* wraps them in {"value": ...}."""
    if isinstance(data, dict) and list(data.keys()) == ["value"]:
        return data["value"]
    return data


def _client(host, transport, timeout):
    return httpx.AsyncClient(verify=verify_arg(True, host), timeout=httpx.Timeout(timeout, connect=min(10.0, timeout)),
                             follow_redirects=False, transport=transport)


async def _login(client, base, username, password):
    """Sign in to VCSA REST API. Returns (session_id, prefix) where prefix is '/api' or '/rest'."""
    for path, prefix in (("/api/session", "/api"), ("/rest/com/vmware/cis/session", "/rest")):
        r = await client.post(base + path, auth=(username, password), headers={"Accept": "application/json"})
        if r.status_code == 404:
            continue
        if r.status_code in (401, 403):
            return None, prefix, f"HTTP {r.status_code} (appliance API)"
        if r.status_code >= 400:
            return None, prefix, f"HTTP {r.status_code}"
        try:
            val = _unwrap(r.json())
        except ValueError:
            val = r.text.strip().strip('"')
        if isinstance(val, str) and val:
            return val, prefix, None
        return None, prefix, "Session token not returned"
    return None, "/api", "Appliance REST API not found (404)"


async def _get(client, base, path, sid):
    try:
        r = await client.get(base + path, headers={"vmware-api-session-id": sid, "Accept": "application/json"})
    except (httpx.HTTPError, asyncio.TimeoutError) as ex:
        return None, str(ex) or type(ex).__name__
    if r.status_code in (401, 403):
        return None, f"HTTP {r.status_code}"
    if r.status_code >= 400:
        return None, f"HTTP {r.status_code}"
    try:
        return _unwrap(r.json()), None
    except ValueError:
        return None, "Invalid JSON"


def _parse_storage(raw):
    if not isinstance(raw, list):
        return [], None, None
    out = []
    worst_pct, worst_mount = None, None
    for item in raw:
        if not isinstance(item, dict):
            continue
        mount = item.get("partition") or item.get("mount") or item.get("disk") or ""
        cap = item.get("capacity")
        used = item.get("used")
        if cap is None and used is None:
            continue
        try:
            cap_f = float(cap) if cap is not None else 0.0
            used_f = float(used) if used is not None else 0.0
        except (TypeError, ValueError):
            continue
        # VCSA /api/appliance/system/storage reports capacity/used in KiB (sometimes bytes if very large)
        div = (1024 ** 3) if cap_f > 10 ** 10 else (1024 ** 2)
        cap_gb = round(cap_f / div, 1) if cap_f > 0 else None
        used_gb = round(used_f / div, 1) if used_f >= 0 else None
        pct = round(100.0 * used_f / cap_f, 1) if cap_f > 0 else None
        out.append({"partition": mount, "disk": item.get("disk"), "usedGb": used_gb, "capacityGb": cap_gb, "usedPercent": pct})
        if pct is not None and (worst_pct is None or pct > worst_pct):
            worst_pct, worst_mount = pct, mount
    out.sort(key=lambda x: -(x["usedPercent"] if x["usedPercent"] is not None else -1))
    return out, worst_pct, worst_mount


def _parse_services(raw):
    if not isinstance(raw, dict):
        return [], 0, 0, []
    rows = []
    ok_n, tot_n = 0, 0
    down_names = []
    for name, info in sorted(raw.items()):
        if not isinstance(info, dict):
            continue
        state = str(info.get("state") or "").upper()
        health = str(info.get("health") or "").upper()
        startup = str(info.get("startup_type") or "").upper()
        auto = startup == "AUTOMATIC"
        if auto:
            tot_n += 1
            healthy = state == "STARTED" and health in ("", "HEALTHY")
            if healthy:
                ok_n += 1
            else:
                down_names.append(name)
        rows.append({"name": name, "state": state or None, "health": health or None, "startup": startup or None})
    return rows, ok_n, tot_n, down_names


def _parse_monitoring(raw):
    """Extract latest cpu.util and memory % from /api/appliance/monitoring/query."""
    if not isinstance(raw, list):
        return None, None
    vals = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        nm = item.get("name")
        pts = [x for x in (item.get("data") or []) if x not in (None, "")]
        if nm and pts:
            try:
                vals[nm] = float(pts[-1])
            except (TypeError, ValueError):
                pass
    cpu = round(vals["cpu.util"], 1) if "cpu.util" in vals else None
    mem = None
    if "mem.used" in vals and "mem.total" in vals and vals["mem.total"] > 0:
        mem = round(100.0 * vals["mem.used"] / vals["mem.total"], 1)
    return cpu, mem


async def read_appliance(base_url, username, password, *, host=None, transport=None, timeout=15.0, now=None):
    """Read VCSA appliance health, uptime, storage, services and CPU/memory stats. Never raises on HTTP/permission errors."""
    base = (base_url or "").rstrip("/")
    h = host or (urlsplit(base).hostname or "")
    ts = now or dt.datetime.now(dt.timezone.utc)
    try:
        async with _client(h, transport, timeout) as client:
            sid, prefix, err = await _login(client, base, username, password)
            if not sid:
                return {"state": "error", "error": err or "Appliance sign-in failed"}
            try:
                t_end = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
                t_start = (ts - dt.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
                mon_q = (f"{prefix}/appliance/monitoring/query"
                         f"?item.names=cpu.util&item.names=mem.used&item.names=mem.total"
                         f"&item.interval=MINUTES5&item.function=AVG&item.start_time={t_start}&item.end_time={t_end}")

                health_paths = [f"{prefix}/appliance/health/{k}" for k, _ in HEALTH_ITEMS]
                results = await asyncio.gather(
                    *[_get(client, base, p, sid) for p in health_paths],
                    _get(client, base, f"{prefix}/appliance/system/uptime", sid),
                    _get(client, base, f"{prefix}/appliance/system/storage", sid),
                    _get(client, base, f"{prefix}/appliance/vmon/service", sid),
                    _get(client, base, mon_q, sid),
                )
            finally:
                try:
                    logout = "/api/session" if prefix == "/api" else "/rest/com/vmware/cis/session"
                    await client.delete(base + logout, headers={"vmware-api-session-id": sid})
                except (httpx.HTTPError, asyncio.TimeoutError):
                    pass
    except (httpx.HTTPError, asyncio.TimeoutError) as ex:
        return {"state": "error", "error": "Appliance not reachable: " + (str(ex) or type(ex).__name__)}

    n_h = len(HEALTH_ITEMS)
    health_res = results[:n_h]
    (uptime_raw, _), (storage_raw, _), (svc_raw, _), (mon_raw, _) = results[n_h:]

    health = {}
    any_ok = False
    for (k, _label), (val, herr) in zip(HEALTH_ITEMS, health_res):
        if herr is None and val is not None:
            health[k] = str(val).strip().lower()
            any_ok = True

    uptime_s = None
    uptime_d = None
    if uptime_raw is not None:
        try:
            uptime_s = int(float(uptime_raw))
            uptime_d = round(uptime_s / 86400.0, 1)
            any_ok = True
        except (TypeError, ValueError):
            pass

    storage, worst_pct, worst_mount = _parse_storage(storage_raw)
    if storage:
        any_ok = True
    services, svc_ok, svc_tot, svc_down = _parse_services(svc_raw)
    if services:
        any_ok = True
    cpu_pct, mem_pct = _parse_monitoring(mon_raw)
    if cpu_pct is not None or mem_pct is not None:
        any_ok = True

    if not any_ok:
        first_err = next((e for _, e in health_res if e), "Appliance API returned no data")
        return {"state": "forbidden" if "403" in str(first_err) else "error", "error": first_err}

    overall = health.get("system")
    return {
        "state": "ok",
        "overall": overall,
        "level": health_level(overall),
        "health": health,
        "uptimeSeconds": uptime_s,
        "uptimeDays": uptime_d,
        "cpuPercent": cpu_pct,
        "memoryPercent": mem_pct,
        "storage": storage,
        "storageMaxPercent": worst_pct,
        "storageMaxPartition": worst_mount,
        "servicesOk": svc_ok,
        "servicesTotal": svc_tot,
        "servicesDown": svc_down,
        "services": services,
        "readAt": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
