"""Read-only Nutanix Prism Central read: clusters, AHV hosts, VMs, storage containers and unresolved alerts.

HTTPS GET only, on the Prism Central v4 API (clustermgmt, vmm, monitoring). No writes, tasks, power or guest operations.
Certificate verification stays on (tlstrust: system and CA bundle, or a pinned leaf) and redirects are never followed, so the
account is only sent to the address that was saved. The password is not stored in a snapshot, logged, or sent to the browser.
Threat model and limits: docs/NUTANIX.md.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import os
import re
import time

import httpx

from .. import tlstrust
from ..monitoring.history import HistoryStore
from ..monitoring.store import NUTANIX
from .alarm_store import OPEN
from .alarms import new_obs, scope_of
from .checks import disabled_checks, drop_disabled
from .core import DOWN, OK, UNKNOWN, WARN, worst

log = logging.getLogger("hhd.nutanix")
SETTING = "nutanix"

MAX_BYTES = 20 * 1024 * 1024  # one answer above this is refused, not parsed
PAGE = 100                    # the v4 API maximum
MAX_PAGES = 200               # 20,000 rows per list; above that the list is marked as cut
MAX_STATS = 1000              # hosts or containers whose usage is read per pass
PARALLEL = 6
MAX_REFUSED = 10              # refused sign-ins in a row before reads stop until the credential changes or Read now
STATS_WINDOW_MIN = 15
STATS_INTERVAL_S = 60
TICK_S = 30
SIGNIN_TEXT = "Sign-in refused: the read-only account or its password is wrong. Check the credential set."

CLUSTERS = "/api/clustermgmt/v4.0/config/clusters"
HOSTS = "/api/clustermgmt/v4.0/config/hosts"
CONTAINERS = "/api/clustermgmt/v4.0/config/storage-containers"
VMS = "/api/vmm/v4.0/ahv/config/vms"
ALERTS = "/api/monitoring/v4.0/serviceability/alerts"
STATS = "/api/clustermgmt/v4.0/stats"

CLUSTER_STATS = ("hypervisorCpuUsagePpm", "aggregateHypervisorMemoryUsagePpm", "controllerAvgIoLatencyUsecs", "controllerNumIops",
                 "storageUsageBytes", "storageCapacityBytes")
HOST_STATS = ("hypervisorCpuUsagePpm", "aggregateHypervisorMemoryUsagePpm", "overallMemoryUsagePpm", "controllerAvgIoLatencyUsecs",
              "controllerNumIops")
CONTAINER_STATS = ("storageUsageBytes", "storageCapacityBytes", "storageFreeBytes")

KIND_PRISM, KIND_CLUSTER, KIND_HOST, KIND_STORAGE, KIND_ALERT = "prism-central", "nutanix-cluster", "ahv-host", "nutanix-storage", "nutanix-alert"
KINDS = (KIND_PRISM, KIND_CLUSTER, KIND_HOST, KIND_STORAGE, KIND_ALERT)
CATEGORY = "Nutanix"
OPTIONAL = (("vms", "VMs"), ("storage", "Storage"), ("alerts", "Alerts"))
_ID = re.compile(r"^[0-9A-Za-z\-]{1,64}$")


class NutanixError(Exception):
    def __init__(self, message, kind="error"):
        super().__init__(message)
        self.kind = kind  # signin | forbidden | missing | status | parse | size


# ---------------------------------------------------------------- answers
def _get(d, *path):
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _int(v):
    n = _num(v)
    return None if n is None else int(n)


def _str(v, limit=300):
    return v.strip()[:limit] or None if isinstance(v, str) else None


def _ip(v):
    return _str(_get(v, "ipv4", "value"), 64) or _str(_get(v, "ipv6", "value"), 64) or _str(_get(v, "fqdn", "value"), 253)


def _flag(v):
    return v if isinstance(v, bool) else None


def _words(v):
    """ACROPOLIS_NORMAL -> Acropolis normal. $UNKNOWN / $REDACTED -> None."""
    s = _str(v, 80)
    if not s or s.startswith("$"):
        return None
    s = s.replace("_", " ").lower()
    return s[0].upper() + s[1:]


def latest(series):
    """The newest value of a stats list [{timestamp, value}]; None when nothing was reported."""
    best = None
    for p in series if isinstance(series, list) else []:
        v = _num(_get(p, "value"))
        t = _get(p, "timestamp")
        if v is not None and isinstance(t, str) and (best is None or t > best[0]):
            best = (t, v)
    return None if best is None else best[1]


def _ppm(v):
    return None if v is None or v < 0 else round(v / 10_000.0, 1)


def _pct(used, total):
    return None if used is None or not total or total <= 0 or used < 0 else round(100.0 * used / total, 1)


def usage_level(pct, warn, crit):
    return UNKNOWN if pct is None else DOWN if pct >= crit else WARN if pct >= warn else OK


def parse_cluster(c):
    cid, name = _str(c.get("extId"), 64), _str(c.get("name"))
    if not cid or not _ID.match(cid):
        return None
    cfg = c.get("config") if isinstance(c.get("config"), dict) else {}
    functions = [str(x) for x in cfg.get("clusterFunction") or [] if isinstance(x, str)]
    ft = cfg.get("faultToleranceState") if isinstance(cfg.get("faultToleranceState"), dict) else {}
    return {"id": cid, "name": name or cid, "prismCentral": "PRISM_CENTRAL" in functions,
            "version": _str(_get(cfg, "buildInfo", "version"), 80),
            "hypervisors": [str(x)[:20] for x in cfg.get("hypervisorTypes") or [] if isinstance(x, str) and not x.startswith("$")],
            "nodes": _int(_get(c, "nodes", "numberOfNodes")), "vmCount": _int(c.get("vmCount")),
            "redundancyFactor": _int(cfg.get("redundancyFactor")), "available": _flag(cfg.get("isAvailable")),
            "operationMode": _words(cfg.get("operationMode")),
            "faultTolerance": _int(ft.get("currentMaxFaultTolerance")), "faultToleranceWanted": _int(ft.get("desiredMaxFaultTolerance")),
            "address": _ip(_get(c, "network", "externalAddress"))}


def parse_host(h):
    hid = _str(h.get("extId"), 64)
    if not hid or not _ID.match(hid):
        return None
    hv = h.get("hypervisor") if isinstance(h.get("hypervisor"), dict) else {}
    cvm = h.get("controllerVm") if isinstance(h.get("controllerVm"), dict) else {}
    state = _str(hv.get("state"), 80) or ""
    maint = "MAINTENANCE" in state.upper() or cvm.get("isInMaintenanceMode") is True \
        or (_str(h.get("maintenanceState"), 60) or "normal").lower() not in ("normal", "not_in_maintenance")
    mem, boot, hz = _int(h.get("memorySizeBytes")), _int(h.get("bootTimeUsecs")), _int(h.get("cpuCapacityHz"))
    ip = _ip(hv.get("externalAddress"))
    return {"id": hid, "name": _str(h.get("hostName")) or ip or hid, "clusterId": _str(_get(h, "cluster", "uuid"), 64),
            "cluster": _str(_get(h, "cluster", "name")), "ip": ip, "cvmIp": _ip(cvm.get("externalAddress")),
            "hypervisor": _str(hv.get("type"), 20), "version": _str(hv.get("fullName"), 120), "vmCount": _int(hv.get("numberOfVms")),
            "state": _words(state), "connection": _str(hv.get("acropolisConnectionState"), 40), "maintenance": maint,
            "degraded": _flag(h.get("isDegraded")), "rebootPending": _flag(h.get("isRebootPending")), "nodeStatus": _str(h.get("nodeStatus"), 40),
            "model": _str(h.get("blockModel"), 80), "serial": _str(h.get("blockSerial"), 80), "cpuModel": _str(h.get("cpuModel"), 120),
            "sockets": _int(h.get("numberOfCpuSockets")), "cores": _int(h.get("numberOfCpuCores")), "threads": _int(h.get("numberOfCpuThreads")),
            "cpuGhz": None if not hz else round(hz / 1e9, 1), "memoryGb": None if not mem else round(mem / 1024 ** 3, 1),
            "bootEpoch": None if not boot or boot <= 0 else boot // 1_000_000}


def parse_vm(v, clusters, hosts):
    vid = _str(v.get("extId"), 64)
    if not vid:
        return None
    sockets, per, mem = _int(v.get("numSockets")), _int(v.get("numCoresPerSocket")), _int(v.get("memorySizeBytes"))
    gt = v.get("guestTools") if isinstance(v.get("guestTools"), dict) else {}
    cid, hid = _str(_get(v, "cluster", "extId"), 64), _str(_get(v, "host", "extId"), 64)
    installed = _flag(gt.get("isInstalled"))
    return {"id": vid, "name": _str(v.get("name")) or vid, "power": _words(v.get("powerState")),
            "clusterId": cid, "cluster": (clusters.get(cid) or {}).get("name"), "host": (hosts.get(hid) or {}).get("name"),
            "vcpus": None if sockets is None else sockets * (per or 1), "memoryGb": None if not mem else round(mem / 1024 ** 3, 1),
            "guestTools": None if installed is None else "Not installed" if not installed else
            "Not reachable" if gt.get("isReachable") is False else "OK", "guestToolsVersion": _str(gt.get("version"), 60),
            "guestOs": _str(gt.get("guestOsVersion"), 120)}


def _fill(text, params):
    """Prism alert text carries {name} placeholders; the values come from the alert's own parameters."""
    vals = {}
    for p in params if isinstance(params, list) else []:
        n, v = _str(_get(p, "paramName"), 100), _get(p, "paramValue")
        if n and isinstance(v, dict):
            x = next((v[k] for k in ("stringValue", "intValue", "boolValue") if k in v), None)
            if isinstance(x, (str, int, bool)):
                vals[n] = str(x)[:300]
    return re.sub(r"\{(\w{1,100})\}", lambda m: vals.get(m.group(1), m.group(0)), text)


def parse_alert(a, clusters):
    aid = _str(a.get("extId"), 64)
    if not aid or a.get("isResolved") is True:
        return None
    sev = (_str(a.get("severity"), 20) or "").upper()
    title, msg = _str(a.get("title"), 300) or _str(a.get("alertType"), 100) or "Alert", _str(a.get("message"), 1000)
    cid = _str(a.get("clusterUUID"), 64)
    src = a.get("sourceEntity") if isinstance(a.get("sourceEntity"), dict) else {}
    return {"id": aid, "title": _fill(title, a.get("parameters")), "message": None if msg is None else _fill(msg, a.get("parameters"))[:1000],
            "severity": _words(sev), "level": {"CRITICAL": DOWN, "WARNING": WARN, "INFO": OK}.get(sev, UNKNOWN),
            "acknowledged": _flag(a.get("isAcknowledged")), "createdAt": _str(a.get("creationTime"), 40), "updatedAt": _str(a.get("lastUpdatedTime"), 40),
            "clusterId": cid, "cluster": (clusters.get(cid) or {}).get("name"), "entity": _str(src.get("name")), "entityType": _words(src.get("type"))}


def cluster_level(c):
    if c.get("available") is False:
        return DOWN, "Not available"
    have, want = c.get("faultTolerance"), c.get("faultToleranceWanted")
    if have is not None and want is not None and have < want:
        return WARN, f"Fault tolerance {have} of {want}"
    return (OK, "Available") if c.get("available") is True else (UNKNOWN, "Not reported")


def host_level(h):
    if (h.get("connection") or "").upper() == "DISCONNECTED":
        return DOWN, "Disconnected"
    if h.get("degraded") is True:
        return DOWN, "Degraded"
    if h.get("maintenance"):
        return WARN, "Maintenance"
    if (h.get("nodeStatus") or "NORMAL").upper() in ("TO_BE_REMOVED", "OK_TO_BE_REMOVED"):
        return WARN, "Being removed"
    if (h.get("connection") or "").upper() == "CONNECTED" or (h.get("nodeStatus") or "").upper() == "NORMAL":
        return OK, "Reboot pending" if h.get("rebootPending") else "Connected"
    return UNKNOWN, "Not reported"


# ---------------------------------------------------------------- HTTP
def _client(host, transport, timeout, user, password):
    kw = {"transport": transport} if transport is not None else {"verify": tlstrust.verify_arg(True, host)}
    return httpx.AsyncClient(timeout=timeout, follow_redirects=False, auth=httpx.BasicAuth(user, password),
                             headers={"Accept": "application/json"}, trust_env=False, **kw)


async def _fetch(client, base, path, params=None):
    async with client.stream("GET", base.rstrip("/") + path, params=params) as r:
        if r.status_code == 401:
            raise NutanixError(SIGNIN_TEXT, "signin")
        if r.status_code == 403:
            raise NutanixError("The account isn't allowed to read this. It needs the Prism Viewer role.", "forbidden")
        if r.status_code == 404:
            raise NutanixError("The v4 API isn't available at this address. Prism Central pc.2024.3 or later is needed.", "missing")
        if r.status_code != 200:
            raise NutanixError(f"Prism Central answered HTTP {r.status_code}", "status")
        size, parts = 0, []
        async for chunk in r.aiter_bytes():
            size += len(chunk)
            if size > MAX_BYTES:
                raise NutanixError("Prism Central answer too large", "size")
            parts.append(chunk)
    try:
        doc = json.loads(b"".join(parts))
    except ValueError:
        raise NutanixError("Prism Central answer was not JSON", "parse") from None
    if not isinstance(doc, dict):
        raise NutanixError("Prism Central answer was not understood", "parse")
    return doc


async def _list(client, base, path, params=None):
    """Every page of a list. Returns (rows, cut)."""
    rows, page = [], 0
    while page < MAX_PAGES:
        doc = await _fetch(client, base, path, {**(params or {}), "$page": page, "$limit": PAGE})
        data = doc.get("data")
        if data is None:
            data = []
        if not isinstance(data, list):
            raise NutanixError("Prism Central list was not understood", "parse")
        rows += [x for x in data if isinstance(x, dict)]
        total = _int(_get(doc, "metadata", "totalAvailableResults"))
        page += 1
        if not data or (total is not None and page * PAGE >= total) or (total is None and len(data) < PAGE):
            return rows, False
    return rows, True


async def _stats(client, base, path, fields, now):
    """Newest value per field, or {} when this object's usage couldn't be read (a refused sign-in still ends the pass)."""
    iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    params = {"$startTime": iso(now - dt.timedelta(minutes=STATS_WINDOW_MIN)), "$endTime": iso(now),
              "$samplingInterval": STATS_INTERVAL_S, "$statType": "AVG", "$select": ",".join(fields)}
    for attempt in (0, 1):
        try:
            data = (await _fetch(client, base, path, params)).get("data")
            return {f: latest(_get(data, f)) for f in fields}
        except NutanixError as ex:
            if ex.kind == "signin":
                raise
            if attempt == 0 and ex.kind == "status":
                params.pop("$select")  # some versions refuse $select on stats; read the whole object once
                continue
            log.debug("Nutanix usage not read (%s): %s", path, ex)
            return {}
        except httpx.TimeoutException:
            return {}
    return {}


async def check(base, user, password, *, host, transport=None, timeout=20.0):
    """Settings > Test: one signed-in GET. Returns the number of clusters the account can see."""
    async with _client(host, transport, timeout, user, password) as client:
        doc = await _fetch(client, base, CLUSTERS, {"$page": 0, "$limit": 1})
        total = _int(_get(doc, "metadata", "totalAvailableResults"))
        return total if total is not None else len(doc.get("data") or [])


async def read_prism(base, user, password, *, host, transport=None, timeout=20.0, now=None):
    """One read-only pass. Clusters and hosts must answer; VMs, storage and alerts are reported per section when they can't be read."""
    now = now or dt.datetime.now(dt.timezone.utc)
    errors, cut = {}, []
    async with _client(host, transport, timeout, user, password) as client:
        raw, c_cut = await _list(client, base, CLUSTERS)
        clusters = [x for x in (parse_cluster(c) for c in raw) if x]
        by_id = {c["id"]: c for c in clusters}
        raw, h_cut = await _list(client, base, HOSTS)
        hosts = [x for x in (parse_host(h) for h in raw) if x]
        for h in hosts:
            h["cluster"] = h["cluster"] or (by_id.get(h["clusterId"]) or {}).get("name")
        cut += [n for n, y in (("Clusters", c_cut), ("AHV Hosts", h_cut)) if y]
        hosts_by_id = {h["id"]: h for h in hosts}

        async def section(key, label, path, parse, params=None):
            try:
                rows, was_cut = await _list(client, base, path, params)
            except NutanixError as ex:
                if ex.kind == "signin":
                    raise
                errors[key] = str(ex)
                return None
            except httpx.HTTPError as ex:
                errors[key] = "Not read: " + (str(ex) or type(ex).__name__)[:200]
                return None
            if was_cut:
                cut.append(label)
            return [x for x in (parse(r) for r in rows) if x]

        def container(s):
            sid = _str(s.get("containerExtId"), 64) or _str(s.get("extId"), 64)
            if not sid or not _ID.match(sid) or s.get("isInternal") is True:
                return None
            cid = _str(s.get("clusterExtId"), 64)
            return {"id": sid, "name": _str(s.get("name")) or sid, "clusterId": cid,
                    "cluster": _str(s.get("clusterName")) or (by_id.get(cid) or {}).get("name"), "maxBytes": _int(s.get("maxCapacityBytes")),
                    "replicationFactor": _int(s.get("replicationFactor")), "compression": _flag(s.get("isCompressionEnabled")),
                    "encrypted": _flag(s.get("isEncrypted"))}

        vms = await section("vms", "VMs", VMS, lambda v: parse_vm(v, by_id, hosts_by_id))
        storage = await section("storage", "Storage", CONTAINERS, container)
        alerts = await section("alerts", "Alerts", ALERTS, lambda a: parse_alert(a, by_id), {"$filter": "isResolved eq false"})

        gate = asyncio.Semaphore(PARALLEL)

        async def usage(row, path, fields, apply):
            async with gate:
                apply(row, await _stats(client, base, path, fields, now))

        def on_cluster(c, s):
            used, cap = s.get("storageUsageBytes"), s.get("storageCapacityBytes")
            c.update(cpuPercent=_ppm(s.get("hypervisorCpuUsagePpm")), memoryPercent=_ppm(s.get("aggregateHypervisorMemoryUsagePpm")),
                     latencyMs=_ms(s.get("controllerAvgIoLatencyUsecs")), iops=_int(s.get("controllerNumIops")),
                     usedBytes=_int(used), capacityBytes=_int(cap), storagePercent=_pct(used, cap))

        def on_host(h, s):
            mem = s.get("aggregateHypervisorMemoryUsagePpm")
            h.update(cpuPercent=_ppm(s.get("hypervisorCpuUsagePpm")), memoryPercent=_ppm(s.get("overallMemoryUsagePpm") if mem is None else mem),
                     latencyMs=_ms(s.get("controllerAvgIoLatencyUsecs")), iops=_int(s.get("controllerNumIops")))

        def on_container(x, s):
            used, free = s.get("storageUsageBytes"), s.get("storageFreeBytes")
            cap = s.get("storageCapacityBytes") or x.get("maxBytes")
            if cap is None and used is not None and free is not None:
                cap = used + free
            x.update(usedBytes=_int(used), capacityBytes=_int(cap), usedPercent=_pct(used, cap))

        jobs = [usage(c, f"{STATS}/clusters/{c['id']}", CLUSTER_STATS, on_cluster) for c in clusters if not c["prismCentral"]]
        jobs += [usage(h, f"{STATS}/clusters/{h['clusterId']}/hosts/{h['id']}", HOST_STATS, on_host)
                 for h in hosts[:MAX_STATS] if h["clusterId"] and _ID.match(h["clusterId"])]
        jobs += [usage(x, f"{STATS}/storage-containers/{x['id']}", CONTAINER_STATS, on_container) for x in (storage or [])[:MAX_STATS]]
        tasks = [asyncio.ensure_future(j) for j in jobs]
        try:
            await asyncio.gather(*tasks)
        finally:
            for t in tasks:
                t.cancel()
    pc = next((c for c in clusters if c["prismCentral"]), None)
    return {"version": pc["version"] if pc else None, "clusters": [c for c in clusters if not c["prismCentral"]], "hosts": hosts,
            "vms": vms, "storage": storage, "alerts": alerts, "errors": errors, "cut": cut, "readAt": now.strftime("%Y-%m-%dT%H:%M:%SZ")}


def _ms(usecs):
    return None if usecs is None or usecs < 0 else round(usecs / 1000.0, 2)


# ---------------------------------------------------------------- service
def pod_id_of(host):
    return "nutanix:" + (host or "").lower()


class NutanixService:
    """Reads each enabled Prism Central at most once per ReadIntervalSeconds and keeps the last good answer (memory and disk)."""

    def __init__(self, reach, components, directory, base_dir=None, transport=None, now=None, settings=None, alarms=None, history=None):
        self.reach, self.o = reach, getattr(reach, "Nutanix", None)
        self.components, self.directory, self.base_dir, self.transport = components, directory, base_dir, transport
        self.settings, self.alarms, self.history = settings, alarms, history
        self._now = now or time.time
        self._snap, self._err, self._last, self._locks = {}, {}, {}, {}
        self._refused, self._stop, self._streak = {}, {}, {}
        self._load()

    # ---- settings
    def cfg(self):
        base = {"enabled": bool(getattr(self.o, "Enabled", True)), "readIntervalSeconds": getattr(self.o, "ReadIntervalSeconds", 240),
                "timeoutSeconds": getattr(self.o, "TimeoutSeconds", 20)}
        raw = None if self.settings is None else self.settings.get_setting(SETTING)
        if raw and raw[0]:
            try:
                saved = json.loads(raw[0])
            except ValueError:
                saved = None
            if isinstance(saved, dict):
                base.update({k: saved[k] for k in base if k in saved})
        return {"enabled": bool(base["enabled"]), "readIntervalSeconds": min(3600, max(60, int(base["readIntervalSeconds"] or 240))),
                "timeoutSeconds": min(60, max(5, int(base["timeoutSeconds"] or 20)))}

    def enabled(self):
        return self.cfg()["enabled"]

    def save(self, body, by, now_utc):
        if self.settings is None:
            return None, "Settings can't be saved on this server."
        cur = self.cfg()
        try:
            item = {"enabled": bool(body.get("enabled", cur["enabled"])),
                    "readIntervalSeconds": int(body.get("readIntervalSeconds", cur["readIntervalSeconds"])),
                    "timeoutSeconds": int(body.get("timeoutSeconds", cur["timeoutSeconds"]))}
        except (TypeError, ValueError):
            return None, "Interval and timeout must be numbers."
        if not 60 <= item["readIntervalSeconds"] <= 3600 or not 5 <= item["timeoutSeconds"] <= 60:
            return None, "Interval is 60 to 3600 seconds. Timeout is 5 to 60 seconds."
        self.settings.set_setting(SETTING, json.dumps(item, separators=(",", ":")), by, now_utc)
        self._last = {}  # read on the next pass, not after the old interval
        return item, None

    def _components(self, enabled_only=False):
        return [c for c in self.components.list() if c.get("kind") == NUTANIX and c.get("host") and (c.get("enabled") or not enabled_only)]

    def _error(self, key):
        """The current problem: only when it is newer than the last good read."""
        snap, e = self._snap.get(key), self._err.get(key)
        return e if e and (snap is None or e["epoch"] >= snap["readEpoch"]) else None

    def view(self):
        rows = []
        for c in self._components():
            key = self._key(c["host"])
            snap, e = self._snap.get(key), self._error(key)
            rows.append({"name": c.get("name") or c["host"], "host": c["host"], "monitored": bool(c.get("enabled")),
                         "clusters": len(snap["clusters"]) if snap else 0, "hosts": len(snap["hosts"]) if snap else 0,
                         "vms": len(snap.get("vms") or []) if snap else 0, "readAt": snap["readAt"] if snap else None,
                         "error": e["message"] if e else None, "stopped": bool(e and e.get("stopped")),
                         "notes": self._notes(snap)})
        return {**self.cfg(), "prismCentrals": rows}

    @staticmethod
    def _notes(snap):
        if not snap:
            return []
        errs = snap.get("errors") or {}
        return [f"{label}: {errs[k]}" for k, label in OPTIONAL if k in errs] + [f"{n}: only the first {MAX_PAGES * PAGE:,} rows are shown." for n in snap.get("cut") or []]

    # ---- thresholds (the same ones the ESXi, server and datastore checks use)
    def _limits(self):
        t = getattr(self.reach, "Thresholds", None)
        g = lambda n, d: float(getattr(t, n, d) or d)  # noqa: E731
        return {"cpu": (g("ServerCpuWarnPercent", 80), g("ServerCpuCriticalPercent", 90)),
                "memory": (g("ServerMemoryWarnPercent", 80), g("ServerMemoryCriticalPercent", 90)),
                "free": g("DatastoreFreePercentMin", 10), "sustain": max(2, min(10, int(g("SustainSamples", 3))))}

    def _storage_level(self, used):
        """The datastore free-space limit: below it is a warning, below half of it is down (AOS stops writes when it runs full)."""
        free = self._limits()["free"]
        return UNKNOWN if used is None else DOWN if 100 - used < free / 2 else WARN if 100 - used < free else OK

    # ---- page
    def data(self, now=None):
        """Every configured Prism Central and its rows. One that doesn't answer keeps its last good rows, marked with their age."""
        now = self._now() if now is None else now
        lim, on = self._limits(), self.enabled()
        out = {"enabled": on, "prismCentrals": [], "clusters": [], "hosts": [], "vms": [], "storage": [], "alerts": []}
        for c in self._components(enabled_only=True):
            key = self._key(c["host"])
            snap, e = self._snap.get(key), self._error(key)
            base = {"source": c.get("name") or c["host"], "sourceHost": c["host"], "env": c.get("env") or "",
                    "stale": bool(e), "ageMin": int(max(0, now - snap["readEpoch"]) // 60) if snap else None}
            out["prismCentrals"].append({**base, "id": c["id"], "url": c["url"], "version": snap.get("version") if snap else None,
                                         "level": DOWN if e else OK if snap else UNKNOWN,
                                         "status": "Unreachable" if e and e.get("kind") != "account" else "Sign-in" if e else "OK" if snap else
                                         "Waiting for the first read" if on else "Read is off",
                                         "readAt": snap["readAt"] if snap else None, "error": e["message"] if e else None, "notes": self._notes(snap)})
            if not snap:
                continue
            for x in snap["clusters"]:
                lv, word = cluster_level(x)
                out["clusters"].append({**x, **base, "level": worst(lv, self._storage_level(x.get("storagePercent"))), "status": word,
                                        "cpuLevel": usage_level(x.get("cpuPercent"), *lim["cpu"]),
                                        "memoryLevel": usage_level(x.get("memoryPercent"), *lim["memory"])})
            for x in snap["hosts"]:
                lv, word = host_level(x)
                boot = x.get("bootEpoch")
                out["hosts"].append({**x, **base, "level": lv, "status": word, "uptimeDays": None if not boot else round(max(0, now - boot) / 86400.0, 1),
                                     "cpuLevel": usage_level(x.get("cpuPercent"), *lim["cpu"]),
                                     "memoryLevel": usage_level(x.get("memoryPercent"), *lim["memory"])})
            for x in snap.get("vms") or []:
                out["vms"].append({**x, **base, "level": OK if x.get("power") == "On" else UNKNOWN})
            for x in snap.get("storage") or []:
                out["storage"].append({**x, **base, "level": self._storage_level(x.get("usedPercent"))})
            for x in snap.get("alerts") or []:
                out["alerts"].append({**x, **base})
        return out

    # ---- reading
    @staticmethod
    def _key(h):
        return (h or "").lower()

    async def read_now(self):
        """Settings > Prism Central > Read now: one read of every monitored Prism Central, ignoring the interval."""
        if self.enabled():
            await self.run_once(force=True)

    async def refresh(self, force=False):
        """Reads what is due. Returns the host keys that were attempted."""
        if not self.enabled():
            return set()
        due = self._components(enabled_only=True)
        done = await asyncio.gather(*(self._refresh_one(c, force) for c in due))
        return {self._key(c["host"]) for c, d in zip(due, done) if d}

    async def _refresh_one(self, c, force):
        key = self._key(c["host"])
        async with self._locks.setdefault(key, asyncio.Lock()):
            if not force and self._now() - self._last.get(key, 0) < self.cfg()["readIntervalSeconds"]:
                return False
            self._last[key] = self._now()
            try:
                await self._read_one(c, key, force)
            except Exception as ex:  # noqa: BLE001 - one Prism Central never stops the others
                self._fail(key, f"Read failed ({type(ex).__name__}).")
            return True

    async def _read_one(self, c, key, force):
        cred, note = self.directory.credential_for(c)
        if cred is None:
            return self._fail(key, note or "No read-only account is saved for this Prism Central.", kind="account")
        user, pw, _src = cred
        fp = hashlib.sha256(f"{user}\0{pw}".encode("utf-8")).hexdigest()  # memory only: tells a changed credential from the same one
        st = self._stop.get(key)
        if st is not None:
            if st == fp and not force:
                return None  # stopped: no more sign-in attempts with this credential
            self._stop.pop(key, None)
            self._refused[key] = 0 if st != fp else MAX_REFUSED - 1
        per = float(self.cfg()["timeoutSeconds"])
        total = int(min(600, max(120, 10 * per)))
        try:
            snap = await asyncio.wait_for(read_prism(c["url"], user, pw, host=c["host"], transport=self.transport, timeout=per,
                                                     now=dt.datetime.fromtimestamp(self._now(), dt.timezone.utc)), total)
        except asyncio.TimeoutError:
            return self._fail(key, f"Prism Central read did not finish in {total} s; last good data kept.")
        except NutanixError as ex:
            return self._fail(key, str(ex), refused=ex.kind == "signin", fp=fp, kind="account" if ex.kind in ("signin", "forbidden") else "error")
        except httpx.HTTPError as ex:
            from ..monitoring.service import cert_message
            return self._fail(key, cert_message("Not reachable: " + (str(ex) or type(ex).__name__), bool(c.get("pin")))[:300])
        old = self._snap.get(key) or {}
        for k, _label in OPTIONAL:
            if snap[k] is None and old.get(k) is not None:
                snap[k] = old[k]  # keep the last good rows of a list that couldn't be read this time
        snap.update(name=c["name"], pc=c["host"], readEpoch=self._now())
        self._snap[key] = snap
        for d in (self._err, self._refused, self._stop):
            d.pop(key, None)
        self._save(key, snap)
        return None

    def _fail(self, key, message, refused=False, fp=None, kind="error"):
        err = {"epoch": self._now(), "message": message, "kind": kind}
        if refused:
            n = self._refused[key] = self._refused.get(key, 0) + 1
            if n >= MAX_REFUSED:
                self._stop[key] = fp
                err.update(message=f"{message} Reads stopped after {MAX_REFUSED} refused sign-ins.", stopped=True)
        log.warning("Nutanix read failed for %s: %s", key, err["message"])
        self._err[key] = err

    def forget(self, host):
        """A deleted Prism Central leaves no kept data."""
        key = self._key(host)
        for d in (self._snap, self._err, self._last, self._refused, self._stop):
            d.pop(key, None)
        self._streak = {k: v for k, v in self._streak.items() if k[0] != key}
        if self.base_dir:
            try:
                os.remove(self._path(key))
            except OSError:
                pass

    # ---- alarms and history
    def _sustained(self, key, kind, oid, metric, pct, limits, need):
        """The level a CPU / memory value has held for `need` reads in a row (one busy sample is not an alarm)."""
        k = (key, kind, oid, metric)
        run = (self._streak.get(k) or [])[-(need - 1):] + [pct]
        self._streak[k] = run
        if len(run) < need or any(v is None for v in run):
            return OK
        return usage_level(min(run), *limits)

    def evaluate(self, c, sustain=True):
        """(observations, covered scopes) for one Prism Central after a read. A failed read only judges reachability."""
        key, host = self._key(c["host"]), c["host"]
        pid, name = pod_id_of(host), c.get("name") or host
        o = lambda kind, oid, oname, code, lv, msg: new_obs(pid, name, CATEGORY, kind, oid, oname, code, lv, msg)  # noqa: E731
        covered, obs, e, snap = {scope_of(pid, KIND_PRISM)}, [], self._error(key), self._snap.get(key)
        if e:
            code = "sign-in" if e.get("kind") == "account" else "unreachable"
            word = "can't be read" if code == "sign-in" else "not reachable"
            obs.append(o(KIND_PRISM, host, name, code, DOWN, f"Prism Central {name} {word}: {e['message'].replace('Not reachable: ', '')}"))
            return obs, covered
        if not snap:
            return obs, set()
        covered |= {scope_of(pid, KIND_CLUSTER), scope_of(pid, KIND_HOST)}
        lim = self._limits()
        for x in snap["clusters"]:
            lv, word = cluster_level(x)
            if lv in (WARN, DOWN):
                obs.append(o(KIND_CLUSTER, x["id"], x["name"], "status", lv, f"Nutanix cluster {x['name']}: {word.lower()}"))
            slv = self._storage_level(x.get("storagePercent"))
            if slv in (WARN, DOWN):
                obs.append(o(KIND_CLUSTER, x["id"], x["name"], "storage", slv, f"Nutanix cluster {x['name']} storage {x['storagePercent']:g}% used"))
        for x in snap["hosts"]:
            lv, word = host_level(x)
            if lv == DOWN:  # maintenance is planned work: shown on the page, not alarmed
                obs.append(o(KIND_HOST, x["id"], x["name"], "status", lv, f"AHV host {x['name']} ({x.get('cluster') or 'no cluster'}): {word.lower()}"))
            for metric, field, label in (("cpu", "cpuPercent", "CPU"), ("memory", "memoryPercent", "memory")):
                if not sustain:
                    continue
                mlv = self._sustained(key, "host", x["id"], metric, x.get(field), lim[metric], lim["sustain"])
                if mlv in (WARN, DOWN) and not x.get("maintenance"):
                    obs.append(o(KIND_HOST, x["id"], x["name"], metric, mlv, f"AHV host {x['name']} {label} {x[field]:g}% for {lim['sustain']} reads"))
        errs = snap.get("errors") or {}
        if "storage" not in errs:
            covered.add(scope_of(pid, KIND_STORAGE))
            for x in snap.get("storage") or []:
                lv = self._storage_level(x.get("usedPercent"))
                if lv in (WARN, DOWN):
                    obs.append(o(KIND_STORAGE, x["id"], x["name"], "free-space", lv,
                                 f"Storage container {x['name']} ({x.get('cluster') or name}): {100 - x['usedPercent']:.1f}% free"))
        if "alerts" not in errs:
            covered.add(scope_of(pid, KIND_ALERT))
            for x in snap.get("alerts") or []:
                if x["level"] == DOWN and x.get("acknowledged") is not True:  # critical and not acknowledged in Prism; the page lists the rest
                    where = f" ({x['cluster']})" if x.get("cluster") else ""
                    obs.append(o(KIND_ALERT, x["id"], x.get("entity") or x["title"], "critical", DOWN, f"Prism{where}: {x['message'] or x['title']}"))
        return obs, covered

    def _samples(self, c):
        key = self._key(c["host"])
        out = [(HistoryStore.key("nutanix", c["host"], "up"), 0 if self._error(key) else 1)]
        snap = self._snap.get(key)
        if snap and not self._error(key):
            for kind, rows, fields in (("ntnx-cluster", snap["clusters"], (("cpu", "cpuPercent"), ("mem", "memoryPercent"), ("storage", "storagePercent"))),
                                       ("ahv", snap["hosts"], (("cpu", "cpuPercent"), ("mem", "memoryPercent")))):
                out += [(HistoryStore.key(kind, x["id"], m), x[f]) for x in rows for m, f in fields if x.get(f) is not None]
        return out

    async def run_once(self, force=False):
        read = await self.refresh(force)
        comps = self._components(enabled_only=True) if self.enabled() else []
        known = {pod_id_of(c["host"]) for c in comps}
        obs, covered, samples = [], set(), []
        for c in comps:
            if self._key(c["host"]) in read:
                a, b = self.evaluate(c)
                obs += a
                covered |= b
                samples += self._samples(c)
        if self.alarms is not None:
            from ..monitoring.ignores import drop_ignored
            now = dt.datetime.now(dt.timezone.utc)
            for a in self.alarms.list(OPEN, None, None, 10_000):
                if a["objectKind"] in KINDS and a["podId"] not in known:
                    covered.add(a["scope"])  # removed, turned off, or the read is off
            if covered:
                self.alarms.apply(drop_ignored(drop_disabled(obs, disabled_checks(self.alarms))), covered, now)
            if self.history is not None and samples:
                self.history.record(samples, int(now.timestamp() * 1000))
        return read

    async def run(self):
        """Background job. The first pass waits a little so start-up isn't slowed; Teams alerts go out with the component check."""
        await asyncio.sleep(15)
        from ..perf import JOBS
        while True:
            try:
                with JOBS.track("Nutanix read"):
                    await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                log.warning("Nutanix pass failed: %s", type(ex).__name__)
            await asyncio.sleep(TICK_S)

    # ---- disk: last good answer per Prism Central, so a restart keeps the rows and their age
    def _path(self, key):
        return os.path.join(self.base_dir, re.sub(r"[^a-z0-9.\-]", "_", key) + ".json")

    def _save(self, key, snap):
        if not self.base_dir:
            return
        try:
            os.makedirs(self.base_dir, exist_ok=True)
            tmp = self._path(key) + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(snap, f)
            os.replace(tmp, self._path(key))
        except OSError as ex:
            log.warning("Nutanix snapshot not saved: %s", ex)

    def _load(self):
        if not self.base_dir or not os.path.isdir(self.base_dir):
            return
        for fn in os.listdir(self.base_dir):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(self.base_dir, fn), encoding="utf-8") as f:
                    snap = json.load(f)
                if isinstance(snap["clusters"], list) and isinstance(snap["hosts"], list) and isinstance(snap["readEpoch"], (int, float)):
                    self._snap[self._key(snap["pc"])] = snap
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                log.warning("Nutanix snapshot %s skipped", fn)
