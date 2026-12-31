"""Direct vCenter read for ESXi host CPU / memory / hardware sensors, cluster HA / DRS and host identity.

Read-only vSphere SOAP calls on /sdk: RetrieveServiceContent, Login, CreateContainerView, RetrievePropertiesEx, DestroyView,
Logout. No writes, tasks or guest operations. Certificate verification stays on (tlstrust: system and CA bundle, or a pinned
leaf). The password is used for Login only: it is not stored in a snapshot, logged, or sent to the browser.
Off by default (Reach:VCenterDirect:Enabled). Threat model and rollout: docs/VCENTER-DIRECT.md.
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
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

import httpx

from .. import tlstrust
from ..monitoring.directory import same_host
from ..monitoring.store import VCENTER
from .core import AV_OK, DOWN, OK, UNKNOWN, WARN, worst
from .infra import K_ESX, K_VC, ReachInfraService

log = logging.getLogger("hhd.vcenter-direct")
SETTING = "vcenter-direct"

HEALTH_LEVEL = {"green": OK, "yellow": WARN, "red": DOWN}
MAX_BYTES = 20 * 1024 * 1024  # a vCenter answer above this is refused, not parsed
HOST_PROPS = [
    "name", "parent", "runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode", "summary.overallStatus",
    "summary.quickStats.overallCpuUsage", "summary.quickStats.overallMemoryUsage", "summary.quickStats.uptime",
    "hardware.cpuInfo.numCpuCores", "hardware.cpuInfo.hz", "hardware.memorySize", "hardware.systemInfo.model", "hardware.systemInfo.vendor",
    "hardware.systemInfo.serialNumber",
    "config.product.version", "config.product.build", "runtime.bootTime", "vm", "config.network.vnic",
    "runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo",
]
CLUSTER_PROPS = ["name", "configurationEx"]
HOST_PROPS_FALLBACK = [p for p in HOST_PROPS if p != "runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo"]
ENVELOPE = ('<?xml version="1.0" encoding="UTF-8"?>'
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>')
SIGNIN_FAULTS = ("InvalidLogin", "NotAuthenticated")
SIGNIN_TEXT = "Sign-in refused: the read-only account or its password is wrong. Check the credential set."
MAX_REFUSED = 10  # refused sign-ins in a row before reads for that vCenter stop (one alarm; no more attempts until the credential changes or Read now)


class VcDirectError(Exception):
    def __init__(self, message, kind="error"):
        super().__init__(message)
        self.kind = kind  # signin | fault | parse | size


def _local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(el, name):
    if el is None:
        return None
    for c in el:
        if _local(c.tag) == name:
            return c
    return None


def _text(el):
    if el is None or el.text is None:
        return None
    t = el.text.strip()
    return t or None


def _int(el):
    t = _text(el) if hasattr(el, "tag") else el
    try:
        return int(t) if t is not None else None
    except (TypeError, ValueError):
        return None


def _bool(el):
    t = _text(el)
    return None if t is None else t.lower() == "true"


def _call(name, mtype, mid, inner=""):
    return f'<vim25:{name}><vim25:_this type="{mtype}">{escape(mid)}</vim25:_this>{inner}</vim25:{name}>'


def _view_body(view_mgr, root, mtype):
    return _call("CreateContainerView", "ViewManager", view_mgr,
                 f'<vim25:container type="Folder">{escape(root)}</vim25:container><vim25:type>{mtype}</vim25:type><vim25:recursive>true</vim25:recursive>')


def _retrieve_body(pc, view, mtype, props):
    """Default xmlns on this call. A prefixed xsi:type (vim25:TraversalSpec) is rejected by vCenter with an empty fault."""
    paths = "".join(f"<pathSet>{escape(p)}</pathSet>" for p in props)
    spec = (f"<propSet><type>{mtype}</type>{paths}</propSet>"
            f'<objectSet><obj type="ContainerView">{escape(view)}</obj><skip>true</skip>'
            '<selectSet xsi:type="TraversalSpec"><name>traverseView</name><type>ContainerView</type>'
            "<path>view</path><skip>false</skip></selectSet></objectSet>")
    return (f'<RetrievePropertiesEx xmlns="urn:vim25" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<_this type="PropertyCollector">{escape(pc)}</_this><specSet>{spec}</specSet><options/></RetrievePropertiesEx>')


def _continue_body(pc, token):
    return (f'<ContinueRetrievePropertiesEx xmlns="urn:vim25"><_this type="PropertyCollector">{escape(pc)}</_this>'
            f"<token>{escape(token)}</token></ContinueRetrievePropertiesEx>")


def _returnval(root):
    return next((el for el in root.iter() if _local(el.tag) == "returnval"), None)


def _fault(root):
    f = next((el for el in root.iter() if _local(el.tag) == "Fault"), None)
    if f is None:
        return None
    text = _text(_child(f, "faultstring"))
    if not text:
        reason = _child(f, "Reason")
        if reason is None:
            reason = _child(f, "reason")
        text = None if reason is None else (_text(_child(reason, "Text")) or _text(_child(reason, "text")))
    detail = _child(f, "detail")
    if detail is None:
        detail = _child(f, "Detail")
    kind_el = detail[0] if detail is not None and len(detail) else None
    kind_name = _local(kind_el.tag) if kind_el is not None else ""
    prop = _text(_child(kind_el, "name")) or _text(_child(kind_el, "invalidProperty")) if kind_el is not None else None
    if not text:
        for el in f.iter():
            if _local(el.tag) in ("message", "faultMessage") and (el.text or "").strip():
                text = el.text.strip()
                break
    text = text or "vCenter returned a fault"
    if prop and prop not in text:
        text = f"{text}: {prop}"
    return kind_name, text[:300]


async def _soap(client, base, body):
    if client is None:
        raise VcDirectError("No client", "fault")
    payload = ENVELOPE.format(body=body).encode("utf-8")
    r = await client.post(base.rstrip("/") + "/sdk", content=payload,
                          headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": "urn:vim25"})
    if len(r.content) > MAX_BYTES:
        raise VcDirectError("vCenter answer too large", "size")
    try:
        root = ET.fromstring(r.content)
    except ET.ParseError as ex:
        raise VcDirectError(f"vCenter answer was not XML: {ex}", "parse")
    fault = _fault(root)
    if fault is not None:
        kind_name, text = fault
        if kind_name.removesuffix("Fault") in SIGNIN_FAULTS or kind_name in SIGNIN_FAULTS:
            raise VcDirectError(SIGNIN_TEXT, "signin")
        raise VcDirectError(f"vCenter fault: {text[:200]}", "fault")
    if r.status_code >= 400:
        raise VcDirectError(f"vCenter answered HTTP {r.status_code}", "fault")
    return root


def parse_objects(root):
    """RetrievePropertiesEx answer -> [{type, id, props: {dotted path: value element}}]."""
    out = []
    for el in root.iter():
        if _local(el.tag) != "objects":
            continue
        obj = _child(el, "obj")
        if obj is None:
            continue
        props = {}
        for ps in el:
            if _local(ps.tag) != "propSet":
                continue
            name = _text(_child(ps, "name"))
            if name:
                props[name] = _child(ps, "val")
        out.append({"type": obj.get("type"), "id": (obj.text or "").strip(), "props": props})
    return out


def sensor_status(s):
    """(word, reading). A discrete sensor's number is a code, so the word is the status and there is no reading."""
    state = (s.get("state") or "").lower()
    word = {"red": "Critical", "yellow": "Warning", "green": "OK"}.get(state, "Unknown")
    units = (s.get("units") or "").strip()
    discrete = (not units) or ("discrete" in units.lower()) or ("discrete" in (s.get("type") or "").lower())
    value = s.get("value")
    if discrete or isinstance(value, bool) or not isinstance(value, (int, float)):
        return word, None
    return word, f"{value:g} {units}".strip()


def parse_sensors(val):
    """HostNumericSensorInfo list -> [{name, state, level, reading, value, units, type, status, detail}]. A reading is scaled by unitModifier."""
    out = []
    for s in list(val) if val is not None else []:
        if _local(s.tag) != "HostNumericSensorInfo":
            continue
        hs = _child(s, "healthState")
        state = (_text(_child(hs, "key")) or "unknown").lower()
        reading = _int(_child(s, "currentReading"))
        mod = _int(_child(s, "unitModifier")) or 0
        value = None if reading is None else round(reading * (10.0 ** mod), 3)
        row = {"name": _text(_child(s, "name")) or "Sensor", "state": state, "level": HEALTH_LEVEL.get(state, UNKNOWN),
               "reading": reading, "value": value, "units": _text(_child(s, "baseUnits")), "type": _text(_child(s, "sensorType"))}
        word, detail = sensor_status(row)
        row["status"] = word
        row["detail"] = detail
        out.append(row)
    return out


def _mgmt_ip(val):
    if val is None:
        return None
    best = None
    for v in val:
        ip = _text(v.find(".//{*}ipAddress"))
        if not ip:
            continue
        if _text(_child(v, "device")) == "vmk0":
            return ip
        best = best or ip
    return best


def parse_host(o, clusters):
    p = o["props"]
    name = _text(p.get("name"))
    if not name:
        return None
    hz = _int(p.get("hardware.cpuInfo.hz"))
    mem_bytes = _int(p.get("hardware.memorySize"))
    uptime = _int(p.get("summary.quickStats.uptime"))
    vm_el = p.get("vm")
    vms = None if vm_el is None else sum(1 for c in vm_el if _local(c.tag) == "ManagedObjectReference")
    cl = clusters.get(_text(p.get("parent")) or "", {})
    sensors = parse_sensors(p.get("runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo"))
    return {
        "id": o["id"], "name": name, "cluster": cl.get("name"), "clusterHa": cl.get("ha"), "clusterDrs": cl.get("drs"),
        "clusterSettings": cl.get("settings") or {},
        "connection": _text(p.get("runtime.connectionState")), "power": _text(p.get("runtime.powerState")),
        "maintenance": _bool(p.get("runtime.inMaintenanceMode")), "overall": _text(p.get("summary.overallStatus")),
        "bootTime": _text(p.get("runtime.bootTime")), "uptimeDays": None if uptime is None else round(uptime / 86400.0, 1),
        "model": _text(p.get("hardware.systemInfo.model")), "vendor": _text(p.get("hardware.systemInfo.vendor")),
        "serial": _text(p.get("hardware.systemInfo.serialNumber")),
        "version": _text(p.get("config.product.version")), "build": _text(p.get("config.product.build")),
        "managementIp": _mgmt_ip(p.get("config.network.vnic")), "vmCount": vms,
        "cpuUsedMhz": _int(p.get("summary.quickStats.overallCpuUsage")), "memoryUsedMb": _int(p.get("summary.quickStats.overallMemoryUsage")),
        "cpuCores": _int(p.get("hardware.cpuInfo.numCpuCores")), "cpuMhz": None if not hz else hz // 1_000_000,
        "memoryMb": None if not mem_bytes else mem_bytes // (1024 * 1024),
        "sensors": sensors, "hardwareLevel": worst([x["level"] for x in sensors]) if sensors else UNKNOWN,
    }


def _cluster_flag(props, dotted, block):
    if dotted in props:
        return _bool(props.get(dotted))
    cfg = props.get("configurationEx")
    return _bool(_child(_child(cfg, block), "enabled"))


def _on_off(el):
    b = _bool(el)
    return None if b is None else ("On" if b else "Off")


def _mapped(el, table):
    text = _text(el) if el is not None else None
    if not text:
        return None
    return table.get(text, text)


def cluster_settings(props):
    """HA, DRS and DPM fields from configurationEx. Missing fields are left out. Values are display words."""
    cfg = props.get("configurationEx")
    das = _child(cfg, "dasConfig") if cfg is not None else None
    drs = _child(cfg, "drsConfig") if cfg is not None else None
    dpm = _child(cfg, "dpmConfigInfo") if cfg is not None else None
    vm = _child(das, "defaultVmSettings") if das is not None else None

    def pick(block, name, dotted):
        found = _child(block, name) if block is not None else None
        return props.get(dotted) if found is None else found

    out = {}

    def put(key, value):
        if value:
            out[key] = value

    put("ha", _on_off(pick(das, "enabled", "configurationEx.dasConfig.enabled")))
    put("admission", _on_off(pick(das, "admissionControlEnabled", "configurationEx.dasConfig.admissionControlEnabled")))
    put("failoverLevel", _text(pick(das, "failoverLevel", "configurationEx.dasConfig.failoverLevel")) or None)
    put("hostMonitoring", _mapped(pick(das, "hostMonitoring", "configurationEx.dasConfig.hostMonitoring"), {"enabled": "On", "disabled": "Off"}))
    put("vmMonitoring", _mapped(pick(das, "vmMonitoring", "configurationEx.dasConfig.vmMonitoring"),
                                {"vmMonitoringDisabled": "Off", "vmMonitoringOnly": "VM", "vmAndAppMonitoring": "VM and app"}))
    put("restartPriority", _mapped(pick(vm, "restartPriority", "configurationEx.dasConfig.defaultVmSettings.restartPriority"),
                                   {"disabled": "Disabled", "low": "Low", "medium": "Medium", "high": "High"}))
    put("isolationResponse", _mapped(pick(vm, "isolationResponse", "configurationEx.dasConfig.defaultVmSettings.isolationResponse"),
                                     {"none": "Leave powered on", "powerOff": "Power off", "shutdown": "Shut down"}))
    put("drs", _on_off(pick(drs, "enabled", "configurationEx.drsConfig.enabled")))
    put("automation", _mapped(pick(drs, "defaultVmBehavior", "configurationEx.drsConfig.defaultVmBehavior"),
                              {"manual": "Manual", "partiallyAutomated": "Partially automated", "fullyAutomated": "Fully automated"}))
    put("vmotionRate", _text(pick(drs, "vmotionRate", "configurationEx.drsConfig.vmotionRate")) or None)
    put("dpm", _on_off(pick(dpm, "enabled", "configurationEx.dpmConfigInfo.enabled")))
    return out


def parse_clusters(objs):
    out = {}
    for o in objs:
        p = o["props"]
        ha = _cluster_flag(p, "configurationEx.dasConfig.enabled", "dasConfig")
        drs = _cluster_flag(p, "configurationEx.drsConfig.enabled", "drsConfig")
        settings = cluster_settings(p)
        if "ha" not in settings and ha is not None:
            settings["ha"] = "On" if ha else "Off"
        if "drs" not in settings and drs is not None:
            settings["drs"] = "On" if drs else "Off"
        out[o["id"]] = {"name": _text(p.get("name")), "ha": ha, "drs": drs, "settings": settings}
    return out


def idrac_url(template, name):
    """Link to the host's iDRAC from a template with {name} (FQDN) or {short} (first label). https only; no template = no link."""
    t = (template or "").strip()
    if not t or not name or ("{name}" not in t and "{short}" not in t):
        return None
    short = name.split(".")[0].lower()
    url = t.replace("{name}", name.lower()).replace("{short}", short)
    return url if url.startswith("https://") else None


def _client(host, transport, timeout):
    kw = {"transport": transport} if transport is not None else {"verify": tlstrust.verify_arg(True, host)}
    return httpx.AsyncClient(timeout=timeout, follow_redirects=False, **kw)


async def read_vcenter(base_url, username, password, *, host=None, transport=None, timeout=20.0, now=None):
    """One read-only pass: service content, sign in, every host and cluster, sign out. Raises VcDirectError."""
    h = host or (urlsplit(base_url).hostname or "")
    async with _client(h, transport, timeout) as client:
        sc_root = await _soap(client, base_url, _call("RetrieveServiceContent", "ServiceInstance", "ServiceInstance"))
        ret = _returnval(sc_root)
        if ret is None:
            raise VcDirectError("vCenter service content not returned", "parse")
        sc = {_local(c.tag): c for c in ret}
        sm = _text(sc.get("sessionManager"))
        pc = _text(sc.get("propertyCollector"))
        vm_mgr = _text(sc.get("viewManager"))
        root_folder = _text(sc.get("rootFolder"))
        about = sc.get("about")
        if not (sm and pc and vm_mgr and root_folder):
            raise VcDirectError("vCenter service content incomplete", "parse")
        await _soap(client, base_url, _call("Login", "SessionManager", sm,
                                            f"<vim25:userName>{escape(username)}</vim25:userName><vim25:password>{escape(password)}</vim25:password>"))
        views = []
        try:
            async def _pages(view, mtype, props):
                root = await _soap(client, base_url, _retrieve_body(pc, view, mtype, props))
                out = parse_objects(root)
                token = _text(_child(_returnval(root), "token"))
                while token:
                    root = await _soap(client, base_url, _continue_body(pc, token))
                    out.extend(parse_objects(root))
                    token = _text(_child(_returnval(root), "token"))
                return out

            async def objects_of(mtype, props, fallback=None):
                v_root = await _soap(client, base_url, _view_body(vm_mgr, root_folder, mtype))
                view = _text(_returnval(v_root))
                if not view:
                    raise VcDirectError(f"No {mtype} view", "parse")
                views.append(view)
                try:
                    return await _pages(view, mtype, props)
                except VcDirectError as ex:
                    if not fallback:
                        raise
                    log.warning("vCenter %s property read failed (%s); reading %s", mtype, ex, ", ".join(fallback))
                    return await _pages(view, mtype, fallback)

            clusters = parse_clusters(await objects_of("ClusterComputeResource", CLUSTER_PROPS, ["name"]))
            host_objs = await objects_of("HostSystem", HOST_PROPS, HOST_PROPS_FALLBACK)
        finally:
            for view in views:
                try:
                    await _soap(client, base_url, _call("DestroyView", "ContainerView", view))
                except (VcDirectError, httpx.HTTPError):
                    pass
            try:
                await _soap(client, base_url, _call("Logout", "SessionManager", sm))
            except (VcDirectError, httpx.HTTPError):
                pass
    hosts = [x for x in (parse_host(o, clusters) for o in host_objs if o["type"] == "HostSystem") if x]
    return {"about": {"fullName": _text(_child(about, "fullName")), "version": _text(_child(about, "version")),
                      "build": _text(_child(about, "build"))} if about is not None else {},
            "hosts": hosts, "clusterCount": len(clusters), "readAt": (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}


class VcDirectService:
    """Reads each enabled vCenter component at most once per ReadIntervalSeconds and keeps the last good answer (memory and disk)."""

    def __init__(self, opts, components, directory, base_dir=None, transport=None, now=None, settings=None):
        self.o, self.components, self.directory = opts, components, directory
        self.base_dir, self.transport, self.settings = base_dir, transport, settings
        self._now = now or time.time
        self._snap, self._err, self._last, self._locks = {}, {}, {}, {}
        self._refused, self._stop, self._force = {}, {}, False
        self.relay_result = None
        self._load()

    def cfg(self):
        """Settings > Monitored components > vCenters (saved, audited) wins; else Reach:VCenterDirect in appsettings."""
        base = {"enabled": bool(getattr(self.o, "Enabled", False)), "readIntervalSeconds": int(getattr(self.o, "ReadIntervalSeconds", 240) or 240),
                "timeoutSeconds": int(getattr(self.o, "TimeoutSeconds", 20) or 20), "idracUrlTemplate": str(getattr(self.o, "IdracUrlTemplate", "") or "")}
        raw = None if self.settings is None else self.settings.get_setting(SETTING)
        if raw and raw[0]:
            try:
                saved = json.loads(raw[0])
            except ValueError:
                saved = None
            if isinstance(saved, dict):
                for k in base:
                    if k in saved:
                        base[k] = saved[k]
        base["enabled"] = bool(base["enabled"])
        base["readIntervalSeconds"] = min(3600, max(60, int(base["readIntervalSeconds"] or 240)))
        base["timeoutSeconds"] = min(60, max(5, int(base["timeoutSeconds"] or 20)))
        base["idracUrlTemplate"] = str(base["idracUrlTemplate"] or "")[:200]
        return base

    def enabled(self):
        return self.cfg()["enabled"]

    def view(self):
        rows = []
        for c in self.components.list():
            if c.get("kind") != VCENTER or not c.get("host"):
                continue
            key = self._key(c["host"])
            snap, err = self._snap.get(key), self._err.get(key)
            rows.append({"name": c.get("name") or c["host"], "host": c["host"], "monitored": bool(c.get("enabled")),
                         "hosts": len(snap["hosts"]) if snap else 0, "readAt": snap.get("readAt") if snap else None,
                         "error": err["message"] if err and (not snap or err["epoch"] > snap["readEpoch"]) else None,
                         "stopped": bool(err and err.get("stopped"))})
        return {**self.cfg(), "vcenters": rows}

    def save(self, body, by, now_utc):
        if self.settings is None:
            return None, "Settings can't be saved on this server."
        cur = self.cfg()
        try:
            item = {"enabled": bool(body.get("enabled", cur["enabled"])),
                    "readIntervalSeconds": int(body.get("readIntervalSeconds", cur["readIntervalSeconds"])),
                    "timeoutSeconds": int(body.get("timeoutSeconds", cur["timeoutSeconds"])),
                    "idracUrlTemplate": str(body.get("idracUrlTemplate", cur["idracUrlTemplate"]) or "").strip()}
        except (TypeError, ValueError):
            return None, "Interval and timeout must be numbers."
        if not 60 <= item["readIntervalSeconds"] <= 3600 or not 5 <= item["timeoutSeconds"] <= 60:
            return None, "Interval is 60 to 3600 seconds. Timeout is 5 to 60 seconds."
        t = item["idracUrlTemplate"]
        if t and (not t.lower().startswith("https://") or ("{short}" not in t and "{name}" not in t) or len(t) > 200):
            return None, "iDRAC link must be https and contain {short} or {name}."
        self.settings.set_setting(SETTING, json.dumps(item, separators=(",", ":")), by, now_utc)
        self._last = {}  # read on the next poll, not after the old interval
        return item, None

    async def read_now(self):
        """Settings > vCenters > Read now: one read of every monitored vCenter, ignoring the interval."""
        if not self.enabled():
            return
        self._last = {}
        self._force = True
        try:
            await self.refresh()
        finally:
            self._force = False

    def _key(self, h):
        return (h or "").lower()

    def start_refresh(self):
        """The health poll never waits on vCenter; one background read at a time, pods overlay the last good data."""
        if not self.enabled():
            return None
        t = self.__dict__.get("_task")
        if t is not None and not t.done():
            return t
        t = self._task = asyncio.create_task(self._refresh_logged())
        return t

    async def _refresh_logged(self):
        try:
            await self.refresh()
        except Exception as ex:  # noqa: BLE001 - background read: report, never raise into the loop
            log.warning("vCenter direct read skipped: %s", ex)

    async def refresh(self):
        if not self.enabled():
            return
        for c in self.components.list():
            if c.get("kind") != VCENTER or not c.get("enabled") or not c.get("host"):
                continue
            key = self._key(c["host"])
            lock = self._locks.setdefault(key, asyncio.Lock())
            async with lock:
                if self._now() - self._last.get(key, 0) < self.cfg()["readIntervalSeconds"]:
                    continue
                self._last[key] = self._now()
                relay = self.relay_result(c) if self.relay_result is not None else None
                if relay is not None:
                    payload = relay.get("payload")
                    if not isinstance(payload, dict) or not isinstance(payload.get("hosts"), list):
                        self._fail(key, relay.get("error") or "No Relay sample has been received; last good data kept.")
                        continue
                    snap = dict(payload)
                    snap.update({"name": c["name"], "vc": c["host"],
                                 "readEpoch": float(relay.get("collectedUtc") or 0) / 1000.0 or self._now(),
                                 "collectedBy": relay.get("relayName") or "Relay"})
                    self._snap[key] = snap
                    if relay.get("stale"):
                        self._err[key] = {"epoch": self._now(), "message": "Relay sample is stale; last good data kept."}
                    else:
                        self._err.pop(key, None)
                    self._save(key, snap)
                    continue
                await self._read_one(c, key)

    async def _read_one(self, c, key):
        cred, note = self.directory.credential_for(c)
        if cred is None:
            return self._fail(key, note or "No read-only account is saved for this vCenter.")
        user, pw, _src = cred
        fp = hashlib.sha256(f"{user}\0{pw}".encode("utf-8")).hexdigest()  # memory only: tells a changed credential from the same one
        st = self._stop.get(key)
        if st is not None:
            if st == fp and not self._force:
                return  # stopped: no more sign-in attempts with this credential
            self._stop.pop(key, None)  # credential changed (fresh 10 tries) or Read now (one try; a refusal stops it again)
            self._refused[key] = 0 if st != fp else MAX_REFUSED - 1
            if st != fp:
                self._err.pop(key, None)
        per = float(self.cfg()["timeoutSeconds"])
        total = int(min(300, max(60, 6 * per)))
        try:
            snap = await asyncio.wait_for(read_vcenter(c["url"], user, pw, host=c["host"], transport=self.transport, timeout=per, now=None), total)
        except asyncio.TimeoutError:
            return self._fail(key, f"vCenter read did not finish in {total} s; last good data kept.")
        except VcDirectError as ex:
            return self._fail(key, str(ex), refused=ex.kind == "signin", fp=fp)
        except (httpx.HTTPError, asyncio.TimeoutError) as ex:
            return self._fail(key, "vCenter not reachable: " + (str(ex) or type(ex).__name__))
        try:
            from .vc_appliance import read_appliance
            snap["appliance"] = await read_appliance(c["url"], user, pw, host=c["host"], transport=self.transport,
                                                     timeout=min(15.0, float(self.cfg()["timeoutSeconds"])))
        except Exception as ex:  # noqa: BLE001 - appliance stats never break the SOAP host read
            log.debug("vCenter appliance read failed for %s: %s", key, ex)
            snap["appliance"] = {"state": "error", "error": str(ex) or type(ex).__name__}
        snap.update({"name": c["name"], "vc": c["host"], "readEpoch": self._now()})
        self._snap[key] = snap
        self._err.pop(key, None)
        self._refused.pop(key, None)
        self._stop.pop(key, None)
        self._save(key, snap)

    def _fail(self, key, message, refused=False, fp=None):
        if refused:
            n = self._refused.get(key, 0) + 1
            self._refused[key] = n
            if n >= MAX_REFUSED and fp:
                self._stop[key] = fp
                message = f"{message} Reads stopped after {MAX_REFUSED} refused sign-ins."
                self._err[key] = {"epoch": self._now(), "message": message, "stopped": True}
                log.warning("vCenter direct reads stopped for %s after %d refused sign-ins; fix the credential set, then Read now", key, MAX_REFUSED)
                return
            log.warning("vCenter direct read failed for %s: %s (refused %d of %d)", key, message, n, MAX_REFUSED)
        else:
            log.warning("vCenter direct read failed for %s: %s", key, message)
        self._err[key] = {"epoch": self._now(), "message": message}

    def snapshot_for(self, name):
        for key, snap in self._snap.items():
            for h in snap["hosts"]:
                if same_host(h["name"], name):
                    return key, snap, h
        return None, None, None

    def _hw(self, key, h, snap, age_s):
        err = self._err.get(key)
        sensors = []
        for s in h.get("sensors") or []:
            word, detail = sensor_status(s)
            sensors.append(dict(s, status=word, detail=detail))
        settings = dict(h.get("clusterSettings") or {})
        if "ha" not in settings and h.get("clusterHa") is not None:
            settings["ha"] = "On" if h["clusterHa"] else "Off"
        if "drs" not in settings and h.get("clusterDrs") is not None:
            settings["drs"] = "On" if h["clusterDrs"] else "Off"
        return {"level": h["hardwareLevel"], "sensors": sensors, "model": h["model"], "vendor": h["vendor"],
                "version": h["version"], "build": h["build"], "serial": h.get("serial"), "bootTime": h["bootTime"], "uptimeDays": h["uptimeDays"],
                "managementIp": h["managementIp"], "cluster": h["cluster"], "clusterHa": h["clusterHa"], "clusterDrs": h["clusterDrs"],
                "clusterSettings": settings,
                "connection": h["connection"], "power": h["power"], "maintenance": h["maintenance"], "overall": h["overall"],
                "source": snap["name"], "readAt": snap["readAt"], "ageMin": int(age_s // 60),
                "lastError": None if not err or err["epoch"] <= snap["readEpoch"] else err["message"],
                "idracUrl": idrac_url(self.cfg()["idracUrlTemplate"], h["name"])}

    def overlay(self, sections, now=None):
        """Fill ESXi rows from the vCenter read: CPU / memory / VM count (vCenter wins: it is the host's own quickStats), and hardware."""
        if not self.enabled():
            for s in sections:
                if s.get("kind") == K_ESX:
                    for r in s.get("rows") or []:
                        r["direct"] = {"state": "off"}
            return
        now = self._now() if now is None else now
        for s in sections:
            if s.get("kind") != K_ESX or s.get("availability") != AV_OK:
                continue
            for r in s.get("rows") or []:
                key, snap, h = self.snapshot_for(r.get("name") or "")
                if h is None:
                    err = max(self._err.values(), key=lambda e: e["epoch"], default=None)  # latest failure, any vCenter
                    r["direct"] = {"state": "unread", "error": err["message"] if err else None}
                    continue
                prev = dict(r.get("metrics") or {})
                r["horizon"] = {"cpuPercent": prev.get("cpuPercent"), "memoryPercent": prev.get("memoryPercent"),
                                "vmCount": prev.get("vmCount"), "source": "Horizon"}
                d = ReachInfraService.esxi_metrics({"cpu_core_count": h["cpuCores"], "cpu_mhz": h["cpuMhz"], "overall_cpu_usage_mhz": h["cpuUsedMhz"],
                                                    "memory_size_mb": h["memoryMb"], "overall_memory_usage_mb": h["memoryUsedMb"],
                                                    "num_machines": h["vmCount"]}, h["maintenance"])
                m = dict(prev)
                for k in ("cpuPercent", "memoryPercent", "cpuCores", "cpuMhz", "cpuUsedMhz", "memoryGb", "memoryUsedGb", "vmCount"):
                    if d.get(k) is not None:
                        m[k] = d[k]
                r["metrics"] = m
                r["hardware"] = self._hw(key, h, snap, now - snap["readEpoch"])
                r["direct"] = {"state": "ok", "ageMin": int((now - snap["readEpoch"]) // 60)}
        self._stamp_vcenters(sections, now)

    def snapshot_of(self, name):
        """The vCenter snapshot for this vCenter name. snapshot_for matches an ESXi host, not the vCenter."""
        for key, snap in self._snap.items():
            if same_host(snap.get("vc") or "", name) or same_host(snap.get("name") or "", name) or same_host(key, name):
                return key, snap
        return None, None

    def _stamp_vcenters(self, sections, now):
        """A successful host read means this vCenter answered. The Services row uses this; Horizon often has no status."""
        for s in sections:
            if s.get("kind") != K_VC:
                continue
            for r in s.get("rows") or []:
                name = r.get("name") or ""
                key, snap = self.snapshot_of(name)
                if snap is None:
                    err = next((e for k, e in self._err.items() if same_host(k, name)), None)
                    r["direct"] = {"state": "unread", "error": err["message"] if err else None, "stopped": bool(err and err.get("stopped"))}
                    continue
                about = snap.get("about") or {}
                err = self._err.get(key)
                failed = err and err["epoch"] > snap["readEpoch"]
                r["direct"] = {"state": "ok", "ageMin": int((now - snap["readEpoch"]) // 60), "version": about.get("version"),
                               "build": about.get("build"), "hosts": len(snap.get("hosts") or []),
                               "error": err["message"] if failed else None, "stopped": bool(failed and err.get("stopped"))}
                if snap.get("appliance"):
                    r["appliance"] = snap["appliance"]

    # --- disk: last good answer per vCenter, so a restart keeps the hardware view and its age ---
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
            log.warning("vCenter direct snapshot not saved: %s", ex)

    def _load(self):
        if not self.base_dir or not os.path.isdir(self.base_dir):
            return
        for fn in os.listdir(self.base_dir):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(self.base_dir, fn), encoding="utf-8") as f:
                    snap = json.load(f)
                self._snap[self._key(snap["vc"])] = snap
            except (OSError, ValueError, KeyError):
                log.warning("vCenter direct snapshot %s skipped", fn)


def hardware_history_value(level):
    return {OK: 0, WARN: 1, DOWN: 2}.get(level)
