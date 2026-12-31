"""Dell OpenManage Enterprise, read-only, for ESXi hardware health, firmware and the iDRAC address.

One session per read: sign in, list servers, inventory only the servers that match a Horizon ESXi host, sign out.
TLS verification stays on. The password and the session token are not stored, logged, or sent to the browser.
Off until Settings > Monitored components > Dell OME (or Reach:DellOme) has a URL and a credential set. Threat model: docs/DELL-OME.md.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
import re
import time
from urllib.parse import quote, urlsplit

import httpx

from .. import tlstrust
from ..monitoring.directory import same_host
from .core import AV_OK, DOWN, OK, UNKNOWN, WARN
from .infra import K_ESX

log = logging.getLogger("hhd.dell-ome")

SETTING = "dell-ome"
MAX_BYTES = 20 * 1024 * 1024


def read_deadline(timeout_s):
    """Whole read (sign-in, pages, tag lookups, every inventory): per-request timeout x 4, 60-300 s."""
    return int(min(300, max(60, 4 * float(timeout_s or 30))))
MAX_DEVICES = 2000
MAX_FIRMWARE = 40
STATUS = {1000: (OK, "OK"), 3000: (WARN, "Warning"), 4000: (DOWN, "Critical"), 2000: (UNKNOWN, "Unknown")}
POWER = {1: "Unknown", 2: "On", 4: "Off", 17: "On", 18: "Powering on", 20: "Off"}
SIGNIN_TEXT = "Sign-in refused: the Dell OME account or its password is wrong. Check the credential set."
_PREFER = ("bios", "idrac", "lifecycle", "nic", "raid", "perc", "cpld", "tpm", "os", "driver")


class OmeError(Exception):
    def __init__(self, message, kind="error"):
        super().__init__(message)
        self.kind = kind  # signin | fault | parse | size | config


def _host_of(url):
    parts = urlsplit((url or "").strip())
    return parts.scheme == "https" and parts.hostname and not parts.username, parts


def _client(host, transport, timeout):
    kw = {"transport": transport} if transport is not None else {"verify": tlstrust.verify_arg(True, host)}
    return httpx.AsyncClient(timeout=timeout, follow_redirects=False, **kw)


def _level(status):
    try:
        return STATUS.get(int(status), (UNKNOWN, "Unknown"))
    except (TypeError, ValueError):
        return UNKNOWN, "Unknown"


def _power(value):
    try:
        return POWER.get(int(value))
    except (TypeError, ValueError):
        return None


def _idrac(device):
    rows = device.get("management") or []
    pick = next((m for m in rows if "idrac" in f"{m.get('name') or ''} {m.get('dns') or ''}".lower() or m.get("type") == 2), None)
    pick = pick or (rows[0] if len(rows) == 1 else None)
    if not pick:
        return None, None
    addr = (pick.get("dns") or pick.get("address") or "").strip()
    if not addr or "://" in addr or any(c in addr for c in " /\\"):
        return None, None
    return addr, "https://" + addr


def parse_device(row):
    level, word = _level(row.get("Status"))
    mgmt = []
    for m in row.get("DeviceManagement") or []:
        if not isinstance(m, dict):
            continue
        mgmt.append({"address": (m.get("NetworkAddress") or "").strip() or None, "dns": (m.get("DnsName") or "").strip() or None,
                     "name": (m.get("InstrumentationName") or "").strip() or None, "type": m.get("ManagementType")})
    conn = row.get("ConnectionState")
    return {"id": row.get("Id"), "name": (row.get("DeviceName") or "").strip(),
            "serviceTag": (row.get("Identifier") or row.get("DeviceServiceTag") or "").strip() or None,
            "model": (row.get("Model") or "").strip() or None, "level": level, "status": word, "power": _power(row.get("PowerState")),
            "connection": None if conn is None else ("Connected" if conn else "Not connected"), "management": mgmt, "firmware": []}


def _rank_fw(name):
    n = (name or "").lower()
    for i, k in enumerate(_PREFER):
        if k in n:
            return i
    return len(_PREFER)


def parse_firmware(payload):
    """deviceSoftware (and device cards that carry a firmware version) -> up to 40 rows, BIOS and iDRAC first."""
    rows = []
    values = payload.get("value") if isinstance(payload, dict) else None
    if values is None and isinstance(payload, dict):
        values = [payload]
    for block in values or []:
        if not isinstance(block, dict):
            continue
        kind = (block.get("InventoryType") or "").lower()
        if kind not in ("devicesoftware", "serverdevicecards"):
            continue
        for info in block.get("InventoryInfo") or []:
            if not isinstance(info, dict):
                continue
            name = (info.get("DeviceDescription") or info.get("Name") or info.get("ComponentName") or "").strip()
            version = (info.get("Version") or info.get("FirmwareVersion") or "").strip()
            if not name or not version:
                continue
            installed = (info.get("InstallationDate") or "").strip() or None
            state = (info.get("Status") or "").strip().lower()
            level = WARN if state and state not in ("installed", "ok", "normal", "enabled") else OK
            rows.append({"name": name[:80], "version": version[:40], "installed": installed[:40] if installed else None, "level": level})
    rows.sort(key=lambda r: (_rank_fw(r["name"]), r["name"].lower()))
    return rows[:MAX_FIRMWARE]


def _labels(d):
    """Every name OME has for a server: device name, iDRAC DNS names, lower-case short labels."""
    out = [d.get("name") or ""] + [m.get("dns") or "" for m in d.get("management") or []]
    return [x.strip().lower() for x in out if x and x.strip()]


def _prefix_hit(label, short):
    """'esx01a-idrac' or 'esx01a_r650' names host 'esx01a'; 'esx011' does not name 'esx01'."""
    s = label.split(".")[0]
    return len(short) >= 5 and s.startswith(short) and (len(s) == len(short) or not s[len(short)].isalnum())


def name_hit(d, name, loose=False):
    if not name:
        return False
    if any(same_host(x, name) for x in _labels(d)):
        return True
    short = name.split(".")[0].lower()
    return loose and any(_prefix_hit(x, short) for x in _labels(d))


def _tag(value):
    """Dell service tag: letters and digits only. vCenter and OME sometimes differ by case or a dash."""
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def match_device(devices, name, serial):
    """Service tag first (vCenter serial), then the host name or an iDRAC DNS name, then one 'host-idrac'-style name."""
    tag = _tag(serial)
    if tag:
        hit = next((d for d in devices if _tag(d.get("serviceTag")) == tag), None)
        if hit:
            return hit
    for loose in (False, True):
        named = [d for d in devices if name_hit(d, name, loose)]
        if len(named) == 1:
            return named[0]
        if named:
            return None
    return None


async def _get(client, url, token):
    r = await client.get(url, headers={"X-Auth-Token": token, "Accept": "application/json"})
    if len(r.content) > MAX_BYTES:
        raise OmeError("Dell OME answer too large", "size")
    if r.status_code == 401:
        raise OmeError(SIGNIN_TEXT, "signin")
    if r.status_code >= 400:
        raise OmeError(f"Dell OME answered HTTP {r.status_code}", "fault")
    try:
        return r.json()
    except ValueError as ex:
        raise OmeError(f"Dell OME answer was not JSON: {ex}", "parse")


def _same_origin(base, link):
    b, n = urlsplit(base), urlsplit(link)
    return n.scheme == "https" and (n.hostname or "").lower() == (b.hostname or "").lower() and n.path.startswith("/api/")


def _abs_api(base, link):
    """OME nextLink is often a relative /api path. Stay on this OME; never follow another host."""
    if not isinstance(link, str) or not link.strip():
        return None
    raw = link.strip()
    if raw.startswith("//"):
        return None
    if raw.startswith("/"):
        raw = base + raw
    elif raw.startswith("?"):
        raw = base + "/api/DeviceService/Devices" + raw
    n, b = urlsplit(raw), urlsplit(base)
    if (n.hostname or "").lower() != (b.hostname or "").lower() or not n.path.startswith("/api/"):
        return None
    if n.scheme == "http":
        raw = "https://" + raw.split("://", 1)[1]
    elif n.scheme != "https":
        return None
    return raw if _same_origin(base, raw) else None


async def read_ome(base_url, username, password, *, names, serials, transport=None, timeout=30.0, now=None):
    """Sign in, list servers, inventory the ones that match names or service tags, sign out. Raises OmeError."""
    ok_url, parts = _host_of(base_url)
    if not ok_url:
        raise OmeError("Dell OME address must be https.", "config")
    base = f"https://{parts.hostname}" + (f":{parts.port}" if parts.port else "")
    want = {(n or "").lower() for n in names if n}
    tags = {(s or "").strip().lower() for s in serials if s}
    async with _client(parts.hostname, transport, timeout) as client:
        login = await client.post(base + "/api/SessionService/Sessions",
                                  json={"UserName": username, "Password": password, "SessionType": "API"},
                                  headers={"Accept": "application/json"})
        if login.status_code in (401, 403):
            raise OmeError(SIGNIN_TEXT, "signin")
        if login.status_code >= 400:
            raise OmeError(f"Dell OME sign-in answered HTTP {login.status_code}", "fault")
        try:
            session = login.json()
        except ValueError as ex:
            raise OmeError(f"Dell OME sign-in was not JSON: {ex}", "parse")
        token = login.headers.get("X-Auth-Token") or session.get("Id") or ""
        if not token:
            raise OmeError("Dell OME did not return a session.", "parse")
        try:
            devices, ids, url, seen = [], set(), base + "/api/DeviceService/Devices?$top=200&$filter=Type eq 1000", set()
            pages = 0
            while url and url not in seen and len(devices) < MAX_DEVICES and pages < 20:
                seen.add(url)
                if not _same_origin(base, url):
                    break
                pages += 1
                page = await _get(client, url, token)
                before = len(devices)
                for row in page.get("value") or []:
                    d = parse_device(row)
                    if d["id"] is not None and d["id"] in ids:
                        continue
                    if d["id"] is not None:
                        ids.add(d["id"])
                    if d["name"] or d["serviceTag"]:
                        devices.append(d)
                nxt = _abs_api(base, page.get("@odata.nextLink") or page.get("odata.nextLink"))
                if nxt and nxt not in seen:
                    url = nxt
                    continue
                got = page.get("value") or []
                if len(devices) == before or len(got) < 200:
                    break
                url = _abs_api(base, f"/api/DeviceService/Devices?$top=200&$skip={len(devices)}&$filter=Type eq 1000")
            have = {_tag(d.get("serviceTag")) for d in devices}
            for raw in tags:
                key = _tag(raw)
                if not key or key in have or not re.fullmatch(r"[a-z0-9]{5,32}", key):
                    continue
                q = base + "/api/DeviceService/Devices?$filter=" + quote(f"Identifier eq '{key.upper()}'", safe="'")
                try:
                    page = await _get(client, q, token)
                except OmeError:
                    continue
                for row in page.get("value") or []:
                    d = parse_device(row)
                    if d["id"] is not None and d["id"] in ids:
                        continue
                    if d["id"] is not None:
                        ids.add(d["id"])
                    if d["name"] or d["serviceTag"]:
                        devices.append(d)
                        have.add(_tag(d.get("serviceTag")))
            asked = {_tag(s) for s in tags}
            matched = [d for d in devices if _tag(d.get("serviceTag")) in asked or any(name_hit(d, n, True) for n in want)]
            for d in matched:
                if d["id"] is None:
                    continue
                try:
                    inv = await _get(client, f"{base}/api/DeviceService/Devices({d['id']})/InventoryDetails", token)
                    d["firmware"] = parse_firmware(inv)
                except OmeError as ex:
                    d["firmwareError"] = str(ex)
        finally:
            try:
                sid = str(session.get("Id") or "")
                if sid and re.fullmatch(r"[A-Za-z0-9\-]+", sid):
                    await client.delete(base + "/api/SessionService/Sessions('" + sid + "')", headers={"X-Auth-Token": token})
            except httpx.HTTPError:
                pass
    return {"devices": devices, "readAt": (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")}


def _env_key(value):
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _slug(name):
    return (re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-") or "ome")[:40]


def _pin(raw):
    """The trusted certificate saved on one OME: SHA-256 plus who trusted it and when. Never a password."""
    if not isinstance(raw, dict):
        return None
    fp = tlstrust.norm_fp(raw.get("sha256"))
    if len(fp) != 64:
        return None
    return {"sha256": fp, "subject": str(raw.get("subject") or "")[:200], "by": str(raw.get("by") or "")[:60], "at": str(raw.get("at") or "")[:40]}


def _host_key(url):
    return (urlsplit(url or "").hostname or "").lower()


def _port_of(url):
    try:
        return urlsplit(url or "").port or 443
    except ValueError:
        return 443


def _unreachable(text, pinned):
    """Same wording as the component dialogs: 'Certificate not trusted: ...' opens View & trust."""
    from ..monitoring.service import cert_message
    msg = cert_message(text, pinned)
    if msg.startswith((tlstrust.UNTRUSTED_PREFIX, tlstrust.CHANGED_PREFIX)):
        return msg
    return "Dell OME not reachable: " + text


def _utc(d):
    return d.strftime("%Y-%m-%d %H:%M UTC") if d else None


def _cert_state(err, pin):
    """'untrusted' / 'changed' from the last failed read or test; 'pinned' when a trusted certificate is saved."""
    msg = (err or {}).get("message") or ""
    if msg.startswith(tlstrust.CHANGED_PREFIX):
        return "changed"
    if msg.startswith(tlstrust.UNTRUSTED_PREFIX):
        return "untrusted"
    return "pinned" if pin else None


class DellOmeService:
    def __init__(self, opts, settings, components, protector, base_dir=None, transport=None, now=None):
        self.o, self.settings, self.components, self.protector = opts, settings, components, protector
        self.base_dir, self.transport = base_dir, transport
        self._now = now or time.time
        self._snap = self._load()  # id -> last good read
        self._err, self._last, self._lock = {}, {}, asyncio.Lock()
        self.on_change = None  # set by context: re-applies the TLS pins after a trust change
        self.relay_result = None

    def _saved(self):
        raw = None if self.settings is None else self.settings.get_setting(SETTING)
        if not raw or not raw[0]:
            return {}
        try:
            saved = json.loads(raw[0])
        except ValueError:
            return {}
        return saved if isinstance(saved, dict) else {}

    def _norm(self, raw, n):
        cid = raw.get("credentialSetId", raw.get("credentialsetid", getattr(self.o, "CredentialSetId", 0) if n == 0 else 0))
        try:
            cid = int(cid) if cid else 0
        except (TypeError, ValueError):
            cid = 0
        interval = raw.get("readIntervalSeconds", raw.get("readintervalseconds", getattr(self.o, "ReadIntervalSeconds", 240)))
        timeout = raw.get("timeoutSeconds", raw.get("timeoutseconds", getattr(self.o, "TimeoutSeconds", 30)))
        try:
            interval, timeout = int(interval), int(timeout)
        except (TypeError, ValueError):
            interval, timeout = 240, 30
        name = (raw.get("name") or "").strip() or ("Dell OME" if n == 0 else f"Dell OME {n + 1}")
        url = raw.get("baseUrl") if "baseUrl" in raw or "baseurl" in raw else (getattr(self.o, "BaseUrl", "") if n == 0 else "")
        url = (raw.get("baseurl") or url or "").strip().rstrip("/")
        return {"id": (raw.get("id") or _slug(name))[:40], "name": name[:60], "env": (raw.get("env") or "").strip()[:40],
                "enabled": bool(raw.get("enabled", getattr(self.o, "Enabled", False) if n == 0 else False)),
                "baseUrl": url, "credentialSetId": cid or None,
                "readIntervalSeconds": min(3600, max(60, interval)), "timeoutSeconds": min(60, max(5, timeout))}

    def entries(self):
        """Saved list. A single older object (one URL) is still read, and matches every environment."""
        saved = self._saved()
        rows = saved.get("omes") if isinstance(saved.get("omes"), list) else None
        if rows is None and (saved.get("baseUrl") or saved.get("enabled") or "credentialSetId" in saved):
            rows = [saved]
        if rows is None and getattr(self.o, "Enabled", False):
            rows = [{"enabled": True, "baseUrl": getattr(self.o, "BaseUrl", ""), "credentialSetId": getattr(self.o, "CredentialSetId", 0)}]
        out, seen = [], set()
        for n, raw in enumerate(rows or []):
            if not isinstance(raw, dict):
                continue
            item = self._norm(raw, n)
            if item["id"] in seen:
                item["id"] = (item["id"][:36] + "-" + str(n))[:40]
            seen.add(item["id"])
            item["pin"] = _pin(raw.get("pin"))
            out.append(item)
        return out

    def _entry(self, cid):
        return next((e for e in self.entries() if e["id"] == str(cid or "")), None)

    def _write(self, rows, by, now_utc):
        self.settings.set_setting(SETTING, json.dumps({"omes": rows}, separators=(",", ":")), by, now_utc)

    def _changed(self):
        if callable(self.on_change):
            self.on_change()

    def for_env(self, env):
        rows = [e for e in self.entries() if e["enabled"]]
        if not env:
            return rows
        key = _env_key(env)
        specific = [e for e in rows if _env_key(e["env"]) == key]
        return specific or [e for e in rows if not e["env"]]

    def view(self):
        out = []
        for e in self.entries():
            got = self.components.get_set(e["credentialSetId"]) if e["credentialSetId"] and self.components is not None else None
            snap, err = self._snap.get(e["id"]), self._err.get(e["id"])
            out.append({**e, "credentialSetName": None if not got else got.get("name"),
                        "lastError": None if not err else err.get("message"), "lastReadAt": None if not snap else snap.get("readAt"),
                        "devices": 0 if not snap else len(snap.get("devices") or []), "certState": _cert_state(err, e.get("pin"))})
        return out

    def _view_one(self, cid):
        return next((v for v in self.view() if v["id"] == str(cid or "")), None)

    def _one(self, raw, n):
        item = self._norm(raw, n)
        ok_url, _ = _host_of(item["baseUrl"])
        if item["baseUrl"] and not ok_url:
            return None, "The Dell OME address must be https, with no user name in it."
        if item["enabled"] and not item["baseUrl"]:
            return None, "A Dell OME address is required."
        if item["enabled"] and not item["env"]:
            return None, "Pick an environment."
        if item["enabled"] and not item["credentialSetId"]:
            return None, "Pick a credential set."
        if item["credentialSetId"] and (self.components is None or self.components.get_set(item["credentialSetId"]) is None):
            return None, "That credential set was removed."
        if not 60 <= item["readIntervalSeconds"] <= 3600 or not 5 <= item["timeoutSeconds"] <= 60:
            return None, "Interval is 60 to 3600 seconds. Timeout is 5 to 60 seconds."
        if not (raw.get("name") or "").strip():
            return None, "Each Dell OME needs a name."
        return item, None

    def save(self, body, by, now_utc):
        rows = body.get("omes")
        if rows is None and any(k in body for k in ("baseurl", "baseUrl", "enabled")):
            rows = [body]
        if not isinstance(rows, list):
            return None, "Dell OME list is missing."
        if len(rows) > 8:
            return None, "Eight Dell OME connections is the maximum."
        prev = {e["id"]: e for e in self.entries()}
        out, seen = [], set()
        for n, raw in enumerate(rows):
            if not isinstance(raw, dict):
                return None, "Dell OME entry is not valid."
            item, err = self._one(raw, n)
            if err:
                return None, err
            if item["id"] in seen or _env_key(item["name"]) in seen:
                return None, "Each Dell OME needs its own name."
            seen.add(item["id"])
            seen.add(_env_key(item["name"]))
            old = prev.get(item["id"])
            # The browser never sets a pin. A saved trust stays only while the address host is the same.
            item["pin"] = old["pin"] if old and old.get("pin") and _host_key(old["baseUrl"]) == _host_key(item["baseUrl"]) else None
            out.append(item)
        self._write(out, by, now_utc)
        self._last = {}
        self._changed()
        return {"omes": out}, None

    async def test(self, raw):
        """Sign in with the form's values, list the servers, sign out. Nothing is saved; the password comes from the credential set."""
        item = self._norm(raw if isinstance(raw, dict) else {}, 0)
        if not _host_of(item["baseUrl"])[0]:
            return {"ok": False, "message": "The Dell OME address must be https, with no user name in it.", "servers": None}
        cred, note = self._credential(item["credentialSetId"])
        if cred is None:
            return {"ok": False, "message": note, "servers": None}
        cur = self._entry(item["id"])
        pinned = bool(cur and cur.get("pin"))
        try:
            snap = await read_ome(item["baseUrl"], cred[0], cred[1], names=[], serials=[], transport=self.transport,
                                  timeout=float(item["timeoutSeconds"]))
        except OmeError as ex:
            res = {"ok": False, "message": str(ex), "servers": None}
        except (httpx.HTTPError, asyncio.TimeoutError) as ex:
            res = {"ok": False, "message": _unreachable(str(ex) or type(ex).__name__, pinned), "servers": None}
        else:
            n = len(snap["devices"])
            sample = ", ".join(d["name"] for d in snap["devices"][:5] if d.get("name"))
            res = {"ok": True, "message": f"Signed in. {n} server{'' if n == 1 else 's'} listed" + (f": {sample}" + ("…" if n > 5 else "") if sample else "") + ".",
                   "servers": n}
        if cur:  # the list's status reads the same way as after a poll
            if res["ok"]:
                self._err.pop(cur["id"], None)
            else:
                self._err[cur["id"]] = {"epoch": self._now(), "message": res["message"]}
        return res

    async def certificate(self, cid):
        """The certificate the OME presents now (read-only handshake) for View & trust. Nothing is trusted here."""
        from ..monitoring import certinfo
        cur = self._entry(cid)
        if cur is None:
            return None, "That Dell OME no longer exists.", 404
        host, port = _host_key(cur["baseUrl"]), _port_of(cur["baseUrl"])
        if not host:
            return None, "Save the Dell OME address first.", 400
        r = await certinfo.inspect(host, port)
        if r["error"]:
            return None, r["error"], 502
        cert = r["cert"]
        pin = (cur.get("pin") or {}).get("sha256")
        return {"id": cur["id"], "name": cur["name"], "host": host, "port": port, "subject": cert["subject"], "issuer": cert["issuer"],
                "sans": cert["sans"], "notBeforeCt": _utc(cert["notBeforeUtc"]), "notAfterCt": _utc(cert["notAfterUtc"]), "serial": cert["serial"],
                "sha256": cert["sha256"], "sha256Display": cert["sha256Display"], "selfSigned": cert["selfSigned"],
                "verifyError": r["verifyError"], "trusted": bool(pin) and pin == cert["sha256"], "changed": bool(pin) and pin != cert["sha256"],
                "pinnedSha256": pin}, None, 200

    async def trust(self, cid, sha256, by, now_utc):
        """Pins exactly the certificate the user looked at. The OME is read again and refused if it is a different one."""
        want = tlstrust.norm_fp(sha256)
        if len(want) != 64:
            return None, "Send the SHA-256 fingerprint shown in the dialog.", 400
        info, e, st = await self.certificate(cid)
        if info is None:
            return None, e, st
        if info["sha256"] != want:
            return None, "The server now presents a different certificate than the one you reviewed. Open View & trust again.", 409
        rows = self.entries()
        for r in rows:
            if r["id"] == info["id"]:
                r["pin"] = {"sha256": want, "subject": (info["subject"] or "")[:200], "by": (by or "")[:60], "at": _utc(now_utc) or ""}
        self._write(rows, by, now_utc)
        self._changed()
        return self._view_one(info["id"]), None, 200

    def untrust(self, cid, by, now_utc):
        cur = self._entry(cid)
        if cur is None:
            return None, "That Dell OME no longer exists.", 404
        if cur.get("pin"):
            rows = self.entries()
            for r in rows:
                if r["id"] == cur["id"]:
                    r["pin"] = None
            self._write(rows, by, now_utc)
            self._changed()
        return self._view_one(cur["id"]), None, 200

    def _credential(self, cid):
        if not cid or self.components is None:
            return None, "No credential set is selected for Dell OME."
        s = self.components.get_set(cid)
        if s is None:
            return None, "The Dell OME credential set was removed."
        if not s.get("hasPassword"):
            return None, f"No password is saved in credential set {s.get('name') or cid}."
        if self.protector is None or not getattr(self.protector, "available", False):
            return None, "Saved passwords can't be read on this server."
        blob = self.components.get_set_secret(cid)
        plain = None if blob is None else self.protector.unprotect(blob)
        if not plain:
            return None, "The Dell OME password can't be decrypted on this server. Enter it again in Settings."
        return (s.get("username") or "", plain), None

    def start_refresh(self, names, serials, env=""):
        """The health poll never waits on Dell OME; one background read at a time, pods overlay the last good data."""
        if not self.for_env(env):
            return None
        tasks = self.__dict__.setdefault("_tasks", {})
        key = _env_key(env)
        t = tasks.get(key)
        if t is not None and not t.done():
            return t
        t = tasks[key] = asyncio.create_task(self._refresh_logged(list(names), list(serials), env))
        return t

    async def _refresh_logged(self, names, serials, env):
        try:
            await self.refresh(names, serials, env)
        except Exception as ex:  # noqa: BLE001 - background read: report, never raise into the loop
            log.warning("Dell OME read skipped: %s", ex)

    async def refresh(self, names, serials, env=""):
        chosen = self.for_env(env)
        if not chosen:
            return
        async with self._lock:
            for cur in chosen:
                if self._now() - self._last.get(cur["id"], 0) < cur["readIntervalSeconds"]:
                    continue
                self._last[cur["id"]] = self._now()
                relay = self.relay_result(cur) if self.relay_result is not None else None
                if relay is not None:
                    payload = relay.get("payload")
                    if not isinstance(payload, dict) or not isinstance(payload.get("devices"), list):
                        self._err[cur["id"]] = {"epoch": self._now(),
                                                "message": relay.get("error") or "No Relay sample has been received; last good data kept."}
                        continue
                    snap = dict(payload)
                    snap.update({"readEpoch": float(relay.get("collectedUtc") or 0) / 1000.0 or self._now(),
                                 "source": urlsplit(cur["baseUrl"]).hostname, "ome": cur["name"], "env": cur["env"],
                                 "collectedBy": relay.get("relayName") or "Relay"})
                    self._snap[cur["id"]] = snap
                    if relay.get("stale"):
                        self._err[cur["id"]] = {"epoch": self._now(), "message": "Relay sample is stale; last good data kept."}
                    else:
                        self._err.pop(cur["id"], None)
                    continue
                cred, note = self._credential(cur["credentialSetId"])
                if cred is None:
                    self._err[cur["id"]] = {"epoch": self._now(), "message": note}
                    log.warning("Dell OME %s skipped: %s", cur["name"], note)
                    continue
                total = read_deadline(cur["timeoutSeconds"])
                try:
                    snap = await asyncio.wait_for(read_ome(cur["baseUrl"], cred[0], cred[1], names=names, serials=serials, transport=self.transport,
                                                           timeout=float(cur["timeoutSeconds"])), total)
                except asyncio.TimeoutError:
                    self._err[cur["id"]] = {"epoch": self._now(), "message": f"Dell OME read did not finish in {total} s; last good data kept."}
                    log.warning("Dell OME %s read did not finish in %s s", cur["name"], total)
                    continue
                except OmeError as ex:
                    self._err[cur["id"]] = {"epoch": self._now(), "message": str(ex)}
                    log.warning("Dell OME %s failed: %s", cur["name"], ex)
                    continue
                except (httpx.HTTPError, asyncio.TimeoutError) as ex:
                    self._err[cur["id"]] = {"epoch": self._now(), "message": _unreachable(str(ex) or type(ex).__name__, bool(cur.get("pin")))}
                    log.warning("Dell OME %s not reachable: %s", cur["name"], ex)
                    continue
                snap.update({"readEpoch": self._now(), "source": urlsplit(cur["baseUrl"]).hostname, "ome": cur["name"], "env": cur["env"]})
                self._snap[cur["id"]] = snap
                self._err.pop(cur["id"], None)
            self._save(self._snap)

    def _hit(self, entries, name, serial):
        for cur in entries:
            snap = self._snap.get(cur["id"])
            if not snap:
                continue
            d = match_device(snap.get("devices") or [], name, serial)
            if d is not None:
                return cur, snap, d
        return None, None, None

    def overlay(self, sections, env="", now=None):
        chosen = self.for_env(env)
        now = self._now() if now is None else now
        for s in sections:
            if s.get("kind") != K_ESX or s.get("availability") != AV_OK:
                continue
            for r in s.get("rows") or []:
                if not chosen:
                    r["ome"] = {"state": "off"}
                    continue
                cur, snap, d = self._hit(chosen, r.get("name") or "", (r.get("hardware") or {}).get("serial"))
                if d is None:
                    err = next((self._err[e["id"]]["message"] for e in chosen if e["id"] in self._err), None)
                    count = sum(len(self._snap.get(e["id"], {}).get("devices") or []) for e in chosen)
                    r["ome"] = {"state": "unread" if not count else "unmatched", "error": err, "env": env or None, "servers": count,
                                "serial": (r.get("hardware") or {}).get("serial")}
                    continue
                addr, url = _idrac(d)
                err = self._err.get(cur["id"])
                r["ome"] = {"state": "ok", "name": d["name"], "serviceTag": d["serviceTag"], "model": d["model"], "level": d["level"],
                            "status": d["status"], "power": d["power"], "connection": d["connection"], "idracAddress": addr, "idracUrl": url,
                            "firmware": d.get("firmware") or [], "firmwareError": d.get("firmwareError"),
                            "ageMin": int((now - snap["readEpoch"]) // 60), "source": cur["name"], "env": cur["env"] or env or None,
                            "readAt": snap.get("readAt"),
                            "lastError": None if not err or err["epoch"] <= snap["readEpoch"] else err["message"]}

    def _path(self):
        return None if not self.base_dir else os.path.join(self.base_dir, "dell-ome.json")

    def _save(self, snaps):
        path = self._path()
        if not path:
            return
        try:
            os.makedirs(self.base_dir, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"byId": snaps}, f)
            os.replace(tmp, path)
        except OSError as ex:
            log.warning("Dell OME snapshot not saved: %s", ex)

    def _load(self):
        path = self._path()
        if not path or not os.path.isfile(path):
            return {}
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            log.warning("Dell OME snapshot skipped")
            return {}
        if isinstance(data, dict) and isinstance(data.get("byId"), dict):
            return data["byId"]
        if isinstance(data, dict) and "devices" in data:
            return {"default": data}
        return {}
