"""Push targets, kept in hub.db (push_targets) and edited in Settings > Monitored components > Push targets.

A target never holds a secret. Bearer tokens come from a Hub API key credential set (set:<id>, DPAPI at rest), an environment
variable (env:NAME) or a Delinea secret id (delinea:<id>). A certificate-authenticated target uses the certificate in the Windows store.
Every target starts disabled. Site names, default URLs, pod labels and the Entra app registration come from appsettings.json
(Push:*).
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..netguard import blocked_host

TYPES = ("bearer", "entra")  # bearer token, or an Entra certificate
LABELS = {"bearer": "Bearer token", "entra": "Entra certificate"}
HUB_INSTANCE = "nova-hub"
CADENCES = ("poll", "hourly", "daily", "off")
SECTIONS = ("alarms", "infrastructure", "capacity", "sessions", "uag_stats", "logon_clients", "events", "user_sessions", "licenses",
            "inventory", "ad_groups")
DEFAULT_CADENCE = {"alarms": "poll", "infrastructure": "poll", "capacity": "poll", "sessions": "poll", "uag_stats": "poll",
                   "logon_clients": "poll", "events": "poll", "user_sessions": "poll", "licenses": "hourly", "inventory": "hourly",
                   "ad_groups": "daily"}
WATERMARKED = ("events", "user_sessions")  # read once from the Events DB: every poll or off
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_REF = re.compile(r"^(set:[0-9]{1,9}|env:[A-Za-z_][A-Za-z0-9_]{0,63}|delinea:[0-9]{1,12})$")
_GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
_THUMB = re.compile(r"^[0-9A-Fa-f]{40}$")
_SITE = re.compile(r"^[a-z0-9-]{1,32}$")
_SECRET_KEYS = ("token", "password", "secret", "apikey", "api_key", "clientsecret", "bearer", "key", "value")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Defaults:
    """appsettings.json Push section."""
    sites: tuple = ()
    site_hints: dict = field(default_factory=dict)
    site_labels: dict = field(default_factory=dict)
    pod_labels: dict = field(default_factory=dict)
    urls: dict = field(default_factory=dict)
    entra_auth: dict = field(default_factory=dict)
    hub_instance: str = ""

    @classmethod
    def from_config(cls, section):
        s = section or {}
        sites = tuple(str(x).strip().lower() for x in (s.get("Sites") or []) if _SITE.match(str(x).strip().lower()))
        hints = {str(k).upper(): str(v).lower() for k, v in (s.get("SiteHints") or {}).items() if str(v).lower() in sites}
        labels = {str(k).lower(): str(v) for k, v in (s.get("SiteLabels") or {}).items() if str(k).lower() in sites}
        pods = {norm(k): str(v)[:128] for k, v in (s.get("PodLabels") or {}).items() if str(v).strip()}
        urls = {str(k).lower(): str(v) for k, v in (s.get("Urls") or {}).items() if str(k).lower() in TYPES}
        return cls(sites, hints, labels, pods, urls, dict(s.get("EntraAuth") or {}), str(s.get("HubInstance") or "").strip().lower()[:64])


def norm(name):
    return "".join(ch for ch in str(name or "").lower() if ch.isalnum())


@dataclass(frozen=True)
class Target:
    name: str
    label: str
    type: str
    url: str
    enabled: bool
    auth: dict
    timeout_s: float = 30.0
    retries: int = 3
    backoff_s: tuple = (5, 15, 60)
    queue_max: int = 500
    queue_max_age_h: int = 24
    check_now_s: int = 0
    sections: dict = field(default_factory=lambda: dict(DEFAULT_CADENCE))
    updated_utc: int | None = None
    updated_by: str | None = None

    def doc(self):
        return {"name": self.name, "label": self.label, "type": self.type, "url": self.url, "enabled": self.enabled, "auth": dict(self.auth),
                "timeoutSeconds": self.timeout_s, "retries": self.retries, "backoffSeconds": list(self.backoff_s), "queueMax": self.queue_max,
                "queueMaxAgeHours": self.queue_max_age_h, "checkNowSeconds": self.check_now_s, "sections": dict(self.sections)}


@dataclass(frozen=True)
class PushConfig:
    hub_instance: str
    targets: tuple = ()
    errors: dict = field(default_factory=dict)  # target name -> why it was skipped


def _no_secrets(obj, where):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower().replace("-", "").replace("_", "") in _SECRET_KEYS and v not in (None, "") and not isinstance(v, (dict, list, bool)):
                raise ConfigError(f"{where}: {k!r} looks like a secret. Pick a credential set, an environment variable or a Delinea secret.")
            _no_secrets(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _no_secrets(v, f"{where}[{i}]")


def _https(url, where):
    p = urlsplit(str(url or "").strip())
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise ConfigError(f"{where}: https://host/path (no credentials or query).")
    if blocked_host(p.hostname):
        raise ConfigError(f"{where}: link-local and metadata addresses are not allowed.")
    return str(url).strip().rstrip("/")


def validate(t, d, sets=None):
    """t: a target dict (camelCase). sets: callable(id) -> credential set dict or None. Returns Target or raises ConfigError."""
    if not isinstance(t, dict):
        raise ConfigError("A target is an object.")
    _no_secrets({k: v for k, v in t.items() if k != "sections"}, "target")
    name = str(t.get("name") or "").strip().lower()
    if not _NAME.match(name):
        raise ConfigError("Name: lower-case letters, digits and - (up to 32).")
    typ = str(t.get("type") or "").strip().lower()
    if typ not in TYPES:
        raise ConfigError("Push: bearer token or Entra certificate.")
    label = str(t.get("label") or LABELS.get(name) or name).strip()
    if not label or len(label) > 64:
        raise ConfigError("Name: up to 64 characters.")
    url = _https(t.get("url") or d.urls.get(typ), "URL")
    en = t.get("enabled", False)
    if not isinstance(en, bool):
        raise ConfigError("Enabled: true or false.")
    auth = dict(t.get("auth") or {})
    method = str(auth.get("method") or ("bearer" if typ == "bearer" else "entra_cert")).lower()
    if method == "bearer":
        ref = str(auth.get("ref") or "").strip()
        if ref or en:
            if not _REF.match(ref):
                raise ConfigError("Token: pick a credential set, an environment variable or a Delinea secret id.")
            if ref.startswith("set:") and sets is not None:
                s = sets(int(ref[4:]))
                if s is None:
                    raise ConfigError("That credential set no longer exists.")
                if s.get("kind") != "apikey":
                    raise ConfigError("Pick an API key / token credential set.")
            auth = {"method": "bearer", "ref": ref}
        else:
            auth = {"method": "bearer"}
    elif method == "entra_cert":
        a = dict(d.entra_auth, **{k: v for k, v in auth.items() if v not in (None, "")})
        a.setdefault("certStore", "LocalMachine")
        if not _GUID.match(str(a.get("tenantId"))) or not _GUID.match(str(a.get("clientId"))):
            raise ConfigError("Tenant id and client id are GUIDs.")
        if not str(a.get("scope") or "").endswith("/.default"):
            raise ConfigError("Scope: api://<app id>/.default.")
        th = str(a.get("certThumbprint") or "").replace(" ", "")
        if th and not _THUMB.match(th):
            raise ConfigError("Certificate thumbprint: 40 hex characters.")
        if a.get("certStore") not in ("LocalMachine", "CurrentUser"):
            raise ConfigError("Certificate store: LocalMachine or CurrentUser.")
        auth = {"method": "entra_cert", "tenantId": a["tenantId"], "clientId": a["clientId"], "scope": a["scope"], "certThumbprint": th.upper(),
                "certStore": a["certStore"]}
    else:
        raise ConfigError("Auth: bearer or entra_cert.")

    def num(k, dv, lo, hi, label):
        v = t.get(k, dv)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
            raise ConfigError(f"{label}: {lo} to {hi}.")
        return v
    back = t.get("backoffSeconds", [5, 15, 60])
    if not isinstance(back, list) or not back or len(back) > 10 or any(isinstance(b, bool) or not isinstance(b, (int, float)) or not 0 <= b <= 600 for b in back):
        raise ConfigError("Backoff: 1 to 10 numbers, 0 to 600 seconds.")
    sec = dict(DEFAULT_CADENCE)
    raw = t.get("sections") or {}
    if not isinstance(raw, dict):
        raise ConfigError("Sections: a map of section to poll / hourly / daily / off.")
    for k, v in raw.items():
        k, v = str(k), str(v).lower()
        if k not in SECTIONS:
            raise ConfigError(f"Section {k!r} isn't sent by the Hub.")
        if v not in CADENCES or (k in WATERMARKED and v not in ("poll", "off")):
            raise ConfigError(f"{k}: " + ("every poll or off." if k in WATERMARKED else "poll, hourly, daily or off."))
        sec[k] = v
    if not any(v != "off" for v in sec.values()):
        raise ConfigError("Turn on at least one section.")
    check_default = 30 if typ == "bearer" else 0
    chk = int(num("checkNowSeconds", check_default, 0, 3600, "Check-now poll"))
    if typ != "bearer":
        chk = 0
    elif 0 < chk < 15:
        raise ConfigError("Check-now poll: 0 (off) or 15 to 3600 seconds.")
    return Target(name, label, typ, url, en, auth, float(num("timeoutSeconds", 30, 1, 120, "Timeout")), int(num("retries", 3, 0, 10, "Retries")),
                  tuple(back), int(num("queueMax", 500, 1, 5000, "Queue max entries")), int(num("queueMaxAgeHours", 24, 1, 168, "Queue max age")),
                  chk, sec, t.get("updatedUtc"), t.get("updatedBy"))


class TargetStore:
    """hub.db push_targets: one JSON doc per target (no secrets; validated on every save and load)."""

    def __init__(self, path, defaults=None, sets=None):
        self.path, self.defaults, self.sets, self._lock = path, defaults or Defaults(), sets, threading.Lock()
        self._q(lambda c: c.execute("CREATE TABLE IF NOT EXISTS push_targets(name TEXT PRIMARY KEY, doc TEXT NOT NULL, updated_utc INTEGER, "
                                    "updated_by TEXT)"))
        if not self._rows():
            for spec in ({"name": "bearer", "label": "Bearer token", "type": "bearer", "enabled": False, "auth": {"method": "bearer"}},
                         {"name": "entra", "label": "Estate", "type": "entra", "enabled": False, "auth": {"method": "entra_cert"}}):
                try:
                    self.save(None, spec, "hub")
                except ConfigError:
                    pass

    def _q(self, fn):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=10)
            try:
                out = fn(c)
                c.commit()
                return out
            finally:
                c.close()

    def _rows(self):
        return self._q(lambda c: c.execute("SELECT name, doc, updated_utc, updated_by FROM push_targets ORDER BY name").fetchall())

    def load(self):
        targets, errors = [], {}
        for name, doc, at, by in self._rows():
            try:
                d = json.loads(doc)
                targets.append(validate(dict(d, updatedUtc=at, updatedBy=by), self.defaults))
            except (ValueError, ConfigError) as ex:
                errors[name] = str(ex)[:300]
        targets.sort(key=lambda t: ({"bearer": 0, "entra": 1}.get(t.name, 9), t.name))
        return PushConfig(self.defaults.hub_instance or HUB_INSTANCE, tuple(targets), errors)

    def get(self, name):
        return next((t for t in self.load().targets if t.name == str(name or "").lower()), None)

    def save(self, name, inp, by):
        """name None = add. Returns (Target, previous Target or None). Raises ConfigError."""
        cur = None
        if name is not None:
            cur = self.get(name)
            if cur is None:
                raise ConfigError("That push target no longer exists.")
            doc = dict(cur.doc(), **{k: v for k, v in inp.items() if k not in ("name", "type")})
            if isinstance(inp.get("auth"), dict):
                doc["auth"] = dict(inp["auth"])
        else:
            doc = dict(inp)
            if self.get(doc.get("name")) is not None or str(doc.get("name") or "").lower() in self.load().errors:
                raise ConfigError("A push target with that name already exists.")
            if len(self._rows()) >= 10:
                raise ConfigError("Up to 10 push targets.")
        t = validate(doc, self.defaults, self.sets)
        now = int(time.time() * 1000)
        self._q(lambda c: c.execute("INSERT OR REPLACE INTO push_targets(name, doc, updated_utc, updated_by) VALUES(?,?,?,?)",
                                    (t.name, json.dumps(t.doc(), sort_keys=True), now, by)))
        return self.get(t.name), cur

    def delete(self, name):
        cur = self.get(name)
        n = self._q(lambda c: c.execute("DELETE FROM push_targets WHERE name=?", (str(name or "").lower(),)).rowcount)
        return cur if n else None

    def users_of_set(self, set_id):
        return [f"Push target {t.name}" for t in self.load().targets if t.auth.get("ref") == f"set:{set_id}"]
