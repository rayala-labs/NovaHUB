"""Monitoring and Teams settings, the rolling 24 h payload log and the HTTP transport.

Everything is OFF by default: the master "Sending" toggle, every component toggle and Teams. Nodes (servers/hosts under a
component) default ON, but a node only matters once its component and the master are on.
Secrets (Monitoring API key, Teams webhook URL) are encrypted with the app's protector (DPAPI on Windows), returned masked
and never written to a log: the transport uses urllib (httpx logs full request URLs at INFO) and logs only the
status code. The log keeps the Monitoring URL (no secret) and never the Teams webhook URL or any Authorization header.
The Monitoring API key is a saved credential (Settings > Monitored components > Credential sets, type "API key / token");
Monitoring settings only keep its id (statusPageCredentialSetId). A key stored in the settings is moved there once at start-up.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import re
import sqlite3
import ssl
import threading
import time
import uuid
import zlib
import urllib.error
import urllib.parse
import urllib.request

from ..netguard import blocked_host

from ..db import Db

log = logging.getLogger("hhd.notify")

LOG_KEEP_SECONDS = 24 * 3600
STAGED, SENT, FAILED, SKIPPED, READ = "staged", "sent", "failed", "skipped", "read"
OUT_STATUS_PAGE, OUT_TEAMS, IN_STATUS_PAGE, NODE = "out:teams", "out:teams", "in:monitoring", "node"
SECRET_KEYS = ("statusPageApiKey", "teamsWebhook")
SETTABLE_SECRETS = ("teamsWebhook",)  # the Monitoring key is picked from the credential sets, never typed here
STATUS_PAGE_KEY_NAME = "Monitoring API key"
# Scheduled Monitoring re-send. 0 = only when the status changes; otherwise every N minutes (1-1440). Tiles inherit unless overridden.
DEFAULT_INTERVAL_MIN = 10
INTERVAL_PRESETS = (1, 5, 10, 15, 30, 60)
INTERVAL_ERR = "Send interval: 0 (only on change) or 1-1440 minutes."
DEFAULT_TEAMS_REPEAT_MIN = 30  # default (configurable): repeat a Teams update every 30 min while a component is not Operational
STATUS_PAGE_POLL_CHOICES = (0, 60, 120, 300, 600)  # optional lightweight Monitoring-only poll; 0 = off (Monitoring scores on the alarm poll)
WEBHOOK_MAX = 10
SITE_ROLES = ("primary", "secondary")  # per-site role, set per discovered Horizon site in the UI (unassigned = primary)
# Status-page keys that hub.db may still hold; ignored by settings updates and stripped from public().
LEGACY_STATUS_PAGE_KEYS = frozenset({
    "statusPageBaseUrl", "statusPageId", "statusPageName", "statusPageGroupId", "assetPrefix", "statusPageEnvironment", "statusPageGroups", "statusPageGroupKeys",
    "statusPageCredentialSetId", "statusPagePollSeconds", "confirmMode", "confirmWaitMin", "statusPageApiKey",
})


def interval_value(v, allow_inherit=True):
    """None/'' -> None (inherit, tiles only); int 0..1440 -> int; anything else -> False."""
    if v in (None, "", "inherit"):
        return None if allow_inherit else False
    try:
        n = int(v)
    except (TypeError, ValueError):
        return False
    return n if 0 <= n <= 1440 and str(v).strip().lstrip("-").isdigit() else False


def interval_text(n):
    return "only on change" if n == 0 else f"every {n} min"
SCHEMA = """
CREATE TABLE IF NOT EXISTS notify_settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notify_secrets (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS notify_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, component TEXT NOT NULL,
  node TEXT, direction TEXT NOT NULL, kind TEXT, status TEXT NOT NULL, http INTEGER, url TEXT, note TEXT, body TEXT,
  accepted INTEGER, accepted_at INTEGER, ack TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS notify_maint (id INTEGER PRIMARY KEY AUTOINCREMENT, component TEXT NOT NULL, node TEXT, change TEXT NOT NULL,
  description TEXT, start_at INTEGER NOT NULL, end_at INTEGER NOT NULL, state TEXT NOT NULL, created_by TEXT, created_at INTEGER NOT NULL,
  start_result TEXT, end_result TEXT, started_at INTEGER, ended_at INTEGER, start_mode TEXT NOT NULL DEFAULT 'auto');
CREATE INDEX IF NOT EXISTS ix_notify_log_at ON notify_log(at);
CREATE TABLE IF NOT EXISTS notify_maint_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, change TEXT, component TEXT NOT NULL,
  node TEXT, direction TEXT NOT NULL, kind TEXT, status TEXT NOT NULL, http INTEGER, url TEXT, note TEXT, body TEXT,
  accepted INTEGER, accepted_at INTEGER, ack TEXT, reason TEXT);
CREATE INDEX IF NOT EXISTS ix_notify_maint_log_change ON notify_maint_log(change, component);
CREATE TABLE IF NOT EXISTS notify_polls (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, source TEXT NOT NULL, ms INTEGER,
  summary TEXT NOT NULL, data BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS ix_notify_polls_at ON notify_polls(at);
"""


def https_url(v, allow_blank=True):
    v = (v or "").strip()
    if not v:
        return "" if allow_blank else None
    u = urllib.parse.urlparse(v)
    return v if u.scheme == "https" and u.hostname and " " not in v and not blocked_host(u.hostname) else None


WEBHOOK_FORMATS = ("adaptive", "messagecard")
ADAPTIVE_HOSTS = (".powerplatform.com", ".logic.azure.com", ".powerautomate.com")


def default_format(url):
    """Power Automate / Logic Apps workflow webhooks take an Adaptive Card message; the retired Office 365
    connector (webhook.office.com) takes the legacy MessageCard."""
    h = (urllib.parse.urlparse(url or "").hostname or "").lower()
    return "adaptive" if any(h.endswith(x) or h == x[1:] for x in ADAPTIVE_HOSTS) else "messagecard"


def next_hook_name(hooks):
    """'Webhook N' with N = the next place in the list not already used as a name."""
    used = {str(h.get("name") or "").strip().lower() for h in hooks}
    n = len(hooks) + 1
    while f"webhook {n}" in used:
        n += 1
    return f"Webhook {n}"


def mask_url(v):
    """'https://contoso.webhook.office.com/...abc123' -> 'https://contoso.webhook.office.com/…••••abc123' (host + the last 6
    characters only, so two webhooks on one host can be told apart). Never the rest of the path or token."""
    if not v:
        return None
    h = urllib.parse.urlparse(v).hostname or "?"
    tail = v.rstrip("/")[-6:] if len(v.rstrip("/")) > len(h) + 14 else ""
    return f"https://{h}/…••••{tail}"


class NotifySettings:
    def __init__(self, db_path, protector, defaults, credentials=None):
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self.protector = protector
        self.defaults = defaults
        self.credentials = credentials  # MonitoredComponentStore (credential sets); None only in narrow unit tests
        self._lock = threading.Lock()
        self.migrated = None
        try:
            self._migrate_webhook()
        except Exception as ex:  # noqa: BLE001
            log.warning("Teams webhook could not be moved to the webhook list: %s", type(ex).__name__)
        try:
            self._name_webhooks()
        except Exception as ex:  # noqa: BLE001
            log.warning("Teams webhooks could not be named: %s", type(ex).__name__)
        if credentials is not None:
            try:
                self.migrated = self.migrate_status_page_key()
            except Exception as ex:  # noqa: BLE001
                log.warning("Monitoring API key could not be moved to the credential sets: %s", type(ex).__name__)
        try:
            self.purge_status_page_legacy()
        except Exception as ex:  # noqa: BLE001
            log.warning("Status page legacy settings could not be purged: %s", type(ex).__name__)

    # --------------------------------------------------------------- Teams webhooks
    def _migrate_webhook(self):
        """A stored single-webhook setting becomes webhook 'Default' (the encrypted blob is moved, never decrypted)."""
        blob = self._legacy_blob("teamsWebhook")
        if not blob:
            return
        with self._lock, self.db.lock:
            c = self.db.connect()
            try:
                hooks = self._raw().get("teamsWebhooks") or []
                if not any(h["id"] == "default" for h in hooks):
                    hooks.append({"id": "default", "name": next_hook_name(hooks), "enabled": True})
                self._put_setting(c, "teamsWebhooks", hooks)
                c.execute("INSERT INTO notify_secrets(k, v) VALUES('teamsWebhook:default', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (blob,))
                c.execute("DELETE FROM notify_secrets WHERE k = 'teamsWebhook'")
            finally:
                c.close()

    def _name_webhooks(self):
        """Every webhook has a name. One saved without a name, or the 'Default' made from the single-webhook setting,
        becomes 'Webhook N' (N = its place in the list, skipping names already used)."""
        hooks = self._raw().get("teamsWebhooks") or []
        used = {str(h.get("name") or "").strip().lower() for h in hooks}
        changed = []
        for i, h in enumerate(hooks):
            nm = str(h.get("name") or "").strip()
            if nm and not (h.get("id") == "default" and nm == "Default"):
                continue
            n = i + 1
            while f"webhook {n}" in used:
                n += 1
            h["name"] = f"Webhook {n}"
            used.add(h["name"].lower())
            changed.append(h["name"])
        if changed:
            with self._lock, self.db.lock:
                c = self.db.connect()
                try:
                    self._put_setting(c, "teamsWebhooks", hooks)
                finally:
                    c.close()
            log.info("Teams webhooks named: %s", ", ".join(changed))
        return changed

    def mark_sent(self, hid, at_ms, status):
        """The last post to a webhook (time and outcome), for the webhook list's Last sent column."""
        with self._lock, self.db.lock:
            c = self.db.connect()
            try:
                row = c.execute("SELECT v FROM notify_settings WHERE k = 'teamsWebhookSent'").fetchone()
                cur = json.loads(row["v"]) if row else {}
                cur[str(hid)] = {"at": int(at_ms), "status": status}
                self._put_setting(c, "teamsWebhookSent", cur)
            finally:
                c.close()

    def webhooks(self, s=None):
        return list((s or self.get()).get("teamsWebhooks") or [])

    def webhooks_public(self, s=None):
        out = []
        sent = (s or self.get()).get("teamsWebhookSent") or {}
        for h in self.webhooks(s):
            url = self.secret("teamsWebhook:" + h["id"])
            ls = sent.get(h["id"]) or {}
            out.append({"id": h["id"], "name": h["name"], "enabled": bool(h.get("enabled", True)), "configured": bool(url), "masked": mask_url(url),
                        "format": self.webhook_format(h, url), "lastSentMs": ls.get("at"), "lastStatus": ls.get("status")})
        return out

    @staticmethod
    def webhook_format(h, url=None):
        f = (h or {}).get("format")
        return f if f in WEBHOOK_FORMATS else default_format(url)

    def webhook(self, hid, s=None):
        """(hook, url) for one webhook, enabled or not (the Test button). url is never logged."""
        h = next((x for x in self.webhooks(s) if x["id"] == str(hid)), None)
        return (h, self.secret("teamsWebhook:" + h["id"])) if h else (None, None)

    def webhook_targets(self, ids=None, s=None):
        """[(id, name, url)] for the enabled, configured webhooks; ids None or [] = every enabled webhook. Never logged."""
        want = set(ids or [])
        out = []
        for h in self.webhooks(s):
            if not h.get("enabled", True) or (want and h["id"] not in want):
                continue
            url = self.secret("teamsWebhook:" + h["id"])
            if url:
                out.append((h["id"], h["name"], url))
        return out

    def _webhook_patch(self, patch, cur, out, sec, changes, errs):
        hooks = [dict(h) for h in (out.get("teamsWebhooks") if "teamsWebhooks" in out else cur.get("teamsWebhooks") or [])]
        add = patch.get("webhookAdd")
        if isinstance(add, dict):
            name = str(add.get("name") or "").strip()[:60]
            url = https_url(str(add.get("url") or ""), False)
            if not name:
                errs.append("Webhook name is required.")
            elif any(h["name"].lower() == name.lower() for h in hooks):
                errs.append("A webhook with that name already exists.")
            elif url is None:
                errs.append("Webhook URL must be an https:// URL.")
            elif len(hooks) >= WEBHOOK_MAX:
                errs.append(f"Up to {WEBHOOK_MAX} webhooks.")
            else:
                wid = uuid.uuid4().hex[:10]
                fmt = add.get("format") if add.get("format") in WEBHOOK_FORMATS else default_format(url)
                hooks.append({"id": wid, "name": name, "enabled": add.get("enabled", True) is not False, "format": fmt})
                sec["teamsWebhook:" + wid] = url
                changes.append(f"webhook added: {name}")
        ed = patch.get("webhookEdit")
        if isinstance(ed, dict):
            h = next((x for x in hooks if x["id"] == str(ed.get("id"))), None)
            if h is None:
                errs.append("That webhook no longer exists.")
            else:
                if "name" in ed:
                    nm = str(ed.get("name") or "").strip()[:60]
                    if not nm or any(x["name"].lower() == nm.lower() and x["id"] != h["id"] for x in hooks):
                        errs.append("Webhook name is required and must be unique.")
                    elif nm != h["name"]:
                        changes.append(f"webhook renamed: {h['name']} -> {nm}")
                        h["name"] = nm
                if "enabled" in ed and bool(ed["enabled"]) != bool(h.get("enabled", True)):
                    h["enabled"] = bool(ed["enabled"])
                    changes.append(f"webhook {h['name']}={'on' if h['enabled'] else 'off'}")
                if "format" in ed:
                    if ed["format"] not in WEBHOOK_FORMATS:
                        errs.append("Webhook format must be adaptive or messagecard.")
                    elif ed["format"] != h.get("format"):
                        h["format"] = ed["format"]
                        changes.append(f"webhook {h['name']} format={ed['format']}")
                if isinstance(ed.get("url"), str) and ed["url"].strip():
                    url = https_url(ed["url"], False)
                    if url is None:
                        errs.append("Webhook URL must be an https:// URL.")
                    else:
                        sec["teamsWebhook:" + h["id"]] = url
                        changes.append(f"webhook {h['name']} URL replaced")
        dl = patch.get("webhookDelete")
        if dl not in (None, ""):
            h = next((x for x in hooks if x["id"] == str(dl)), None)
            if h is None:
                errs.append("That webhook no longer exists.")
            else:
                hooks = [x for x in hooks if x["id"] != h["id"]]
                sec["teamsWebhook:" + h["id"]] = None
                changes.append(f"webhook deleted: {h['name']}")
        if isinstance(add, dict) or isinstance(ed, dict) or dl not in (None, ""):
            out["teamsWebhooks"] = hooks

    # --------------------------------------------------------------- Monitoring key lives in the credential sets
    def _legacy_blob(self, k="statusPageApiKey"):
        c = self.db.connect()
        try:
            row = c.execute("SELECT v FROM notify_secrets WHERE k = ?", (k,)).fetchone()
        finally:
            c.close()
        return bytes(row["v"]) if row else None

    def _put_setting(self, c, k, v):
        c.execute("INSERT INTO notify_settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, json.dumps(v)))

    def purge_status_page_legacy(self):
        """Drop stored status-page settings and secrets. Alerting is Teams-only."""
        with self._lock, self.db.lock:
            c = self.db.connect()
            try:
                for k in (*LEGACY_STATUS_PAGE_KEYS, "statusPageApiKey", "statusPageCredentialName", "statusPageCredentialOptions", "statusPageUrl"):
                    c.execute("DELETE FROM notify_settings WHERE k = ?", (k,))
                c.execute("DELETE FROM notify_secrets WHERE k = 'statusPageApiKey' OR k LIKE 'statusPage%'")
            finally:
                c.close()

    def migrate_status_page_key(self, actor="migration"):
        """Moves a Monitoring API key stored in the settings into a credential set (the encrypted blob is copied, never decrypted),
        selects it for Monitoring when nothing is selected yet, and deletes the old copy. Returns the new set's name or None."""
        blob = self._legacy_blob()
        if not blob or self.credentials is None:
            return None
        with self._lock:
            new = self.credentials.import_secret_set(STATUS_PAGE_KEY_NAME, "apikey", blob, actor)
            with self.db.lock:
                c = self.db.connect()
                try:
                    if not self._raw().get("statusPageCredentialSetId"):
                        self._put_setting(c, "statusPageCredentialSetId", new["id"])
                    c.execute("DELETE FROM notify_secrets WHERE k = 'statusPageApiKey'")
                finally:
                    c.close()
        log.info("Monitoring API key moved to credential set %s", new["name"])
        return new["name"]

    def _status_page_set(self, s=None):
        sid = (s or self.get()).get("statusPageCredentialSetId")
        if not sid or self.credentials is None:
            return None
        cs = self.credentials.get_set(int(sid))
        return cs if cs and cs.get("kind") == "apikey" else None

    # --------------------------------------------------------------- plain settings
    def _raw(self):
        c = self.db.connect()
        try:
            return {r["k"]: json.loads(r["v"]) for r in c.execute("SELECT k, v FROM notify_settings")}
        finally:
            c.close()

    def get(self):
        s = {"sending": False, "components": {}, "nodes": {}, "statusPageUrl": self.defaults.get("statusPageUrl") or "",
             "teamsEnabled": False, "sendIntervalMin": DEFAULT_INTERVAL_MIN, "siteRoles": {}, "teamsWebhooks": [],
             "teamsRepeatMin": DEFAULT_TEAMS_REPEAT_MIN, "primaryAccepting": {"csHealthyMin": 1, "uagOkMin": 1}, "hubUrl": ""}
        s.update(self._raw())
        s.pop("readback", None)
        for k in LEGACY_STATUS_PAGE_KEYS:
            s.pop(k, None)
        s["sending"], s["teamsEnabled"] = bool(s["sending"]), bool(s["teamsEnabled"])
        return s

    def component_on(self, key, s=None):
        return bool((s or self.get())["components"].get(key, False))

    def node_on(self, key, node, s=None, default=True):
        """Nodes default ON (service accounts default OFF); an explicit value wins."""
        v = (s or self.get())["nodes"].get(f"{key}|{(node or '').lower()}")
        return default if v is None else bool(v)

    def secret(self, k):
        if k == "statusPageApiKey" and self.credentials is not None:
            cs = self._status_page_set()
            blob = self.credentials.get_set_secret(cs["id"]) if cs else None
            return self.protector.unprotect(blob) if blob else None
        c = self.db.connect()
        try:
            row = c.execute("SELECT v FROM notify_secrets WHERE k = ?", (k,)).fetchone()
        finally:
            c.close()
        return self.protector.unprotect(row["v"]) if row else None

    def _status_page_key_ready(self, cred_id):
        """True when this credential id is an API-key set that actually holds a key."""
        if self.credentials is None:
            return self.has_secret("statusPageApiKey")
        try:
            cid = int(cred_id) if cred_id not in (None, "", 0, "0") else 0
        except (TypeError, ValueError):
            return False
        cs = self.credentials.get_set(cid) if cid > 0 else None
        return bool(cs and cs.get("kind") == "apikey" and cs.get("hasPassword"))

    def secret_for_group(self, gid):
        """Bearer material for one component group. A group without its own key uses the primary key."""
        s = self.get()
        cid = s.get("statusPageCredentialSetId")
        own = (s.get("statusPageGroupKeys") or {}).get(str(gid or ""))
        primary = str(s.get("statusPageGroupId") or "")
        if own and str(gid or "") and str(gid) != primary:
            cid = own
        if self.credentials is None or not cid:
            return self.secret("statusPageApiKey")
        try:
            cid = int(cid)
        except (TypeError, ValueError):
            return self.secret("statusPageApiKey")
        cs = self.credentials.get_set(cid)
        if not cs or cs.get("kind") != "apikey":
            return self.secret("statusPageApiKey")
        blob = self.credentials.get_set_secret(cs["id"])
        return self.protector.unprotect(blob) if blob else None

    def has_secret(self, k):
        if k == "statusPageApiKey" and self.credentials is not None:
            cs = self._status_page_set()
            return bool(cs and cs.get("hasPassword"))
        c = self.db.connect()
        try:
            return c.execute("SELECT 1 FROM notify_secrets WHERE k = ?", (k,)).fetchone() is not None
        finally:
            c.close()

    def public(self):
        s = self.get()
        hook = next((u for _, _, u in self.webhook_targets(None, s)), None)
        for k in (*LEGACY_STATUS_PAGE_KEYS, "statusPageApiKey", "statusPageCredentialName", "statusPageCredentialOptions"):
            s.pop(k, None)
        s["teamsWebhook"] = mask_url(hook)
        s["teamsWebhooks"] = self.webhooks_public(s)
        return s

    def replace_maps(self, components, nodes):
        with self._lock, self.db.lock:
            c = self.db.connect()
            try:
                for k, v in (("components", components), ("nodes", nodes)):
                    c.execute("INSERT INTO notify_settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, json.dumps(v)))
            finally:
                c.close()

    def update(self, patch):
        """Returns (settings_public, changes, error). Secrets: a non-empty string sets, "" or None leaves, {"clear": true} clears."""
        changes, errs = [], []
        cur = self.get()
        out = {}
        for k in ("sending", "teamsEnabled"):
            if k in patch:
                v = bool(patch[k])
                if v != cur[k]:
                    out[k] = v
                    changes.append(f"{k}={'on' if v else 'off'}")
        if "hubUrl" in patch:
            v = https_url(patch["hubUrl"])
            if v is None:
                errs.append("hubUrl must be an https:// URL.")
            elif v != cur.get("hubUrl"):
                out["hubUrl"] = v
                changes.append(f"hubUrl={v or '(blank)'}")
        if "statusPageUrl" in patch:
            errs.append("Status-page publishing is not available.")
        for k in LEGACY_STATUS_PAGE_KEYS:
            if k in patch:
                errs.append(f"{k} is no longer configurable here.")
        for k in ("components", "nodes"):
            if isinstance(patch.get(k), dict):
                m = dict(cur[k])
                for nk, nv in patch[k].items():
                    nk = str(nk)[:200] if k == "components" else str(nk).lower()[:300]
                    if (k == "nodes" and m.get(nk) is None) or bool(nv) != bool(m.get(nk, False)):
                        changes.append(f"{k[:-1]} {nk}={'on' if nv else 'off'}")
                    m[nk] = bool(nv)
                out[k] = m
        if "sendIntervalMin" in patch:
            iv = interval_value(patch["sendIntervalMin"], allow_inherit=False)
            if iv is False:
                errs.append(INTERVAL_ERR)
            elif iv != cur.get("sendIntervalMin"):
                out["sendIntervalMin"] = iv
                changes.append(f"send schedule={interval_text(iv)}")
        if "teamsRepeatMin" in patch:
            iv = interval_value(patch["teamsRepeatMin"], allow_inherit=False)
            if iv is False:
                errs.append("Teams repeat: 0 (no repeat) or 1-1440 minutes.")
            elif iv != cur.get("teamsRepeatMin"):
                out["teamsRepeatMin"] = iv
                changes.append(f"Teams repeat={'off' if iv == 0 else f'every {iv} min'}")
        if isinstance(patch.get("primaryAccepting"), dict):
            pa = dict(cur.get("primaryAccepting") or {})
            for k in ("csHealthyMin", "uagOkMin"):
                if k in patch["primaryAccepting"]:
                    try:
                        v = int(patch["primaryAccepting"][k])
                    except (TypeError, ValueError):
                        v = -1
                    if not 1 <= v <= 20:
                        errs.append("Primary site service availability: minimums are 1-20.")
                    elif v != pa.get(k):
                        pa[k] = v
                        changes.append(f"primary site service availability {k}={v}")
            out["primaryAccepting"] = pa
        self._webhook_patch(patch, cur, out, sec := {}, changes, errs)
        if isinstance(patch.get("siteRoles"), dict):
            # {"<site key>": "primary" | "secondary" | null (= unassigned, scored as primary)}
            m = dict(cur.get("siteRoles") or {})
            for site, role in patch["siteRoles"].items():
                site = str(site).strip()[:120]
                if not site:
                    continue
                role = str(role).strip().lower() if role not in (None, "", "default") else None
                if role is not None and role not in SITE_ROLES:
                    errs.append("Site role must be primary or secondary.")
                    continue
                if m.get(site) != role:
                    changes.append(f"site role {site}={role or 'default'}")
                if role is None:
                    m.pop(site, None)
                else:
                    m[site] = role
            out["siteRoles"] = m
        for k in SETTABLE_SECRETS:
            # the single webhook field sets / clears the webhook named 'Default'
            v = patch.get(k)
            hooks = out.get("teamsWebhooks", cur.get("teamsWebhooks") or [])
            old = next((h for h in hooks if h["id"] == "default"), None)
            if isinstance(v, dict) and v.get("clear"):
                sec["teamsWebhook:default"] = None
                out["teamsWebhooks"] = [h for h in hooks if h["id"] != "default"]
                changes.append(f"webhook {old['name'] if old else next_hook_name([])} cleared")
            elif isinstance(v, str) and v.strip():
                if https_url(v, False) is None:
                    errs.append("teamsWebhook must be an https:// URL.")
                    continue
                sec["teamsWebhook:default"] = v.strip()
                if old is None:
                    old = {"id": "default", "name": next_hook_name(hooks), "enabled": True}
                    out["teamsWebhooks"] = list(hooks) + [old]
                changes.append(f"webhook {old['name']} set")
        if any(v is not None for v in sec.values()) and not getattr(self.protector, "available", False):
            errs.append(getattr(self.protector, "unavailable_reason", None) or "Secure credential storage is not available.")
        if errs:
            return None, [], " ".join(errs)
        with self._lock, self.db.lock:
            c = self.db.connect()
            try:
                for k, v in out.items():
                    c.execute("INSERT INTO notify_settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, json.dumps(v)))
                for k, v in sec.items():
                    if v is None:
                        c.execute("DELETE FROM notify_secrets WHERE k = ?", (k,))
                    else:
                        c.execute("INSERT INTO notify_secrets(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                                  (k, self.protector.protect(v)))
            finally:
                c.close()
        return self.public(), changes, None


def split_provider_note(note):
    """Hub action text vs appended provider HTTP body. Rows use `Monitoring: {…}` (optionally after Hub text)."""
    t = (note or "").strip()
    if not t:
        return None, None
    # Leading "Monitoring:" or "Monitoring:" after a period — never the words inside "Ignored for Monitoring: …".
    m = re.search(r"(?:^|(?<=\.))\s*Monitoring:\s*", t)
    if not m:
        return t, None
    hub = t[: m.start()].strip() or None
    reply = t[m.end() :].strip() or None
    # Retry tails can follow the JSON; keep only the provider body in providerReply.
    if reply and reply.startswith("{"):
        depth = 0
        end = None
        for i, ch in enumerate(reply):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        if end is not None:
            extra = reply[end:].strip()
            reply = reply[:end]
            if extra:
                hub = ((hub or "") + " " + extra).strip() or None
    return hub, reply


def maint_change(body):
    """The reference of a logged maintenance message (its Reference fact)."""
    for sec in (body.get("sections") or []) if isinstance(body, dict) else []:
        for f in sec.get("facts") or []:
            if f.get("name") == "Reference":
                return str(f.get("value") or "") or None
    return None


class PayloadLog:
    """Rolling 24 h log of every Monitoring/Teams payload built (staged or sent), read-backs and skipped nodes."""

    def __init__(self, db_path, now=None):
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self._now = now or time.time

    def add(self, component, direction, status, http=None, url=None, note=None, body=None, node=None, kind=None, accepted=None, ack=None,
            reason=None, change=None):
        at = int(self._now())
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("DELETE FROM notify_log WHERE at < ?", (at - LOG_KEEP_SECONDS,))
                row = (component, node, direction, kind, status, http, url, note,
                       json.dumps(body, ensure_ascii=False) if body is not None else None,
                       None if accepted is None else int(bool(accepted)), at if accepted else None, ack, reason)
                cur = c.execute("INSERT INTO notify_log(at, component, node, direction, kind, status, http, url, note, body, accepted, accepted_at, ack, reason)"
                                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (at, *row))
                if kind == "maintenance":  # kept with the window (MAINT_KEEP_DAYS), not just 24 h
                    c.execute("DELETE FROM notify_maint_log WHERE at < ?", (at - (MAINT_KEEP_DAYS + 30) * 86400,))
                    c.execute("INSERT INTO notify_maint_log(at, change, component, node, direction, kind, status, http, url, note, body, accepted,"
                              " accepted_at, ack, reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (at, change or maint_change(body), *row))
                return cur.lastrowid
            finally:
                c.close()

    @staticmethod
    def _item(r):
        hub, reply = split_provider_note(r["note"])
        item = {"id": r["id"], "atUnix": r["at"], "component": r["component"], "node": r["node"], "direction": r["direction"],
                "kind": r["kind"], "status": r["status"], "http": r["http"], "url": r["url"], "note": hub,
                "accepted": None if r["accepted"] is None else bool(r["accepted"]), "acceptedAtUnix": r["accepted_at"], "ack": r["ack"],
                "reason": r["reason"], "body": json.loads(r["body"]) if r["body"] else None}
        if reply:
            item["providerReply"] = reply
        return item

    def for_window(self, m):
        """Every logged post for one maintenance window (scheduled, START, COMPLETE, retries, cancelled), oldest first.
        Same change + component + node, from 15 days before its start to 2 days after it ended."""
        lo = int(m["startUnix"]) - 15 * 86400
        hi = int(max(m.get("endedUnix") or 0, m["endUnix"], m.get("startedUnix") or 0)) + 2 * 86400
        node = m.get("node") or ""
        c = self.db.connect()
        try:
            arch = c.execute("SELECT * FROM notify_maint_log WHERE change = ? AND component = ? AND IFNULL(node, '') = ? AND at BETWEEN ? AND ?"
                             " ORDER BY at, id", (m["change"], m["component"], node, lo, hi)).fetchall()
            live = c.execute("SELECT * FROM notify_log WHERE kind = 'maintenance' AND component = ? AND IFNULL(node, '') = ? AND at BETWEEN ? AND ?"
                             " ORDER BY at, id", (m["component"], node, lo, hi)).fetchall()
        finally:
            c.close()
        out, seen = [], set()
        for r in list(arch) + [r for r in live if maint_change(json.loads(r["body"]) if r["body"] else None) == m["change"]]:
            k = (r["at"], r["direction"], r["status"], r["note"], r["body"])
            if k in seen:
                continue
            seen.add(k)
            out.append(self._item(r))
        return sorted(out, key=lambda e: (e["atUnix"], e["id"]))

    def last_payloads(self):
        """Newest payload per component (Monitoring first, else Teams) and per 'component|node' (skips and server windows)."""
        since = int(self._now()) - LOG_KEEP_SECONDS
        c = self.db.connect()
        try:
            rows = c.execute(
                "SELECT id, at, component, node, direction, kind, status, http, note, accepted, accepted_at, ack, reason FROM notify_log"
                " WHERE id IN (SELECT MAX(id) FROM notify_log WHERE at >= ? AND node IS NOT NULL AND node != '' GROUP BY component, lower(node)"
                " UNION ALL SELECT MAX(id) FROM notify_log WHERE at >= ? AND (node IS NULL OR node = '') AND direction IN ('out:teams', 'out:teams')"
                " GROUP BY component, direction) ORDER BY id DESC", (since, since)).fetchall()
        finally:
            c.close()
        out, rank = {}, {}
        for r in rows:
            v = {"kind": r["kind"], "status": r["status"], "http": r["http"], "accepted": None if r["accepted"] is None else bool(r["accepted"]),
                 "acceptedAtUnix": r["accepted_at"], "ack": r["ack"], "reason": r["reason"], "atUnix": r["at"], "direction": r["direction"],
                 "note": split_provider_note(r["note"])[0]}
            if r["node"]:
                out.setdefault(f"{r['component']}|{r['node'].lower()}", v)
                continue
            k = {"out:teams": 2, "out:teams": 1}[r["direction"]]
            if k > rank.get(r["component"], 0):
                out[r["component"]], rank[r["component"]] = v, k
        return out

    def last_status_page(self):
        """Newest Monitoring post in the 24 h log and how many were rejected."""
        since = int(self._now()) - LOG_KEEP_SECONDS
        c = self.db.connect()
        try:
            r = c.execute("SELECT at, component, status FROM notify_log WHERE at >= ? AND direction = 'out:teams' AND status != 'staged'"
                          " ORDER BY id DESC LIMIT 1", (since,)).fetchone()
            n = c.execute("SELECT COUNT(*) FROM notify_log WHERE at >= ? AND direction = 'out:teams' AND status = 'rejected'", (since,)).fetchone()[0]
        finally:
            c.close()
        return {"at": r["at"], "component": r["component"], "status": r["status"], "rejected24h": n} if r else None

    def list(self, limit=500):
        since = int(self._now()) - LOG_KEEP_SECONDS
        c = self.db.connect()
        try:
            rows = c.execute("SELECT * FROM notify_log WHERE at >= ? ORDER BY id DESC LIMIT ?", (since, int(limit))).fetchall()
        finally:
            c.close()
        return [self._item(r) for r in rows]

    def csv(self, fmt_time):
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Time", "Component", "Node", "Direction", "Type", "Status", "HTTP", "Accepted", "Accepted at", "Ack id",
                    "Rejection reason", "URL", "Note", "Provider reply", "Payload"])
        for e in self.list(5000):
            acc = "" if e["accepted"] is None else ("yes" if e["accepted"] else "no")
            w.writerow([fmt_time(e["atUnix"]), e["component"], e["node"] or "", e["direction"], e["kind"] or "", e["status"], e["http"] or "",
                        acc, fmt_time(e["acceptedAtUnix"]) if e["acceptedAtUnix"] else "", e["ack"] or "", e["reason"] or "",
                        e["url"] or "", e["note"] or "", e.get("providerReply") or "",
                        json.dumps(e["body"], ensure_ascii=False) if e["body"] is not None else ""])
        return buf.getvalue()


def _posts_from_blob(tiles, blob):
    """Poll rows may hold the Monitoring result only inside the compressed dispatch. Copy it onto each tile."""
    try:
        data = json.loads(zlib.decompress(blob))
    except Exception:  # noqa: BLE001
        return
    by = {d["tile"]: d for d in (data.get("dispatch") or []) if isinstance(d, dict) and d.get("tile") and d.get("monitoring")}
    for key, tile in tiles.items():
        if not isinstance(tile, dict) or "post" in tile:
            continue
        hit = by.get(key)
        tile["post"] = hit.get("monitoring") if hit else None
        tile["postReason"] = hit.get("reason") if hit else None


class PollLog:
    """Every Monitoring scoring run for 24 h: the compact raw check output (what each pod reported), the decision trace per
    tile (groups, counts, matched level, route, debounce) and what was sent or staged. Dry runs are kept too (source 'dryrun').
    Stored zlib-compressed; never holds a key, webhook URL or Authorization header."""

    def __init__(self, db_path, now=None):
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self._now = now or time.time

    def add(self, source, summary, data, ms=None):
        at = int(self._now())
        blob = zlib.compress(json.dumps(data, ensure_ascii=False, default=str).encode("utf-8"), 6)
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("DELETE FROM notify_polls WHERE at < ?", (at - LOG_KEEP_SECONDS,))
                cur = c.execute("INSERT INTO notify_polls(at, source, ms, summary, data) VALUES(?,?,?,?,?)",
                                (at, source, ms, json.dumps(summary, ensure_ascii=False, default=str), blob))
                return cur.lastrowid
            finally:
                c.close()

    def list(self, limit=300):
        since = int(self._now()) - LOG_KEEP_SECONDS
        c = self.db.connect()
        try:
            rows = c.execute("SELECT id, at, source, ms, summary, data FROM notify_polls WHERE at >= ? ORDER BY id DESC LIMIT ?", (since, int(limit))).fetchall()
        finally:
            c.close()
        out = []
        for r in rows:
            item = {"id": r["id"], "atUnix": r["at"], "source": r["source"], "ms": r["ms"], **json.loads(r["summary"])}
            tiles = item.get("tiles") or {}
            if any(isinstance(v, dict) and "post" not in v for v in tiles.values()):
                _posts_from_blob(tiles, r["data"])
            out.append(item)
        return out

    def get(self, pid):
        c = self.db.connect()
        try:
            r = c.execute("SELECT * FROM notify_polls WHERE id = ?", (int(pid),)).fetchone()
        finally:
            c.close()
        if r is None:
            return None
        return {"id": r["id"], "atUnix": r["at"], "source": r["source"], "ms": r["ms"], **json.loads(r["summary"]),
                "data": json.loads(zlib.decompress(r["data"]).decode("utf-8"))}

    def export(self, limit=2000):
        since = int(self._now()) - LOG_KEEP_SECONDS
        c = self.db.connect()
        try:
            rows = c.execute("SELECT * FROM notify_polls WHERE at >= ? ORDER BY id LIMIT ?", (since, int(limit))).fetchall()
        finally:
            c.close()
        return [{"id": r["id"], "atUnix": r["at"], "source": r["source"], "ms": r["ms"], **json.loads(r["summary"]),
                 "data": json.loads(zlib.decompress(r["data"]).decode("utf-8"))} for r in rows]


class HttpTransport:
    """The live sender. Only called after every toggle check passed. urllib, so no library logs the URL."""

    live = True

    def __init__(self, timeout=10, ssl_context=None):
        self.timeout = timeout
        self.ctx = ssl_context

    def _ssl(self):
        if self.ctx is None:
            try:
                from .. import tlstrust
                self.ctx = tlstrust.context()
            except Exception:  # noqa: BLE001
                self.ctx = ssl.create_default_context()
        return self.ctx

    #: The last HTTP status of a request that carried an API key (Monitoring). Time and status only, never the URL or the key.
    last_auth = {"atUnix": None, "status": None, "error": None}

    def request(self, method, url, body=None, headers=None):
        r = self._request(method, url, body, headers)
        if any(k.lower() in ("x-api-key", "authorization", "apikey", "api-key") for k in (headers or {})):
            HttpTransport.last_auth = {"atUnix": time.time(), "status": r.get("status"), "error": r.get("error")}
        return r

    def _request(self, method, url, body=None, headers=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl()) as r:  # noqa: S310 (https only, validated)
                raw = r.read(65536)
                return {"status": r.status, "body": raw.decode("utf-8", "replace")}
        except urllib.error.HTTPError as ex:
            try:
                raw = ex.read(4096).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                raw = None
            return {"status": ex.code, "body": raw, "error": f"HTTP {ex.code}"}
        except Exception as ex:  # noqa: BLE001
            log.warning("Notify %s failed: %s", method, type(ex).__name__)
            return {"status": None, "body": None, "error": type(ex).__name__}

    def post(self, channel, url, body, headers=None):
        return self.request("POST", url, body, headers)

    def get(self, url, headers=None):
        return self.request("GET", url, None, headers)


# ---------------------------------------------------------------- editable Monitoring tiles
RULES = ("cs", "uag", "esxi", "vcenter", "rds", "ad", "pool", "svcacct", "truesso", "eventdb", "cert")
# What a component watches (picked from Hub's inventory, not typed). rule = the default Hub check for that type.
TARGET_TYPES = {"cs": "cs", "uag": "uag", "vcenter": "vcenter", "farm": "rds", "pool": "pool", "gdesktop": "pool", "gapp": "rds",
                "ad": "ad", "truesso": "truesso", "eventdb": "eventdb", "cert": "cert", "svcacct": "svcacct"}
RULE_TYPE = {"cs": "cs", "uag": "uag", "vcenter": "vcenter", "esxi": "vcenter", "rds": "farm", "pool": "pool", "ad": "ad",
             "truesso": "truesso", "eventdb": "eventdb", "cert": "cert", "svcacct": "svcacct"}


def migrate_targets(rule, pools, members):
    """A component saved with comma-separated fields, shown as picked targets (nothing is rewritten until it is saved)."""
    return RULE_TYPE.get(rule, rule), list(pools if rule == "pool" else members)


# The Hub check each Monitoring > Status tile maps to (labels for the UI picker; "rds" = farms, "pool" = pools).
HUB_CHECKS = (("cs", "Connection Servers"), ("uag", "UAG"), ("vcenter", "vCenter"), ("esxi", "ESXi hosts"), ("ad", "Active Directory"),
              ("truesso", "TrueSSO / SAML"), ("eventdb", "Event database"), ("pool", "Pools"), ("rds", "Farms"), ("cert", "Certificates"),
              ("svcacct", "Service accounts"))
TILE_SCHEMA = """
CREATE TABLE IF NOT EXISTS notify_tiles (key TEXT PRIMARY KEY, n INTEGER NOT NULL, name TEXT NOT NULL, component_id TEXT,
  rule TEXT NOT NULL, pools TEXT NOT NULL DEFAULT '[]', members TEXT NOT NULL DEFAULT '[]', builtin INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS notify_meta (k TEXT PRIMARY KEY, v TEXT);
"""
TILE_COLUMNS = (("tier", "TEXT"), ("interval_min", "INTEGER"), ("payload_name", "TEXT"), ("confirmed", "INTEGER"), ("teams_on", "INTEGER"),
                ("teams_repeat_min", "INTEGER"), ("teams_min", "TEXT"), ("webhooks", "TEXT"),
                ("shown", "INTEGER"), ("pos", "INTEGER"), ("target_type", "TEXT"), ("targets", "TEXT"),
                ("group_id", "TEXT"), ("confirm_mode", "TEXT"))  # shown / pos = visibility and order; confirm_mode = optional per-component confirmation override
LOCKED_MSG = "Name and Tile ID are locked (they must match Monitoring exactly). Delete the component and add it again to correct them."
TEAMS_MIN = ("degraded_performance", "partial_outage", "major_outage")


def asset_object_name(page_id, cid, prefix=""):
    """Optional CMDB-style object label when a prefix is configured (Monitoring connection settings)."""
    return f"{prefix}-{page_id.upper()}-{cid.upper()}" if cid and prefix and page_id else None


class TileStore:
    """Monitoring components (one per Monitoring status page component), stored in the app database. The shipped seed holds only the
    internal Teams-only checks; Monitoring components are added in the UI or imported from a configuration file."""

    def __init__(self, db_path, seed, pool_map=None):
        self.db = Db(db_path)
        self.db.script(TILE_SCHEMA)
        with self.db.lock:
            c = self.db.connect()
            try:
                have = {r["name"] for r in c.execute("PRAGMA table_info(notify_tiles)")}
                for col, typ in TILE_COLUMNS:
                    if col not in have:
                        c.execute(f"ALTER TABLE notify_tiles ADD COLUMN {col} {typ}")
                # Built-in tiles are seeded once each (a tile added in a later release appears; a deleted one stays deleted).
                row = c.execute("SELECT v FROM notify_meta WHERE k = 'tiles_seeded_keys'").fetchone()
                done = set(json.loads(row["v"])) if row else set()
                for t in seed:
                    if t["key"] in done:
                        continue
                    rule = t.get("rule") or ("pool" if t.get("pool") else t["key"])
                    c.execute("INSERT OR IGNORE INTO notify_tiles(key, n, name, component_id, rule, pools, members, builtin)"
                              " VALUES(?,?,?,?,?,?,?,1)",
                              (t["key"], t["n"], t["name"], t.get("componentId"), rule,
                               json.dumps(t.get("pools") or (pool_map or {}).get(t["key"]) or []), json.dumps(t.get("members") or [])))
                    done.add(t["key"])
                c.execute("INSERT INTO notify_meta(k, v) VALUES('tiles_seeded_keys', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                          (json.dumps(sorted(done)),))
            finally:
                c.close()

    @staticmethod
    def _row(r):
        pools, members = json.loads(r["pools"] or "[]"), json.loads(r["members"] or "[]")
        cid = r["component_id"] or None
        return {"key": r["key"], "n": r["n"], "name": r["name"], "componentId": cid, "rule": r["rule"],
                "groupId": r["group_id"] or None, "pool": r["rule"] == "pool", "pools": pools, "members": members, "builtin": bool(r["builtin"]),
                "localOnly": not cid, "intervalMin": r["interval_min"],
                "teamsOn": r["teams_on"] is None or bool(r["teams_on"]), "teamsRepeatMin": r["teams_repeat_min"],
                "teamsMin": r["teams_min"] or "degraded_performance", "webhooks": json.loads(r["webhooks"]) if r["webhooks"] else [],
                "confirm": r["confirm_mode"] if r["confirm_mode"] in ("direct", "teams") else None,
                "shown": r["shown"] is None or bool(r["shown"]), "pos": r["pos"], **TileStore._targets(r, pools, members)}

    @staticmethod
    def _targets(r, pools, members):
        if r["target_type"]:
            return {"targetType": r["target_type"], "targets": json.loads(r["targets"] or "[]"), "targetsMigrated": False}
        tt, tg = migrate_targets(r["rule"], pools, members)
        return {"targetType": tt, "targets": tg, "targetsMigrated": True}

    def list(self):
        c = self.db.connect()
        try:
            return [self._row(r) for r in c.execute("SELECT * FROM notify_tiles ORDER BY n, key")]
        finally:
            c.close()

    def get(self, key):
        return next((t for t in self.list() if t["key"] == key), None)

    @staticmethod
    def _clean(d, cur=None):
        cur = cur or {}
        name = str(d.get("name", cur.get("name") or "")).strip()[:80]
        if not name:
            return None, "Name is required."
        cid = d.get("componentId", cur.get("componentId"))
        cid = str(cid).strip() if cid not in (None, "") else None
        if cid is not None and not re.fullmatch(r"[A-Za-z0-9_-]{4,64}", cid):
            return None, "Tile ID: 4-64 letters, digits, - or _."
        gid = d.get("groupId", cur.get("groupId"))
        gid = str(gid).strip() if gid not in (None, "") else None
        if gid is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", gid):
            return None, "Tile ID: letters, digits, - or _."
        rule = str(d.get("rule", cur.get("rule") or "")).strip().lower()
        if rule not in RULES:
            return None, f"Health rule must be one of: {', '.join(RULES)}."
        lst = lambda v: [str(x).strip()[:200] for x in (v if isinstance(v, list) else str(v or "").split(",")) if str(x).strip()][:200]  # noqa: E731
        pools = lst(d.get("pools", cur.get("pools") or []))
        # Empty pools allowed (import / add now, map targets later). Scoring stays empty until pools are set.
        iv = interval_value(d.get("intervalMin", cur.get("intervalMin")))
        if iv is False:
            return None, INTERVAL_ERR + " Leave blank to use the default."
        tt = str(d.get("targetType") or cur.get("targetType") or RULE_TYPE.get(rule, "")).strip()
        if tt not in TARGET_TYPES:
            return None, "Choose a type."
        if "targets" in d:
            targets = lst(d.get("targets"))
        elif cur.get("targets"):
            targets = list(cur["targets"])
        else:  # comma-separated fields become the picked targets
            targets = migrate_targets(rule, pools, lst(d.get("members", cur.get("members") or [])))[1]
        return {"name": name, "componentId": cid, "groupId": gid, "rule": rule, "pools": pools, "members": lst(d.get("members", cur.get("members") or [])),
                "intervalMin": iv, "targetType": tt, "targets": targets}, None

    def add(self, d):
        v, e = self._clean(d)
        if e:
            return None, e
        confirm = d.get("confirm")
        confirm = str(confirm).strip().lower() if confirm not in (None, "", "inherit") else None
        if confirm not in (None, "direct", "teams"):
            return None, "Outage confirmation: inherit, direct or teams."
        # Tile IDs (status-page component ids) are optional.
        key = re.sub(r"[^a-z0-9]+", "-", v["name"].lower()).strip("-")[:40] or "tile"
        have = {t["key"] for t in self.list()}
        base, i = key, 2
        while key in have:
            key, i = f"{base}-{i}", i + 1
        if v["componentId"] and any(t["componentId"] == v["componentId"] for t in self.list()):
            return None, "That Tile ID is already mapped to another component."
        n = max([t["n"] for t in self.list()] or [0]) + 1
        with self.db.lock:
            c = self.db.connect()
            try:
                top = c.execute("SELECT MAX(pos) AS m FROM notify_tiles").fetchone()["m"]
                c.execute("INSERT INTO notify_tiles(key, n, name, component_id, rule, pools, members, builtin, interval_min, target_type, targets, shown, pos, group_id, confirm_mode)"
                          " VALUES(?,?,?,?,?,?,?,0,?,?,?,1,?,?,?)",
                          (key, n, v["name"], v["componentId"], v["rule"], json.dumps(v["pools"]), json.dumps(v["members"]), v["intervalMin"],
                           v["targetType"], json.dumps(v["targets"]), (top + 1) if top is not None else None, v["groupId"], confirm))
            finally:
                c.close()
        return self.get(key), None

    def import_many(self, items):
        """Import Monitoring components from a configuration file ({"components": [...]}). Existing component IDs and names are
        skipped, never overwritten. Returns (added, skipped, errors)."""
        added, skipped, errors = [], [], []
        have = self.list()
        ids = {t["componentId"] for t in have if t["componentId"]}
        names = {t["name"].lower() for t in have}
        for i, d in enumerate(items if isinstance(items, list) else []):
            if not isinstance(d, dict):
                errors.append(f"Item {i + 1}: not an object.")
                continue
            cid, name = str(d.get("componentId") or "").strip(), str(d.get("name") or "").strip()
            if (cid and cid in ids) or name.lower() in names:
                skipped.append(name or cid)
                continue
            t, e = self.add(dict(d, teamsOnly=not cid))
            if e:
                errors.append(f"{name or 'Item ' + str(i + 1)}: {e}")
            else:
                added.append(t["name"])
                ids.add(cid)
                names.add(name.lower())
        return added, skipped, errors

    def update(self, key, d):
        """Name and Tile ID are read-only (locked on add). Everything else (rule, pools, members, schedule, Teams) is editable."""
        cur = self.get(key)
        if cur is None:
            return None, "Not found."
        if ("name" in d and str(d["name"] or "").strip() != cur["name"]) or (
                cur["componentId"] and "componentId" in d
                and (str(d["componentId"]).strip() if d["componentId"] not in (None, "") else None) != cur["componentId"]):
            return None, LOCKED_MSG
        v, e = self._clean({k: x for k, x in d.items() if k not in ("name", "componentId")}, cur)
        if e:
            return None, e
        if not cur["componentId"] and d.get("componentId") not in (None, ""):  # a Teams-only tile gets its Monitoring component (picked)
            cid = str(d["componentId"]).strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]{4,64}", cid):
                return None, "Tile ID: 4-64 letters, digits, - or _."
            if any(t["componentId"] == cid for t in self.list()):
                return None, "That Tile ID is already mapped to another component."
            with self.db.lock:
                c = self.db.connect()
                try:
                    c.execute("UPDATE notify_tiles SET component_id=? WHERE key=?", (cid, key))
                finally:
                    c.close()
        tr = d.get("teamsRepeatMin", cur["teamsRepeatMin"])
        tr = interval_value(tr)
        if tr is False:
            return None, "Teams repeat: blank (default), 0 (no repeat) or 1-1440 minutes."
        tmin = str(d.get("teamsMin", cur["teamsMin"]) or "degraded_performance")
        if tmin not in TEAMS_MIN:
            return None, "Teams minimum level: degraded_performance, partial_outage or major_outage."
        hooks = d.get("webhooks", cur["webhooks"])
        if not isinstance(hooks, list) or len(hooks) > 20:
            return None, "Webhooks: a list of webhook ids ([] = every enabled webhook)."
        hooks = [str(x)[:40] for x in hooks]
        teams_on = bool(d.get("teamsOn", cur["teamsOn"]))
        confirm = d.get("confirm", cur.get("confirm"))
        confirm = str(confirm).strip().lower() if confirm not in (None, "", "inherit") else None
        if confirm not in (None, "direct", "teams"):
            return None, "Outage confirmation: inherit, direct or teams."
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("UPDATE notify_tiles SET rule=?, pools=?, members=?, interval_min=?, teams_on=?, teams_repeat_min=?, teams_min=?, webhooks=?,"
                          " target_type=?, targets=?, group_id=?, confirm_mode=? WHERE key=?",
                          (v["rule"], json.dumps(v["pools"]), json.dumps(v["members"]), v["intervalMin"], 1 if teams_on else 0, tr, tmin,
                           json.dumps(hooks), v["targetType"], json.dumps(v["targets"]), v["groupId"], confirm, key))
            finally:
                c.close()
        return self.get(key), None

    def set_shown(self, key, shown):
        """Show or remove a tile on Monitoring > Status (the component itself stays)."""
        if self.get(key) is None:
            return None, "Not found."
        if any(t["pos"] is None for t in self.list()):
            self.set_order([])
        with self.db.lock:
            c = self.db.connect()
            try:
                if shown:  # a re-added tile goes last
                    top = c.execute("SELECT MAX(pos) AS m FROM notify_tiles").fetchone()["m"]
                    c.execute("UPDATE notify_tiles SET shown=1, pos=? WHERE key=?", ((top if top is not None else len(self.list())) + 1, key))
                else:
                    c.execute("UPDATE notify_tiles SET shown=0 WHERE key=?", (key,))
            finally:
                c.close()
        return self.get(key), None

    def set_order(self, keys):
        """Drag order of the Monitoring > Status tiles. Unknown keys are ignored; tiles not listed keep their place after the listed ones."""
        have = [t["key"] for t in self.ordered()]
        seen = [k for k in dict.fromkeys(str(k) for k in (keys if isinstance(keys, list) else [])) if k in have]
        order = seen + [k for k in have if k not in seen]
        with self.db.lock:
            c = self.db.connect()
            try:
                for i, k in enumerate(order):
                    c.execute("UPDATE notify_tiles SET pos=? WHERE key=?", (i, k))
            finally:
                c.close()
        return [t["key"] for t in self.ordered()]

    def ordered(self):
        big = 1 << 30
        return sorted(self.list(), key=lambda t: (t["pos"] if t["pos"] is not None else big, t["n"], t["key"]))

    def delete(self, key):
        cur = self.get(key)
        if cur is None:
            return None
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("DELETE FROM notify_tiles WHERE key = ?", (key,))
            finally:
                c.close()
        return cur


# ---------------------------------------------------------------- maintenance windows
MAINT_START_MODES = ("auto", "manual")
# Completed/cancelled windows stay visible up to this many days; older rows are pruned.
MAINT_KEEP_DAYS = 180
# Default list window for the Maintenance page (open windows always included).
MAINT_RECENT_DAYS = 7


class MaintenanceStore:
    def __init__(self, db_path, now=None):
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self._now = now or time.time
        with self.db.lock:
            c = self.db.connect()
            try:
                have = {r["name"] for r in c.execute("PRAGMA table_info(notify_maint)")}
                if "start_mode" not in have:
                    c.execute("ALTER TABLE notify_maint ADD COLUMN start_mode TEXT NOT NULL DEFAULT 'auto'")
            finally:
                c.close()

    @staticmethod
    def _row(r):
        mode = (r["start_mode"] if "start_mode" in r.keys() else None) or "auto"
        if mode not in MAINT_START_MODES:
            mode = "auto"
        return {"id": r["id"], "component": r["component"], "node": r["node"], "change": r["change"], "description": r["description"],
                "startUnix": r["start_at"], "endUnix": r["end_at"], "state": r["state"], "createdBy": r["created_by"],
                "startResult": r["start_result"], "endResult": r["end_result"], "startedUnix": r["started_at"], "endedUnix": r["ended_at"],
                "startMode": mode}

    def _q(self, sql, args=()):
        c = self.db.connect()
        try:
            return [self._row(r) for r in c.execute(sql, args)]
        finally:
            c.close()

    def add(self, component, node, change, description, start_at, end_at, by, start_mode="auto"):
        mode = start_mode if start_mode in MAINT_START_MODES else "auto"
        with self.db.lock:
            c = self.db.connect()
            try:
                self._prune(c)
                cur = c.execute(
                    "INSERT INTO notify_maint(component, node, change, description, start_at, end_at, state, created_by, created_at, start_mode)"
                    " VALUES(?,?,?,?,?,?,'scheduled',?,?,?)",
                    (component, node or None, change, (description or "")[:500], int(start_at), int(end_at), by, int(self._now()), mode))
                mid = cur.lastrowid
            finally:
                c.close()
        return self.get(mid)

    def get(self, mid):
        r = self._q("SELECT * FROM notify_maint WHERE id = ?", (int(mid),))
        return r[0] if r else None

    def _prune(self, c=None):
        """Drop completed/cancelled windows older than MAINT_KEEP_DAYS. Open windows are kept."""
        cutoff = int(self._now()) - MAINT_KEEP_DAYS * 86400
        own = c is None
        if own:
            c = self.db.connect()
        try:
            c.execute(
                "DELETE FROM notify_maint WHERE state IN ('completed','cancelled') AND end_at < ?",
                (cutoff,),
            )
        finally:
            if own:
                c.close()

    def list(self, days=None):
        """Open windows always; completed/cancelled with end_at within `days` (default MAINT_KEEP_DAYS)."""
        self._prune()
        n = MAINT_KEEP_DAYS if days is None else max(1, min(int(days), MAINT_KEEP_DAYS))
        since = int(self._now()) - n * 86400
        return self._q(
            "SELECT * FROM notify_maint WHERE state IN ('scheduled','active') OR end_at >= ? ORDER BY start_at DESC",
            (since,),
        )

    def due(self, now):
        """Auto-START only for start_mode=auto (or null); COMPLETE for any active window past end."""
        t = int(now.timestamp())
        return self._q(
            "SELECT * FROM notify_maint WHERE "
            "(state = 'scheduled' AND start_at <= ? AND IFNULL(start_mode, 'auto') = 'auto') "
            "OR (state = 'active' AND end_at <= ?) ORDER BY id",
            (t, t))

    def active_keys(self, now):
        """Manual windows suppress outages only after START (active). Auto windows also from planned start_at."""
        t = int(now.timestamp())
        rows = self._q(
            "SELECT * FROM notify_maint WHERE state = 'active' OR "
            "(state = 'scheduled' AND IFNULL(start_mode, 'auto') = 'auto' AND start_at <= ? AND end_at > ?)",
            (t, t))
        tiles = {r["component"] for r in rows if not r["node"]}
        nodes = {f"{r['component']}|{r['node'].lower()}" for r in rows if r["node"]}
        return tiles, nodes

    def advance(self, mid, state, result, now):
        t = int(now.timestamp())
        col = {"active": ("start_result", "started_at"), "completed": ("end_result", "ended_at"), "cancelled": ("end_result", "ended_at")}[state]
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute(f"UPDATE notify_maint SET state = ?, {col[0]} = ?, {col[1]} = ? WHERE id = ?", (state, result, t, int(mid)))  # noqa: S608
            finally:
                c.close()
