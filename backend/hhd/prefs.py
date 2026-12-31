"""Per-user UI preferences in hub.db (user_prefs): sidebar, start page, time zone and default dashboard. Included in Backup & restore."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

SIDEBAR_MODES = {"expanded", "collapsed", "icons"}
TIME_ZONES = ("browser", "America/Chicago", "America/New_York", "UTC")
DEFAULT = {"sidebarMode": "collapsed", "sidebarOpen": [], "startPage": "dashboard", "timeZone": "browser", "defaultDashboard": None, "welcomeDone": False}
_OK = set("-/.:_")


def _opened(v):
    opened, seen = [], set()
    for s in v or []:
        if not isinstance(s, str) or not s.strip() or len(s) > 100 or not all(ch.isalnum() or ch in _OK for ch in s):
            continue
        if s.lower() in seen:
            continue
        seen.add(s.lower())
        opened.append(s)
        if len(opened) >= 60:
            break
    return opened


def _page(v):
    return v.lower() if isinstance(v, str) and 0 < len(v) <= 40 and all(ch.isalnum() or ch == "-" for ch in v) else None


def _dash(v):
    """id of the user's default dashboard (dashboards table) or None."""
    return v if isinstance(v, str) and 0 < len(v) <= 64 and all(ch.isalnum() or ch in "-_:" for ch in v) else None


def clean(p, base=None):
    """Valid prefs from `p`. Keys `p` doesn't carry keep their `base` value, so a sidebar save keeps the start page and
    time zone. Unknown keys are dropped."""
    b = dict(DEFAULT, sidebarOpen=[])
    if isinstance(base, dict):
        b.update({k: base[k] for k in DEFAULT if k in base})
    if not isinstance(p, dict):
        p = {}
    lower = {str(k).lower(): v for k, v in p.items()}
    mode = lower.get("sidebarmode", b["sidebarMode"])
    tz = lower.get("timezone", b["timeZone"])
    welcome = lower.get("welcomedone", b.get("welcomeDone", False))
    return {
        "sidebarMode": mode if isinstance(mode, str) and mode in SIDEBAR_MODES else "collapsed",
        "sidebarOpen": _opened(lower["sidebaropen"] if "sidebaropen" in lower else b["sidebarOpen"]),
        "startPage": _page(lower.get("startpage", b["startPage"])) or "dashboard",
        "timeZone": tz if tz in TIME_ZONES else "browser",
        "defaultDashboard": _dash(lower["defaultdashboard"] if "defaultdashboard" in lower else b["defaultDashboard"]),
        "welcomeDone": welcome is True or welcome == 1 or (isinstance(welcome, str) and welcome.strip().lower() in ("1", "true", "yes")),
    }


class UserPrefsStore:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self._lock = threading.Lock()
        with self._lock:
            c = sqlite3.connect(path, timeout=5)
            c.execute("CREATE TABLE IF NOT EXISTS user_prefs(username TEXT PRIMARY KEY COLLATE NOCASE, json TEXT NOT NULL, updated_utc INTEGER NOT NULL)")
            c.commit()
            c.close()

    def get(self, user):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=5)
            try:
                r = c.execute("SELECT json FROM user_prefs WHERE username=?", (user,)).fetchone()
            finally:
                c.close()
        if not r:
            return dict(DEFAULT, sidebarOpen=[])
        try:
            return clean(json.loads(r[0]))
        except ValueError:
            return dict(DEFAULT, sidebarOpen=[])

    def save(self, user, prefs):
        cl = clean(prefs, self.get(user))
        with self._lock:
            c = sqlite3.connect(self.path, timeout=5)
            try:
                c.execute("INSERT INTO user_prefs(username,json,updated_utc) VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET json=excluded.json, updated_utc=excluded.updated_utc",
                          (user, json.dumps(cl), int(time.time() * 1000)))
                c.commit()
            finally:
                c.close()
        return cl
