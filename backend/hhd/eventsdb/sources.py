"""Events DB connections per pod (hub.db events_db_sources). Settings > Monitored components > Events DB.

The SQL account is a credential set (id only here); no credential set = the Hub service account (Windows integrated).
appsettings.json EventsDb:Seed is added once, disabled: a connection reads only after it is tested and enabled.
Sites come from appsettings Push:Sites.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_SERVER = re.compile(r"^[A-Za-z0-9._-]{1,253}(\\[A-Za-z0-9_$]{1,64})?(,\d{1,5})?$")
_ENV = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,39}$")

_DATABASE = re.compile(r"^[A-Za-z0-9_ -]{1,128}$")
_PREFIX = re.compile(r"^[A-Za-z]{1,8}$")
_KEY_PREFIX = re.compile(r"^[a-z0-9-]{1,16}:[A-Za-z0-9-]{1,16}$")
_NODE = re.compile(r"^[A-Za-z0-9-]{1,63}$")

SEED_KEY = "events_db_seeded"
log = logging.getLogger("hhd.eventsdb")

COLS = ("pod", "environment", "site", "server", "database_name", "prefix", "key_prefix", "default_zone", "writer_zones",
        "credential_set_id", "enabled", "updated_utc", "updated_by", "test_ok", "test_utc", "test_msg")


def _zone(z):
    try:
        ZoneInfo(z)
        return True
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        return False


def _same_database(a, b):
    """Two connections that read the same event tables. a, b: views (server, database, prefix)."""
    from ..monitoring.directory import same_host

    def parts(server):
        host, _, port = server.partition(",")
        host, _, instance = host.partition("\\")
        return host, instance.lower(), "" if port == "1433" and not instance else port
    (ha, *ra), (hb, *rb) = parts(a["server"]), parts(b["server"])
    return ra == rb and same_host(ha, hb) and all(a[k].lower() == b[k].lower() for k in ("database", "prefix"))


class EventsDbSources:
    def __init__(self, path, sets=None, sites=(), seed=()):
        """sets: callable(id) -> credential set dict or None (the Monitored components store). sites / seed: appsettings."""
        self.path, self.sets, self._lock = path, sets, threading.Lock()
        self.sites, self.seed = tuple(sites), list(seed or [])
        self._q(lambda c: c.executescript(
            "CREATE TABLE IF NOT EXISTS events_db_sources(id INTEGER PRIMARY KEY AUTOINCREMENT, pod TEXT NOT NULL, environment TEXT NOT NULL, "
            "site TEXT NOT NULL, server TEXT NOT NULL, database_name TEXT NOT NULL, prefix TEXT NOT NULL, key_prefix TEXT NOT NULL, "
            "default_zone TEXT NOT NULL, writer_zones TEXT NOT NULL DEFAULT '{}', credential_set_id INTEGER NULL, enabled INTEGER NOT NULL DEFAULT 0, "
            "updated_utc INTEGER NULL, updated_by TEXT NULL, test_ok INTEGER NULL, test_utc INTEGER NULL, test_msg TEXT NULL);"
            "CREATE TABLE IF NOT EXISTS events_db_meta(k TEXT PRIMARY KEY, v TEXT);"))
        self._seed()

    def _q(self, fn):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=10)
            try:
                out = fn(c)
                c.commit()
                return out
            finally:
                c.close()

    def _seed(self):
        if not self.seed or self._q(lambda c: c.execute("SELECT v FROM events_db_meta WHERE k=?", (SEED_KEY,)).fetchone()):
            return
        for s in self.seed:
            _row, e = self.save(None, dict(s, enabled=False), "setup")
            if e:
                log.warning("Events DB seed %s skipped: %s", s.get("pod"), e)
        self._q(lambda c: c.execute("INSERT OR REPLACE INTO events_db_meta(k, v) VALUES(?, ?)", (SEED_KEY, str(int(time.time())))))

    @staticmethod
    def _view(r):
        d = dict(zip(("id",) + COLS, r))
        return {"id": d["id"], "pod": d["pod"], "environment": d["environment"], "site": d["site"], "server": d["server"],
                "database": d["database_name"], "prefix": d["prefix"], "keyPrefix": d["key_prefix"], "defaultZone": d["default_zone"],
                "writerZones": json.loads(d["writer_zones"] or "{}"), "credentialSetId": d["credential_set_id"], "enabled": bool(d["enabled"]),
                "updatedUtc": d["updated_utc"], "updatedBy": d["updated_by"],
                "test": None if d["test_utc"] is None else {"ok": bool(d["test_ok"]), "utc": d["test_utc"], "message": d["test_msg"]}}

    def list(self):
        return [self._view(r) for r in self._q(lambda c: c.execute("SELECT id," + ",".join(COLS) + " FROM events_db_sources ORDER BY pod COLLATE NOCASE").fetchall())]

    def get(self, sid):
        r = self._q(lambda c: c.execute("SELECT id," + ",".join(COLS) + " FROM events_db_sources WHERE id=?", (int(sid),)).fetchone())
        return self._view(r) if r else None

    def duplicates(self):
        """{id: pod that already reads it} for enabled connections to a database an older enabled connection reads."""
        kept, out = [], {}
        for s in sorted((x for x in self.list() if x["enabled"]), key=lambda x: x["id"]):
            first = next((k for k in kept if _same_database(k, s)), None)
            if first is None:
                kept.append(s)
            else:
                out[s["id"]] = first["pod"]
        return out

    def users_of_set(self, set_id):
        return [f"Events DB {s['pod']}" for s in self.list() if s["credentialSetId"] == set_id]

    def validate(self, inp, cur=None):
        """inp: a CI view (camelCase keys read case-insensitively). Returns (row dict, error)."""
        cur = cur or {}

        def v(k, d=None):
            return inp.get(k) if k in inp else cur.get(k, d)
        pod = str(v("pod") or "").strip()
        if not 1 <= len(pod) <= 80:
            return None, "Pod is required (up to 80 characters)."
        env = " ".join(str(v("environment") or "").split())
        if not _ENV.match(env) or env.lower() == "all":
            return None, "Pick or enter an environment name (up to 40 characters)."
        site = str(v("site") or "").strip().lower()
        if site not in self.sites:
            return None, "Site must be one of: " + (", ".join(x.title() for x in self.sites) or "(none configured)") + "."
        server = str(v("server") or "").strip()
        if not _SERVER.match(server):
            return None, "SQL server: a host name, optionally host\\instance or host,port."
        db = str(v("database") or "").strip()
        if not _DATABASE.match(db):
            return None, "Database: letters, digits, space, _ or - only."
        prefix = str(v("prefix") or "").strip()
        if not _PREFIX.match(prefix):
            return None, "Table prefix: 1 to 8 letters (e.g. BT)."
        kp = str(v("keyPrefix") or "").strip()
        if not _KEY_PREFIX.match(kp):
            return None, "Session key prefix: env:site, e.g. prod:BP."
        dz = str(v("defaultZone") or "").strip()
        if not _zone(dz):
            return None, "Default time zone must be an IANA zone (e.g. America/New_York)."
        wz = v("writerZones") or {}
        if not isinstance(wz, dict) or len(wz) > 50:
            return None, "Writer zones must be a map of Connection Server to time zone."
        zones = {}
        for node, z in wz.items():
            n = str(node).strip().upper().split(".")[0]
            if not _NODE.match(n):
                return None, f"Writer {node!r}: a Connection Server short name."
            if not _zone(str(z).strip()):
                return None, f"Writer {n}: {z!r} is not an IANA time zone."
            zones[n] = str(z).strip()
        cs = v("credentialSetId")
        if cs in ("", 0):
            cs = None
        if cs is not None:
            try:
                cs = int(cs)
            except (TypeError, ValueError):
                return None, "Pick a credential set."
            s = self.sets(cs) if self.sets else None
            if s is None:
                return None, "That credential set no longer exists."
            if s.get("kind") == "apikey":
                return None, "Pick an account credential set (an SQL login), not an API key."
            if "\\" in (s.get("username") or ""):
                return None, "A Windows account can't sign in to SQL from a credential set. Leave it on the Hub service account."
        en = v("enabled", False)
        if not isinstance(en, bool):
            return None, "Enabled must be true or false."
        return {"pod": pod, "environment": env, "site": site, "server": server, "database_name": db, "prefix": prefix, "key_prefix": kp,
                "default_zone": dz, "writer_zones": json.dumps(zones, sort_keys=True), "credential_set_id": cs, "enabled": 1 if en else 0}, None

    def save(self, sid, inp, by):
        from ..web import CI
        cur = self.get(sid) if sid is not None else None
        if sid is not None and cur is None:
            return None, "That Events DB connection no longer exists."
        row, error = self.validate(CI(inp) if not isinstance(inp, CI) else inp, cur)
        if error:
            return None, error
        if row["enabled"]:
            new = {"server": row["server"], "database": row["database_name"], "prefix": row["prefix"]}
            other = next((s for s in self.list() if s["enabled"] and s["id"] != (cur or {}).get("id") and _same_database(s, new)), None)
            if other is not None:
                return None, f"{other['pod']} already collects this database. Its events would count twice."
        changed_target = cur is not None and any(str(cur[k]) != str(row[c]) for k, c in
                                                (("server", "server"), ("database", "database_name"), ("prefix", "prefix"),
                                                 ("credentialSetId", "credential_set_id")))
        row["updated_utc"], row["updated_by"] = int(time.time() * 1000), by
        keys = list(row)
        if sid is None:
            new = self._q(lambda c: c.execute("INSERT INTO events_db_sources(" + ",".join(keys) + ") VALUES(" + ",".join("?" * len(keys)) + ")",
                                              [row[k] for k in keys]).lastrowid)
            return self.get(new), None
        sets = ",".join(f"{k}=?" for k in keys) + (", test_ok=NULL, test_utc=NULL, test_msg=NULL" if changed_target else "")
        self._q(lambda c: c.execute(f"UPDATE events_db_sources SET {sets} WHERE id=?", [row[k] for k in keys] + [int(sid)]))
        return self.get(sid), None

    def delete(self, sid):
        cur = self.get(sid)
        if cur is None:
            return None, "That Events DB connection no longer exists."
        self._q(lambda c: c.execute("DELETE FROM events_db_sources WHERE id=?", (int(sid),)))
        return cur, None

    def record_test(self, sid, ok, message):
        self._q(lambda c: c.execute("UPDATE events_db_sources SET test_ok=?, test_utc=?, test_msg=? WHERE id=?",
                                    (1 if ok else 0, int(time.time() * 1000), (message or "")[:300], int(sid))))
