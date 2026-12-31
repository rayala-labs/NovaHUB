"""Alarm SQLite store (alarms, settings, poll_runs). Times are unix ms."""
from __future__ import annotations

import datetime as dt
import os
import sqlite3
import threading

from .core import rank
from ..paths import product_dir

OPEN, CLEARED, ALL = "open", "cleared", "all"


def normalize_state(s):
    s = (s or "").strip().lower()
    return s if s in (CLEARED, ALL) else OPEN


def _ms(d: dt.datetime) -> int:
    return int(d.timestamp() * 1000)


def _utc(ms):
    return None if ms is None else dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc)


def _trim(s, n):
    return None if s is None else s[:n]


def resolve_path(configured, data_dir, program_data):
    """The configured path, else hub.db in the data folder."""
    from ..db import DB_NAME
    if configured and configured.strip():
        return os.path.expandvars(configured.strip())
    if data_dir and data_dir.strip():
        return os.path.join(data_dir, DB_NAME)
    root = program_data if program_data and program_data.strip() else os.getcwd()
    return os.path.join(product_dir(root), "data", DB_NAME)


_COLS = ("id, alarm_key, scope, pod_id, pod_name, category, object_kind, object_id, object_name, code, level, peak_level, "
         "message, first_seen_utc, last_seen_utc, cleared_utc, seen_count, ack_by, ack_utc, ack_note")


def _rec(r):
    return {"id": r[0], "key": r[1], "scope": r[2], "podId": r[3], "podName": r[4], "category": r[5], "objectKind": r[6], "objectId": r[7],
            "objectName": r[8], "code": r[9], "level": r[10], "peakLevel": r[11], "message": r[12], "firstSeenUtc": _utc(r[13]),
            "lastSeenUtc": _utc(r[14]), "clearedUtc": _utc(r[15]), "seenCount": r[16], "ackBy": r[17], "ackUtc": _utc(r[18]), "ackNote": r[19]}


def obs(key, scope, pod_id, pod_name, category, kind, object_id, object_name, code, level, message):
    return {"key": key, "scope": scope, "podId": pod_id, "podName": pod_name, "category": category, "objectKind": kind,
            "objectId": object_id, "objectName": object_name, "code": code, "level": level, "message": message}


class AlarmStore:
    def __init__(self, path: str):
        self.database_path = os.path.abspath(path)
        d = os.path.dirname(self.database_path)
        if d:
            os.makedirs(d, exist_ok=True)
        self._lock = threading.RLock()
        self._init()

    def _open(self):
        c = sqlite3.connect(self.database_path, timeout=5, isolation_level=None, check_same_thread=False)
        c.execute("PRAGMA busy_timeout=5000")
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def _init(self):
        with self._lock:
            c = self._open()
            try:
                c.execute("PRAGMA journal_mode=WAL")
                c.executescript("""
CREATE TABLE IF NOT EXISTS alarms(id INTEGER PRIMARY KEY AUTOINCREMENT, alarm_key TEXT NOT NULL, scope TEXT NOT NULL, pod_id TEXT NOT NULL,
 pod_name TEXT NOT NULL, category TEXT NOT NULL, object_kind TEXT NOT NULL, object_id TEXT NOT NULL, object_name TEXT NOT NULL, code TEXT NOT NULL,
 level TEXT NOT NULL, peak_level TEXT NOT NULL, message TEXT NOT NULL, first_seen_utc INTEGER NOT NULL, last_seen_utc INTEGER NOT NULL,
 cleared_utc INTEGER NULL, seen_count INTEGER NOT NULL DEFAULT 1, ack_by TEXT NULL, ack_utc INTEGER NULL, ack_note TEXT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_alarms_open ON alarms(alarm_key) WHERE cleared_utc IS NULL;
CREATE INDEX IF NOT EXISTS ix_alarms_cleared ON alarms(cleared_utc);
CREATE INDEX IF NOT EXISTS ix_alarms_scope ON alarms(scope) WHERE cleared_utc IS NULL;
CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by TEXT NULL, updated_utc INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS poll_runs(id INTEGER PRIMARY KEY AUTOINCREMENT, started_utc INTEGER NOT NULL, finished_utc INTEGER NOT NULL,
 ok INTEGER NOT NULL, pods INTEGER NOT NULL, opened INTEGER NOT NULL, updated INTEGER NOT NULL, cleared INTEGER NOT NULL, error TEXT NULL);
""")
                v = c.execute("PRAGMA user_version").fetchone()[0]
                if v < 1:
                    c.execute("PRAGMA user_version=1")
            finally:
                c.close()

    def _tx(self, fn):
        with self._lock:
            c = self._open()
            try:
                c.execute("BEGIN IMMEDIATE")
                try:
                    out = fn(c)
                    c.execute("COMMIT")
                    return out
                except BaseException:
                    c.execute("ROLLBACK")
                    raise
            finally:
                c.close()

    def _q(self, fn):
        with self._lock:
            c = self._open()
            try:
                return fn(c)
            finally:
                c.close()

    def apply(self, observations, covered_scopes, now_utc: dt.datetime):
        now = _ms(now_utc)

        def f(c):
            opened = updated = cleared = escalated = 0
            open_ = {r[1]: (r[0], r[2], r[3]) for r in c.execute("SELECT id, alarm_key, level, peak_level FROM alarms WHERE cleared_utc IS NULL")}
            seen = set()
            for o in observations:
                if o["key"] in seen:
                    continue
                seen.add(o["key"])
                msg = _trim(o["message"], 1000)
                cur = open_.get(o["key"])
                if cur:
                    worse = rank(o["level"]) > rank(cur[1])
                    if worse:
                        escalated += 1
                    peak = o["level"] if rank(o["level"]) > rank(cur[2]) else cur[2]
                    ack = ", ack_by=NULL, ack_utc=NULL, ack_note=NULL" if worse else ""
                    c.execute(f"UPDATE alarms SET level=?, peak_level=?, message=?, pod_name=?, object_name=?, last_seen_utc=?, seen_count=seen_count+1{ack} WHERE id=?",
                              (o["level"], peak, msg, o["podName"], o["objectName"], now, cur[0]))
                    updated += 1
                else:
                    c.execute("INSERT INTO alarms(alarm_key, scope, pod_id, pod_name, category, object_kind, object_id, object_name, code, level, peak_level, "
                              "message, first_seen_utc, last_seen_utc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (o["key"], o["scope"], o["podId"], o["podName"], o["category"], o["objectKind"], o["objectId"], o["objectName"], o["code"],
                               o["level"], o["level"], msg, now, now))
                    opened += 1
            if covered_scopes:
                scopes = set(covered_scopes)
                to_clear = [r[0] for r in c.execute("SELECT id, alarm_key, scope FROM alarms WHERE cleared_utc IS NULL") if r[2] in scopes and r[1] not in seen]
                for i in to_clear:
                    cleared += c.execute("UPDATE alarms SET cleared_utc=? WHERE id=? AND cleared_utc IS NULL", (now, i)).rowcount
            return {"opened": opened, "updated": updated, "cleared": cleared, "escalated": escalated}
        return self._tx(f)

    def record_run(self, run, keep_runs=500):
        def f(c):
            c.execute("INSERT INTO poll_runs(started_utc, finished_utc, ok, pods, opened, updated, cleared, error) VALUES (?,?,?,?,?,?,?,?)",
                      (_ms(run["startedUtc"]), _ms(run["finishedUtc"]), 1 if run["ok"] else 0, run["pods"], run["opened"], run["updated"],
                       run["cleared"], _trim(run.get("error"), 2000)))
            c.execute("DELETE FROM poll_runs WHERE id <= (SELECT MAX(id) FROM poll_runs) - ?", (max(10, keep_runs),))
        self._tx(f)

    def last_run(self):
        def f(c):
            r = c.execute("SELECT started_utc, finished_utc, ok, pods, opened, updated, cleared, error FROM poll_runs ORDER BY id DESC LIMIT 1").fetchone()
            if not r:
                return None
            return {"startedUtc": _utc(r[0]), "finishedUtc": _utc(r[1]), "ok": r[2] == 1, "pods": r[3], "opened": r[4], "updated": r[5],
                    "cleared": r[6], "error": r[7]}
        return self._q(f)

    def purge(self, now_utc, retention_days):
        if retention_days <= 0:
            return 0
        cut = _ms(now_utc - dt.timedelta(days=retention_days))
        return self._tx(lambda c: c.execute("DELETE FROM alarms WHERE cleared_utc IS NOT NULL AND cleared_utc < ?", (cut,)).rowcount)

    def list(self, state, pod_id=None, cleared_since_utc=None, limit=500):
        state = normalize_state(state)
        where, args = [], []
        if state == OPEN:
            where.append("cleared_utc IS NULL")
        if state == CLEARED:
            where.append("cleared_utc IS NOT NULL")
        if state != OPEN and cleared_since_utc is not None:
            where.append("(cleared_utc IS NULL OR cleared_utc >= ?)")
            args.append(_ms(cleared_since_utc))
        if pod_id and pod_id.strip():
            where.append("pod_id = ?")
            args.append(pod_id)
        sql = (f"SELECT {_COLS} FROM alarms " + ("WHERE " + " AND ".join(where) if where else "") +
               " ORDER BY (cleared_utc IS NULL) DESC, CASE level WHEN 'down' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END, "
               "COALESCE(cleared_utc, 0) DESC, first_seen_utc ASC, id ASC LIMIT ?")
        args.append(max(1, min(100_000, limit)))
        return self._q(lambda c: [_rec(r) for r in c.execute(sql, args)])

    def get(self, aid):
        return self._q(lambda c: (lambda r: _rec(r) if r else None)(c.execute(f"SELECT {_COLS} FROM alarms WHERE id=?", (aid,)).fetchone()))

    def counts(self, now_utc):
        day = _ms(now_utc - dt.timedelta(hours=24))
        r = self._q(lambda c: c.execute("""SELECT COALESCE(SUM(CASE WHEN cleared_utc IS NULL THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN cleared_utc IS NULL AND level='down' THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN cleared_utc IS NULL AND level='warn' THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN cleared_utc IS NULL AND ack_utc IS NULL THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN cleared_utc >= ? THEN 1 ELSE 0 END),0) FROM alarms""", (day,)).fetchone())
        return {"open": r[0], "down": r[1], "warn": r[2], "unacknowledged": r[3], "clearedLast24h": r[4]}

    def acknowledge(self, aid, by, note, now_utc) -> str:
        n = None if note is None or not note.strip() else _trim(note.strip(), 500)

        def f(c):
            if c.execute("UPDATE alarms SET ack_by=?, ack_utc=?, ack_note=? WHERE id=? AND cleared_utc IS NULL",
                         (_trim(by, 200), _ms(now_utc), n, aid)).rowcount == 1:
                return "acknowledged"
            return "notfound" if c.execute("SELECT COUNT(*) FROM alarms WHERE id=?", (aid,)).fetchone()[0] == 0 else "alreadycleared"
        return self._tx(f)

    def get_setting(self, name):
        r = self._q(lambda c: c.execute("SELECT value, updated_by, updated_utc FROM settings WHERE name=?", (name,)).fetchone())
        return None if r is None else (r[0], r[1], _utc(r[2]))

    def set_setting(self, name, value, by, now_utc):
        self._tx(lambda c: c.execute("INSERT INTO settings(name, value, updated_by, updated_utc) VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                                     "value=excluded.value, updated_by=excluded.updated_by, updated_utc=excluded.updated_utc", (name, value, by, _ms(now_utc))))

    def delete_setting(self, name):
        self._tx(lambda c: c.execute("DELETE FROM settings WHERE name=?", (name,)))
