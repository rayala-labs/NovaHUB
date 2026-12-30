"""Per-user session ledger. Fed from the session list the 5-minute poll already reads (no extra Horizon call), kept in its own
SQLite file (user_activity.db, WAL) so it never touches hub.db. One batched write per pod per poll, on a worker thread.

A session is one row (pod, Horizon session id). Seen in a poll = open; gone from the next full poll = closed, end time = the last
poll that saw it (accurate to the poll interval). Rows older than the retention (default 90 days, Settings) are purged hourly."""
from __future__ import annotations

import json
import logging
import os
import queue
import sqlite3
import threading
import time

log = logging.getLogger("hhd.activity")

DEFAULT_RETENTION_DAYS = 90
MAX_RETENTION_DAYS = 3650
PURGE_EVERY_S = 3600
DAY_MS = 86_400_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS act_sessions (
  pod TEXT NOT NULL, sid TEXT NOT NULL,
  user_sid TEXT, user_name TEXT, env TEXT, pod_name TEXT, kind TEXT,
  pool_id TEXT, farm_id TEXT, ge_id TEXT, machine TEXT, apps TEXT,
  client TEXT, client_os TEXT, client_ver TEXT, protocol TEXT, state TEXT,
  started_ms INTEGER, first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL, ended_ms INTEGER,
  disc_ms INTEGER NOT NULL DEFAULT 0, remote INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (pod, sid)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS act_user ON act_sessions(user_sid, started_ms);
CREATE INDEX IF NOT EXISTS act_seen ON act_sessions(last_seen_ms);
CREATE INDEX IF NOT EXISTS act_open ON act_sessions(pod) WHERE ended_ms IS NULL;
CREATE INDEX IF NOT EXISTS act_pool ON act_sessions(pool_id, last_seen_ms);
CREATE INDEX IF NOT EXISTS act_ge ON act_sessions(ge_id, last_seen_ms);
CREATE TABLE IF NOT EXISTS act_meta (k TEXT PRIMARY KEY, v TEXT);
"""

COLS = ("pod", "sid", "user_sid", "user_name", "env", "pod_name", "kind", "pool_id", "farm_id", "ge_id", "machine", "apps", "client",
        "client_os", "client_ver", "protocol", "state", "started_ms", "first_seen_ms", "last_seen_ms", "disc_ms", "remote")
UPSERT = (
    "INSERT INTO act_sessions(" + ",".join(COLS) + ") VALUES(" + ",".join(":" + c for c in COLS) + ") "
    "ON CONFLICT(pod, sid) DO UPDATE SET "
    "user_sid=COALESCE(excluded.user_sid, user_sid), user_name=COALESCE(excluded.user_name, user_name), env=excluded.env, pod_name=excluded.pod_name, "
    "kind=excluded.kind, pool_id=COALESCE(excluded.pool_id, pool_id), farm_id=COALESCE(excluded.farm_id, farm_id), ge_id=COALESCE(excluded.ge_id, ge_id), "
    "machine=COALESCE(excluded.machine, machine), apps=COALESCE(excluded.apps, apps), client=COALESCE(excluded.client, client), "
    "client_os=COALESCE(excluded.client_os, client_os), client_ver=COALESCE(excluded.client_ver, client_ver), "
    "protocol=COALESCE(excluded.protocol, protocol), started_ms=COALESCE(started_ms, excluded.started_ms), "
    "disc_ms=disc_ms + CASE WHEN state='DISCONNECTED' AND ended_ms IS NULL THEN excluded.last_seen_ms - last_seen_ms ELSE 0 END, "
    "state=excluded.state, last_seen_ms=excluded.last_seen_ms, ended_ms=NULL, remote=excluded.remote")

ACTIVE: "ActivityLedger | None" = None


def _s(it, *keys):
    for k in keys:
        v = it.get(k) if isinstance(it, dict) else None
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return str(v)
    return None


def _child(it, parent, *keys):
    p = it.get(parent) if isinstance(it, dict) else None
    return _s(p, *keys) if isinstance(p, dict) else None


def _ms(v):
    try:
        n = int(float(v))
    except (TypeError, ValueError):
        return None
    return n if n > 1_000_000_000_000 else None


def extract(it, pod_id, pod_name, env, now_ms):
    """One raw inventory session -> a ledger row dict, or None when it has no id."""
    sid = _s(it, "id")
    if not sid:
        return None
    apps = it.get("application_names") if isinstance(it, dict) else None
    apps = [a for a in apps if isinstance(a, str) and a.strip()] if isinstance(apps, list) else []
    stype = (_s(it, "session_type", "type") or "").upper()
    ge = None
    for k in ("global_desktop_entitlement_id", "global_application_entitlement_id", "global_entitlement_id"):
        ge = ge or _s(it, k)
    remote = 1 if it.get("brokered_remotely") is True or it.get("resourced_remotely") is True else 0
    return {
        "pod": str(pod_id).lower(), "sid": sid, "user_sid": _s(it, "user_id", "broker_user_id"), "user_name": _s(it, "user_name", "namespaced_user_name"),
        "env": env, "pod_name": pod_name, "kind": "Application" if apps or "APP" in stype else "Desktop",
        "pool_id": _s(it, "desktop_pool_id", "desktop_id"), "farm_id": _s(it, "farm_id"), "ge_id": ge,
        "machine": _s(it, "machine_name", "machine_or_rds_server_name", "rds_server_id", "machine_id"),
        "apps": json.dumps(apps) if apps else None,
        "client": _child(it, "client_data", "name") or _s(it, "client_name"), "client_os": _child(it, "client_data", "type") or _s(it, "client_type"),
        "client_ver": _child(it, "client_data", "version") or _s(it, "client_version"), "protocol": _s(it, "session_protocol", "protocol"),
        "state": (_s(it, "session_state", "state") or "UNKNOWN").upper(), "started_ms": _ms(it.get("start_time")),
        "first_seen_ms": now_ms, "last_seen_ms": now_ms, "disc_ms": 0, "remote": remote}


class ActivityLedger:
    def __init__(self, path, clock=time.time, start=True):
        self.path, self.clock = path, clock
        self._q: "queue.Queue" = queue.Queue(maxsize=256)
        self._wlock = threading.Lock()
        self._enabled = True
        self._retention = DEFAULT_RETENTION_DAYS
        self._last_purge = 0.0
        self._held: dict = {}
        self.last_error = None
        self.last_write_ms = None
        self.dropped = 0
        self.stamp = 0  # +1 on every change; report caches key on it

        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        c = self._conn()
        try:
            c.executescript(SCHEMA)
            c.commit()
            meta = dict(c.execute("SELECT k, v FROM act_meta").fetchall())
        finally:
            c.close()
        if "enabled" in meta:
            self._enabled = meta["enabled"] != "0"
        if meta.get("retentionDays", "").isdigit():
            self._retention = max(1, min(int(meta["retentionDays"]), MAX_RETENTION_DAYS))
        self._thread = None
        if start:
            self._thread = threading.Thread(target=self._run, name="activity-ledger", daemon=True)
            self._thread.start()

    # ------------------------------------------------------------ settings
    @property
    def enabled(self):
        return self._enabled

    @property
    def retention_days(self):
        return self._retention

    def configure(self, enabled=None, retention_days=None):
        with self._wlock:
            c = self._conn()
            try:
                if enabled is not None:
                    self._enabled = bool(enabled)
                    c.execute("INSERT OR REPLACE INTO act_meta(k, v) VALUES('enabled', ?)", ("1" if self._enabled else "0",))
                if retention_days is not None:
                    self._retention = max(1, min(int(retention_days), MAX_RETENTION_DAYS))
                    c.execute("INSERT OR REPLACE INTO act_meta(k, v) VALUES('retentionDays', ?)", (str(self._retention),))
                c.commit()
                self.stamp += 1
            finally:
                c.close()

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA busy_timeout=30000")
        return c

    # ------------------------------------------------------------ write path
    def observe(self, pod_id, pod_name, env, items, complete=True, now_ms=None, sync=False):
        """Called once per pod per poll with the raw session items. Never blocks the poll: the batch is queued for the worker.
        complete=False (the read stopped at the session cap) records the rows but closes nothing."""
        if not self._enabled or not pod_id:
            return
        now = int(now_ms if now_ms is not None else self.clock() * 1000)
        job = (str(pod_id).lower(), (pod_id, pod_name, env, list(items or [])), bool(complete), now)  # rows are built on the worker thread
        if sync:
            self._write(job)
            return
        try:
            self._q.put_nowait(job)
        except queue.Full:
            self.dropped += 1
            log.warning("User activity queue full; one poll batch for %s skipped.", pod_name or pod_id)

    def flush(self, timeout=10.0):
        """Wait for queued batches (tests, shutdown)."""
        end = time.time() + timeout
        while not self._q.empty() and time.time() < end:
            time.sleep(0.01)
        with self._wlock:
            pass

    def _run(self):
        while True:
            job = self._q.get()
            try:
                self._write(job)
            except Exception as ex:  # noqa: BLE001 - the ledger must never take the poller down
                self.last_error = str(ex)
                log.warning("User activity write failed: %s", ex)

    def _write(self, job):
        pod, (pod_id, pod_name, env, items), complete, now = job
        rows = [r for r in (extract(i, pod_id, pod_name, env, now) for i in items) if r]
        t0 = time.perf_counter()
        with self._wlock:
            c = self._conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                if rows:
                    c.executemany(UPSERT, rows)
                if complete:  # a read that lost most of the open sessions is a partial page read, not 100 logoffs: close nothing
                    n_open = c.execute("SELECT COUNT(*) FROM act_sessions WHERE pod = ? AND ended_ms IS NULL AND last_seen_ms < ?", (pod, now)).fetchone()[0]
                    if n_open > 20 and n_open > 3 * len(rows) and not self._held.get(pod):
                        self._held[pod] = True  # held once; if the next poll still shows the drop it is real and closes
                        complete = False
                        log.info("User activity: %s dropped %d of its open sessions in one poll; closing held for one poll.", pod, n_open)
                    else:
                        self._held[pod] = False
                if complete:
                    c.execute("UPDATE act_sessions SET ended_ms = last_seen_ms WHERE pod = ? AND ended_ms IS NULL AND last_seen_ms < ?", (pod, now))
                c.execute("COMMIT")
                self.stamp += 1
                self.last_error = None
                self.last_write_ms = int((time.perf_counter() - t0) * 1000)
                if now / 1000 - self._last_purge >= PURGE_EVERY_S:
                    self._last_purge = now / 1000
                    self._purge(c, now)
            except Exception:
                try:
                    c.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                c.close()

    def _purge(self, c, now_ms):
        cut = now_ms - self._retention * DAY_MS
        while True:
            c.execute("BEGIN IMMEDIATE")
            n = c.execute("DELETE FROM act_sessions WHERE (pod, sid) IN (SELECT pod, sid FROM act_sessions WHERE last_seen_ms < ? LIMIT 5000)", (cut,)).rowcount
            c.execute("COMMIT")
            self.stamp += 1
            if n < 5000:
                break

    def purge_now(self, now_ms=None):
        with self._wlock:
            c = self._conn()
            try:
                self._purge(c, int(now_ms if now_ms is not None else self.clock() * 1000))
            finally:
                c.close()

    # ------------------------------------------------------------ read path
    def _all(self, sql, args=()):
        c = self._conn()
        try:
            return [dict(r) for r in c.execute(sql, args)]
        finally:
            c.close()

    def status(self):
        r = self._all("SELECT COUNT(*) AS n, MIN(first_seen_ms) AS lo, MAX(last_seen_ms) AS hi, SUM(ended_ms IS NULL) AS open FROM act_sessions")[0]
        size = sum(os.path.getsize(p) for p in (self.path, self.path + "-wal") if os.path.isfile(p))
        return {"enabled": self._enabled, "retentionDays": self._retention, "rows": int(r["n"] or 0), "open": int(r["open"] or 0),
                "oldestMs": r["lo"], "newestMs": r["hi"], "bytes": size, "lastWriteMs": self.last_write_ms, "lastError": self.last_error, "dropped": self.dropped}

    def last_seen_by_user(self):
        """User SID (lower case) -> newest session end the ledger holds (any pool, whole retention)."""
        c = self._conn()
        try:
            return {str(s).lower(): ms for s, ms in c.execute(
                "SELECT user_sid, MAX(last_seen_ms) FROM act_sessions WHERE user_sid IS NOT NULL GROUP BY user_sid")}
        finally:
            c.close()

    def last_seen_by_machine(self):
        """(pod, machine name lower case) -> (newest session end, user SID of that session) over the whole retention."""
        c = self._conn()
        try:
            return {(p, str(m).lower()): (ms, u) for p, m, ms, u in c.execute(
                "SELECT a.pod, a.machine, a.last_seen_ms, a.user_sid FROM act_sessions a "
                "JOIN (SELECT pod, lower(machine) AS machine_key, MAX(last_seen_ms) AS last_ms FROM act_sessions "
                "WHERE machine IS NOT NULL GROUP BY pod, lower(machine)) z "
                "ON z.pod = a.pod AND z.machine_key = lower(a.machine) AND z.last_ms = a.last_seen_ms")}
        finally:
            c.close()

    def recent_users(self, since_ms):
        return [r["user_sid"] for r in self._all("SELECT DISTINCT user_sid FROM act_sessions WHERE last_seen_ms >= ? AND user_sid IS NOT NULL", (int(since_ms),))]

    def user_sessions(self, user_sids, since_ms=0, limit=5000):
        """Newest first. Duration = start to end (open sessions: to the last poll that saw them)."""
        ids = [str(s).lower() for s in user_sids or [] if s]
        if not ids:
            return []
        q = ",".join("?" * len(ids))
        return self._all(
            "SELECT *, COALESCE(started_ms, first_seen_ms) AS from_ms, COALESCE(ended_ms, last_seen_ms) AS to_ms FROM act_sessions "
            f"WHERE lower(user_sid) IN ({q}) AND last_seen_ms >= ? ORDER BY COALESCE(started_ms, first_seen_ms) DESC LIMIT ?",
            (*ids, int(since_ms), int(limit)))

    def open_sessions(self, limit=50_000):
        """Current-session search input from the local ledger; never calls Horizon."""
        return self._all(
            "SELECT pod, sid, user_sid, user_name, env, pod_name, pool_id, farm_id, machine, client, protocol, state, last_seen_ms "
            "FROM act_sessions WHERE ended_ms IS NULL ORDER BY last_seen_ms DESC LIMIT ?",
            (max(1, min(int(limit), 200_000)),))

    def scope_sessions(self, from_ms, to_ms, pool_ids=(), ge_id=None, limit=200_000):
        """Sessions of the given desktop pools or Global Entitlement that overlap [from_ms, to_ms] (open ones: to the last poll)."""
        ids = [str(x) for x in pool_ids or [] if x]
        cond, a = [], []
        if ids:
            cond.append(f"pool_id IN ({','.join('?' * len(ids))})")
            a += ids
        if ge_id:
            cond.append("ge_id = ?")
            a.append(str(ge_id))
        if not cond:
            return []
        return self._all(
            "SELECT user_sid, user_name, client_os, protocol, COALESCE(started_ms, first_seen_ms) AS from_ms, COALESCE(ended_ms, last_seen_ms) AS to_ms "
            f"FROM act_sessions WHERE ({' OR '.join(cond)}) AND last_seen_ms >= ? AND COALESCE(started_ms, first_seen_ms) <= ? LIMIT ?",
            (*a, int(from_ms), int(to_ms), int(limit)))

    def app_sessions(self, from_ms, to_ms, ge_id=None, pod_apps=(), limit=200_000):
        """Sessions of one Global Application Entitlement overlapping [from_ms, to_ms]. Horizon rarely puts the GE id on a session,
        so a session also counts when its pod matches and one of its application names is a name of that GE's local application pool."""
        cond, a = [], []
        if ge_id:
            cond.append("ge_id = ?")
            a.append(str(ge_id))
        for pa in pod_apps or []:
            names = [n for n in pa.get("names") or [] if n][:20]
            if not pa.get("podId") or not names:
                continue
            cond.append("(pod = ? AND (" + " OR ".join("lower(apps) LIKE ? ESCAPE '\\'" for _ in names) + "))")
            a.append(str(pa["podId"]).lower())
            esc = lambda n: n.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            a += ['%"' + esc(n) + '"%' for n in names]
        if not cond:
            return []
        return self._all(
            "SELECT user_sid, user_name, client_os, protocol, COALESCE(started_ms, first_seen_ms) AS from_ms, COALESCE(ended_ms, last_seen_ms) AS to_ms "
            f"FROM act_sessions WHERE ({' OR '.join(cond)}) AND last_seen_ms >= ? AND COALESCE(started_ms, first_seen_ms) <= ? LIMIT ?",
            (*a, int(from_ms), int(to_ms), int(limit)))

    @staticmethod
    def _where(since_ms, env=None, pods=()):
        w, a = "WHERE last_seen_ms >= ? AND user_sid IS NOT NULL", [int(since_ms)]
        if env:
            w += " AND env = ? COLLATE NOCASE"
            a.append(env)
        ids = [str(p).lower() for p in pods or () if p]
        if ids:
            w += f" AND pod IN ({','.join('?' * len(ids))})"
            a += ids
        return w, a

    def window_sessions(self, since_ms, env=None, pods=()):
        """Every session seen since since_ms (user, env, start, end) for the per-user per-day report.
        Streamed, no row cap: 90+ days is millions of sessions, so callers aggregate as they read."""
        w, a = self._where(since_ms, env, pods)
        c = self._conn()
        try:
            for r in c.execute("SELECT user_sid, user_name, env, pod, pool_id, ge_id, apps, COALESCE(started_ms, first_seen_ms) AS from_ms, "
                               f"COALESCE(ended_ms, last_seen_ms) AS to_ms FROM act_sessions {w}", a):
                yield r
        finally:
            c.close()

    def users(self, since_ms=0, env=None, now_ms=None, pods=()):
        """One row per user: sessions, total / disconnected time, span, plus a breakdown of what they used (pool, farm, GE, pod, client, apps)."""
        now = int(now_ms if now_ms is not None else self.clock() * 1000)
        w, a = self._where(since_ms, env, pods)
        tot = self._all(
            f"SELECT user_sid, MAX(user_name) AS user_name, GROUP_CONCAT(DISTINCT env) AS envs, MIN(MAX(COALESCE(started_ms, first_seen_ms), {int(since_ms)})) AS first_ms, MAX(last_seen_ms) AS last_ms, "
            "COUNT(DISTINCT sid) AS sessions, "
            # time inside the chosen window only: a session open for 70 days counts 30 days in a 30-day report
            f"MIN(SUM(MAX(0, MIN(COALESCE(ended_ms, last_seen_ms), {now}) - MAX(COALESCE(started_ms, first_seen_ms), {int(since_ms)}))), {max(0, now - int(since_ms))}) AS total_ms, "
            f"SUM(disc_ms) AS disc_ms FROM act_sessions {w} GROUP BY user_sid", a)
        use = self._all(
            "SELECT user_sid, env, kind, pool_id, farm_id, ge_id, pod_name, client, apps, COUNT(*) AS n "
            f"FROM act_sessions {w} GROUP BY user_sid, env, kind, pool_id, farm_id, ge_id, pod_name, client, apps", a)
        by = {}
        for u in use:
            by.setdefault((u["user_sid"] or "").lower(), []).append(u)
        for t in tot:
            t["use"] = by.get((t["user_sid"] or "").lower(), [])
        return tot
