"""Metric history: raw samples plus hourly roll-ups in SQLite."""
from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import threading


class HistoryStore:
    def __init__(self, path, options):
        self.o = options
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._lock = threading.Lock()
        self._last_purge = 0
        with self._lock, self._open() as c:
            c.execute("PRAGMA journal_mode=WAL")  # readers never wait for the poller's writes
            c.executescript("""
                CREATE TABLE IF NOT EXISTS metric_samples(series TEXT NOT NULL, ts_utc INTEGER NOT NULL, value REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS ix_metric_samples ON metric_samples(series, ts_utc);
                CREATE INDEX IF NOT EXISTS ix_metric_samples_ts ON metric_samples(ts_utc);
                CREATE TABLE IF NOT EXISTS metric_hourly(
                    series TEXT NOT NULL, hour_utc INTEGER NOT NULL, avg REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, n INTEGER NOT NULL,
                    PRIMARY KEY(series, hour_utc));
                CREATE TABLE IF NOT EXISTS daily_users(day TEXT NOT NULL, scope TEXT NOT NULL, uh TEXT NOT NULL, PRIMARY KEY(day, scope, uh));
                CREATE TABLE IF NOT EXISTS pool_image_state(
                    pool_key TEXT PRIMARY KEY, pool_id TEXT NOT NULL, pool_name TEXT, pod_id TEXT, pod_name TEXT,
                    parent_vm_id TEXT, snapshot_id TEXT, first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS pool_image_changes(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, pool_key TEXT NOT NULL, pool_id TEXT NOT NULL, pool_name TEXT, pod_id TEXT, pod_name TEXT,
                    changed_ms INTEGER NOT NULL, before_parent_vm_id TEXT, before_snapshot_id TEXT, after_parent_vm_id TEXT, after_snapshot_id TEXT);
                CREATE INDEX IF NOT EXISTS ix_pool_image_changes_pool_time ON pool_image_changes(pool_key, changed_ms);
                CREATE INDEX IF NOT EXISTS ix_pool_image_changes_time ON pool_image_changes(changed_ms);
                CREATE TABLE IF NOT EXISTS session_flow_snapshots(
                    ts_utc INTEGER PRIMARY KEY, sessions INTEGER NOT NULL, pod_count INTEGER NOT NULL, body TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS ix_session_flow_snapshots_time ON session_flow_snapshots(ts_utc);""")
            from .. import reach_tables  # imported Reach hours, merged under the Hub's own
            reach_tables.ensure(c)

    def _open(self):
        c = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        c.execute("PRAGMA busy_timeout=5000")
        return _Closing(c)

    @property
    def enabled(self):
        return bool(self.o.Enabled)

    @property
    def raw_retention_hours(self):
        """Raw samples are already rolled up into metric_hourly when recorded; 0 keeps them too."""
        h = int(self.o.RawRetentionHours or 0)
        return 0 if h <= 0 else max(1, min(24 * 31, h))

    @property
    def retention_days(self):
        """0 (the default) keeps history forever; older data is removed only by a manual purge."""
        d = int(self.o.RetentionDays or 0)
        return 0 if d <= 0 else max(1, min(3650, d))

    @property
    def session_flow_retention_hours(self):
        """High-cardinality flow snapshots stay bounded; the raw-history window is authoritative."""
        if self.raw_retention_hours:
            return self.raw_retention_hours
        if self.retention_days:
            return min(24 * 31, self.retention_days * 24)
        return 48

    @staticmethod
    def key(*parts):
        return ":".join((p or "").strip().replace(":", "_") for p in parts)

    def record(self, samples, at_ms):
        if not self.enabled:
            return
        lst = [(k, float(v)) for k, v in (samples.items() if isinstance(samples, dict) else samples)
               if k and k.strip() and v is not None and math.isfinite(float(v))]
        if not lst:
            return
        ts = int(at_ms)
        hour = ts - ts % 3_600_000
        with self._lock, self._open() as c:
            c.execute("BEGIN")
            for k, v in lst:
                c.execute("INSERT INTO metric_samples(series,ts_utc,value) VALUES(?,?,?)", (k, ts, v))
                c.execute("""INSERT INTO metric_hourly(series,hour_utc,avg,min,max,n) VALUES(?,?,?,?,?,1)
                    ON CONFLICT(series,hour_utc) DO UPDATE SET avg=(avg*n+excluded.avg)/(n+1), min=MIN(min,excluded.min),
                    max=MAX(max,excluded.max), n=n+1""", (k, hour, v, v, v))
            c.execute("COMMIT")
            if ts - self._last_purge > 600_000:
                self._purge(c, ts)
                self._last_purge = ts

    def record_pool_images(self, rows, at_ms):
        """Append a row only when a pool's parent-VM/snapshot fingerprint changes during the normal capacity poll."""
        if not self.enabled:
            return 0
        ts, changed = int(at_ms), 0
        clean = []
        for r in rows or []:
            pool_id, pod_id = str(r.get("poolId") or "").strip(), str(r.get("podId") or "").strip()
            parent, snap = r.get("parentVmId"), r.get("snapshotId")
            if not pool_id or not pod_id or (not parent and not snap):
                continue  # an unavailable/missing image is not evidence that the image was cleared
            clean.append((self.key(pod_id.lower(), pool_id.lower()), pool_id, r.get("poolName"), pod_id, r.get("podName"), parent, snap))
        if not clean:
            return 0
        with self._lock, self._open() as c:
            c.execute("BEGIN")
            for key, pool_id, pool_name, pod_id, pod_name, parent, snap in clean:
                old = c.execute("SELECT parent_vm_id,snapshot_id FROM pool_image_state WHERE pool_key=?", (key,)).fetchone()
                if old is None:
                    c.execute("INSERT INTO pool_image_state VALUES(?,?,?,?,?,?,?,?,?)",
                              (key, pool_id, pool_name, pod_id, pod_name, parent, snap, ts, ts))
                else:
                    if (old[0] or "") != (parent or "") or (old[1] or "") != (snap or ""):
                        c.execute("""INSERT INTO pool_image_changes(
                            pool_key,pool_id,pool_name,pod_id,pod_name,changed_ms,before_parent_vm_id,before_snapshot_id,after_parent_vm_id,after_snapshot_id)
                            VALUES(?,?,?,?,?,?,?,?,?,?)""",
                                  (key, pool_id, pool_name, pod_id, pod_name, ts, old[0], old[1], parent, snap))
                        changed += 1
                    c.execute("""UPDATE pool_image_state SET pool_id=?,pool_name=?,pod_id=?,pod_name=?,parent_vm_id=?,snapshot_id=?,last_seen_ms=?
                                 WHERE pool_key=?""", (pool_id, pool_name, pod_id, pod_name, parent, snap, ts, key))
            c.execute("COMMIT")
        return changed

    @staticmethod
    def _flow_mix(mix):
        if not isinstance(mix, dict):
            return None
        counts = {}
        for field in ("protocols", "clientTypes", "states", "gateways"):
            counts[field] = [{k: row.get(k) for k in ("key", "label", "count", "percent", "level", "sub", "ip", "gwKind", "tag")
                              if row.get(k) is not None}
                             for row in mix.get(field) or [] if isinstance(row, dict)]
        return dict(sessions=int(mix.get("sessions") or 0), outdatedClients=int(mix.get("outdatedClients") or 0),
                    versions=[], **counts)

    def record_session_flow(self, payload, at_ms):
        """Persist the already-collected clients view; this method never reads Horizon."""
        if not self.enabled or not isinstance(payload, dict):
            return False
        pods = []
        for pod in payload.get("pods") or []:
            mix = self._flow_mix(pod.get("mix")) if isinstance(pod, dict) else None
            if not mix:
                continue
            pods.append({"podId": str(pod.get("podId") or ""), "podName": str(pod.get("podName") or ""),
                         "local": bool(pod.get("local")), "availability": pod.get("availability") or "unknown",
                         "level": pod.get("level") or "unknown", "truncated": bool(pod.get("truncated")), "mix": mix})
        total = self._flow_mix(payload.get("total"))
        if total is None:
            return False
        ts = int(at_ms)
        body = json.dumps({"ts": ts, "total": total, "pods": pods}, separators=(",", ":"), ensure_ascii=False)
        with self._lock, self._open() as c:
            c.execute("INSERT OR REPLACE INTO session_flow_snapshots(ts_utc,sessions,pod_count,body) VALUES(?,?,?,?)",
                      (ts, total["sessions"], len(pods), body))
            c.execute("DELETE FROM session_flow_snapshots WHERE ts_utc < ?",
                      (ts - self.session_flow_retention_hours * 3_600_000,))
        return True

    def session_flow_points(self, from_ms, to_ms):
        with self._open() as c:
            return [{"ts": r[0], "sessions": r[1], "pods": r[2]} for r in c.execute(
                "SELECT ts_utc,sessions,pod_count FROM session_flow_snapshots WHERE ts_utc BETWEEN ? AND ? ORDER BY ts_utc",
                (int(from_ms), int(to_ms)))]

    def session_flow_snapshot(self, at_ms):
        """Exact lookup only: never replace a missing/future selection with live or stale data."""
        with self._open() as c:
            row = c.execute("SELECT body FROM session_flow_snapshots WHERE ts_utc=?", (int(at_ms),)).fetchone()
        return json.loads(row[0]) if row else None

    def pool_image_changes(self, from_ms, to_ms, pool_ids=()):
        ids = [str(x).lower() for x in pool_ids or () if x]
        where, args = "changed_ms BETWEEN ? AND ?", [int(from_ms), int(to_ms)]
        if ids:
            where += f" AND lower(pool_id) IN ({','.join('?' * len(ids))})"
            args.extend(ids)
        with self._open() as c:
            return [dict(zip(("id", "poolKey", "poolId", "poolName", "podId", "podName", "changedMs", "beforeParentVmId",
                              "beforeSnapshotId", "afterParentVmId", "afterSnapshotId"), r))
                    for r in c.execute(f"""SELECT id,pool_key,pool_id,pool_name,pod_id,pod_name,changed_ms,before_parent_vm_id,
                                          before_snapshot_id,after_parent_vm_id,after_snapshot_id
                                          FROM pool_image_changes WHERE {where} ORDER BY changed_ms DESC""", args)]

    def pool_kpi_before_after(self, pool_id, at_ms, hours=24):
        """Average pool KPIs in equal windows around an image change; missing sides remain None."""
        span, at = max(1, min(int(hours), 168)) * 3_600_000, int(at_ms)
        rows = self.hourly(self.key("pool", pool_id) + ":", at - span, at + span)
        out = {}
        for series, hour, avg, _mn, _mx in rows:
            metric = series.rsplit(":", 1)[-1]
            if metric not in ("sessions", "machines", "free"):
                continue
            side = "before" if hour < at else "after"
            out.setdefault(metric, {}).setdefault(side, []).append(avg)
        return {metric: {side: (round(sum(vals) / len(vals), 2) if vals else None)
                         for side, vals in ((s, by.get(s, [])) for s in ("before", "after"))}
                for metric, by in out.items()}

    def drop_at_or_above(self, series, threshold):
        """Purge bad samples (e.g. a UAG session limit stored as the session count) and rebuild the hourly rows they touched
        from the raw samples left. -> number of raw samples removed."""
        if threshold is None:
            return 0
        with self._lock, self._open() as c:
            hours = [r[0] for r in c.execute("SELECT hour_utc FROM metric_hourly WHERE series=? AND max>=?", (series, float(threshold)))]
            n = c.execute("DELETE FROM metric_samples WHERE series=? AND value>=?", (series, float(threshold))).rowcount
            for h in hours:
                c.execute("DELETE FROM metric_hourly WHERE series=? AND hour_utc=?", (series, h))
                c.execute("""INSERT INTO metric_hourly(series,hour_utc,avg,min,max,n)
                    SELECT series, ?, AVG(value), MIN(value), MAX(value), COUNT(*) FROM metric_samples
                    WHERE series=? AND ts_utc>=? AND ts_utc<? GROUP BY series""", (h, series, h, h + 3_600_000))
            return n + len(hours)

    def purge(self, now_ms):
        with self._lock, self._open() as c:
            self._purge(c, int(now_ms))

    def _purge(self, c, now):
        if self.raw_retention_hours:
            c.execute("DELETE FROM metric_samples WHERE ts_utc < ?", (now - self.raw_retention_hours * 3_600_000,))
        if self.retention_days:
            c.execute("DELETE FROM metric_hourly WHERE hour_utc < ?", (now - self.retention_days * 86_400_000,))
            c.execute("DELETE FROM pool_image_changes WHERE changed_ms < ?", (now - self.retention_days * 86_400_000,))
        c.execute("DELETE FROM session_flow_snapshots WHERE ts_utc < ?",
                  (now - self.session_flow_retention_hours * 3_600_000,))

    @staticmethod
    def _merged(cols, where):
        """metric_hourly plus imported Reach hours the Hub has no row for (Hub hours win). `where` uses series / hour_utc."""
        rc = ", ".join("r." + x for x in cols.split(", "))
        return (f"SELECT {cols} FROM metric_hourly WHERE {where} UNION ALL "
                f"SELECT {rc} FROM reach_hourly r WHERE {where.replace('series', 'r.series').replace('hour_utc', 'r.hour_utc')} "
                "AND NOT EXISTS (SELECT 1 FROM metric_hourly m WHERE m.series = r.series AND m.hour_utc = r.hour_utc)")

    @staticmethod
    def _kind_range(prefix):
        """The series kind ("pool:", "pod:" ...) is always lower case, so it bounds the index range; LIKE still decides the match.
        Without the bound every prefix read scans all of metric_hourly."""
        p = (prefix or "").lower()
        kind = p.split(":", 1)[0] + ":" if ":" in p else ""
        return (kind, kind + "\U0010ffff") if kind else ("", "\U0010ffff")

    def hourly(self, prefix, from_ms, to_ms):
        """All hourly roll-ups for series starting with prefix: [(series, hour_utc, avg, min, max)]."""
        p = (prefix or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        f, t = int(from_ms), int(to_ms)
        lo, hi = self._kind_range(prefix)
        w = "series LIKE ?1 || '%' ESCAPE '\\' AND hour_utc BETWEEN ?2 AND ?3 AND series >= ?4 AND series <= ?5"
        with self._open() as c:  # read-only: own connection, no shared lock
            return c.execute(self._merged("series, hour_utc, avg, min, max", w) + " ORDER BY 1, 2", (p, f - f % 3_600_000, t, lo, hi)).fetchall()

    def hourly_counts(self, prefix, from_ms, to_ms):
        """Like hourly() but with the poll count: [(series, hour_utc, avg, n)]."""
        p = (prefix or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        f, t = int(from_ms), int(to_ms)
        lo, hi = self._kind_range(prefix)
        w = "series LIKE ?1 || '%' ESCAPE '\\' AND hour_utc BETWEEN ?2 AND ?3 AND series >= ?4 AND series <= ?5"
        with self._open() as c:  # read-only: own connection, no shared lock
            return c.execute(self._merged("series, hour_utc, avg, n", w) + " ORDER BY 1, 2", (p, f - f % 3_600_000, t, lo, hi)).fetchall()

    def fold_scope(self, kind, old_id, new_id):
        """One-time repair. Move '<kind>:<old_id>:*' history (and unique-user scope old_id) to new_id, merging hours that
        exist under both (poll-weighted average, min of mins, max of maxes). Returns rows moved; a no-op once done."""
        old_p, new_p = self.key(kind, old_id) + ":", self.key(kind, new_id) + ":"
        moved = 0
        with self._lock, self._open() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                rows = c.execute("SELECT series, hour_utc, avg, min, max, n FROM metric_hourly WHERE substr(series, 1, ?) = ?",
                                 (len(old_p), old_p)).fetchall()
                for series, hour, avg, mn, mx, n in rows:
                    ns = new_p + series[len(old_p):]
                    c.execute("""INSERT INTO metric_hourly(series,hour_utc,avg,min,max,n) VALUES(?,?,?,?,?,?)
                                 ON CONFLICT(series,hour_utc) DO UPDATE SET avg=(avg*n+excluded.avg*excluded.n)/(n+excluded.n),
                                 min=MIN(min,excluded.min), max=MAX(max,excluded.max), n=n+excluded.n""", (ns, hour, avg, mn, mx, n))
                    moved += 1
                c.execute("DELETE FROM metric_hourly WHERE substr(series, 1, ?) = ?", (len(old_p), old_p))
                c.execute("UPDATE metric_samples SET series = ? || substr(series, ?) WHERE substr(series, 1, ?) = ?",
                          (new_p, len(old_p) + 1, len(old_p), old_p))
                for uo in {old_id, "server:" + old_id[7:] if old_id.startswith("server_") else old_id}:
                    c.execute("INSERT OR IGNORE INTO daily_users(day, scope, uh) SELECT day, ?, uh FROM daily_users WHERE scope = ?", (new_id, uo))
                    moved += c.execute("DELETE FROM daily_users WHERE scope = ?", (uo,)).rowcount
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
        return moved

    def fallback_scopes(self, kind="pod"):
        """Ids recorded under the host-name fallback ('server:<host>', stored as 'server_<host>')."""
        p = kind + ":server\\_"
        with self._lock, self._open() as c:
            rows = c.execute("SELECT DISTINCT series FROM metric_hourly WHERE series LIKE ? || '%' ESCAPE '\\'", (p,)).fetchall()
            users = c.execute("SELECT DISTINCT scope FROM daily_users WHERE scope LIKE 'server:%'").fetchall()
        ids = {s.split(":")[1] for (s,) in rows if len(s.split(":")) >= 3}
        return sorted(ids | {u.replace(":", "_") for (u,) in users})

    @staticmethod
    def user_hash(user):
        return hashlib.sha256(("hhd-users:" + (user or "").strip().lower()).encode("utf-8")).hexdigest()[:20]

    def record_users(self, day, scope, users):
        """Unique users per CT day; names are stored only as one-way hashes."""
        if not self.enabled:
            return 0
        hs = {self.user_hash(u) for u in users or [] if u and u.strip()}
        if not hs:
            return 0
        with self._lock, self._open() as c:
            c.execute("BEGIN")
            c.executemany("INSERT OR IGNORE INTO daily_users(day, scope, uh) VALUES(?,?,?)", [(day, scope, h) for h in hs])
            if self.retention_days:
                c.execute("DELETE FROM daily_users WHERE day < date(?, ?)", (day, f"-{self.retention_days} days"))
            c.execute("COMMIT")
        return len(hs)

    def active_hashes(self, from_day):
        """The user hashes (one-way, as stored) that had a session on any pod since from_day (yyyy-mm-dd, inclusive)."""
        if not self.enabled:
            return set()
        with self._open() as c:  # read-only: own connection, no shared lock
            return {r[0] for r in c.execute("SELECT DISTINCT uh FROM daily_users WHERE day >= ?", (from_day,))}

    def unique_users(self, from_day, to_day):
        """{day: {"total": n, "scopes": {scope: n}}} for from_day..to_day (yyyy-mm-dd, inclusive)."""
        with self._open() as c:  # read-only: own connection, no shared lock
            per = c.execute("SELECT day, scope, COUNT(*) FROM daily_users WHERE day BETWEEN ? AND ? GROUP BY day, scope", (from_day, to_day)).fetchall()
            tot = c.execute("SELECT day, COUNT(DISTINCT uh) FROM daily_users WHERE day BETWEEN ? AND ? GROUP BY day", (from_day, to_day)).fetchall()
            span = c.execute("SELECT COUNT(DISTINCT uh) FROM daily_users WHERE day BETWEEN ? AND ?", (from_day, to_day)).fetchone()[0]
        out = {d: {"total": n, "scopes": {}} for d, n in tot}
        for d, sc, n in per:
            out.setdefault(d, {"total": 0, "scopes": {}})["scopes"][sc] = n
        return out, span

    def unique_by_month(self, from_day, to_day, scopes=None):
        """({yyyy-mm: {"total": distinct users in the month, "scopes": {pod: distinct}}}, distinct users over the whole window).
        Totals are distinct across Pods (one person on two Pods counts once)."""
        keep = None if not scopes else {s.lower() for s in scopes}
        with self._open() as c:  # read-only: own connection, no shared lock
            rows = c.execute("SELECT substr(day, 1, 7), scope, uh FROM daily_users WHERE day BETWEEN ? AND ?", (from_day, to_day)).fetchall()
        months, every = {}, set()
        for m, sc, uh in rows:
            if keep is not None and sc.lower() not in keep:
                continue
            e = months.setdefault(m, {"all": set(), "scopes": {}})
            e["all"].add(uh)
            e["scopes"].setdefault(sc, set()).add(uh)
            every.add(uh)
        return ({m: {"total": len(e["all"]), "scopes": {k: len(v) for k, v in e["scopes"].items()}} for m, e in months.items()}, len(every))

    def first_sample_ms(self):
        """Oldest stored hour or raw sample (ms), or None for an empty store."""
        with self._open() as c:  # read-only: own connection, no shared lock
            a = c.execute("SELECT MIN(hour_utc) FROM metric_hourly").fetchone()[0]
            b = c.execute("SELECT MIN(ts_utc) FROM metric_samples").fetchone()[0]
            r = c.execute("SELECT MIN(hour_utc) FROM reach_hourly").fetchone()[0]
        vals = [v for v in (a, b, r) if v is not None]
        return min(vals) if vals else None

    def series_names(self, prefix=None):
        p = (prefix or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        # The series kind ("pod:", "pool:", ...) is always lower case, so it bounds the index range; LIKE still decides the match.
        # Without the bound every call scans all raw samples (hundreds of thousands of rows).
        kind = (prefix or "").split(":", 1)[0] + ":" if ":" in (prefix or "") else ""
        lo, hi = (kind, kind + "\U0010ffff") if kind else ("", "\U0010ffff")
        with self._open() as c:  # read-only: own connection, no shared lock
            # Raw samples too: metric_hourly only fills at the hourly roll-up, so a new store would show no series for the first hour.
            rows = c.execute("SELECT series FROM (SELECT DISTINCT series FROM metric_samples WHERE series >= :lo AND series <= :hi AND (:p = '' OR series LIKE :p || '%' ESCAPE '\\') "
                             "UNION SELECT DISTINCT series FROM metric_hourly WHERE series >= :lo AND series <= :hi AND (:p = '' OR series LIKE :p || '%' ESCAPE '\\') "
                             "UNION SELECT DISTINCT series FROM reach_hourly WHERE series >= :lo AND series <= :hi AND (:p = '' OR series LIKE :p || '%' ESCAPE '\\')) "
                             "ORDER BY series LIMIT 1000", {"p": p, "lo": lo, "hi": hi}).fetchall()
        return [r[0] for r in rows]

    def query(self, series, from_ms, to_ms):
        return self.query_many([series], from_ms, to_ms)[series]

    def query_many(self, names, from_ms, to_ms):
        """{series: query result} on one connection, so a widget over every pool does not open one connection per pool."""
        f, t = int(from_ms), int(to_ms)
        use_raw = (t - f) <= self.raw_retention_hours * 3_600_000
        out = {}
        with self._open() as c:  # read-only: own connection, no shared lock
            for series in names:
                if series in out:
                    continue
                if use_raw:
                    rows = c.execute("SELECT ts_utc, value, NULL, NULL FROM metric_samples WHERE series=? AND ts_utc BETWEEN ? AND ? ORDER BY ts_utc", (series, f, t)).fetchall()
                    # imported Reach hours before the first raw sample in the range
                    first = rows[0][0] if rows else t + 1
                    rows = c.execute("SELECT hour_utc, avg, min, max FROM reach_hourly WHERE series=? AND hour_utc BETWEEN ? AND ? ORDER BY hour_utc",
                                     (series, f - f % 3_600_000, first - 3_600_000)).fetchall() + rows
                else:
                    rows = c.execute(self._merged("hour_utc, avg, min, max", "series = ?1 AND hour_utc BETWEEN ?2 AND ?3") + " ORDER BY 1",
                        (series, f - f % 3_600_000, t)).fetchall()
                pts = [{"t": r[0], "v": r[1], "min": r[2], "max": r[3]} for r in rows]
                out[series] = {"name": series, "resolution": "raw" if use_raw else "hourly", "points": thin(pts, max(10, self.o.MaxPointsPerSeries))}
        return out


def thin(points, mx):
    if len(points) <= mx:
        return points
    size = math.ceil(len(points) / mx)
    out = []
    for i in range(0, len(points), size):
        g = points[i:i + size]
        out.append({"t": g[0]["t"], "v": sum(p["v"] for p in g) / len(g), "min": min(p["min"] if p["min"] is not None else p["v"] for p in g),
                    "max": max(p["max"] if p["max"] is not None else p["v"] for p in g)})
    return out


class _Closing:
    def __init__(self, c):
        self.c = c

    def __enter__(self):
        return self.c

    def __exit__(self, *a):
        self.c.close()
