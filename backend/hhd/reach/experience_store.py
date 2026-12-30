"""Bounded, opaque Experience Score history in hub.db for dashboard percentile rollups."""
from __future__ import annotations

import json
import math
import sqlite3
import time


RETENTION_MS = 90 * 86_400_000
SCHEMA = """
CREATE TABLE IF NOT EXISTS experience_samples (
  session_id TEXT NOT NULL,
  at_ms INTEGER NOT NULL,
  version TEXT NOT NULL,
  value INTEGER,
  band TEXT NOT NULL,
  confidence TEXT NOT NULL,
  completeness INTEGER NOT NULL,
  env TEXT,
  pod_id TEXT,
  pod_name TEXT,
  pool_id TEXT,
  pool_name TEXT,
  components_json TEXT NOT NULL,
  PRIMARY KEY(session_id, at_ms)
);
CREATE INDEX IF NOT EXISTS experience_time ON experience_samples(at_ms);
CREATE INDEX IF NOT EXISTS experience_pod ON experience_samples(pod_id, at_ms);
CREATE INDEX IF NOT EXISTS experience_pool ON experience_samples(pool_id, at_ms);
"""


def _pct(values, percentile):
    rows = sorted(v for v in values if isinstance(v, (int, float)) and not isinstance(v, bool))
    if not rows:
        return None
    return rows[max(0, min(len(rows) - 1, math.ceil(len(rows) * percentile / 100) - 1))]


class ExperienceStore:
    def __init__(self, path, now=time.time):
        self.path, self.now = path, now
        self._last_purge = 0.0
        with self._conn() as db:
            db.executescript(SCHEMA)

    def _conn(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def put(self, session, observation, env=None):
        score = (observation or {}).get("score") or {}
        at_ms = int((observation or {}).get("collectedAtMs") or self.now() * 1000)
        with self._conn() as db:
            db.execute(
                "INSERT OR REPLACE INTO experience_samples(session_id,at_ms,version,value,band,confidence,completeness,"
                "env,pod_id,pod_name,pool_id,pool_name,components_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (str((session or {}).get("id") or ""), at_ms, str(score.get("version") or ""),
                 score.get("value"), str(score.get("band") or "Insufficient data"), str(score.get("confidence") or "low"),
                 int((observation or {}).get("completeness") or 0), env, (session or {}).get("podId"),
                 (session or {}).get("podName"), (session or {}).get("desktopPoolId"), (session or {}).get("poolName"),
                 json.dumps(score.get("components") or [], separators=(",", ":"))),
            )
            now = self.now()
            if now - self._last_purge >= 3600:
                db.execute("DELETE FROM experience_samples WHERE at_ms < ?", (int(now * 1000) - RETENTION_MS,))
                self._last_purge = now

    def summary(self, filters=None):
        f = filters or {}
        since = int(self.now() * 1000) - max(1, min(int(f.get("hours") or 24), 24 * 90)) * 3_600_000
        clauses, args = ["at_ms>=?", "value IS NOT NULL"], [since]
        if f.get("env"):
            clauses.append("lower(env)=lower(?)")
            args.append(str(f["env"]))
        for key, id_column, name_column in (("pod", "pod_id", "pod_name"), ("pool", "pool_id", "pool_name")):
            if f.get(key):
                clauses.append(f"(lower({id_column})=lower(?) OR lower({name_column})=lower(?))")
                args.extend((str(f[key]), str(f[key])))
        sql = (
            "SELECT e.* FROM experience_samples e JOIN "
            "(SELECT session_id,MAX(at_ms) at_ms FROM experience_samples WHERE " + " AND ".join(clauses) +
            " GROUP BY session_id) latest ON latest.session_id=e.session_id AND latest.at_ms=e.at_ms"
        )
        with self._conn() as db:
            rows = [dict(r) for r in db.execute(sql, args)]
        values = [r["value"] for r in rows]
        completeness = [r["completeness"] for r in rows]
        groups = {}
        for kind, id_key, name_key in (("pod", "pod_id", "pod_name"), ("pool", "pool_id", "pool_name")):
            by = {}
            for row in rows:
                key = row.get(id_key) or row.get(name_key)
                if key:
                    by.setdefault((str(key), str(row.get(name_key) or key)), []).append(row["value"])
            groups[kind] = [
                {"id": key, "name": name, "sessions": len(vals), "p25": _pct(vals, 25), "p50": _pct(vals, 50), "p95": _pct(vals, 95)}
                for (key, name), vals in sorted(by.items(), key=lambda item: item[0][1].lower())
            ]
        value = _pct(values, 25)
        return {"value": value, "band": "Good" if value is not None and value >= 80 else "Fair" if value is not None and value >= 60
                else "Poor" if value is not None else "Insufficient data", "sessions": len(rows),
                "p25": value, "p50": _pct(values, 50), "p95": _pct(values, 95),
                "evidenceP25": _pct(completeness, 25), "groups": groups}
