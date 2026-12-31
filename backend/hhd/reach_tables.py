"""Hub tables for imported Horizon Reach history (schema 3). Additive only; nothing here alters an existing table.

reach_hourly has the same columns as metric_hourly and is never purged automatically; the history reader merges it under
the Hub's own hours (Hub hours win). Imported alarms live in reach_alarm_history / reach_alarm_episodes and never in the
live alarms table."""
from __future__ import annotations

DDL = (
    """CREATE TABLE IF NOT EXISTS reach_hourly(
        series TEXT NOT NULL, hour_utc INTEGER NOT NULL, avg REAL, min REAL, max REAL, n INTEGER,
        PRIMARY KEY(series, hour_utc))""",
    """CREATE TABLE IF NOT EXISTS reach_entities(
        kind TEXT NOT NULL, reach_id TEXT NOT NULL,
        name TEXT, display_name TEXT, pod_name TEXT, site_name TEXT, parent_ref TEXT,
        host TEXT, is_app INTEGER, hub_id TEXT,
        first_seen_utc INTEGER, last_seen_utc INTEGER, last_data_utc INTEGER, imported_utc INTEGER NOT NULL,
        PRIMARY KEY(kind, reach_id))""",
    """CREATE TABLE IF NOT EXISTS reach_alarm_history(
        reach_alarm_id INTEGER PRIMARY KEY,
        object_ref TEXT, object_kind TEXT, object_name TEXT, type INTEGER, category INTEGER, is_error INTEGER,
        pod_name TEXT, site_name TEXT, message TEXT, first_utc INTEGER, last_utc INTEGER, cleared_utc INTEGER,
        ticks INTEGER, active INTEGER, episode_key TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_reach_alarm_obj ON reach_alarm_history(object_ref, first_utc)",
    "CREATE INDEX IF NOT EXISTS ix_reach_alarm_ep ON reach_alarm_history(episode_key)",
    """CREATE TABLE IF NOT EXISTS reach_alarm_episodes(
        episode_key TEXT PRIMARY KEY, day TEXT NOT NULL,
        object_ref TEXT, object_kind TEXT, object_name TEXT, type INTEGER, category INTEGER, is_error INTEGER,
        pod_name TEXT, site_name TEXT, code TEXT, message TEXT,
        first_utc INTEGER, last_utc INTEGER, cleared_utc INTEGER, rows INTEGER, ticks INTEGER, active INTEGER)""",
    "CREATE INDEX IF NOT EXISTS ix_reach_ep_day ON reach_alarm_episodes(day)",
    "CREATE INDEX IF NOT EXISTS ix_reach_ep_kind ON reach_alarm_episodes(object_kind, day)",
    """CREATE TABLE IF NOT EXISTS reach_import_runs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, started_utc INTEGER NOT NULL, finished_utc INTEGER, by TEXT, dry_run INTEGER NOT NULL,
        source TEXT, source_size INTEGER, source_mtime_utc INTEGER, reach_max_utc INTEGER, zone TEXT,
        watermarks TEXT, counts TEXT, error TEXT)""",
)

TABLES = ("reach_hourly", "reach_entities", "reach_alarm_history", "reach_alarm_episodes", "reach_import_runs")


def ensure(c):
    """Create the tables if missing (idempotent; safe on every start)."""
    for s in DDL:
        c.execute(s)


MIGRATION = "reach_data_removed"


def cleanup_once(db_path, snapshot=None):
    """Removes imported Horizon Reach data. Runs once per database: when any reach_* table holds rows, a Hub
    database copy is taken (<data>\\backups) and the rows are removed; the (empty) tables stay so nothing else changes.
    -> None when already done, else {"rows": {table: n}, "backup": path | None}."""
    import sqlite3
    import time
    c = sqlite3.connect(db_path, timeout=30)
    try:
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("CREATE TABLE IF NOT EXISTS hub_migrations(name TEXT PRIMARY KEY, done_utc INTEGER NOT NULL)")
        if c.execute("SELECT 1 FROM hub_migrations WHERE name=?", (MIGRATION,)).fetchone():
            return None
        have = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'reach_%'")}
        counts = {t: int(c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in TABLES if t in have}
        backup = None
        if any(counts.values()):
            if snapshot is None:
                from .retention import snapshot as snapshot
            backup = snapshot(db_path)
            for t, n in counts.items():
                if n:
                    c.execute(f"DELETE FROM {t}")
            c.commit()
        c.execute("INSERT OR REPLACE INTO hub_migrations(name, done_utc) VALUES(?, ?)", (MIGRATION, int(time.time() * 1000)))
        c.commit()
        return {"rows": counts, "backup": backup}
    finally:
        c.close()


def present(c):
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'reach_%'")} >= {"reach_hourly"}


REBUILD_EPISODES = """
INSERT INTO reach_alarm_episodes(episode_key, day, object_ref, object_kind, object_name, type, category, is_error,
                                 pod_name, site_name, code, message, first_utc, last_utc, cleared_utc, rows, ticks, active)
SELECT episode_key, strftime('%Y-%m-%d', MIN(first_utc)/1000, 'unixepoch'), object_ref, object_kind, object_name, type, category,
       MAX(is_error), pod_name, site_name, 'reach:' || IFNULL(type, ''),
       (SELECT h2.message FROM reach_alarm_history h2 WHERE h2.episode_key = h.episode_key ORDER BY h2.last_utc DESC LIMIT 1), MIN(first_utc), MAX(last_utc),
       CASE WHEN MAX(active) > 0 THEN NULL ELSE MAX(cleared_utc) END, COUNT(*), SUM(IFNULL(ticks, 0)), MAX(active)
FROM reach_alarm_history h WHERE episode_key IS NOT NULL GROUP BY episode_key"""


def rebuild_episodes(c):
    """Collapse raw imported alarms to one row per (object, type, UTC day). message = the latest row's."""
    c.execute("DELETE FROM reach_alarm_episodes")
    c.execute(REBUILD_EPISODES)
    return c.execute("SELECT COUNT(*) FROM reach_alarm_episodes").fetchone()[0]


def episodes(c, *, since_day=None, kind=None, text=None, limit=500):
    """Imported alarm episodes, newest first -> (rows as dicts, total, counts by kind, (min first_utc, max last_utc))."""
    w, a = ["1=1"], []
    if since_day:
        w.append("day >= ?")
        a.append(since_day)
    if kind:
        w.append("object_kind = ?")
        a.append(kind)
    if text:
        w.append("(object_name LIKE ? OR message LIKE ? OR pod_name LIKE ?)")
        a += [f"%{text}%"] * 3
    where = " AND ".join(w)
    cols = ("episode_key", "day", "object_ref", "object_kind", "object_name", "type", "category", "is_error", "pod_name", "site_name", "code",
            "message", "first_utc", "last_utc", "cleared_utc", "rows", "ticks", "active")
    rows = [dict(zip(cols, r)) for r in c.execute(f"SELECT {', '.join(cols)} FROM reach_alarm_episodes WHERE {where} "
                                                  "ORDER BY last_utc DESC LIMIT ?", a + [int(limit)])]
    total = c.execute(f"SELECT COUNT(*) FROM reach_alarm_episodes WHERE {where}", a).fetchone()[0]
    counts = dict(c.execute(f"SELECT object_kind, COUNT(*) FROM reach_alarm_episodes WHERE {where} GROUP BY 1 ORDER BY 2 DESC", a).fetchall())
    rng = c.execute("SELECT MIN(first_utc), MAX(last_utc) FROM reach_alarm_episodes").fetchone()
    return rows, total, counts, rng
