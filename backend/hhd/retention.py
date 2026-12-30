"""Data retention. Nothing is purged on a schedule (History/Alarms RetentionDays default 0 = keep forever);
older rows go only through a manual purge (Settings > Backup & restore > Data retention, or deploy\\Purge-NovaHubData.ps1).
Each data set: rows, oldest, newest; purge = dry-run count, then a Hub database snapshot, then batched deletes."""
from __future__ import annotations

import datetime as dt
import os
import sqlite3
import time

BATCH = 5000

# key, label, table, time column, unit (ms | s | day), extra where (rows that a purge may remove)
DATASETS = [
    ("metric_hourly", "Metric history (hourly)", "metric_hourly", "hour_utc", "ms", ""),
    ("metric_samples", "Raw samples", "metric_samples", "ts_utc", "ms", ""),
    ("daily_users", "Unique users per day", "daily_users", "day", "day", ""),
    ("alarms", "Alarms (cleared)", "alarms", "cleared_utc", "ms", "cleared_utc IS NOT NULL"),
    ("ad_group_counts", "AD group counts", "ad_group_counts", "day", "day", ""),
    ("ad_group_changes", "AD group changes", "ad_group_changes", "at", "s", ""),
    ("app_audit", "Audit log", "app_audit", "at_utc", "s", ""),
    ("helpdesk_actions", "Help Desk actions", "helpdesk_actions", "at_utc", "s", ""),
]  # no Horizon Reach sets: reach_tables.cleanup_once removes any imported rows
BY_KEY = {d[0]: d for d in DATASETS}


class RetentionError(ValueError):
    pass


def _connect(db_path):
    c = sqlite3.connect(db_path, timeout=30)
    c.execute("PRAGMA busy_timeout=30000")
    return c


def _has(c, table, col):
    return any(r[1] == col for r in c.execute(f"PRAGMA table_info({table})"))


def _iso(v, unit):
    if v is None:
        return None
    if unit == "day":
        return str(v)[:10]
    secs = float(v) / (1000 if unit == "ms" else 1)
    return dt.datetime.fromtimestamp(secs, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cut(cutoff_ms, unit):
    if unit == "ms":
        return int(cutoff_ms)
    if unit == "s":
        return int(cutoff_ms // 1000)
    return dt.datetime.fromtimestamp(cutoff_ms / 1000, dt.timezone.utc).strftime("%Y-%m-%d")


def db_bytes(db_path):
    return sum(os.path.getsize(p) for p in (db_path, db_path + "-wal", db_path + "-shm") if os.path.isfile(p))


def stats(db_path):
    """{"dbBytes", "sets": [{key, label, rows, oldestUtc, newestUtc}]} for the data sets present in this database."""
    out = []
    c = _connect(db_path)
    try:
        for key, label, table, col, unit, where in DATASETS:
            if not _has(c, table, col):
                continue
            w = f" WHERE {where}" if where else ""
            n, lo, hi = c.execute(f"SELECT COUNT(*), MIN({col}), MAX({col}) FROM {table}{w}").fetchone()
            out.append({"key": key, "label": label, "rows": int(n or 0), "oldestUtc": _iso(lo, unit), "newestUtc": _iso(hi, unit)})
    finally:
        c.close()
    return {"dbBytes": db_bytes(db_path), "sets": out}


def cutoff(before=None, days=None, now=None):
    """Cut-off in UTC ms: before = an ISO instant, or 'yyyy-mm-dd' (00:00 UTC that day) or days = N (now - N days). Rows older than it go."""
    if before:
        try:
            v = str(before).strip()
            if len(v) > 10:  # midnight of the chosen date in the user's zone, sent as an ISO instant
                d = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
                d = d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
            else:
                d = dt.datetime.strptime(v[:10], "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            raise RetentionError("Date must be yyyy-mm-dd.") from None
        return int(d.timestamp() * 1000)
    try:
        n = int(days)
    except (TypeError, ValueError):
        raise RetentionError("Give a date or a number of days.") from None
    if n < 1:
        raise RetentionError("Days must be 1 or more.")
    return int(((now if now is not None else time.time()) - n * 86400) * 1000)


def snapshot(db_path, now=None):
    """Hub database copy (sqlite backup API) in <data>\\backups before a purge; secrets stay protected as stored."""
    now = now or dt.datetime.now()
    d = os.path.join(os.path.dirname(os.path.abspath(db_path)), "backups")
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, f"hub-before-purge-{now.strftime('%Y%m%d-%H%M%S')}.db")
    s = sqlite3.connect(db_path, timeout=30)
    try:
        b = sqlite3.connect(out)
        try:
            s.backup(b)
        finally:
            b.close()
    finally:
        s.close()
    return out


def purge(db_path, key, cutoff_ms, dry_run=True, backup=True):
    """-> {set, label, rows, cutoffUtc, dryRun, backup}. Removes rows of one data set older than cutoff_ms."""
    if key not in BY_KEY:
        raise RetentionError(f"Unknown data set: {key}.")
    _, label, table, col, unit, where = BY_KEY[key]
    cut = _cut(cutoff_ms, unit)
    cond = f"{col} < ?" + (f" AND {where}" if where else "")
    c = _connect(db_path)
    try:
        if not _has(c, table, col):
            raise RetentionError(f"{label}: not in this database.")
        n = int(c.execute(f"SELECT COUNT(*) FROM {table} WHERE {cond}", (cut,)).fetchone()[0])
    finally:
        c.close()
    res = {"set": key, "label": label, "rows": n, "cutoffUtc": _iso(cutoff_ms, "ms"), "dryRun": bool(dry_run), "backup": None}
    if dry_run or not n:
        return res
    if backup:
        res["backup"] = snapshot(db_path)
    c = _connect(db_path)
    try:
        done = 0
        while True:
            c.execute("BEGIN IMMEDIATE")
            k = c.execute(f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {cond} LIMIT {BATCH})", (cut,)).rowcount
            c.execute("COMMIT")
            done += k
            if k < BATCH:
                break
        res["rows"] = done
    finally:
        c.close()
    return res


def audit_text(r):
    return f"{r['label']}: {r['rows']} row(s) older than {r['cutoffUtc']}" + (f"; backup {os.path.basename(r['backup'])}" if r.get("backup") else "")


def migrate_config(path):
    """Upgrade step: the former scheduled-purge defaults (History 30 days, Alarms 90 days) in appsettings.Local.json become 0
    (keep forever). Other values are left as set. -> list of changed keys."""
    import json
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8-sig") as fh:
        raw = fh.read()
    try:
        d = json.loads(raw)
    except ValueError:
        return []
    changed = []
    r = d.get("Reach") if isinstance(d, dict) else None
    for sect, old in (("History", 30), ("Alarms", 90)):
        s = r.get(sect) if isinstance(r, dict) else None
        if isinstance(s, dict) and s.get("RetentionDays") == old:
            s["RetentionDays"] = 0
            changed.append(f"Reach:{sect}:RetentionDays")
    if changed:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)
        os.replace(tmp, path)
    return changed


if __name__ == "__main__":  # python -m hhd.retention migrate-config <appsettings.Local.json>   (installer upgrade step)
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == "migrate-config":
        ch = migrate_config(sys.argv[2])
        print("Retention: " + (", ".join(k + " 0 (keep forever)" for k in ch) if ch else "no change"))
        sys.exit(0)
    print("usage: python -m hhd.retention migrate-config <appsettings.Local.json>", file=sys.stderr)
    sys.exit(2)
