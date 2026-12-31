"""Health of the Hub itself (poller, database size and growth, disk, last Monitoring post, LVSI reads). hub.db and local files only."""
from __future__ import annotations

import ctypes
import datetime as dt
import os
import platform
import re
import shutil
import sys
import threading
import time

from .db import Db

SCHEMA = "CREATE TABLE IF NOT EXISTS hub_health_size (day TEXT PRIMARY KEY, bytes INTEGER NOT NULL);"
KEEP_DAYS = 30
OK, WARN, DOWN = "ok", "warn", "down"


def db_bytes(path):
    return sum(os.path.getsize(p) for p in (path, path + "-wal") if os.path.isfile(p))


class HubHealth:
    def __init__(self, db_path, now=time.time):
        self.path = os.path.abspath(db_path)
        self.db = Db(self.path)
        self.db.script(SCHEMA)
        self._now = now

    def sample(self, size):
        """One size per day (the latest read wins); returns [(day, bytes)] oldest first."""
        today = dt.date.fromtimestamp(self._now())
        cut = (today - dt.timedelta(days=KEEP_DAYS)).isoformat()
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("INSERT INTO hub_health_size(day, bytes) VALUES(?, ?) ON CONFLICT(day) DO UPDATE SET bytes = excluded.bytes",
                          (today.isoformat(), int(size)))
                c.execute("DELETE FROM hub_health_size WHERE day < ?", (cut,))
                return [(r[0], r[1]) for r in c.execute("SELECT day, bytes FROM hub_health_size ORDER BY day")]
            finally:
                c.close()


def growth_per_day(rows, days=7):
    """Average bytes per day over the last `days` days of samples, else None."""
    if len(rows) < 2:
        return None
    last_day, last = rows[-1]
    end = dt.date.fromisoformat(last_day)
    base = [(d, b) for d, b in rows if (end - dt.date.fromisoformat(d)).days <= days]
    d0, b0 = base[0]
    span = (end - dt.date.fromisoformat(d0)).days
    return (last - b0) / span if span > 0 else None


def _age_level(age_s, warn_s, down_s):
    if age_s is None:
        return DOWN
    return DOWN if age_s > down_s else WARN if age_s > warn_s else OK


_FILETIME = 10_000_000
_EPOCH_100NS = 116444736000000000
_cpu_last: list = []


def _win_proc():
    """(rss bytes, cpu seconds, start epoch) for this process via Win32, else None."""
    if os.name != "nt":
        return None
    try:
        class PMC(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong), ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        h = k32.GetCurrentProcess()
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        ps = ctypes.WinDLL("psapi", use_last_error=True)
        ps.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(PMC), ctypes.c_ulong]
        if not ps.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
            return None
        ft = [ctypes.c_ulonglong() for _ in range(4)]
        k32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
        if not k32.GetProcessTimes(h, *[ctypes.byref(x) for x in ft]):
            return None
        created, _exit, kernel, user = (x.value for x in ft)
        return pmc.WorkingSetSize, (kernel + user) / _FILETIME, (created - _EPOCH_100NS) / _FILETIME
    except (OSError, AttributeError, ValueError):
        return None


def process(c, now=None):
    """This Hub process (memory, CPU since the last read, threads, uptime) and where its files are."""
    now = now or time.time()
    w = _win_proc()
    cpu_s = w[1] if w else time.process_time()
    rss = w[0] if w else None
    if rss is None:
        try:
            import resource
            rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        except (ImportError, OSError, AttributeError):
            rss = None
    start = w[2] if w else None
    cores = os.cpu_count() or 1
    wall = time.monotonic()
    cpu_pct = None
    if _cpu_last and wall - _cpu_last[0] >= 1:
        cpu_pct = (cpu_s - _cpu_last[1]) / (wall - _cpu_last[0]) / cores * 100
    elif start and now > start:
        cpu_pct = cpu_s / (now - start) / cores * 100
    _cpu_last[:] = [wall, cpu_s]
    h = getattr(c, "hosting", None)
    from .context import COMMIT, VERSION
    return {"pid": os.getpid(), "version": VERSION, "commit": COMMIT, "python": platform.python_version(), "host": platform.node(),
            "rssMb": round(rss / 1_048_576) if rss else None, "cpuPct": round(max(0.0, cpu_pct), 1) if cpu_pct is not None else None,
            "cores": cores, "threads": threading.active_count(), "uptimeS": round(now - start) if start else None,
            "dataDir": getattr(h, "data_dir", None) or os.path.dirname(c.db_path), "logDir": getattr(h, "log_dir", None),
            "executable": sys.executable}


_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ (WARNING|ERROR|CRITICAL) ([\w.]+): (.*)$")
_VAR = re.compile(r"\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\d+(?:\.\d+)*", re.I)
LOG_TAIL_BYTES = 4 * 1024 * 1024
_issues_cache: dict = {}


def _tail(path, n):
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - n))
        data = f.read(n)
    if size > n:
        data = data.split(b"\n", 1)[-1]
    return data.decode("utf-8", "replace").splitlines()


def log_issues(log_dir, hours=24, now=None, max_bytes=LOG_TAIL_BYTES, limit=40):
    """Warnings and errors in helpdesk.log over the last `hours`, grouped by message shape (numbers folded), scrubbed."""
    from .supportbundle import log_files, scrub
    now = now or time.time()
    hit = _issues_cache.get(log_dir)
    if hit and now - hit[0] < 30:
        return hit[1]
    cut = dt.datetime.fromtimestamp(now - hours * 3600).strftime("%Y-%m-%d %H:%M:%S")
    groups: dict = {}
    budget, files = max_bytes, 0
    for p in log_files(log_dir, max(1, hours // 24 + 1), now):
        if budget <= 0:
            break
        try:
            lines = _tail(p, budget)
            budget -= os.path.getsize(p)
        except OSError:
            continue
        files += 1
        for ln in lines:
            m = _LINE.match(ln)
            if not m or m.group(1) < cut:
                continue
            at, level, logger, msg = m.groups()
            key = (level, logger, _VAR.sub("#", msg)[:160])
            g = groups.get(key)
            if g is None:
                groups[key] = {"level": level, "logger": logger, "message": msg, "count": 1, "first": at, "last": at}
            else:
                g["count"] += 1
                if at >= g["last"]:
                    g["last"], g["message"] = at, msg
                if at < g["first"]:
                    g["first"] = at
    rows = sorted(groups.values(), key=lambda g: (g["level"] == "WARNING", -g["count"]))
    for g in rows:
        g["message"] = scrub(g["message"])[:300]
    out = {"hours": hours, "files": files, "warnings": sum(g["count"] for g in rows if g["level"] == "WARNING"),
           "errors": sum(g["count"] for g in rows if g["level"] != "WARNING"), "rows": rows[:limit], "groups": len(rows)}
    _issues_cache[log_dir] = (now, out)
    return out


_ANY = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ ([A-Z]+) ([\w.\-]+): (.*)$")
LOG_VIEW_BYTES = 8 * 1024 * 1024
LOG_VIEW_MAX = 5000
_RANKS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40, "CRITICAL": 50}


def log_lines(log_dir, lines=500, level="", logger="", q="", access=False, max_bytes=LOG_VIEW_BYTES):
    """Newest helpdesk.log entries (continuation lines kept with their entry), filtered and scrubbed; newest first."""
    from .supportbundle import log_files, scrub
    lines = max(1, min(LOG_VIEW_MAX, int(lines or 500)))
    floor = _RANKS.get((level or "").upper(), 0)
    want = (logger or "").strip()
    needle = (q or "").strip().lower()
    out, loggers, budget, files = [], {}, max_bytes, []
    for p in log_files(log_dir, 3):
        if budget <= 0 or len(out) >= lines:
            break
        try:
            raw = _tail(p, budget)
            budget -= os.path.getsize(p)
        except OSError:
            continue
        files.append(os.path.basename(p))
        entries, cur = [], None
        for ln in raw:
            m = _ANY.match(ln)
            if m:
                cur = {"at": m.group(1), "level": m.group(2), "logger": m.group(3), "message": m.group(4)}
                entries.append(cur)
            elif cur is not None and ln.strip():
                cur["message"] += "\n" + ln
        for e in reversed(entries):
            lg = e["logger"]
            loggers[lg] = loggers.get(lg, 0) + 1
            if lg == "uvicorn.access" and not access and want != lg:
                continue
            if _RANKS.get(e["level"], 0) < floor:
                continue
            if want and lg != want and not lg.startswith(want + "."):
                continue
            e["message"] = scrub(e["message"])[:4000]
            if needle and needle not in e["message"].lower() and needle not in lg.lower():
                continue
            out.append(e)
            if len(out) >= lines:
                break
    return {"rows": out, "files": files, "loggers": sorted(({"name": k, "count": v} for k, v in loggers.items()), key=lambda x: -x["count"]),
            "lines": lines, "truncated": len(out) >= lines}


def log_text(rows):
    return "\n".join(f"{r['at']} {r['level']} {r['logger']}: {r['message']}" for r in reversed(rows)) + "\n"


def view(c, now=None, logs=False):
    now = now or time.time()
    fmt = c.clock.format
    rows = []

    run = c.alarm_store.last_run()
    if run:
        fin = run["finishedUtc"]
        age = now - fin.timestamp()
        lvl = DOWN if not run["ok"] else _age_level(age, 15 * 60, 30 * 60)
        rows.append({"key": "poller", "label": "Poller", "level": lvl, "value": f"{int(age // 60)} min ago", "detail": fmt(fin),
                     "note": (run.get("error") or "")[:200] or None, "fix": "Connection Servers", "href": "#/settings/components/cs"})
    else:
        rows.append({"key": "poller", "label": "Poller", "level": DOWN, "value": "No run yet", "detail": None, "note": None,
                     "fix": "Connection Servers", "href": "#/settings/components/cs"})

    size = db_bytes(c.db_path)
    hh = getattr(c, "hub_health", None)
    hist = hh.sample(size) if hh is not None else []
    g = growth_per_day(hist)
    rows.append({"key": "db", "label": "Database", "level": OK, "value": f"{size / 1_048_576:,.0f} MB",
                 "detail": f"{g / 1_048_576:+,.1f} MB/day" if g is not None else None, "note": None,
                 "fix": "Data retention", "href": "#/settings/backup"})

    try:
        du = shutil.disk_usage(os.path.dirname(c.db_path))
        pct = du.free / du.total * 100 if du.total else 0
        lvl = DOWN if pct < 5 else WARN if pct < 10 else OK
        days_left = int(du.free / g) if g and g > 0 else None
        rows.append({"key": "disk", "label": "Disk free", "level": lvl, "value": f"{du.free / 1_073_741_824:,.1f} GB ({pct:.0f}%)",
                     "detail": f"{days_left:,} days at this growth" if days_left is not None else None, "note": None,
                     "fix": "Data retention", "href": "#/settings/backup"})
    except OSError as ex:
        rows.append({"key": "disk", "label": "Disk free", "level": WARN, "value": "Not readable", "detail": None, "note": type(ex).__name__})

    log = getattr(c, "notify_log", None)
    last = log.last_status_page() if log is not None and hasattr(log, "last_status_page") else None
    if last:
        lvl = DOWN if last["status"] == "rejected" else OK if last["status"] == "accepted" else WARN
        rows.append({"key": "monitoring", "label": "Last Monitoring post", "level": lvl, "value": last["status"].capitalize(),
                     "detail": f"{fmt(dt.datetime.fromtimestamp(last['at'], dt.timezone.utc))} · {last['component']}",
                     "note": f"{last['rejected24h']} rejected in 24 h" if last["rejected24h"] else None,
                     "fix": "Monitoring status", "href": "#/monitoring/status"})
    else:
        rows.append({"key": "monitoring", "label": "Last Monitoring post", "level": OK, "value": "None in 24 h", "detail": None, "note": None,
                     "fix": "Monitoring status", "href": "#/monitoring/status"})

    st = getattr(c, "le_store", None)
    if st is not None:
        tests = st.tests()
        if tests:
            reads = [t["last_sync_ms"] for t in tests if t.get("last_sync_ms")]
            down = sum(1 for t in tests if t.get("status") == "down")
            on = bool(st.settings().get("enabled"))
            age = (now - max(reads) / 1000) if reads else None
            lvl = (DOWN if down else _age_level(age, 15 * 60, 60 * 60)) if on else WARN
            rows.append({"key": "lvsi", "label": "LoginVSI", "level": lvl,
                         "value": ("Poll off" if not on else f"{int(age // 60)} min ago" if age is not None else "Not read"),
                         "detail": f"{len(tests)} tests · {down} down", "note": None, "fix": "LoginVSI", "href": "#/monitoring/lvsi"})
    from .perf import JOBS, TIMINGS
    perf = TIMINGS.view()
    jobs = JOBS.view()
    lag = perf["loopLag"]
    if lag is not None:
        lvl = DOWN if lag["p95"] >= 1000 else WARN if lag["p95"] >= 200 or lag["max"] >= 5000 else OK  # p95 decides; one stall alone is not red
        rows.append({"key": "loop", "label": "Event loop delay", "level": lvl, "value": f"{lag['p95']:,} ms p95",
                     "detail": f"max {lag['max']:,} ms · 15 min", "note": None, "fix": "Background work", "href": "#hh-jobs"})
    slow = [r for r in perf["routes"] if r["p95"] >= 5000]
    worst = max(perf["routes"], key=lambda r: r["p95"], default=None)
    rows.append({"key": "slow", "label": "Slow requests", "level": WARN if slow else OK,
                 "value": f"{len(slow)} route{'s' if len(slow) != 1 else ''} over 5 s p95",
                 "detail": f"{worst['route']} {worst['p95']:,} ms p95" if worst else None, "note": None,
                 "fix": "Slowest requests", "href": "#hh-requests"})
    fails = sum(j["fails"] for j in jobs)
    busy = jobs[0] if jobs else None
    rows.append({"key": "jobs", "label": "Background work", "level": WARN if fails else OK,
                 "value": f"{fails} failed · last hour" if fails else f"{len(jobs)} jobs ok",
                 "detail": f"{busy['name']} {busy['busyMs'] / 1000:,.1f} s busy" if busy else None,
                 "note": next((j["error"] for j in jobs if j["fails"] and j["error"]), None),
                 "fix": "Background work", "href": "#hh-jobs"})
    for j in jobs:
        j["lastCt"] = fmt(dt.datetime.fromtimestamp(j["lastAt"], dt.timezone.utc))
        j["error"] = _scrub(j["error"])
        j.pop("errorAt", None)
    out = {"rows": rows, "generatedCt": fmt(dt.datetime.fromtimestamp(now, dt.timezone.utc)), "requests": perf, "jobs": jobs,
           "process": process(c, now)}
    cv = getattr(getattr(c, "compliance", None), "last_build", None)
    if cv:
        out["compliance"] = {k: cv[k] for k in ("ms", "rows", "cves") if k in cv}
    if logs:
        h = getattr(c, "hosting", None)
        out["logs"] = log_issues(getattr(h, "log_dir", None), now=now)
    return out


def _scrub(s):
    if not s:
        return s
    from .supportbundle import scrub
    return scrub(s)
