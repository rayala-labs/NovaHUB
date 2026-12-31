"""Speed: a SQLite-backed view cache with background refresh, ETags on API GETs, and precompressed static assets.

ViewCache: Horizon-backed monitoring views are read into a cache; requests are answered from it. While someone is using a view, a
collector refreshes it in the background every RefreshSeconds (read-only GETs, the same calls a page makes, just not per request).
A view nobody has opened for ActiveMinutes stops refreshing. Entries are per signed-in Horizon user, so nobody sees data read
with someone else's rights."""
from __future__ import annotations

import asyncio
import collections
import contextlib
import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import time

from .web import dumps

log = logging.getLogger("hhd.perf")


class ViewCache:
    def __init__(self, db_path, refresh_seconds=60, max_stale_minutes=15, active_minutes=10, now=time.time, serve_stale_hours=24):
        self.path, self.refresh, self.max_stale, self.active = db_path, refresh_seconds, max_stale_minutes * 60, active_minutes * 60
        # First paint after a restart. A copy older than MaxStale (but under ServeStaleHours) is still answered at once,
        # marked by its age, and read again in the background, instead of making the first visitor wait for Horizon.
        self.serve_stale = max(self.max_stale, serve_stale_hours * 3600)
        self.now = now
        self._mem, self._jobs, self._locks, self._bg = {}, {}, {}, set()
        self._win = {}  # key -> (refresh seconds, max age seconds) for views that need their own window (events: 300 s)
        self._db_lock = threading.Lock()
        try:
            with self._conn() as c:
                c.execute("CREATE TABLE IF NOT EXISTS view_cache(key TEXT PRIMARY KEY, body TEXT NOT NULL, updated REAL NOT NULL)")
                c.execute("DELETE FROM view_cache WHERE updated < ?", (self.now() - self.serve_stale,))
        except sqlite3.Error as ex:
            log.warning("View cache: SQLite unavailable (%s); using memory only.", ex)
            self.path = None

    @contextlib.contextmanager
    def _conn(self):
        c = sqlite3.connect(self.path, timeout=5)
        try:
            with c:
                yield c
        finally:
            c.close()

    def _load(self, key):
        if key in self._mem or not self.path:
            return self._mem.get(key)
        try:
            with self._db_lock, self._conn() as c:
                r = c.execute("SELECT body, updated FROM view_cache WHERE key=?", (key,)).fetchone()
        except sqlite3.Error:
            r = None
        if r is None:
            return None
        ent = (json.loads(r[0]), r[1])
        self._mem[key] = ent
        return ent

    def _save(self, key, data):
        ent = (data, self.now())
        self._mem[key] = ent
        if self.path:
            try:
                with self._db_lock, self._conn() as c:
                    c.execute("INSERT OR REPLACE INTO view_cache(key, body, updated) VALUES (?,?,?)", (key, dumps(data), ent[1]))
            except (sqlite3.Error, TypeError, ValueError) as ex:
                log.debug("View cache: save of %s failed: %s", key, ex)
        return ent

    async def _refresh(self, key, fn, since=None):
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            ent = self._mem.get(key)
            if since is not None and ent is not None and ent[1] > since:
                return ent  # someone refreshed while we waited
            with JOBS.track("View " + key.split("|", 1)[0].split("?", 1)[0]):
                data = await fn()
            return self._save(key, data)

    def _spawn(self, key, fn, since):
        if self._locks.get(key) is not None and self._locks[key].locked():
            return

        async def go():
            try:
                await self._refresh(key, fn, since)
            except Exception as ex:  # noqa: BLE001 - keep serving the last good copy
                log.info("View cache: background refresh of %s failed: %s", key.split("|")[0], ex)
        t = asyncio.create_task(go())
        self._bg.add(t)
        t.add_done_callback(self._bg.discard)

    def _window_of(self, key):
        return self._win.get(key, (self.refresh, self.serve_stale))

    async def get(self, key, fn, alive=None, window=None):
        """Returns (data, age_seconds). Serves a cached copy (refreshing it behind the scenes when older than RefreshSeconds);
        reads live only when there is no copy younger than ServeStaleHours. window=(refresh_s, max_age_s) gives one view its
        own refresh interval and largest age served (events: 300 s and 900 s), so every open browser shares one read per pod."""
        now = self.now()
        self._jobs[key] = (fn, now, alive)
        if window is not None:
            self._win[key] = (max(1.0, float(window[0])), min(float(window[1]), self.serve_stale))
        refresh, max_age = self._window_of(key)
        ent = self._load(key)
        if ent is not None and now - ent[1] <= max_age:
            if now - ent[1] >= refresh:
                self._spawn(key, fn, ent[1])
            return ent[0], now - ent[1]
        ent = await self._refresh(key, fn, None if ent is None else ent[1])
        return ent[0], 0.0

    def peek(self, path):
        """Newest cached body of a view (any user, any query string), or None. Never reads Horizon."""
        pre = (path or "").strip().lower()
        best = None
        for k, ent in list(self._mem.items()):
            if k.split("|", 1)[0].split("?", 1)[0] == pre and (best is None or ent[1] > best[1]):
                best = ent
        if self.path:
            like = pre.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            try:
                with self._db_lock, self._conn() as c:
                    r = c.execute("SELECT body, updated FROM view_cache WHERE key LIKE ? ESCAPE '\\' OR key LIKE ? ESCAPE '\\' "
                                  "ORDER BY updated DESC LIMIT 1", (like + "?%", like + "|%")).fetchone()
                if r is not None and (best is None or r[1] > best[1]):
                    best = (json.loads(r[0]), r[1])
            except (sqlite3.Error, ValueError):
                pass
        return None if best is None else best[0]

    def matching(self, paths):
        """Cache keys a page uses (its GET paths, with or without the query string). Only views already registered by a
        normal GET are matched, so a manual refresh never reads anything a page doesn't already read."""
        want = [(p or "").strip().lower() for p in paths or [] if (p or "").strip().startswith("/api/")]
        out = []
        for k in list(self._jobs):
            kp = k.split("|", 1)[0]
            base = kp.split("?", 1)[0]
            if any(kp.rstrip("?") == w.rstrip("?") or ("?" not in w and base == w) for w in want):
                out.append(k)
        return out

    async def refresh_now(self, paths, timeout=60):
        """Re-read the matching views now (read-only, the same calls the page makes). -> (refreshed, failed)."""
        keys = self.matching(paths)
        done, failed = 0, []

        async def one(k):
            nonlocal done
            fn = self._jobs[k][0]
            try:
                await asyncio.wait_for(self._refresh(k, fn, None), timeout)
                done += 1
            except Exception as ex:  # noqa: BLE001 - keep serving the last good copy
                failed.append(f"{k.split('|')[0]}: {type(ex).__name__}")
        await asyncio.gather(*[one(k) for k in keys])
        return done, failed

    def invalidate(self):
        """After a write: every view is marked due, so the next read still answers at once (last copy + age) and refreshes in
        the background. Views are never dropped here: the next reader would wait for the slowest UAG."""
        due = self.now() - self.refresh
        for k, (data, ts) in list(self._mem.items()):
            self._mem[k] = (data, min(ts, due))
        if self.path:
            try:
                with self._db_lock, self._conn() as c:
                    c.execute("UPDATE view_cache SET updated = MIN(updated, ?)", (due,))
            except sqlite3.Error:
                pass

    async def collect_once(self):
        now = self.now()
        for key, (fn, seen, alive) in list(self._jobs.items()):
            if now - seen > self.active or (alive is not None and not alive()):
                self._jobs.pop(key, None)
                self._win.pop(key, None)
                continue
            ent = self._mem.get(key)
            if ent is None or now - ent[1] >= self._window_of(key)[0] * 0.9:
                try:
                    await self._refresh(key, fn, None if ent is None else ent[1])
                except Exception as ex:  # noqa: BLE001
                    log.info("View cache: refresh of %s failed: %s", key.split("|")[0], ex)

    async def run(self):
        while True:
            await asyncio.sleep(self.refresh)
            try:
                await self.collect_once()
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                log.warning("View cache collector: %s", ex)


# ------------------------------------------------------------------ request timings + event-loop lag (memory only)
_ID = re.compile(r"^(?:[0-9a-f]{8}-[0-9a-f-]{20,}|\d+|[0-9a-f]{16,}|s-1-[\d-]+|.*%.*|.{40,})$", re.I)


class Timings:
    """Per-route server time of /api GETs over the last hour (last KEEP per route) and event-loop lag. Nothing is stored on disk."""
    WINDOW_S, KEEP, MAX_ROUTES = 3600, 300, 300

    def __init__(self, now=time.time):
        self.now = now
        self._d: dict[str, collections.deque] = {}
        self._lag: collections.deque = collections.deque(maxlen=7200)
        self._lock = threading.Lock()

    @staticmethod
    def route(path):
        segs = [":id" if _ID.match(s) else s for s in (path or "").split("?", 1)[0].split("/")]
        return "/".join(segs[:7]) + ("/…" if len(segs) > 7 else "")

    def record(self, path, ms, size=0):
        k = self.route(path)
        with self._lock:
            d = self._d.get(k)
            if d is None:
                if len(self._d) >= self.MAX_ROUTES:
                    return
                d = self._d[k] = collections.deque(maxlen=self.KEEP)
            d.append((self.now(), float(ms), int(size)))

    def lag(self, ms):
        self._lag.append((self.now(), float(ms)))

    @staticmethod
    def _pct(xs, p):
        return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))] if xs else None

    def view(self, top=12):
        cut = self.now() - self.WINDOW_S
        rows = []
        with self._lock:
            items = [(k, [x for x in d if x[0] >= cut]) for k, d in self._d.items()]
        for k, xs in items:
            if not xs:
                continue
            ms = sorted(x[1] for x in xs)
            rows.append({"route": k, "count": len(xs), "p50": round(self._pct(ms, 50)), "p95": round(self._pct(ms, 95)), "max": round(ms[-1]),
                         "kb": round(sum(x[2] for x in xs) / len(xs) / 1024)})
        rows.sort(key=lambda r: (-r["p95"], -r["count"]))
        lag_cut = self.now() - 900
        lag = sorted(v for t, v in list(self._lag) if t >= lag_cut)
        return {"routes": rows[:top], "requests": sum(r["count"] for r in rows),
                "loopLag": None if not lag else {"p95": round(self._pct(lag, 95)), "max": round(lag[-1])}}


TIMINGS = Timings()


class Jobs:
    """Background work over the last hour (runs, last / longest time, time used, last error). Memory only; About › Health."""
    WINDOW_S, KEEP, MAX_JOBS = 3600, 500, 100

    def __init__(self, now=time.time):
        self.now = now
        self._d: dict[str, dict] = {}
        self._lock = threading.Lock()

    def record(self, name, ms, ok=True, note=None):
        t = self.now()
        with self._lock:
            j = self._d.get(name)
            if j is None:
                if len(self._d) >= self.MAX_JOBS:
                    return
                j = self._d[name] = {"runs": collections.deque(maxlen=self.KEEP), "error": None, "errorAt": None}
            j["runs"].append((t, float(ms), bool(ok)))
            if not ok:
                j["error"], j["errorAt"] = (note or "Failed")[:200], t

    @contextlib.contextmanager
    def track(self, name):
        t0 = time.perf_counter()
        try:
            yield
        except (asyncio.CancelledError, GeneratorExit):
            raise
        except BaseException as ex:
            self.record(name, (time.perf_counter() - t0) * 1000, False, f"{type(ex).__name__}: {ex}")
            raise
        self.record(name, (time.perf_counter() - t0) * 1000, True)

    def view(self):
        cut = self.now() - self.WINDOW_S
        rows = []
        with self._lock:
            items = [(k, list(j["runs"]), j["error"], j["errorAt"]) for k, j in self._d.items()]
        for name, runs, error, error_at in items:
            if not runs:
                continue
            xs = [x for x in runs if x[0] >= cut]
            last = runs[-1]
            rows.append({"name": name, "lastAt": last[0], "lastMs": round(last[1]), "ok": last[2], "runs": len(xs),
                         "maxMs": round(max(x[1] for x in xs)) if xs else None, "busyMs": round(sum(x[1] for x in xs)),
                         "fails": sum(1 for x in xs if not x[2]), "error": error, "errorAt": error_at})
        rows.sort(key=lambda r: (-r["busyMs"], r["name"]))
        return rows


JOBS = Jobs()


async def loop_lag_sampler(every=0.5):
    """How late the event loop wakes up: anything blocking it (sync SQLite, CPU work) makes every request wait."""
    while True:
        t = time.perf_counter()
        await asyncio.sleep(every)
        TIMINGS.lag(max(0.0, (time.perf_counter() - t - every) * 1000))


# ------------------------------------------------------------------ ETag (pure ASGI, wraps /api GETs)
class ETagMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "GET" or not scope["path"].startswith("/api/"):
            return await self.app(scope, receive, send)
        inm = None
        for k, v in scope.get("headers") or []:
            if k == b"if-none-match":
                inm = v.decode("latin-1")
        start, chunks, t0 = None, [], time.perf_counter()

        async def wrapped(msg):
            nonlocal start
            if msg["type"] == "http.response.start":
                start = msg
                return
            if msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))
                if msg.get("more_body"):
                    return
                body = b"".join(chunks)
                headers = [(k, v) for k, v in start.get("headers", []) if k.lower() not in (b"content-length",)]
                names = {k.lower() for k, _ in headers}
                status = start["status"]
                ms = (time.perf_counter() - t0) * 1000
                if status < 500 and scope["path"] != "/api/about/health":
                    TIMINGS.record(scope["path"], ms, len(body))
                dur = f"app;dur={ms:.1f}".encode()
                headers.append((b"server-timing", dur))
                if status == 200:
                    tag = ('W/"' + hashlib.blake2b(body, digest_size=10).hexdigest() + '"').encode()
                    headers.append((b"etag", tag))
                    if b"cache-control" not in names:
                        headers.append((b"cache-control", b"private, no-cache"))
                    if inm is not None and tag.decode() in [x.strip() for x in inm.split(",")]:
                        h304 = [(k, v) for k, v in headers if k.lower() not in (b"content-type",)]
                        await send({"type": "http.response.start", "status": 304, "headers": h304})
                        await send({"type": "http.response.body", "body": b""})
                        return
                headers.append((b"content-length", str(len(body)).encode()))
                await send({"type": "http.response.start", "status": status, "headers": headers})
                await send({"type": "http.response.body", "body": body})
                return
            await send(msg)

        await self.app(scope, receive, wrapped)


def precompressed(full, accept_encoding):
    """Returns (path, encoding) for a .br/.gz sibling the client accepts, else (full, None)."""
    ae = (accept_encoding or "").lower()
    for enc, ext in (("br", ".br"), ("gzip", ".gz")):
        if enc in ae and os.path.isfile(full + ext):
            return full + ext, enc
    return full, None
