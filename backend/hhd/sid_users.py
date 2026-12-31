"""SID -> user name, kept in hub.db (sid_users) so every session and user list shows names, also right after a restart.

- The poller's session snapshot is scanned after each poll cycle; unknown or stale SIDs are resolved in the background with
  read-only LDAP through each AD domain's existing bind account (one bind per domain, objectSid OR'd in batches), then the
  Windows SID lookup of the Hub server for users of other trusted domains. Names the poll already returns are kept as-is.
- Resolved names live 7 days; a SID that no directory knows is retried with backoff (15 min doubling, at most once a day).
- Page views only read this table (no Horizon or AD call). A SID stays visible only when it cannot be resolved.
"""
from __future__ import annotations

import concurrent.futures as cf
import logging
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Iterable

log = logging.getLogger("hhd.sids")

TTL_S = 7 * 86400
NEG_BASE_S = 900
NEG_MAX_S = 86400
BATCH = 200  # SIDs per LDAP filter (500 SIDs = 3 searches)
MAX_PER_RUN = 5000
DETAIL_PER_RUN = 400  # users with a name but no display name, looked up per cycle (one AD read each, read-only)
DETAIL_RETRY_S = 6 * 3600
SID_RE = re.compile(r"^S-1-5-\d+(-\d+){1,14}$", re.I)
SCHEMA = ("CREATE TABLE IF NOT EXISTS sid_users (sid TEXT PRIMARY KEY, sam TEXT, upn TEXT, display_name TEXT, domain TEXT, "
          "resolved_at REAL NOT NULL DEFAULT 0, last_seen REAL NOT NULL DEFAULT 0, failed_count INTEGER NOT NULL DEFAULT 0)")
COLS = ("sid", "sam", "upn", "display_name", "domain", "resolved_at", "last_seen", "failed_count")

ACTIVE: "SidUsers | None" = None


def is_sid(v: Any) -> bool:
    return isinstance(v, str) and bool(SID_RE.match(v.strip()))


def has_display(r) -> bool:
    """A real display name (the poll's DOMAIN-slash-sam text is not one)."""
    d = ((r or {}).get("display_name") or "").strip()
    return bool(d) and "\\" not in d


def domain_part(sid: str) -> str:
    return sid.strip().lower().rsplit("-", 1)[0]


def _split(name):
    """'CORP\\jdoe' -> ('CORP', 'jdoe'); 'jdoe@corp' -> (None, 'jdoe'); 'jdoe' -> (None, 'jdoe')."""
    n = (name or "").strip()
    if "\\" in n:
        d, s = n.split("\\", 1)
        return (d.strip() or None), s.strip()
    return None, n


class SidUsers:
    def __init__(self, db_path: str | None, clock: Callable[[], float] = time.time):
        self.path, self.clock = db_path or None, clock
        self._lock = threading.RLock()
        self._rows: dict[str, dict] = {}
        self._dirty: set[str] = set()
        self.version = 0
        self.on_name: Callable[[str, dict], None] | None = None
        if self.path:
            try:
                with self._conn() as c:
                    c.execute(SCHEMA)
                    for r in c.execute("SELECT " + ",".join(COLS) + " FROM sid_users"):
                        self._rows[str(r[0]).lower()] = dict(zip(COLS, r))
            except sqlite3.Error as ex:
                log.warning("SID names: SQLite unavailable (%s); memory only.", ex)
                self.path = None

    def _conn(self):
        import contextlib

        @contextlib.contextmanager
        def cm():
            c = sqlite3.connect(self.path, timeout=5)
            try:
                with c:
                    yield c
            finally:
                c.close()
        return cm()

    def __len__(self):
        return len(self._rows)

    # ------------------------------------------------------------ read
    def get(self, sid) -> dict | None:
        if not isinstance(sid, str) or not sid.strip():
            return None
        r = self._rows.get(sid.strip().lower())
        return dict(r) if r else None

    def label(self, sid) -> str | None:
        r = self._rows.get(sid.strip().lower()) if isinstance(sid, str) and sid.strip() else None
        return r["sam"] if r and r.get("sam") else None

    def by_sam(self) -> dict[str, dict]:
        """sam (lower case) -> resolved row, for AD group members that only carry a sam."""
        return {str(r["sam"]).lower(): {**r, "sid": k} for k, r in list(self._rows.items()) if r.get("sam")}

    def domain_map(self) -> dict[str, str]:
        """Domain SID prefix -> AD domain (NetBIOS) learned from resolved rows."""
        out: dict[str, str] = {}
        for k, r in list(self._rows.items()):
            if r.get("sam") and r.get("domain"):
                out.setdefault(domain_part(k), r["domain"])
        return out

    def find(self, text) -> list[dict]:
        """Rows whose sam, DOMAIN\\sam, UPN, display name or SID contains the text (case-insensitive)."""
        t = (text or "").strip().lower()
        if not t:
            return []
        out = []
        for k, r in list(self._rows.items()):
            f = [k, r.get("sam"), r.get("upn"), r.get("display_name"), (r.get("domain") or "") + "\\" + (r.get("sam") or "")]
            if any(t in (x or "").lower() for x in f):
                out.append(dict(r))
        return out

    # ------------------------------------------------------------ write
    def learn(self, sid, sam=None, upn=None, display_name=None, domain=None, now=None):
        """A name from AD, the poll or a lookup the app already made. Never overwrites a value with blank."""
        if not is_sid(sid) or not (sam or "").strip():
            return False
        d, s = _split(sam)
        domain = domain or d
        t = self.clock() if now is None else now
        k = sid.strip().lower()
        with self._lock:
            r = self._rows.get(k) or {"sid": sid.strip().upper(), "sam": None, "upn": None, "display_name": None, "domain": None,
                                      "resolved_at": 0, "last_seen": 0, "failed_count": 0}
            before = (r.get("sam"), r.get("upn"), r.get("display_name"), r.get("domain"))
            r.update({"sam": s, "upn": (upn or "").strip() or r.get("upn"), "display_name": (display_name or "").strip() or r.get("display_name"),
                      "domain": (domain or "").strip().upper() or r.get("domain"), "resolved_at": t, "failed_count": 0})
            self._rows[k] = r
            self._dirty.add(k)
            changed = before != (r["sam"], r["upn"], r["display_name"], r["domain"])
            if changed:
                self.version += 1
        if changed and self.on_name:
            try:
                self.on_name(k, dict(r))
            except Exception:  # noqa: BLE001
                pass
        return changed

    def seed(self, pairs: Iterable, now=None) -> int:
        """Upgrade seed (ad-cache.json, in-memory names): known names that are refreshed from AD when next seen."""
        n = 0
        with self._lock:
            for sid, name in pairs or []:
                if not is_sid(sid) or not (name or "").strip():
                    continue
                k = sid.strip().lower()
                if k in self._rows and self._rows[k].get("sam"):
                    continue
                d, s = _split(name)
                self._rows[k] = {"sid": sid.strip().upper(), "sam": s, "upn": None, "display_name": None, "domain": (d or "").upper() or None,
                                 "resolved_at": 0, "last_seen": 0, "failed_count": 0}
                self._dirty.add(k)
                n += 1
            if n:
                self.version += 1
        return n

    def seen(self, sids: Iterable, now=None):
        t = self.clock() if now is None else now
        with self._lock:
            for s in sids:
                if not is_sid(s):
                    continue
                k = s.strip().lower()
                r = self._rows.get(k)
                if r is None:
                    r = self._rows[k] = {"sid": s.strip().upper(), "sam": None, "upn": None, "display_name": None, "domain": None,
                                         "resolved_at": 0, "last_seen": 0, "failed_count": 0}
                if t - (r.get("last_seen") or 0) >= 3600:
                    r["last_seen"] = t
                    self._dirty.add(k)

    def failed(self, sids: Iterable, now=None):
        t = self.clock() if now is None else now
        with self._lock:
            for s in sids:
                k = s.strip().lower()
                r = self._rows.get(k)
                if r is None:
                    continue
                r["failed_count"] = int(r.get("failed_count") or 0) + 1
                r["resolved_at"] = t
                self._dirty.add(k)

    def due(self, sids: Iterable, now=None) -> list[str]:
        """Unknown, older than 7 days, or failed and past the backoff."""
        t = self.clock() if now is None else now
        out, seen = [], set()
        for s in sids:
            if not is_sid(s):
                continue
            k = s.strip().lower()
            if k in seen:
                continue
            seen.add(k)
            r = self._rows.get(k)
            if r is None:
                out.append(s.strip())
            elif r.get("sam"):
                if t - (r.get("resolved_at") or 0) >= TTL_S:
                    out.append(s.strip())
            else:
                fc = int(r.get("failed_count") or 0)
                wait = 0 if fc == 0 else min(NEG_MAX_S, NEG_BASE_S * (2 ** (fc - 1)))
                if t - (r.get("resolved_at") or 0) >= wait:
                    out.append(s.strip())
        return out[:MAX_PER_RUN]

    def flush(self) -> int:
        with self._lock:
            keys = list(self._dirty)
            self._dirty.clear()
            rows = [tuple(self._rows[k].get(c) for c in COLS) for k in keys if k in self._rows]
        if not rows or not self.path:
            return 0
        try:
            with self._conn() as c:
                c.executemany("INSERT OR REPLACE INTO sid_users(" + ",".join(COLS) + ") VALUES (?,?,?,?,?,?,?,?)", rows)
        except sqlite3.Error as ex:
            log.warning("SID names: save failed (%s); kept in memory.", ex)
            with self._lock:
                self._dirty.update(keys)
            return 0
        return len(rows)


# ---------------------------------------------------------------- resolver
class SidResolver:
    """Resolves SIDs with the AD collector (bind account per domain) and the Windows SID lookup. Thread-pool safe."""

    def __init__(self, store: SidUsers, ad_run, domains: Callable[[], list], translate=None, batch: int = BATCH):
        self.store, self.ad_run, self.domains, self.translate, self.batch = store, ad_run, domains, translate, batch
        self.last: dict = {}

    def _query(self, d, sids):
        target = d.get("dnsDomain") or d.get("netbios")
        try:
            r = self.ad_run({"op": "sidnames", "domain": target, "sids": list(sids), "batch": self.batch})
        except Exception as ex:  # noqa: BLE001
            r = {"ok": False, "error": str(ex)}
        return d, r

    def resolve(self, sids: list[str], now=None) -> dict:
        todo = {s.strip().lower(): s.strip() for s in sids if is_sid(s)}
        stats = {"asked": len(todo), "resolved": 0, "ldapCalls": 0, "ldapQueries": 0, "translated": 0, "failed": 0, "errors": []}
        if not todo:
            self.last = stats
            return stats
        doms = [d for d in (self.domains() or []) if d.get("enabled", True) and d.get("bindRef")]
        doms.sort(key=lambda d: (not d.get("isDefault"), str(d.get("netbios") or "")))
        known = self.store.domain_map()
        by_dom: dict[str, list] = {}
        for k, s in todo.items():
            nb = known.get(domain_part(k))
            hit = [d for d in doms if nb and str(d.get("netbios") or "").upper() == nb.upper()]
            for d in (hit or doms):  # a SID whose domain is not known yet is asked of every domain (in parallel)
                by_dom.setdefault(str(d.get("netbios")), []).append(s)
        left = dict(todo)
        if by_dom:
            dmap = {str(d.get("netbios")): d for d in doms}
            with cf.ThreadPoolExecutor(max_workers=min(8, len(by_dom))) as ex:
                for d, r in ex.map(lambda kv: self._query(dmap[kv[0]], kv[1]), by_dom.items()):
                    stats["ldapCalls"] += 1
                    if not r.get("ok"):
                        stats["errors"].append(f"{d.get('netbios')}: {str(r.get('error') or r.get('errorType'))[:200]}")
                        continue
                    stats["ldapQueries"] += int(r.get("queries") or 0)
                    for sid, a in (r.get("found") or {}).items():
                        a = a or {}
                        if not (a.get("sam") or "").strip():
                            continue
                        self.store.learn(sid, a.get("sam"), a.get("upn"), a.get("displayName"), d.get("netbios"), now)
                        if left.pop(str(sid).lower(), None) is not None:
                            stats["resolved"] += 1
        if left and self.translate:
            try:
                got = self.translate(list(left.values())) or {}
            except Exception as ex:  # noqa: BLE001
                got = {}
                stats["errors"].append(f"SID lookup: {ex}")
            for sid, name in got.items():
                if not name or str(sid).lower() not in left or (isinstance(name, dict) and not name.get("name")):
                    continue
                if isinstance(name, dict):  # SidNames.ps1 also returns the display name and UPN read with the Hub server's identity
                    self.store.learn(sid, name.get("name"), name.get("upn"), name.get("displayName"), now=now)
                else:
                    self.store.learn(sid, name, now=now)
                left.pop(str(sid).lower(), None)
                stats["translated"] += 1
        self.store.failed(left.values(), now)
        stats["failed"] = len(left)
        self.last = stats
        return stats


def gc_translate(ad_run, domains: Callable[[], list], max_domains: int = 3):
    """The SidNames.ps1 fallback for hosts without a Windows domain identity (Rocky). Asks the Global Catalog of each configured
    domain with a bind account (default first) for SIDs no configured domain returned; users of an untrusted-by-GC forest stay SIDs."""
    def run(sids):
        doms = [d for d in (domains() or []) if d.get("enabled", True) and d.get("bindRef")]
        doms.sort(key=lambda d: (not d.get("isDefault"), str(d.get("netbios") or "")))
        left, out = {str(s).lower(): str(s) for s in sids}, {}
        for d in doms[:max_domains]:
            if not left:
                break
            r = ad_run({"op": "gcsidnames", "domain": d.get("dnsDomain") or d.get("netbios"), "sids": list(left.values())}) or {}
            if not r.get("ok"):
                continue
            for sid, a in (r.get("found") or {}).items():
                a = a or {}
                sam, dom = str(a.get("sam") or "").strip(), str(a.get("domain") or "").strip()
                if not sam or not dom or str(sid).lower() not in left:
                    continue
                out[left.pop(str(sid).lower())] = {"name": f"{dom}\\{sam}", "displayName": a.get("displayName") or None,
                                                    "upn": a.get("upn") or None}
        return out
    return run


def windows_translate(sids):
    from . import pwsh
    obj, error = pwsh.run(pwsh.collector("SidNames.ps1"), {"sids": list(sids)}, timeout=60)
    if error or not obj or not obj.get("ok"):
        return {}
    return obj.get("found") or {}


# ---------------------------------------------------------------- snapshot scan + display
USER_KEYS = ("user_id", "broker_user_id")


def snapshot_sids(raw_by_pod: Iterable[list]) -> tuple[set[str], list[tuple]]:
    """Every SID in the poller's session rows, plus (sid, name) pairs the poll already carries (user_name / namespaced_user_name)."""
    sids, names = set(), []
    for raw in raw_by_pod:
        for i in raw or []:
            if not isinstance(i, dict):
                continue
            s = next((i.get(k) for k in USER_KEYS if is_sid(i.get(k))), None)
            if not s:
                continue
            sids.add(s)
            n = i.get("namespaced_user_name") or i.get("user_name")
            if isinstance(n, str) and n.strip() and not is_sid(n):
                names.append((s, n.strip()))
    return sids, names


def _show(r):
    return r.get("sam") if r and r.get("sam") else None


def decorate(obj: Any, store: "SidUsers | None" = None) -> Any:
    """Every object with a SID userId (or a SID-shaped userName) gets userName = the sam, userDisplayName, userUpn, and
    userUnresolved = True when the SID is not known. Mutates and returns obj."""
    st = store or ACTIVE
    if st is None:
        return obj
    stack = [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, list):
            stack.extend(x for x in o if isinstance(x, (dict, list)))
            continue
        if not isinstance(o, dict):
            continue
        uid, un = o.get("userId"), o.get("userName")
        sid = uid if is_sid(uid) else (un if is_sid(un) else None)
        if sid:
            r = st.get(sid)
            name = _show(r)
            if name and (not isinstance(un, str) or not un.strip() or is_sid(un)):
                o["userName"] = name
            if r:
                if r.get("display_name") and not o.get("userDisplayName"):
                    o["userDisplayName"] = r["display_name"]
                if r.get("upn") and not o.get("userUpn"):
                    o["userUpn"] = r["upn"]
                if r.get("domain") and not o.get("userDomain"):
                    o["userDomain"] = r["domain"]
            if not o.get("userName"):
                o["userName"] = sid
            o["userUnresolved"] = is_sid(o.get("userName"))
        for v in o.values():
            if isinstance(v, (dict, list)):
                stack.append(v)
    return obj


class SidUserService:
    """Background loop: seed once, resolve at start, then after every poll cycle (snapshot change)."""

    def __init__(self, store: SidUsers, resolver: SidResolver, horizon=None, extra_sids: Callable[[], Iterable] | None = None, interval: float = 10.0):
        self.store, self.resolver, self.horizon, self.extra, self.interval = store, resolver, horizon, extra_sids, interval
        self._seeded = False
        self._seen_version = None
        self.cycles = 0
        self._detail_tried: dict[str, float] = {}

    def seed(self):
        if self._seeded:
            return 0
        self._seeded = True
        h = self.horizon
        n = 0
        if h is not None:
            try:
                h.warm_from_disk()  # ad-cache.json (older installs)
            except Exception:  # noqa: BLE001
                pass
            n = self.store.seed(list((getattr(h, "sid_names", None) or {}).items()))
            for k, r in list(self.store._rows.items()):
                if r.get("sam") and hasattr(h, "sid_names"):
                    h.sid_names.setdefault(k, r["sam"])
        self.store.flush()
        if n:
            log.info("SID names: %d seeded from the existing caches.", n)
        return n

    def cycle(self, now=None) -> dict:
        """One pass (sync, run in a worker thread): scan the snapshot, keep poll names, resolve what is due, save."""
        from .reach import pod_sessions as PS
        self.seed()
        raws = []
        for meta in PS.known():
            p = PS.find(meta["podId"])
            if p:
                raws.append(p.get("raw") or [])
        sids, names = snapshot_sids(raws)
        if self.extra:
            try:
                sids |= {s for s in self.extra() if is_sid(s)}
            except Exception:  # noqa: BLE001
                pass
        for s, n in names:
            r = self.store.get(s)
            if not r or not r.get("sam"):
                self.store.learn(s, n, now=now)
        self.store.seen(sids, now)
        due = self.store.due(sids, now)
        stats = self.resolver.resolve(due, now) if due else {"asked": 0}
        self._details(sids, due, now)
        self.store.flush()
        self.cycles += 1
        if due:
            log.info("SID names: %s of %s resolved (%s LDAP searches, %s by SID lookup, %s not found).", stats.get("resolved", 0), len(due),
                     stats.get("ldapQueries", 0), stats.get("translated", 0), stats.get("failed", 0))
            for e in stats.get("errors") or []:
                log.warning("SID names: %s", e)
        return stats

    def _details(self, sids, due, now=None):
        """Names that have a sAMAccountName but no display name (the Windows SID lookup alone gives only that): ask again, a batch per
        cycle, each at most once per 6 hours. Users of the session ledger (last 7 days) are included so the User Activity report shows names."""
        t = self.store.clock() if now is None else now
        pool = {s.strip().lower(): s.strip() for s in sids}
        try:
            from .monitoring import activity
            if activity.ACTIVE is not None:
                for s in activity.ACTIVE.recent_users(int((t - 7 * 86400) * 1000)):
                    pool.setdefault(str(s).lower(), s)
        except Exception:  # noqa: BLE001
            pass
        skip = {str(s).lower() for s in due}
        need = []
        for k, s in pool.items():
            r = self.store.get(s)
            if not r or not r.get("sam") or k in skip or has_display(r) or t - self._detail_tried.get(k, 0) < DETAIL_RETRY_S or not is_sid(s):
                continue
            need.append(s)
            if len(need) >= DETAIL_PER_RUN:
                break
        if not need:
            return
        for s in need:
            self._detail_tried[s.lower()] = t
        stats = self.resolver.resolve(need, t)
        log.info("SID display names: %s of %s resolved.", stats.get("resolved", 0) + stats.get("translated", 0), len(need))

    async def run(self):
        import asyncio
        from .reach import pod_sessions as PS
        loop = asyncio.get_running_loop()
        while True:
            try:
                v = PS.version()
                if v != self._seen_version or self.cycles == 0:
                    self._seen_version = v
                    await loop.run_in_executor(None, self.cycle)
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                log.warning("SID names: cycle failed: %s", ex)
            await asyncio.sleep(self.interval)
