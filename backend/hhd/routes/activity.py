"""Per-user session history, Unique users report and export. Reads the user_activity.db ledger plus tables the Hub already
holds; no Horizon or AD call."""
from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..monitoring import activity_report as R
from ..security import permissions as P
from ..security.authz import app_user
from ..web import body, err, ok
from .reach import ctx, guard

router = APIRouter()
log = logging.getLogger("hhd.activity")
MAX_DAYS = 3650


def _ledger(request):
    return getattr(ctx(request), "activity", None)


def _days(v, default):
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, MAX_DAYS))


def _since(c, days, ledger=None):
    """Start of the window, but never before the first poll: time before the Hub began recording is not counted."""
    s = int((time.time() - days * 86400) * 1000)
    o = ledger.status().get("oldestMs") if ledger is not None else None
    return max(s, int(o)) if o else s


def _names():
    from .. import names as _n
    return _n.ACTIVE


def _sids(c, sid, user):
    """The user's SID(s): given, else the Hub's SID table by exact sam / DOMAIN\\sam / UPN match."""
    out = {sid.lower()} if sid else set()
    t = (user or "").strip().lower()
    if t.startswith("s-1-5-"):
        out.add(t)
    store = getattr(c, "sid_users", None)
    if t and store is not None:
        short = t.split("\\", 1)[1] if "\\" in t else t
        for r in store.find(t):
            sam = (r.get("sam") or "").lower()
            if t in (sam, (r.get("upn") or "").lower(), ((r.get("domain") or "") + "\\" + sam).lower()) or short == sam:
                out.add(str(r["sid"]).lower())
    return out


@router.get("/api/reach/activity/status")
def status(request: Request):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    a = _ledger(request)
    if a is None:
        return err("User activity is not available.", 503)
    return ok(a.status())


@router.put("/api/reach/activity/settings")
async def settings(request: Request):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    a = _ledger(request)
    if a is None:
        return err("User activity is not available.", 503)
    b = await body(request)
    en, days = b.get("enabled"), b.get("retentionDays")
    if en is not None and not isinstance(en, bool):
        return err("enabled must be true or false.")
    if days is not None and (isinstance(days, bool) or not isinstance(days, int) or days < 1 or days > MAX_DAYS):
        return err(f"retentionDays must be a whole number from 1 to {MAX_DAYS}.")
    before = (a.enabled, a.retention_days)
    a.configure(en, days)
    u = app_user(request)
    ctx(request).identity.audit(u.username if u else "unknown", "activity.settings", "User activity",
                                f"enabled {before[0]} -> {a.enabled}; retention {before[1]} -> {a.retention_days} days")
    return ok(a.status())


def _mname(c):
    """Machine id -> name from the stored machine list (no Horizon call), then the learned-name index."""
    m = {}
    try:
        for x in _machine_inventory(c) or []:
            if isinstance(x, dict) and x.get("id") and x.get("name"):
                m[str(x["id"]).lower()] = x["name"]
    except Exception:  # noqa: BLE001
        pass
    idx = _names()

    def f(i):
        if not i:
            return None
        return m.get(str(i).lower()) or (idx.get(i) if idx is not None else None)
    return f


def _machine_inventory(c):
    """Newest persisted Machines view. Reading it never registers or executes a Horizon request."""
    vc = getattr(c, "view_cache", None)
    got = vc.peek("/api/machines") if vc is not None else None
    return got if isinstance(got, list) else None


def _user_data(request, sid, user, days):
    c = ctx(request)
    a = _ledger(request)
    ids = _sids(c, sid.strip()[:200], user.strip()[:200])
    d = _days(days, 30)
    now = int(time.time() * 1000)
    since = _since(c, d, a)
    fmt = c.clock.format_ms
    sess = R.session_rows(a, getattr(c, "sid_users", None), _names(), ids, since, fmt, _mname(c), now) if ids else []
    return c, a, d, ids, now, since, sess


def _who(c, ids, user):
    from ..sid_users import has_display
    store = getattr(c, "sid_users", None)
    for i in ids:
        r = store.get(i) if store is not None else None
        if r:
            return {"user": r.get("sam") or user, "name": r.get("display_name") if has_display(r) else None}
    return {"user": user, "name": None}


@router.get("/api/reach/activity/user")
def user_sessions(request: Request, sid: str = "", user: str = "", days: int = 30):
    if (r := guard(request, P.HELPDESK_READ)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, a, d, ids, now, since, sess = _user_data(request, sid, user, days)
    st = a.status()
    fmt = c.clock.format_ms
    mach = R.machines(sess, since, now, fmt)
    tot, avg = R.totals(sess, since, now)
    return ok({"rows": sess, "machines": mach, "daily": R.daily(sess, c.clock.zone, since, now, fmt), "days": d, "enabled": st["enabled"],
               "retentionDays": st["retentionDays"], "since": fmt(st["oldestMs"]), "sessions": len(sess), "totalS": tot, "avgS": avg})


@router.get("/api/reach/activity/user/export")
def user_export(request: Request, sid: str = "", user: str = "", days: int = 30, view: str = "sessions"):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    if view not in R.USER_VIEWS:
        return err("view must be sessions, daily or machines.")
    c, a, d, ids, now, since, sess = _user_data(request, sid, user, days)
    fmt = c.clock.format_ms
    rows = sess if view == "sessions" else R.machines(sess, since, now, fmt) if view == "machines" else R.daily(sess, c.clock.zone, since, now, fmt)
    who = _who(c, ids, user.strip()[:200] or sid)
    u = app_user(request)
    c.identity.audit(u.username if u else "unknown", "users.export", who["user"] or "user", f"{view}: {len(rows)} row(s); last {d} day(s)")
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in (who["user"] or "user"))
    return Response(R.user_csv(view, who, rows).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="horizon-{safe}-{view}-{d}d-{time.strftime("%Y%m%d-%H%M")}.csv"'})

def _pods(v):
    """Comma-separated pod ids from the top-bar scope (empty = every pod)."""
    return [p.strip().lower()[:80] for p in (v or "").split(",") if p.strip()][:50]


_MEMO: "OrderedDict" = OrderedDict()
_MEMO_MAX = 8
_MEMO_FRESH_S = 300  # one poll
_MEMO_STALE_S = 3600
_MEMO_LOCK = threading.Lock()
_BUILDING: dict = {}
_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="activity-read")


def _memo(a, key, build, fresh=False):
    """Compact report results per ledger read. Within one poll (same ledger stamp, or under 5 minutes old) clicks, tabs, chips and
    searches reuse the result. Up to an hour old: served at once while one background rebuild runs. fresh (Refresh): rebuilt now."""
    k = (id(a),) + key
    st = getattr(a, "stamp", 0)
    now = time.time()
    with _MEMO_LOCK:
        hit = _MEMO.get(k)
        lock = _BUILDING.setdefault(k, threading.Lock())
    if hit is not None and not fresh:
        age = now - hit[0]
        if age < _MEMO_FRESH_S or (hit[1] == st and age < _MEMO_STALE_S):
            return hit[2]
        if age < _MEMO_STALE_S:
            if lock.acquire(blocking=False):
                threading.Thread(target=_rebuild, args=(k, a, build, lock), name="activity-report", daemon=True).start()
            return hit[2]
    with lock:
        with _MEMO_LOCK:
            again = _MEMO.get(k)
        if again is not None and again[0] >= now and not fresh:
            return again[2]
        return _store(k, a, build())


def _rebuild(k, a, build, lock):
    try:
        _store(k, a, build())
    except Exception as ex:  # noqa: BLE001 - the stale result stays; the next request tries again
        log.warning("User activity report rebuild failed: %s", ex)
    finally:
        lock.release()


def _store(k, a, v):
    with _MEMO_LOCK:
        _MEMO[k] = (time.time(), getattr(a, "stamp", 0), v)
        _MEMO.move_to_end(k)
        while len(_MEMO) > _MEMO_MAX:
            _MEMO.popitem(last=False)
    return v


def _base(c, a, d, e, p, fresh=False):
    """Per user per day over the window, kept packed: [day, person, env, sessions, minutes, avg] + people [sid, user, display name];
    also active days per user and the daily user stats."""
    def build():
        since, now = _since(c, d, a), int(time.time() * 1000)
        m = R.per_day(a.window_sessions(since, e, p), c.clock.zone, since, now)
        people, idx, packed = [], {}, []
        for r in R.daily_rows(m, getattr(c, "sid_users", None)):
            k = r["sid"].lower()
            if k not in idx:
                idx[k] = len(people)
                people.append([r["sid"], r["user"], r["displayName"]])
            packed.append([r["day"], idx[k], r["env"], r["sessions"], r["minutes"], r["avgMinutes"]])
        return {"since": since, "people": people, "rows": packed, "active": R.active_days(m), "stats": R.day_stats(m)}
    return _memo(a, ("base", d, e, tuple(p)), build, fresh)


def _report(request, env, days, group, q, pods="", fresh=False):
    c = ctx(request)
    a = _ledger(request)
    d = _days(days, 30)
    e, p = (env or "").strip()[:40] or None, _pods(pods)
    since = _since(c, d, a)
    side = _POOL.submit(_memo, a, ("users", d, e, tuple(p)), lambda: a.users(since, e, pods=p), fresh)  # SQLite reads run side by side
    b = _base(c, a, d, e, p, fresh)
    urows = side.result()
    rows = R.build_rows(a, getattr(c, "sid_users", None), getattr(c, "ad_groups", None), _names(), b["since"],
                        e, (group or "").strip()[:200] or None, (q or "").strip()[:200] or None, pods=p,
                        active=b["active"], users=urows)
    return c, a, d, rows, b["stats"]


def _file_scope(env, pods):
    return (env or ("pods" if _pods(pods) else "all")).lower().replace(" ", "-")


@router.get("/api/reach/activity/users")
def users(request: Request, env: str = "", days: int = 30, group: str = "", q: str = "", pods: str = "", fresh: int = 0):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, a, d, rows, stats = _report(request, env, days, group, q, pods, bool(fresh))
    st = a.status()
    return ok({"rows": rows, "days": d, "count": len(rows), **stats, "enabled": st["enabled"], "retentionDays": st["retentionDays"],
               "since": c.clock.format_ms(st["oldestMs"]), "generatedAt": c.clock.format(time.time())})


@router.get("/api/reach/activity/export")
def export(request: Request, env: str = "", days: int = 30, group: str = "", q: str = "", pods: str = ""):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, a, d, rows, _ = _report(request, env, days, group, q, pods)
    u = app_user(request)
    c.identity.audit(u.username if u else "unknown", "users.export", "User activity",
                     f"{len(rows)} user(s); environment {env or 'all'}; last {d} day(s)" + (f"; group {group}" if group else "") + (f"; {len(_pods(pods))} pod(s)" if _pods(pods) else ""))
    stamp = time.strftime("%Y%m%d-%H%M")
    return Response(R.to_csv(rows, c.clock.format_ms).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="horizon-users-{_file_scope(env, pods)}-{d}d-{stamp}.csv"'})


def _daily(request, env, days, q, pods, fresh=False):
    """(c, a, d, people, packed rows, stats); q keeps the people whose user, display name or SID matches."""
    c = ctx(request)
    a = _ledger(request)
    d = _days(days, 30)
    b = _base(c, a, d, (env or "").strip()[:40] or None, _pods(pods), fresh)
    people, rows, qq = b["people"], b["rows"], (q or "").strip()[:200].lower()
    if qq:
        keep = {i: n for n, i in enumerate(i for i, x in enumerate(people) if any(qq in (v or "").lower() for v in x))}
        people = [people[i] for i in keep]
        rows = [[r[0], keep[r[1]], *r[2:]] for r in rows if r[1] in keep]
    return c, a, d, people, rows, b["stats"]


@router.get("/api/reach/activity/daily")
def daily(request: Request, env: str = "", days: int = 30, q: str = "", pods: str = "", fresh: int = 0):
    """Sessions and minutes per user per day (the 'User Sessions' report), packed: each person once."""
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, a, d, people, rows, stats = _daily(request, env, days, q, pods, bool(fresh))
    st = a.status()
    return ok({"people": people, "rows": rows, "days": d, "count": len(rows), "users": len(people), **stats, "enabled": st["enabled"],
               "since": c.clock.format_ms(st["oldestMs"]), "generatedAt": c.clock.format(time.time())})


@router.get("/api/reach/activity/daily/export")
def daily_export(request: Request, env: str = "", days: int = 30, q: str = "", pods: str = ""):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, a, d, people, packed, _ = _daily(request, env, days, q, pods)
    rows = [{"day": r[0], "sid": people[r[1]][0], "user": people[r[1]][1], "displayName": people[r[1]][2], "env": r[2], "sessions": r[3],
             "minutes": r[4], "avgMinutes": r[5]} for r in packed]
    u = app_user(request)
    c.identity.audit(u.username if u else "unknown", "users.export", "User activity by day",
                     f"{len(rows)} row(s); environment {env or 'all'}; last {d} day(s)" + (f"; {len(_pods(pods))} pod(s)" if _pods(pods) else ""))
    stamp = time.strftime("%Y%m%d-%H%M")
    return Response(R.daily_csv(rows).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="horizon-user-sessions-by-day-{_file_scope(env, pods)}-{d}d-{stamp}.csv"'})


def _idle(request, days, pods, pool, q=""):
    c, a = ctx(request), _ledger(request)
    d = _days(days, 30)
    inventory = _machine_inventory(c)
    if inventory is None:
        return c, d, None
    since = int((time.time() - d * 86400) * 1000)
    rows = R.idle_machines(inventory, a.last_seen_by_machine(), since, getattr(c, "sid_users", None), _pods(pods), pool)
    qq = (q or "").strip().lower()[:200]
    if qq:
        rows = [r for r in rows if qq in " ".join(str(r.get(k) or "").lower() for k in ("name", "state", "pool", "poolId", "pod", "env", "user", "displayName"))]
    return c, d, rows


@router.get("/api/reach/activity/idle-machines")
def idle_machines(request: Request, days: int = 30, pods: str = "", pool: str = "", q: str = ""):
    """Stored machine inventory joined to the activity ledger. No live Horizon read."""
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, d, rows = _idle(request, days, pods, pool, q)
    st = _ledger(request).status()
    return ok({"rows": rows or [], "days": d, "count": len(rows or []), "inventoryAvailable": rows is not None,
               "enabled": st["enabled"], "since": c.clock.format_ms(st["oldestMs"]), "generatedAt": c.clock.format(time.time())})


@router.get("/api/reach/activity/idle-machines/export")
def idle_machines_export(request: Request, days: int = 30, pods: str = "", pool: str = "", q: str = ""):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, d, rows = _idle(request, days, pods, pool, q)
    if rows is None:
        return err("Machine inventory is not available. Open the Machines page and wait for its stored view to refresh.", 503)
    u = app_user(request)
    c.identity.audit(u.username if u else "unknown", "users.export", "Idle machines",
                     f"{len(rows)} machine(s); last {d} day(s)" + (f"; pool {pool}" if pool else "") +
                     (f"; {len(_pods(pods))} pod(s)" if _pods(pods) else ""))
    stamp = time.strftime("%Y%m%d-%H%M")
    return Response(R.idle_machines_csv(rows, c.clock.format_ms).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="horizon-idle-machines-{d}d-{stamp}.csv"'})


def _ge_index(c):
    """Global pools from the last poll and the stored GE names (no Horizon call)."""
    try:
        from ..dash.data import Data
        dd = Data(c)
        return R.ge_index(dd.pods, lambda p: dd.env.get(p["podId"]), dd.ge_names())
    except Exception:  # noqa: BLE001 - no snapshot yet: sessions that carry a GE id still group
        return R.ge_index([], lambda p: None)


_KINDS = {"desktop": "Desktop", "application": "Application"}


def _pools(request, env, days, q, pods, ge, kind="", fresh=False):
    c = ctx(request)
    a = _ledger(request)
    d = _days(days, 30)
    e, p = (env or "").strip()[:40] or None, _pods(pods)

    def build():
        since, now = _since(c, d, a), int(time.time() * 1000)
        idx = _ge_index(c)
        m = R.per_day(a.window_sessions(since, e, p), c.clock.zone, since, now, R.ge_of(idx))
        by = {}
        for k, v in m.items():
            by.setdefault(k[2], {})[k] = v
        sids = getattr(c, "sid_users", None)
        return {"since": since, "now": now, "every": R.pool_rows(m, idx), "users": {g: R.pool_user_rows(x, idx, sids, g) for g, x in by.items()},
                "daily": {g: R.pool_daily(x, g, since, now, c.clock.zone) for g, x in by.items()}, "seen": {k[:3] for k in m}}

    b = _memo(a, ("pools", d, e, tuple(p)), build, fresh)
    g, qq = (ge or "").strip()[:200].lower() or None, (q or "").strip()[:200].lower() or None
    want = _KINDS.get((kind or "").strip().lower())
    pools = [r for r in b["every"] if (not want or r["kind"] == want) and (g or not qq or qq in f'{r["name"]} {r["id"]}'.lower())]
    keys = {r["key"] for r in pools}
    out = {"rows": pools, "users": None, "ge": None, "daily": None, "groups": None, "inactive": None, "uniqueUsers": R.unique_users(b["seen"], keys),
           **R.day_stats(b["seen"], keys), "days": d, "since": b["since"], "now": b["now"]}
    if g:
        every = b["users"].get(g, [])
        out["users"] = [r for r in every if not qq or any(qq in (v or "").lower() for v in (r["user"], r["displayName"], r["sid"]))]
        out["ge"] = next((r for r in b["every"] if r["key"] == g), None)
        out["daily"] = b["daily"].get(g) or R.pool_daily({}, g, b["since"], b["now"], c.clock.zone)
        gs = R.entitled_groups(getattr(c, "ad_groups", None), g)
        out["groups"] = R.pool_groups(None, g, every, gs)
        sids = getattr(c, "sid_users", None)
        out["inactive"] = R.pool_inactive(gs, every, sids.by_sam() if sids is not None and hasattr(sids, "by_sam") else None,
                                          _memo(a, ("last",), a.last_seen_by_user, fresh) if gs else None)
    return c, a, out


@router.get("/api/reach/activity/pools")
def pools(request: Request, env: str = "", days: int = 30, q: str = "", pods: str = "", ge: str = "", kind: str = "", fresh: int = 0):
    """Per global desktop or global application (kind=desktop|application): users, sessions, days used, peak users in a day;
    with ge=: that pool's users, unique users per day and the AD groups entitled to it."""
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, a, o = _pools(request, env, days, q, pods, ge, kind, bool(fresh))
    st = a.status()
    inactive = [{**r, "last": c.clock.format_ms(r["lastMs"]) if r["lastMs"] else None} for r in o["inactive"]] if o["inactive"] is not None else None
    return ok({"rows": o["rows"], "users": o["users"], "ge": o["ge"], "daily": o["daily"], "groups": o["groups"], "inactive": inactive, "uniqueUsers": o["uniqueUsers"],
               "peakUsers": o["peakUsers"], "peakDay": o["peakDay"], "avgDailyUsers": o["avgDailyUsers"],
               "days": o["days"], "count": len(o["rows"]), "enabled": st["enabled"], "since": c.clock.format_ms(st["oldestMs"]),
               "generatedAt": c.clock.format(time.time())})


@router.get("/api/reach/activity/pools/export")
def pools_export(request: Request, env: str = "", days: int = 30, q: str = "", pods: str = "", ge: str = "", kind: str = "", tab: str = "users"):
    if (r := guard(request, P.USERS_EXPORT)):
        return r
    if _ledger(request) is None:
        return err("User activity is not available.", 503)
    c, a, o = _pools(request, env, days, q, pods, ge, kind)
    d, one, g = o["days"], o["ge"], (ge or "").strip().lower()
    label = {"Desktop": "global desktop", "Application": "global application"}.get(_KINDS.get((kind or "").lower()), "global pool")
    name = (one or {}).get("name") or g
    groups = tab == "groups" and bool(g)
    inactive = tab == "inactive" and bool(g)
    what = (f"{len(o['groups'] or [])} AD group(s) of {label} {name}" if groups else f"{len(o['inactive'] or [])} inactive entitled user(s) of {label} {name}"
            if inactive else f"{len(o['users'] or [])} user(s) of {label} {name}" if g else f"{len(o['rows'])} {label}(s)")
    u = app_user(request)
    c.identity.audit(u.username if u else "unknown", "users.export", "User activity by " + label,
                     f"{what}; environment {env or 'all'}; last {d} day(s)" + (f"; {len(_pods(pods))} pod(s)" if _pods(pods) else ""))
    stamp = time.strftime("%Y%m%d-%H%M")
    kind_s = label.replace(" ", "-")
    if g:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in (name or "pool"))[:60]
        body_csv = (R.pool_groups_csv(name, o["groups"]) if groups else R.pool_inactive_csv(name, o["inactive"], c.clock.format_ms) if inactive
                    else R.pool_users_csv(o["users"]))
        part = "ad-groups" if groups else "inactive-users" if inactive else "users"
        return Response(body_csv.encode("utf-8"), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="horizon-{kind_s}-{safe}-{part}-{d}d-{stamp}.csv"'})
    return Response(R.pools_csv(o["rows"]).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="horizon-{kind_s}s-{_file_scope(env, pods)}-{d}d-{stamp}.csv"'})
