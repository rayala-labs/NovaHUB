"""The Unique users report and its CSV export. Joins the session ledger (user_activity.db) with what the Hub already holds:
sid_users (names), the entitled AD groups and their members (hub.db), and pool / farm / global entitlement names. No Horizon or AD call."""
from __future__ import annotations

import bisect
import csv
import datetime as dt
import io
import json
import time

from ..sid_users import has_display

COLUMNS = ("User", "Display name", "UPN", "Domain", "Environment", "First seen", "Last seen", "Active days", "Sessions", "Time in period", "Average session",
           "Disconnected", "Desktops used", "Pods", "Clients", "AD groups", "Entitled desktops", "Entitled global desktops",
           "Entitled apps", "Apps used")
_MEM = {"at": 0.0, "v": None, "key": None}
MEM_TTL_S = 300


def membership(ad_store, now=None):
    """sam (lower) -> [(group name, [ents])] over the active entitled groups. Cached for 5 minutes (one join over ad_group_members)."""
    now = now or time.time()
    if _MEM["v"] is not None and _MEM["key"] is ad_store and now - _MEM["at"] < MEM_TTL_S:
        return _MEM["v"]
    out: dict = {}
    if ad_store is not None:
        try:
            rows = ad_store._q("SELECT m.sam AS sam, g.name AS name, g.sam AS gsam, g.ents AS ents FROM ad_group_members m "
                               "JOIN ad_groups g ON g.sid = m.sid WHERE g.active = 1")
        except Exception:  # noqa: BLE001 - the report still lists users without groups
            rows = []
        cache: dict = {}
        for r in rows:
            e = r["ents"]
            if e not in cache:
                try:
                    cache[e] = [x for x in json.loads(e or "[]") if isinstance(x, dict)]
                except ValueError:
                    cache[e] = []
            out.setdefault((r["sam"] or "").lower(), []).append((r["name"] or r["gsam"] or "", cache[e]))
    _MEM.update(at=now, v=out, key=ad_store)
    return out


def _names(ids, names):
    out = []
    for i in ids:
        if not i:
            continue
        n = names.get(i) if names is not None else None
        out.append(n or i)
    return out


def _uniq(xs):
    return sorted({x for x in xs if x}, key=str.lower)


def _person(sid, user_name, sid_users):
    """(label, sam, info): the short user name the report shows, from the SID table first, then the poll's user name."""
    info = (sid_users.get(sid) if sid_users is not None else None) or {}
    sam = info.get("sam") or None
    label = sam or user_name or sid
    if "\\" in label:
        label = label.split("\\", 1)[1]
    return label, sam, info


def _matches(q, *vals):
    t = q.lower()
    return any(t in (v or "").lower() for v in vals)


def build_rows(ledger, sid_users, ad_store, names, since_ms, env=None, group=None, q=None, pods=(), active=None, users=None):
    """active: user SID (lower) -> days with a session in the window (from per_day). users: ledger.users() when already read."""
    mem = membership(ad_store)
    rows = []
    for u in users if users is not None else ledger.users(since_ms, env, pods=pods):
        sid = u["user_sid"]
        label, sam, info = _person(sid, u.get("user_name"), sid_users)
        groups = mem.get((sam or label or "").lower(), [])
        envs = _uniq((u.get("envs") or "").split(","))
        ents = [e for _, es in groups for e in es if not env or str(e.get("env") or "").lower() == env.lower()]
        use = u["use"]
        n = max(1, int(u["sessions"] or 0))
        row = {
            "sid": sid, "user": label, "displayName": info.get("display_name") if has_display(info) else None, "upn": info.get("upn"), "domain": info.get("domain"),
            "env": ", ".join(envs), "firstMs": u["first_ms"], "lastMs": u["last_ms"], "sessions": int(u["sessions"] or 0),
            "activeDays": int((active or {}).get((sid or "").lower(), 0)),
            "totalS": int((u["total_ms"] or 0) / 1000), "avgS": int((u["total_ms"] or 0) / 1000 / n), "disconnectedS": int((u["disc_ms"] or 0) / 1000),
            "desktops": _uniq(_names([x["ge_id"] or x["pool_id"] or x["farm_id"] for x in use if x["kind"] != "Application" or x["pool_id"]], names)),
            "pods": _uniq(x["pod_name"] for x in use), "clients": _uniq(x["client"] for x in use),
            "adGroups": _uniq(g for g, _ in groups),
            "entitledDesktops": _uniq(e.get("name") for e in ents if e.get("type") == "Desktop" and not e.get("geId")),
            "entitledGlobal": _uniq(e.get("name") for e in ents if e.get("type") == "Desktop" and e.get("geId")),
            "entitledApps": _uniq(e.get("name") for e in ents if e.get("type") == "Application"),
            "appsUsed": _uniq(a for x in use for a in (json.loads(x["apps"]) if x["apps"] else []))}
        if group and group.lower() not in [g.lower() for g in row["adGroups"]]:
            continue
        if q and not _matches(q, row["user"], row["displayName"], row["upn"], row["sid"]):
            continue
        rows.append(row)
    rows.sort(key=lambda r: (r["user"] or "").lower())
    return rows


def per_day(sessions, zone, since_ms, now_ms, group=None):
    """(user SID lower, day) -> {"sessions", "ms", "env", "sid", "name"} in the Hub display zone. A session crossing midnight counts on
    each day it touched, with only that day's minutes; time before since_ms is not counted. group(session) -> key adds a third key part
    (the global pool); sessions it maps to None are skipped."""
    out = {}
    first = dt.datetime.fromtimestamp(since_ms / 1000, zone).date()
    last_day = dt.datetime.fromtimestamp(max(now_ms, since_ms) / 1000, zone).date()
    names, edges = [], []  # day i covers [edges[i], edges[i + 1])
    d = first
    while d <= last_day:
        names.append(d.isoformat())
        edges.append(_day_bounds(d, zone)[0])
        d += dt.timedelta(days=1)
    edges.append(_day_bounds(last_day, zone)[1])
    for s in sessions:
        sid = s["user_sid"]
        if not sid:
            continue
        g = group(s) if group else None
        if group and g is None:
            continue
        start, end = int(s["from_ms"]), min(int(s["to_ms"]), now_ms)
        lo = max(start, since_ms)
        if end < lo:
            continue
        i = max(0, bisect.bisect_right(edges, lo) - 1)
        j = min(len(names) - 1, bisect.bisect_right(edges, end) - 1)
        for k in range(i, j + 1):
            ds, de = edges[k], edges[k + 1]
            seg = min(end, de) - max(lo, ds)
            if seg > 0 or ds <= start < de:
                r = out.setdefault((sid.lower(), names[k], g) if group else (sid.lower(), names[k]), {"sid": sid, "name": s["user_name"], "envs": set(), "sessions": 0, "ms": 0})
                r["sessions"] += 1
                r["ms"] += max(0, seg)
                if s["env"]:
                    r["envs"].add(s["env"])
    return out


def active_days(days):
    n = {}
    for sid, _ in days:
        n[sid] = n.get(sid, 0) + 1
    return n


def day_stats(days, keys=None):
    """Distinct users per day over the per_day map (optionally only global pools in keys): peak day and average per day with use."""
    per = {}
    for k in days:
        if keys is not None and k[2] not in keys:
            continue
        per.setdefault(k[1], set()).add(k[0])
    if not per:
        return {"peakUsers": 0, "peakDay": None, "avgDailyUsers": 0}
    day, top = max(per.items(), key=lambda x: (len(x[1]), x[0]))
    return {"peakUsers": len(top), "peakDay": day, "avgDailyUsers": round(sum(len(v) for v in per.values()) / len(per))}


def daily_rows(days, sid_users, q=None):
    """One row per user per day: sessions, total minutes and average minutes per session. Newest day first, then user."""
    rows, who = [], {}
    for (key, day), r in days.items():
        if key not in who:
            label, _, info = _person(r["sid"], r["name"], sid_users)
            name = info.get("display_name") if has_display(info) else None
            who[key] = (label, name, not q or _matches(q, label, name, info.get("upn"), r["sid"]))
        label, name, hit = who[key]
        if not hit:
            continue
        mins = r["ms"] / 60000
        rows.append({"day": day, "sid": r["sid"], "user": label, "displayName": name, "env": ", ".join(sorted(r["envs"])), "sessions": r["sessions"],
                     "minutes": round(mins), "avgMinutes": round(mins / max(1, r["sessions"]), 1)})
    rows.sort(key=lambda r: (r["user"] or "").lower())
    rows.sort(key=lambda r: r["day"], reverse=True)
    return rows


DAILY_COLUMNS = ("Date", "User", "Display name", "Environment", "Sessions", "Total minutes", "Average minutes per session")


def daily_csv(rows):
    """UTF-8 with BOM (opens in Excel)."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(DAILY_COLUMNS)
    for r in rows:
        w.writerow([r["day"], r["user"], r["displayName"] or "", r["env"], r["sessions"], r["minutes"], r["avgMinutes"]])
    return "\ufeff" + buf.getvalue()


def _items(sec):
    return (sec or {}).get("items") or []


def ge_index(pods, env_of, names=None):
    """Global pools from the last poll: local desktop pool -> GE, (pod, application name) -> GAE, and per GE its name, type, environments
    and local pools. pods: InfraTreeSnapshot.pods(); env_of(pod) -> environment; names: GE id (lower) -> display name."""
    names = names or {}
    pool, any_pool, app, info = {}, {}, {}, {}

    def add(g, kind, env, local):
        k = str(g).lower()
        x = info.setdefault(k, {"id": g, "kind": kind, "envs": set(), "locals": set()})
        if env:
            x["envs"].add(env)
        if local:
            x["locals"].add(str(local))
        return k

    for p in pods or []:
        cap = p.get("capacity") or {}
        env = env_of(p)
        pod = str(p.get("podId") or "").lower()
        for r in _items(cap.get("pools")):
            g = r.get("globalEntitlementId")
            if g and r.get("id"):
                k = add(g, "Desktop", env, r.get("name") or r["id"])
                pool[(pod, str(r["id"]).lower())] = k
                any_pool.setdefault(str(r["id"]).lower(), k)
        for a in _items(cap.get("appPools")):
            g = a.get("globalEntitlementId")
            if not g:
                continue
            k = add(g, "Application", env, a.get("displayName") or a.get("name") or a.get("id"))
            for n in (a.get("id"), a.get("name"), a.get("appName"), a.get("displayName")):
                if n and str(n).strip():
                    app[(pod, str(n).strip().lower())] = k
    for k, x in info.items():
        x["name"] = names.get(k) or (sorted(x["locals"], key=str.lower) or [x["id"]])[0]
    return {"pool": pool, "anyPool": any_pool, "app": app, "info": info, "names": names}


def ge_of(idx):
    """Session -> global pool key (lower GE id) or None: the session's own GE id, else its local desktop pool's GE, else the GAE whose
    application pool on that pod has one of the session's application names."""
    pool, any_pool, app = idx["pool"], idx["anyPool"], idx["app"]

    def f(s):
        g = (s["ge_id"] or "").lower()
        if g:
            return g
        pod, pid = (s["pod"] or "").lower(), (s["pool_id"] or "").lower()
        if pid:
            k = pool.get((pod, pid)) or any_pool.get(pid)
            if k:
                return k
        if s["apps"]:
            try:
                apps = json.loads(s["apps"])
            except ValueError:
                apps = []
            for n in apps if isinstance(apps, list) else []:
                k = app.get((pod, str(n).strip().lower()))
                if k:
                    return k
        return None
    return f


def _ge_info(idx, g):
    inf = idx["info"].get(g)
    if inf is None:
        inf = {"id": g, "kind": None, "envs": set(), "locals": set(), "name": idx["names"].get(g) or g}
    return inf


def pool_rows(days, idx, q=None):
    """One row per global pool: users, sessions, days used, peak users in one day, total and average minutes."""
    acc = {}
    for (sid, day, g), r in days.items():
        x = acc.setdefault(g, {"users": set(), "days": {}, "sessions": 0, "ms": 0, "envs": set()})
        x["users"].add(sid)
        x["days"].setdefault(day, set()).add(sid)
        x["sessions"] += r["sessions"]
        x["ms"] += r["ms"]
        x["envs"] |= r["envs"]
    rows = []
    for g, x in acc.items():
        inf = _ge_info(idx, g)
        if q and not _matches(q, inf["name"], inf["id"]):
            continue
        peak_day, peak = max(x["days"].items(), key=lambda kv: (len(kv[1]), kv[0]))
        mins = x["ms"] / 60000
        rows.append({"id": inf["id"], "key": g, "name": inf["name"], "kind": inf["kind"], "env": ", ".join(sorted(x["envs"] or inf["envs"])),
                     "localPools": len(inf["locals"]), "users": len(x["users"]), "sessions": x["sessions"], "activeDays": len(x["days"]),
                     "peakUsers": len(peak), "peakDay": peak_day, "minutes": round(mins), "avgMinutes": round(mins / max(1, x["sessions"]), 1)})
    rows.sort(key=lambda r: (-r["users"], r["name"].lower()))
    return rows


def pool_user_rows(days, idx, sid_users, ge, q=None):
    """The users of one global pool: sessions, days used, last day, total and average minutes."""
    g, acc = (ge or "").lower(), {}
    for (sid, day, k), r in days.items():
        if k != g:
            continue
        x = acc.setdefault(sid, {"sid": r["sid"], "name": r["name"], "days": set(), "sessions": 0, "ms": 0, "envs": set()})
        x["days"].add(day)
        x["sessions"] += r["sessions"]
        x["ms"] += r["ms"]
        x["envs"] |= r["envs"]
    pool = _ge_info(idx, g)["name"]
    rows = []
    for x in acc.values():
        label, _, info = _person(x["sid"], x["name"], sid_users)
        name = info.get("display_name") if has_display(info) else None
        if q and not _matches(q, label, name, info.get("upn"), x["sid"]):
            continue
        mins = x["ms"] / 60000
        rows.append({"pool": pool, "sid": x["sid"], "user": label, "displayName": name, "env": ", ".join(sorted(x["envs"])), "sessions": x["sessions"],
                     "activeDays": len(x["days"]), "lastDay": max(x["days"]), "minutes": round(mins), "avgMinutes": round(mins / max(1, x["sessions"]), 1)})
    rows.sort(key=lambda r: (r["user"] or "").lower())
    return rows


def unique_users(days, keys=None):
    """Distinct users over the global pools in keys (None = all)."""
    return len({sid for (sid, _, g) in days if keys is None or g in keys})


def pool_daily(days, ge, since_ms, now_ms, zone):
    """Unique users per day of one global pool, every day of the window (0 when none)."""
    g, per = (ge or "").lower(), {}
    for (sid, day, k) in days:
        if k == g:
            per.setdefault(day, set()).add(sid)
    d = dt.datetime.fromtimestamp(since_ms / 1000, zone).date()
    last = dt.datetime.fromtimestamp(now_ms / 1000, zone).date()
    out = []
    while d <= last:
        out.append({"day": d.isoformat(), "users": len(per.get(d.isoformat(), ()))})
        d += dt.timedelta(days=1)
    return out


def entitled_groups(ad_store, ge):
    """AD groups entitled to one global pool (last AD sync in hub.db) with their member sams. None when the Hub holds no AD group data."""
    g = (ge or "").lower()
    if ad_store is None or not g:
        return None
    try:
        gs = ad_store._q("SELECT sid, name, sam, domain, truncated, ents FROM ad_groups WHERE active = 1")
    except Exception:  # noqa: BLE001 - no AD group store yet
        return None
    if not gs:
        return None
    out = []
    for r in gs:
        try:
            ents = json.loads(r["ents"] or "[]")
        except ValueError:
            continue
        if not any(isinstance(e, dict) and str(e.get("geId") or "").lower() == g for e in ents):
            continue
        try:
            mem = {(m["sam"] or "").lower() for m in ad_store._q("SELECT sam FROM ad_group_members WHERE sid = ?", (r["sid"],))} - {""}
        except Exception:  # noqa: BLE001
            mem = set()
        out.append((r, mem))
    return out


def pool_groups(ad_store, ge, users, groups=None):
    """AD groups entitled to one global pool: members, members who used the pool, % active. None when the Hub holds no AD group data."""
    gs = entitled_groups(ad_store, ge) if groups is None else groups
    if gs is None:
        return None
    used = {(u.get("user") or "").lower() for u in users or []}
    rows = []
    for r, mem in gs:
        act = len(mem & used)
        rows.append({"sid": r["sid"], "name": r["name"] or r["sam"] or r["sid"], "domain": r["domain"], "members": len(mem),
                     "truncated": bool(r["truncated"]), "active": act, "pctActive": round(100.0 * act / len(mem), 1) if mem else None})
    rows.sort(key=lambda x: (-x["members"], (x["name"] or "").lower()))
    return rows


def pool_inactive(groups, users, by_sam=None, last_seen=None):
    """Members of the AD groups entitled to one global pool with no session to it in the window, with their groups and their
    last recorded session to any pool (ms, None when the ledger never saw them). None when the Hub holds no AD group data."""
    if groups is None:
        return None
    used = {(u.get("user") or "").lower() for u in users or []}
    by_sam, last_seen = by_sam or {}, last_seen or {}
    who: dict = {}
    for r, mem in groups:
        for sam in mem - used:
            who.setdefault(sam, []).append(r["name"] or r["sam"] or r["sid"])
    rows = []
    for sam, gs in who.items():
        u = by_sam.get(sam) or {}
        sid = u.get("sid")
        rows.append({"user": u.get("sam") or sam, "displayName": u.get("display_name"), "sid": sid, "groups": sorted(set(gs), key=str.lower),
                     "lastMs": last_seen.get(sid.lower()) if sid else None})
    rows.sort(key=lambda x: (x["lastMs"] or 0, x["user"].lower()))
    return rows


def idle_machines(inventory, last_seen, since_ms, sid_store=None, pods=(), pool=None):
    """Machines in the stored Horizon inventory with no recorded session in the window.

    The inventory is the persisted /api/machines view; last_seen is ActivityLedger.last_seen_by_machine().
    This function never reads Horizon. Machines never seen by the ledger are included with lastMs=None.
"""
    want_pods = {str(x).lower() for x in pods or () if x}
    want_pool = (pool or "").strip().lower()
    out = []
    for m in inventory or []:
        if not isinstance(m, dict):
            continue
        name = m.get("name") or m.get("dnsName") or m.get("dns_name")
        pod_id = m.get("podId") or m.get("pod_id")
        if not name or not pod_id or (want_pods and str(pod_id).lower() not in want_pods):
            continue
        pool_id = m.get("desktopPoolId") or m.get("desktop_pool_id") or m.get("poolId") or m.get("pool_id")
        pool_name = m.get("desktopPoolName") or m.get("desktop_pool_name") or m.get("poolName") or m.get("pool_name")
        if want_pool and want_pool not in {str(pool_id or "").lower(), str(pool_name or "").lower()}:
            continue
        seen = last_seen.get((str(pod_id).lower(), str(name).lower()))
        if seen is not None and seen[0] >= since_ms:
            continue
        sid = seen[1] if seen else None
        person = sid_store.get(sid) if sid and sid_store is not None else None
        user = (person or {}).get("sam") or m.get("userName") or m.get("user_name")
        out.append({
            "id": m.get("id") or f"{pod_id}|{name}", "name": name, "state": m.get("state"),
            "podId": pod_id, "pod": m.get("podName") or m.get("pod_name"), "env": m.get("env"),
            "poolId": pool_id, "pool": pool_name, "lastMs": seen[0] if seen else None,
            "sid": sid, "user": user, "displayName": (person or {}).get("display_name"),
        })
    return sorted(out, key=lambda r: (r["lastMs"] is not None, r["lastMs"] or 0, str(r["name"]).lower()))


def idle_machines_csv(rows, fmt):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(("Machine", "State", "Pool", "Pod", "Environment", "Last session", "Last user", "Display name"))
    for r in rows:
        w.writerow((r["name"], r["state"] or "", r["pool"] or r["poolId"] or "", r["pod"] or r["podId"], r["env"] or "",
                    fmt(r["lastMs"]) if r["lastMs"] else "Never recorded", r["user"] or r["sid"] or "", r["displayName"] or ""))
    return "\ufeff" + buf.getvalue()


INACTIVE_COLUMNS = ("Global pool", "User", "Display name", "AD groups", "Last session")


def pool_inactive_csv(pool, rows, fmt):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(INACTIVE_COLUMNS)
    for r in rows or []:
        w.writerow([pool, r["user"], r["displayName"] or "", "; ".join(r["groups"]), fmt(r["lastMs"]) if r["lastMs"] else "Never recorded"])
    return "\ufeff" + buf.getvalue()


GROUP_COLUMNS = ("Global pool", "AD group", "Domain", "Members", "Active members", "% active")


def pool_groups_csv(pool, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(GROUP_COLUMNS)
    for r in rows or []:
        w.writerow([pool, r["name"], r["domain"] or "", f'{r["members"]}+' if r["truncated"] else r["members"], r["active"],
                    "" if r["pctActive"] is None else r["pctActive"]])
    return "\ufeff" + buf.getvalue()


POOL_COLUMNS = ("Global pool", "Type", "Environment", "Local pools", "Users", "Sessions", "Active days", "Peak daily users", "Peak day")
POOL_USER_COLUMNS = ("Global pool", "User", "Display name", "Environment", "Sessions", "Active days", "Last day")


def pools_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(POOL_COLUMNS)
    for r in rows:
        w.writerow([r["name"], r["kind"] or "", r["env"], r["localPools"], r["users"], r["sessions"], r["activeDays"], r["peakUsers"], r["peakDay"]])
    return "\ufeff" + buf.getvalue()


def pool_users_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(POOL_USER_COLUMNS)
    for r in rows:
        w.writerow([r["pool"], r["user"], r["displayName"] or "", r["env"], r["sessions"], r["activeDays"], r["lastDay"]])
    return "\ufeff" + buf.getvalue()


def to_csv(rows, fmt):
    """UTF-8 with BOM (opens in Excel). `fmt` turns epoch ms into the Hub display time."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLUMNS)
    j = "; ".join
    for r in rows:
        w.writerow([r["user"], r["displayName"] or "", r["upn"] or "", r["domain"] or "", r["env"], fmt(r["firstMs"]) or "", fmt(r["lastMs"]) or "",
                    r.get("activeDays", 0), r["sessions"], dur(r["totalS"]), dur(r["avgS"]), dur(r["disconnectedS"]),
                    j(r["desktops"]), j(r["pods"]), j(r["clients"]), j(r["adGroups"]), j(r["entitledDesktops"]), j(r["entitledGlobal"]),
                    j(r["entitledApps"]), j(r["appsUsed"])])
    return "\ufeff" + buf.getvalue()


def _target(s, names):
    def n(i):
        return names.get(i) if names is not None and i else None
    return n(s["ge_id"]) or n(s["pool_id"]) or n(s["farm_id"]) or s["pool_id"] or s["farm_id"]


def session_rows(ledger, sid_users, names, sids, since_ms, fmt, mname=None, now_ms=None):
    """A user's sessions for the User page: newest first. Machine and pool names come from what the Hub already knows (no Horizon call)."""
    out = []
    for s in ledger.user_sessions(sids, since_ms):
        end = s["ended_ms"]
        to = end if end is not None else s["last_seen_ms"]
        apps = json.loads(s["apps"]) if s["apps"] else []
        mach = s["machine"]
        mach = (mname(mach) if mname else None) or (names.get(mach) if names is not None and mach else None) or mach
        out.append({"id": s["sid"], "pod": s["pod_name"], "env": s["env"], "kind": s["kind"], "desktop": ", ".join(apps) if apps else _target(s, names),
                    "machine": mach, "client": s["client"], "clientOs": s["client_os"], "protocol": s["protocol"], "state": s["state"],
                    "startMs": s["from_ms"], "start": fmt(s["from_ms"]), "endMs": end, "toMs": to, "end": fmt(end) if end is not None else None, "open": end is None,
                    "durationS": int(max(0, to - max(s["from_ms"], since_ms)) // 1000), "disconnectedS": int((s["disc_ms"] or 0) // 1000)})
    return out


def machines(sessions, since_ms, now_ms, fmt):
    """One row per machine the user connected to: sessions, time on it (inside the window), longest, first login, last logoff."""
    by = {}
    for s in sessions:
        k = s["machine"] or "-"
        m = by.setdefault(k, {"machine": k, "pod": s["pod"], "env": s["env"], "desktop": s["desktop"], "sessions": 0, "totalS": 0, "longestS": 0,
                              "disconnectedS": 0, "firstMs": None, "lastMs": None, "open": False})
        seg = int(max(0, min(s["toMs"], now_ms) - max(s["startMs"], since_ms)) // 1000)
        m["sessions"] += 1
        m["totalS"] += seg
        m["longestS"] = max(m["longestS"], seg)
        m["disconnectedS"] += s["disconnectedS"]
        m["firstMs"] = s["startMs"] if m["firstMs"] is None else min(m["firstMs"], s["startMs"])
        if s["open"]:
            m["open"] = True
        elif s["endMs"] is not None:
            m["lastMs"] = s["endMs"] if m["lastMs"] is None else max(m["lastMs"], s["endMs"])
    out = []
    for m in by.values():
        out.append({**m, "avgS": int(m["totalS"] / max(1, m["sessions"])), "first": fmt(m["firstMs"]), "last": "Active" if m["open"] else fmt(m["lastMs"])})
    out.sort(key=lambda r: -r["totalS"])
    return out


def _day_bounds(day, zone):
    a = dt.datetime.combine(day, dt.time.min, tzinfo=zone)
    b = dt.datetime.combine(day + dt.timedelta(days=1), dt.time.min, tzinfo=zone)
    return int(a.timestamp() * 1000), int(b.timestamp() * 1000)


def daily(sessions, zone, since_ms, now_ms, fmt):
    """Login, logoff, sessions and time per day and machine (days in the Hub display zone). A session crossing midnight counts on each day it
    touched; its login shows on the day it began and its logoff on the day it ended (Active while open)."""
    by = {}
    for s in sessions:
        start, end = s["startMs"], min(s["toMs"], now_ms)
        lo = max(start, since_ms)
        if end <= lo and not (start >= since_ms):
            continue
        d0 = dt.datetime.fromtimestamp(lo / 1000, zone).date()
        d1 = dt.datetime.fromtimestamp(max(end, lo) / 1000, zone).date()
        d = d0
        while d <= d1:
            ds, de = _day_bounds(d, zone)
            seg = min(end, de) - max(start, ds)
            if seg > 0 or ds <= start < de:
                r = by.setdefault((d.isoformat(), s["machine"] or "-"), {"day": d.isoformat(), "machine": s["machine"] or "-", "pod": s["pod"], "env": s["env"],
                                                                         "sessions": 0, "ms": 0, "loginMs": None, "logoffMs": None, "open": False})
                r["sessions"] += 1
                r["ms"] += max(0, seg)
                if ds <= start < de:
                    r["loginMs"] = start if r["loginMs"] is None else min(r["loginMs"], start)
                if s["open"] and ds <= end <= de:
                    r["open"] = True
                elif s["endMs"] is not None and ds <= s["endMs"] < de:
                    r["logoffMs"] = s["endMs"] if r["logoffMs"] is None else max(r["logoffMs"], s["endMs"])
            d += dt.timedelta(days=1)
    out = [{"day": r["day"], "machine": r["machine"], "pod": r["pod"], "env": r["env"], "sessions": r["sessions"], "totalS": int(r["ms"] // 1000),
            "login": fmt(r["loginMs"]) if r["loginMs"] else None, "logoff": "Active" if r["open"] else (fmt(r["logoffMs"]) if r["logoffMs"] else None),
            "loginMs": r["loginMs"]} for r in by.values()]
    out.sort(key=lambda r: (r["day"], r["loginMs"] or 0), reverse=True)
    return out


def dur(s):
    """Same text as the Hub tables (dur in UserActivity.tsx): 45s, 12m, 9h 20m, 4d 6h."""
    if s is None:
        return ""
    s = int(s)
    if s < 60:
        return f"{s}s"
    m = s // 60
    if m < 60:
        return f"{m}m"
    h = m // 60
    return f"{h}h {m % 60}m" if h < 48 else f"{h // 24}d {h % 24}h"


# columns and text as the User page › History tables, after User / Display name
USER_VIEWS = {
    "sessions": (("User", "Display name", "Start", "End", "Duration", "Disconnected", "Desktop", "Machine", "Pod", "Environment", "Client", "Client OS", "Protocol", "State"),
                 lambda u, r: [u["user"], u["name"], r["start"], "Active" if r["open"] else r["end"], dur(r["durationS"]), dur(r["disconnectedS"]),
                               r["desktop"], r["machine"], r["pod"], r["env"], r["client"], r["clientOs"], r["protocol"], r["state"]]),
    "daily": (("User", "Display name", "Date", "Machine", "Login", "Logoff", "Time", "Sessions", "Pod", "Environment"),
              lambda u, r: [u["user"], u["name"], r["day"], r["machine"], r["login"], r["logoff"], dur(r["totalS"]), r["sessions"], r["pod"], r["env"]]),
    "machines": (("User", "Display name", "Machine", "Sessions", "Time in period", "Average session", "Longest", "Disconnected", "First login", "Last logoff",
                  "Desktop", "Pod", "Environment"),
                 lambda u, r: [u["user"], u["name"], r["machine"], r["sessions"], dur(r["totalS"]), dur(r["avgS"]), dur(r["longestS"]), dur(r["disconnectedS"]),
                               r["first"], r["last"], r["desktop"], r["pod"], r["env"]]),
}


def user_csv(view, user, rows):
    """One user's sessions, machines or daily log as CSV (UTF-8 with BOM). user = {"user", "name"}."""
    cols, row = USER_VIEWS[view]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow(["" if v is None else v for v in row(user, r)])
    return "\ufeff" + buf.getvalue()

def totals(sessions, since_ms, now_ms):
    """Time with at least one session open (overlaps counted once) and the mean session length, both inside the window."""
    iv = sorted((max(s["startMs"], since_ms), min(s["toMs"], now_ms)) for s in sessions)
    union = 0
    cur_a = cur_b = None
    for a, b in iv:
        if b <= a:
            continue
        if cur_b is None or a > cur_b:
            if cur_b is not None:
                union += cur_b - cur_a
            cur_a, cur_b = a, b
        else:
            cur_b = max(cur_b, b)
    if cur_b is not None:
        union += cur_b - cur_a
    each = sum(max(0, min(s["toMs"], now_ms) - max(s["startMs"], since_ms)) for s in sessions)
    return int(union // 1000), int(each / len(sessions) // 1000) if sessions else 0
