"""Active Directory > Entitled Groups. Every AD group entitled to a desktop pool, application pool (and its farm) or global
entitlement on the onboarded pods (Horizon GETs with the read-only service account), its user members from a read-only LDAP search
(direct and transitive, LDAP_MATCHING_RULE_IN_CHAIN), a member count per day and the users added / removed between snapshots.
Only sAMAccountNames are stored. History follows the metric-history retention (HistoryStore.retention_days)."""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import time

from ..db import Db
from .history import HistoryStore

log = logging.getLogger("hhd.adgroups")
POLL_SECONDS = 6 * 3600
PERIODS = (30, 60, 90, 180, 365)

SCHEMA = """
CREATE TABLE IF NOT EXISTS ad_groups(sid TEXT PRIMARY KEY, name TEXT, sam TEXT, domain TEXT, total INTEGER, direct INTEGER, nested INTEGER,
    truncated INTEGER, ents TEXT, seen_at INTEGER, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS ad_group_counts(sid TEXT NOT NULL, day TEXT NOT NULL, at INTEGER NOT NULL, total INTEGER NOT NULL, direct INTEGER NOT NULL,
    PRIMARY KEY(sid, day));
CREATE TABLE IF NOT EXISTS ad_group_members(sid TEXT NOT NULL, sam TEXT NOT NULL, direct INTEGER NOT NULL, PRIMARY KEY(sid, sam));
CREATE TABLE IF NOT EXISTS ad_group_changes(sid TEXT NOT NULL, at INTEGER NOT NULL, day TEXT NOT NULL, sam TEXT NOT NULL, change TEXT NOT NULL,
    direct INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_ad_group_changes ON ad_group_changes(sid, at);
CREATE TABLE IF NOT EXISTS ad_groups_meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS ad_group_member_uh(sid TEXT NOT NULL, uh TEXT NOT NULL, PRIMARY KEY(sid, uh));
"""


def _s(d, *keys):
    for k in keys:
        v = d.get(k) if isinstance(d, dict) else None
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _ids(d):
    v = (d.get("ad_user_or_group_ids") or d.get("ad_users_or_groups") or []) if isinstance(d, dict) else []
    return [x for x in v if isinstance(x, str) and x.strip() and not x.upper().startswith("DN:")]


def domain_of(dn):
    parts = [p.split("=", 1)[1] for p in (dn or "").split(",") if p.strip().upper().startswith("DC=")]
    return ".".join(parts) or None


def pod_entitlements(pod, desk_pools, app_pools, farms, desk_ents, app_ents):
    """sid -> [entitlement row] for one pod's local entitlements. Farms are reached through RDS desktop pools and application pools."""
    farm = {(_s(f, "id") or "").lower(): _s(f, "display_name", "name") for f in farms or []}
    dp = {(_s(p, "id") or "").lower(): p for p in desk_pools or []}
    ap = {(_s(a, "id") or "").lower(): a for a in app_pools or []}
    out = {}
    for kind, ents, idx in (("Desktop", desk_ents, dp), ("Application", app_ents, ap)):
        for e in ents or []:
            rid = _s(e, "id", "desktop_pool_id", "application_pool_id")
            if not rid:
                continue
            item = idx.get(rid.lower()) or {}
            fid = _s(item, "farm_id")
            row = {"type": kind, "name": _s(item, "display_name", "name") or _s(e, "display_name", "name") or "Unnamed", "pod": pod, "scope": pod,
                   "poolId": rid, "farmId": fid, "farm": farm.get((fid or "").lower()) if fid else None, "geId": None}
            for sid in _ids(e):
                out.setdefault(sid.lower(), (sid, []))[1].append(row)
    return out


def global_entitlements(ges_desk, ges_app, desk_ents, app_ents):
    names = {(_s(g, "id") or "").lower(): _s(g, "display_name", "name") for g in (ges_desk or []) + (ges_app or [])}
    out = {}
    for kind, ents in (("Desktop", desk_ents), ("Application", app_ents)):
        for e in ents or []:
            gid = _s(e, "id")
            if not gid:
                continue
            row = {"type": kind, "name": names.get(gid.lower()) or _s(e, "display_name", "name") or "Unnamed", "pod": None, "scope": "Global",
                   "poolId": None, "farmId": None, "farm": None, "geId": gid}
            for sid in _ids(e):
                out.setdefault(sid.lower(), (sid, []))[1].append(row)
    return out


class EntitledGroupStore:
    def __init__(self, db_path, retention_days=lambda: 90, zone=dt.timezone.utc):
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self._retention = retention_days if callable(retention_days) else (lambda: retention_days)
        self.zone = zone
        self.active = None  # from_day -> {user hash} with a session since then (HistoryStore.active_hashes)

    def day(self, at):
        return dt.datetime.fromtimestamp(at, dt.timezone.utc).astimezone(self.zone).strftime("%Y-%m-%d")

    def _q(self, sql, args=()):
        c = self.db.connect()
        try:
            return [dict(r) for r in c.execute(sql, args)]
        finally:
            c.close()

    def meta(self):
        return {r["k"]: r["v"] for r in self._q("SELECT k, v FROM ad_groups_meta")}

    @staticmethod
    def _on_pods(row, keep):
        pods = [row.get("pod")] + list(row.get("pods") or [])
        return any(str(p or "").lower() in keep for p in pods if p)

    def save(self, groups, at, error=None, keep_pods=None, keep_all=False):
        """groups: [{sid, name, sam, domain, members: {sam: direct(bool)} | None (AD read failed: keep the last snapshot), nested, truncated, ents}].
        keep_pods = pods whose read failed or returned nothing this time: their groups stay listed from the last read.
        keep_all = nothing was read at all: the whole last list stays."""
        at = int(at)
        day = self.day(at)
        keep_days = int(self._retention() or 0)  # 0 keeps every day
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("BEGIN")
                keep = {str(p).lower() for p in keep_pods or [] if p}
                kept = {}
                if keep_all or keep:
                    for r in c.execute("SELECT sid, ents FROM ad_groups WHERE active = 1").fetchall():
                        try:
                            rows = json.loads(r["ents"] or "[]")
                        except ValueError:
                            rows = []
                        old_rows = rows if keep_all else [x for x in rows if isinstance(x, dict) and self._on_pods(x, keep)]
                        if old_rows:
                            kept[r["sid"]] = old_rows
                if keep_all:
                    groups = []
                c.execute("UPDATE ad_groups SET active = 0" + (" WHERE sid NOT IN (%s)" % ",".join("?" * len(kept)) if kept else ""), tuple(kept))
                for g in groups:
                    if kept.get(g["sid"].lower()):  # merge the kept pods' rows the new read could not return
                        have = {(x.get("type"), x.get("name"), x.get("pod")) for x in g["ents"]}
                        g = {**g, "ents": list(g["ents"]) + [x for x in kept[g["sid"].lower()] if (x.get("type"), x.get("name"), x.get("pod")) not in have]}
                    sid = g["sid"].lower()
                    old = c.execute("SELECT * FROM ad_groups WHERE sid = ?", (sid,)).fetchone()
                    members = g.get("members")
                    if members is None:
                        if old is not None:
                            c.execute("UPDATE ad_groups SET active = 1, ents = ?, name = COALESCE(name, ?), domain = COALESCE(domain, ?) WHERE sid = ?",
                                      (json.dumps(g["ents"]), g.get("name"), g.get("domain"), sid))
                        elif g.get("listUnknown"):  # an entitled group AD could not read yet is still listed (members unknown)
                            c.execute("INSERT INTO ad_groups(sid, name, sam, domain, total, direct, nested, truncated, ents, seen_at, active) "
                                      "VALUES(?,?,?,?,NULL,NULL,0,0,?,?,1)", (sid, g.get("name"), g.get("sam"), g.get("domain"), json.dumps(g["ents"]), at))
                        continue
                    total, direct = len(members), sum(1 for v in members.values() if v)
                    c.execute("INSERT OR REPLACE INTO ad_groups(sid, name, sam, domain, total, direct, nested, truncated, ents, seen_at, active) "
                              "VALUES(?,?,?,?,?,?,?,?,?,?,1)", (sid, g.get("name"), g.get("sam"), g.get("domain"), total, direct, int(g.get("nested") or 0),
                                                                1 if g.get("truncated") else 0, json.dumps(g["ents"]), at))
                    c.execute("INSERT OR REPLACE INTO ad_group_counts(sid, day, at, total, direct) VALUES(?,?,?,?,?)", (sid, day, at, total, direct))
                    prev = {r["sam"].lower(): (r["sam"], bool(r["direct"])) for r in c.execute("SELECT sam, direct FROM ad_group_members WHERE sid = ?", (sid,))}
                    cur = {k.lower(): (k, bool(v)) for k, v in members.items()}
                    if old is not None and not g.get("truncated") and not old["truncated"]:  # first snapshot is the baseline
                        for k in cur.keys() - prev.keys():
                            c.execute("INSERT INTO ad_group_changes(sid, at, day, sam, change, direct) VALUES(?,?,?,?,?,?)", (sid, at, day, cur[k][0], "added", int(cur[k][1])))
                        for k in prev.keys() - cur.keys():
                            c.execute("INSERT INTO ad_group_changes(sid, at, day, sam, change, direct) VALUES(?,?,?,?,?,?)", (sid, at, day, prev[k][0], "removed", int(prev[k][1])))
                    c.execute("DELETE FROM ad_group_members WHERE sid = ?", (sid,))
                    c.executemany("INSERT INTO ad_group_members(sid, sam, direct) VALUES(?,?,?)", [(sid, s, int(d)) for s, d in cur.values()])
                    if g.get("uhs") is not None:  # member user SIDs as one-way hashes only (Active 7d / 30d)
                        c.execute("DELETE FROM ad_group_member_uh WHERE sid = ?", (sid,))
                        c.executemany("INSERT OR IGNORE INTO ad_group_member_uh(sid, uh) VALUES(?,?)", [(sid, h) for h in sorted(set(g["uhs"]))])
                if keep_days > 0:
                    cutoff_day = self.day(at - keep_days * 86400)
                    c.execute("DELETE FROM ad_group_counts WHERE day < ?", (cutoff_day,))
                    c.execute("DELETE FROM ad_group_changes WHERE at < ?", (at - keep_days * 86400,))
                c.execute("DELETE FROM ad_group_members WHERE sid IN (SELECT sid FROM ad_groups WHERE active = 0)")
                c.execute("DELETE FROM ad_group_member_uh WHERE sid IN (SELECT sid FROM ad_groups WHERE active = 0)")
                c.execute("DELETE FROM ad_groups WHERE active = 0 AND sid NOT IN (SELECT DISTINCT sid FROM ad_group_counts)")
                meta = [("atUnix", str(at)), ("error", error or "")]
                if not keep_all and (not error or any(g.get("members") is not None for g in groups)):
                    meta.append(("okAtUnix", str(at)))  # Updated = the last read that returned members, not the last attempt
                for k, v in meta:
                    c.execute("INSERT OR REPLACE INTO ad_groups_meta(k, v) VALUES(?, ?)", (k, v))
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
            finally:
                c.close()

    def _count_at(self, sid, day):
        r = self._q("SELECT total FROM ad_group_counts WHERE sid = ? AND day <= ? ORDER BY day DESC LIMIT 1", (sid, day))
        return r[0]["total"] if r else None

    def _delta(self, g, now, days):
        base = self._count_at(g["sid"], self.day(now - days * 86400))
        return None if base is None or g["total"] is None else g["total"] - base

    def _active_sets(self, now):
        if self.active is None:
            return None, None
        try:
            return self.active(self.day(now - 6 * 86400)), self.active(self.day(now - 29 * 86400))
        except Exception as ex:  # noqa: BLE001
            log.debug("Active users unavailable: %s", ex)
            return None, None

    def rows(self, now=None, pool=None, farm=None, env=None, pod=None, ge=None):
        """Active entitled groups. `pool` / `farm` (Horizon id, any case) keeps only the groups entitled to it; `via` names what.
        `env` / `pod` keep the groups entitled to something there; active7 / active30 = distinct members with a session."""
        now = now or time.time()
        out = []
        pool, farm, env, pod, ge = (pool or "").lower(), (farm or "").lower(), (env or "").lower(), (pod or "").lower(), (ge or "").lower()
        a7, a30 = self._active_sets(now)
        uhs = {}
        if a7 is not None:
            for r in self._q("SELECT sid, uh FROM ad_group_member_uh"):
                uhs.setdefault(r["sid"], set()).add(r["uh"])
        for g in self._q("SELECT * FROM ad_groups WHERE active = 1"):
            ents = json.loads(g["ents"] or "[]")
            if env and not any(str(e.get("env") or "").lower() == env for e in ents):
                continue
            if pod and not any(str(e.get("pod") or "").lower() == pod or pod in [str(x).lower() for x in e.get("pods") or []] for e in ents):
                continue
            via = None
            if pool or farm or ge:
                hit = [e for e in ents if (pool and str(e.get("poolId") or "").lower() == pool) or (farm and str(e.get("farmId") or "").lower() == farm)
                       or (ge and str(e.get("geId") or "").lower() == ge)]
                if not hit:
                    continue
                via = sorted({e.get("name") or "" for e in hit} - {""}, key=str.lower)
            desk = sorted({e["name"] for e in ents if e["type"] == "Desktop"}, key=str.lower)
            apps = sorted({e["name"] for e in ents if e["type"] == "Application"}, key=str.lower)
            mine = uhs.get(g["sid"])
            known = g["total"] is not None
            out.append({"sid": g["sid"], "name": g["name"] or g["sam"] or g["sid"], "domain": g["domain"], "members": g["total"], "direct": g["direct"],
                        "nested": g["nested"], "membership": ("Transitive" if g["nested"] else "Direct") if known else None, "truncated": bool(g["truncated"]),
                        "change7": self._delta(g, now, 7), "change30": self._delta(g, now, 30), "desktops": desk, "apps": apps,
                        "active7": (len(mine & a7) if mine else 0) if a7 is not None and known else None,
                        "active30": (len(mine & a30) if mine else 0) if a30 is not None and known else None,
                        "entitledCount": len({(e.get("type"), e.get("scope"), e.get("name")) for e in ents}),
                        "envs": sorted({e.get("env") for e in ents if e.get("env")}),
                        "pods": sorted({e.get("pod") for e in ents if e.get("pod")}, key=str.lower),
                        "geIds": sorted({str(e.get("geId")).lower() for e in ents if e.get("geId")}),
                        "desktopCount": len(desk), "appCount": len(apps), **({"via": via} if via is not None else {})})
        out.sort(key=lambda r: (r["name"] or "").lower())
        return out

    def detail(self, sid, days=30, now=None):
        now = now or time.time()
        sid = (sid or "").lower()
        g = next(iter(self._q("SELECT * FROM ad_groups WHERE sid = ?", (sid,))), None)
        if g is None:
            return None
        counts = self._q("SELECT day, at, total, direct FROM ad_group_counts WHERE sid = ? ORDER BY day", (sid,))
        keep = int(self._retention() or 0) or max(PERIODS)
        periods = []
        for p in [d for d in PERIODS if d <= keep] or [keep]:
            r = self._q("SELECT change, COUNT(*) AS n FROM ad_group_changes WHERE sid = ? AND at >= ? GROUP BY change", (sid, int(now - p * 86400)))
            n = {x["change"]: x["n"] for x in r}
            periods.append({"days": p, "added": n.get("added", 0), "removed": n.get("removed", 0), "net": n.get("added", 0) - n.get("removed", 0),
                            "delta": self._delta(g, now, p)})
        changes = self._q("SELECT at, sam, change, direct FROM ad_group_changes WHERE sid = ? AND at >= ? ORDER BY at DESC, sam COLLATE NOCASE LIMIT 2000",
                          (sid, int(now - days * 86400)))
        ents = json.loads(g["ents"] or "[]")
        key = lambda e: ((e.get("scope") or "").lower(), (e.get("name") or "").lower())
        return {"sid": g["sid"], "name": g["name"] or g["sam"], "sam": g["sam"], "domain": g["domain"], "members": g["total"], "direct": g["direct"],
                "nested": g["nested"], "membership": "Transitive" if g["nested"] else "Direct", "truncated": bool(g["truncated"]), "active": bool(g["active"]),
                "series": [{"t": c["at"] * 1000, "total": c["total"], "direct": c["direct"]} for c in counts], "periods": periods, "days": days,
                "changes": changes, "desktops": sorted([e for e in ents if e["type"] == "Desktop"], key=key),
                "apps": sorted([e for e in ents if e["type"] == "Application"], key=key), "retentionDays": keep}


class EntitledGroupsCollector:
    """Read-only: Horizon GETs per onboarded pod + one LDAP search. Runs every POLL_SECONDS (more than once a day)."""

    DESK_POOLS = ("/rest/inventory/v1/desktop-pools",)
    APP_POOLS = tuple(f"/rest/inventory/v{v}/application-pools" for v in (6, 5, 4, 3, 2, 1))
    FARMS = ("/rest/inventory/v3/farms", "/rest/inventory/v2/farms", "/rest/inventory/v1/farms")
    DESK_ENTS = ("/rest/entitlements/v1/desktop-pools", "/rest/inventory/v1/desktop-entitlements")
    APP_ENTS = ("/rest/entitlements/v1/application-pools", "/rest/inventory/v1/application-entitlements")
    GE_DESK = ("/rest/config/v2/ge-desktop-entitlements", "/rest/config/v1/ge-desktop-entitlements", "/rest/inventory/v1/global-desktop-entitlements")
    GE_APP = ("/rest/config/v1/ge-application-entitlements", "/rest/inventory/v1/global-application-entitlements")
    GE_DESK_ENTS = ("/rest/entitlements/v1/global-desktop-entitlements", "/rest/external/v1/global-desktop-entitlements")
    GE_APP_ENTS = ("/rest/entitlements/v1/global-application-entitlements", "/rest/external/v1/global-application-entitlements")

    def __init__(self, store, service_account, horizon, ad_run, domain, now=time.time, targets=None, domains=None):
        """`targets` (async, optional): the monitored pods, each signed in through its acting primary (reach resolve_targets);
        without it the onboarded poll servers are read. `domains` (optional): every enabled bind domain, the default first."""
        self.store, self._sa, self.horizon, self.ad_run = store, service_account, horizon, ad_run
        self._domain = domain if callable(domain) else (lambda: domain)
        self._domains = domains
        self._targets = targets
        self._now = now
        self.running = False
        self.last = {}

    async def _get(self, server, token, paths):
        for p in paths:
            try:
                raw = await self.horizon.get_paged(server, token, p, 1000, 200)
                if raw:
                    return raw
            except Exception as ex:  # noqa: BLE001
                log.debug("Entitled groups GET %s failed: %s", p, ex)
        return []

    async def _pod_parts(self, name, env, server, tok):
        part = pod_entitlements(name, await self._get(server, tok, self.DESK_POOLS), await self._get(server, tok, self.APP_POOLS),
                                await self._get(server, tok, self.FARMS), await self._get(server, tok, self.DESK_ENTS), await self._get(server, tok, self.APP_ENTS))
        for _sid, rows in part.values():
            for r in rows:
                r["env"] = env
        return part

    async def _global_parts(self, server, tok, key, env, pods):
        ge = global_entitlements(await self._get(server, tok, self.GE_DESK), await self._get(server, tok, self.GE_APP),
                                 await self._get(server, tok, self.GE_DESK_ENTS), await self._get(server, tok, self.GE_APP_ENTS))
        for _sid, rows in ge.values():
            for r in rows:
                r["fed"], r["env"], r["pods"] = key, env, pods
        return ge

    async def _from_targets(self, targets):
        """Every monitored pod (through its own primary), each CPA federation's global entitlements once."""
        from ..reach.core import env_of
        from ..reach.federations import fed_key, fed_pods
        merged, errors, feds, per = {}, [], set(), {}
        names = {str(t.pod_id or "").lower(): t.pod_name for t in targets}
        for t in targets:
            if not getattr(t, "connected", False):
                errors.append(f"{t.pod_name or t.pod_id}: not signed in")
                continue
            env = env_of(t.pod_name, t.server)
            try:
                parts = [await self._pod_parts(t.pod_name or t.pod_id, env, t.server, t.token)]
                ids = await fed_pods(self.horizon, t.server, t.token)
                key = fed_key(ids, t.pod_id, t.server)
                if key not in feds:  # once per federation; ids stay per federation (never merged across federations)
                    feds.add(key)
                    parts.append(await self._global_parts(t.server, t.token, key, env, sorted(names.get(i, i) for i in ids) or [t.pod_name]))
            except Exception as ex:  # noqa: BLE001
                errors.append(f"{t.pod_name or t.pod_id}: {type(ex).__name__}")
                continue
            n = 0
            for part in parts:
                for k, (sid, rows) in part.items():
                    merged.setdefault(k, (sid, []))[1].extend(rows)
                    n += 1
            per[t.pod_name or t.pod_id] = n
        self.last = {"pods": per, "federations": len(feds)}
        return merged, errors

    async def entitlements(self):
        if self._targets is not None:
            try:
                targets = await self._targets()
            except Exception as ex:  # noqa: BLE001
                return {}, [f"Monitored pods unavailable ({type(ex).__name__})."]
            if targets is not None:
                return await self._from_targets(list(targets))
        from ..reach.federations import fed_key, fed_pods
        sa = self._sa() if callable(self._sa) else self._sa
        merged, seen, errors, feds = {}, set(), [], set()
        if sa is None:
            return merged, ["No Horizon service account."]
        for server in sa.poll_servers():
            s, e = await sa.token(server)
            if s is None:
                errors.append(e or "sign-in failed")
                continue
            tok = s.access_token
            pod = await self.horizon.resolve_local_pod(server, tok) or (None, None)
            key = (pod[0] or server).lower()
            if key in seen:
                continue
            seen.add(key)
            name = pod[1] or server.split("//")[-1].split(":")[0].split(".")[0]
            parts = [await self._pod_parts(name, None, server, tok)]
            ids = await fed_pods(self.horizon, server, tok)
            fk = fed_key(ids, pod[0], server) if ids else "fed:?"  # without CPA details: the first pod's global entitlements only
            if fk not in feds:
                feds.add(fk)
                parts.append(await self._global_parts(server, tok, fk, None, [name]))
            for part in parts:
                for k, (sid, rows) in part.items():
                    merged.setdefault(k, (sid, []))[1].extend(rows)
        return merged, errors

    def _domain_list(self):
        default = (self._domain() or "").strip()
        out = [default] if default else []
        try:
            for d in (self._domains() if callable(self._domains) else self._domains) or []:
                d = (d or "").strip()
                if d and d.lower() not in [x.lower() for x in out]:
                    out.append(d)
        except Exception as ex:  # noqa: BLE001
            log.debug("Bind domains unavailable: %s", ex)
        return out

    async def _lookup(self, sids, domains):
        """Each SID is looked up domain by domain (default first) until one has it. -> (found {sid: (entry, domain)}, users {sid: (sam, domain)}, ok, errors)"""
        pending = {s.lower(): s for s in sids}
        found, users, ok, errs = {}, {}, False, [] if domains else ["No AD domain is configured."]
        for d in domains:
            if not pending:
                break
            r = await asyncio.to_thread(self.ad_run, {"op": "groupmembers", "domain": d, "sids": list(pending.values())})
            if not (r or {}).get("ok"):
                errs.append((r or {}).get("error") or "AD lookup failed.")
                continue
            ok = True
            for k, v in ((r or {}).get("found") or {}).items():
                k = str(k).lower()
                if not isinstance(v, dict) or k not in pending:
                    continue
                if v.get("user"):
                    users[k] = (v.get("sam"), d)
                    pending.pop(k, None)
                elif not v.get("error"):
                    found[k] = (v, d)
                    pending.pop(k, None)
        return found, users, ok, errs

    @staticmethod
    def _short(domain):
        return (domain or "").split(".")[0].upper()

    async def refresh(self):
        if self.running:
            return False
        self.running = True
        try:
            ents, errors = await self.entitlements()
            at = self._now()
            if not ents:
                # nothing read from any pod is a failed read, not "no groups": the last list stays and Updated does not move
                self.store.save([], at, "; ".join(errors) or "No entitlements were read from any pod; the last list is kept.", keep_all=True)
                return True
            per = (self.last or {}).get("pods") or {}
            keep_pods = {p for p, n in per.items() if not n} | {e.split(":")[0].strip() for e in errors if ":" in e}
            domains = self._domain_list()
            found, users, ok, errs = await self._lookup([v[0] for v in ents.values()], domains)
            # members from another domain (foreign security principals in the chain), resolved in their own domain
            foreign = {x.lower(): x for v, _d in found.values() for x in v.get("foreign") or [] if isinstance(x, str) and x}
            ffound, fusers = {}, {}
            if foreign and len(domains) > 1:
                ffound, fu, _ok, _e = await self._lookup(list(foreign.values()), domains)
                fusers = {k: f"{self._short(d)}\\{sam}" for k, (sam, d) in fu.items() if sam}
            groups = []
            for k, (sid, rows) in ents.items():
                hit = found.get(k)
                if k in users or (hit is None and ok and not errs):
                    continue  # a user entitled directly (or not a group in any bound domain)
                if hit is None or hit[0].get("error"):  # a domain could not be read: listed, members unknown
                    # listed with members unknown only when another domain answered (this SID's domain could not be read);
                    # when AD could not be read at all, users can't be told from groups: only groups already known stay
                    groups.append({"sid": sid, "ents": rows, "members": None, "listUnknown": ok})
                    continue
                f, dom = hit
                direct = {x.lower() for x in f.get("direct") or [] if x}
                members = {x: (x.lower() in direct) for x in (f.get("transitive") or []) if x}
                for x in f.get("direct") or []:
                    if x:
                        members.setdefault(x, True)
                uhs = [HistoryStore.user_hash(x) for x in f.get("transitiveSids") or [] if x]
                for fs in f.get("foreign") or []:
                    fl = (fs or "").lower()
                    if fl in fusers:
                        members.setdefault(fusers[fl], False)
                        uhs.append(HistoryStore.user_hash(fs))
                    elif fl in ffound:
                        fg, fd = ffound[fl]
                        for x in fg.get("transitive") or []:
                            if x:
                                members.setdefault(f"{self._short(fd)}\\{x}", False)
                        uhs.extend(HistoryStore.user_hash(x) for x in fg.get("transitiveSids") or [] if x)
                groups.append({"sid": sid, "name": f.get("name") or f.get("sam"), "sam": f.get("sam"), "domain": domain_of(f.get("dn")) or dom,
                               "members": members, "uhs": uhs, "nested": f.get("nestedGroups") or 0, "truncated": f.get("truncated"), "ents": rows})
            err = None if ok else (errs[0] if errs else "AD lookup failed.")
            if keep_pods:
                errors = errors + [f"{', '.join(sorted(keep_pods))}: nothing read; last list kept"]
            self.store.save(groups, at, "; ".join(x for x in [err] + errors if x) or None, keep_pods=keep_pods)
            return True
        finally:
            self.running = False

    async def run(self, every=POLL_SECONDS, first_delay=120):
        await asyncio.sleep(first_delay)
        while True:
            try:
                await self.refresh()
            except Exception as ex:  # noqa: BLE001
                log.warning("Entitled groups poll failed: %s", type(ex).__name__)
            await asyncio.sleep(every)
