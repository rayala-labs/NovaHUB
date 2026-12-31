"""The Monitoring health rules engine. One declarative file (monitoring_rules.json) says, per rule:
what is collected and from where, which node levels count as failing, how nodes are grouped and an ordered list of
levels [{status, when, userImpact}] checked top to bottom (first match wins, no match = operational).

Site roles: every rule is scored per site (a Horizon site discovered from the onboarded pods). The site's role
(Primary site or Secondary (DR) site, assigned per site in Monitoring > Settings; unassigned = primary) picks `levels` or
`secondaryLevels`. A secondary-site result is capped at policy.sites.secondaryCap and is Informational (Teams only) unless
the matched level carries a userImpact. Rules with followPrimaryWhenDown (Connection Server, gateway) keep the secondary
site Informational while the primary site is available (or its state is unknown) and score it with the primary levels,
to Monitoring, when the primary site is not available. Every site
down (policy.sites.allSitesDown) = Major outage. A site whose data could not be read is Unknown, never Operational.

`when` grammar: "clause [and clause ...] [or clause [and clause ...] ...]" ("and" binds tighter than "or"), clause =
"var op value", value = a whole number or another var, op = >= > <= < == !=. Vars, node rules: total, healthy, bad,
down, warn, unknown, maint, badPct. Pool rules: found, enabled, metrics, free, freeNow, headroom, total, freePct, provErrors.

Policy: a major_outage level must say what the user impact is (userImpact). Edits from the UI (levels,
secondaryLevels, ignore) are stored as overrides in SQLite and win over the file; everything else is read as shipped.
"""
from __future__ import annotations

import copy
import json
import os
import re
import threading

from ..db import Db
from ..reach.core import AV_NA, AV_OK, DOWN, OK, WARN

OPERATIONAL, DEGRADED, PARTIAL, MAJOR = "operational", "degraded_performance", "partial_outage", "major_outage"
UNKNOWN = "unknown"
STATUSES = (OPERATIONAL, DEGRADED, PARTIAL, MAJOR)
RANK = {s: i for i, s in enumerate(STATUSES)}
LABEL = {OPERATIONAL: "Operational", DEGRADED: "Degraded performance", PARTIAL: "Partial outage", MAJOR: "Major outage", UNKNOWN: "Unknown"}
VARS = {"nodes": ("total", "healthy", "bad", "down", "warn", "unknown", "maint", "badPct"),
        "pool": ("found", "enabled", "metrics", "free", "freeNow", "headroom", "total", "freePct", "freeNowPct", "provErrors")}
VAR_TEXT = {"total": "{units} counted", "healthy": "healthy {units}", "bad": "failing {units}", "down": "{units} down",
            "warn": "{units} in warning", "unknown": "{units} with no data", "maint": "{units} in maintenance", "badPct": "% of {units} failing",
            "found": "mapped pools found", "enabled": "enabled pools", "metrics": "pools reporting capacity", "free": "desktops users can get",
            "freeNow": "desktops free right now", "headroom": "desktops that can still be provisioned", "freePct": "% desktops free", "freeNowPct": "% desktops free right now",
            "provErrors": "pools with a provisioning error"}
OPS = {">=": lambda a, b: a >= b, ">": lambda a, b: a > b, "<=": lambda a, b: a <= b, "<": lambda a, b: a < b,
       "==": lambda a, b: a == b, "!=": lambda a, b: a != b}
LEVEL_NAMES = {"ok": OK, "warn": WARN, "down": DOWN, "unknown": "unknown"}
GROUPS = ("site", "cluster", "farm", "all")
ROLES = ("primary", "secondary")
EDITABLE = ("levels", "secondaryLevels", "ignore", "lowWater")  # lowWater = optional pool low-water Degraded (off by default)
FILE = os.path.join(os.path.dirname(__file__), "monitoring_rules.json")
_CLAUSE = re.compile(r"^\s*([A-Za-z]+)\s*(>=|<=|==|!=|>|<)\s*([A-Za-z]+|-?\d+)\s*$")
_cache = None


def shipped():
    """The rules file as shipped (deep copy, safe to change)."""
    global _cache
    if _cache is None:
        with open(FILE, encoding="utf-8") as f:
            _cache = json.load(f)
    return copy.deepcopy(_cache)


def policy(rules=None):
    return (rules or shipped()).get("policy") or {}


def parse_when(text, typ):
    """'bad >= 2 and healthy > 0 or down == total' -> [[('bad','>=',2), ('healthy','>',0)], [('down','==','total')]]
    ("and" binds tighter than "or"). Raises ValueError with a plain message."""
    allowed = VARS[typ]
    text = str(text or "").strip()
    if not text:
        raise ValueError("Condition is empty.")
    out = []
    for alt in re.split(r"\s+or\s+", text):
        conj = []
        for part in re.split(r"\s+and\s+", alt):
            m = _CLAUSE.match(part)
            if not m:
                raise ValueError(f"Can't read '{part.strip()}'. Use: name op number, e.g. bad >= 2 (join with and / or).")
            var, op, rhs = m.group(1), m.group(2), m.group(3)
            if var not in allowed:
                raise ValueError(f"Unknown value '{var}'. Use one of: {', '.join(allowed)}.")
            if not re.fullmatch(r"-?\d+", rhs) and rhs not in allowed:
                raise ValueError(f"Unknown value '{rhs}'. Use a number or one of: {', '.join(allowed)}.")
            conj.append((var, op, int(rhs) if re.fullmatch(r"-?\d+", rhs) else rhs))
        out.append(conj)
    return out


def matches(parsed, v):
    val = lambda x: v.get(x, 0) if isinstance(x, str) else x  # noqa: E731
    return any(all(OPS[op](v.get(var, 0), val(rhs)) for var, op, rhs in conj) for conj in parsed)


def clean_levels(levels, typ, what="levels", cap=PARTIAL):
    """Validate an edited levels list. Returns (clean, None) or (None, error)."""
    if not isinstance(levels, list) or len(levels) > 10:
        return None, f"{what}: give a list of up to 10 levels."
    out = []
    for i, lv in enumerate(levels, 1):
        if not isinstance(lv, dict):
            return None, f"{what} row {i}: not a level."
        st = lv.get("status")
        if st not in STATUSES:
            return None, f"{what} row {i}: status must be one of {', '.join(STATUSES)}."
        try:
            parse_when(lv.get("when"), typ)
        except ValueError as ex:
            return None, f"{what} row {i}: {ex}"
        impact = str(lv.get("userImpact") or "").strip()[:300]
        if st == MAJOR and not impact:
            return None, f"{what} row {i}: Major outage needs a user impact (why users are or may be cut off)."
        if what == "secondaryLevels" and RANK[st] > RANK[cap]:
            return None, f"{what} row {i}: a secondary site is capped at {LABEL[cap]} (policy.sites.secondaryCap)."
        row = {"status": st, "when": " ".join(str(lv["when"]).split())}
        if impact:
            row["userImpact"] = impact
        out.append(row)
    return out, None


def clean_override(key, patch, base):
    if key not in base["rules"]:
        return None, f"Unknown rule '{key}'."
    if not isinstance(patch, dict):
        return None, "Send an object."
    typ, out = base["rules"][key]["type"], {}
    for k in EDITABLE:
        if k not in patch:
            continue
        if k == "lowWater":
            v = patch[k]
            if not isinstance(v, dict):
                return None, "lowWater: give {enabled, pct}."
            try:
                pct = int(v.get("pct", 5))
            except (TypeError, ValueError):
                return None, "lowWater: pct must be a whole number 1-50."
            if not 1 <= pct <= 50:
                return None, "lowWater: pct must be 1-50."
            if base["rules"][key]["type"] != "pool":
                return None, "lowWater applies to pool rules only."
            out[k] = {"enabled": bool(v.get("enabled")), "pct": pct, "status": DEGRADED}
            continue
        if k == "ignore":
            v = patch[k]
            if not isinstance(v, list) or len(v) > 50:
                return None, "ignore: give a list of up to 50 names."
            out[k] = sorted({_short(str(x).strip())[:100] for x in v if str(x).strip()})
        else:
            lv, err = clean_levels(patch[k], typ, k, (base.get("policy") or {}).get("sites", {}).get("secondaryCap", PARTIAL))
            if err:
                return None, f"{key}: {err}"
            out[k] = lv
    return out, None


def merge(base, overrides):
    eff = copy.deepcopy(base)
    for k, ov in (overrides or {}).items():
        if k in eff["rules"]:
            for f in EDITABLE:
                if f in ov:
                    eff["rules"][k][f] = copy.deepcopy(ov[f])
            eff["rules"][k]["edited"] = sorted(f for f in EDITABLE if f in ov)
    return eff


class RuleStore:
    """Overrides (UI edits) on top of the shipped file. Table notify_rules(rule, v JSON)."""

    def __init__(self, db_path):
        self.db = Db(db_path)
        self.db.script("CREATE TABLE IF NOT EXISTS notify_rules (rule TEXT PRIMARY KEY, v TEXT NOT NULL);")
        self._lock = threading.Lock()
        self._eff = None

    def overrides(self):
        c = self.db.connect()
        try:
            return {r["rule"]: json.loads(r["v"]) for r in c.execute("SELECT rule, v FROM notify_rules")}
        finally:
            c.close()

    def effective(self):
        with self._lock:
            if self._eff is None:
                self._eff = merge(shipped(), self.overrides())
            return self._eff

    def put(self, key, patch):
        """Returns (effective rule, changes, error)."""
        base = shipped()
        clean, err = clean_override(key, patch, base)
        if err:
            return None, None, err
        cur = {f: v for f, v in self.overrides().get(key, {}).items() if f in EDITABLE}  # only the editable fields count; other stored fields are dropped
        new = dict(cur, **clean)
        # an edit identical to the shipped value is not an override
        new = {f: v for f, v in new.items() if v != base["rules"][key].get(f)}
        with self.db.lock:
            c = self.db.connect()
            try:
                if new:
                    c.execute("INSERT INTO notify_rules(rule, v) VALUES(?,?) ON CONFLICT(rule) DO UPDATE SET v=excluded.v", (key, json.dumps(new)))
                else:
                    c.execute("DELETE FROM notify_rules WHERE rule=?", (key,))
            finally:
                c.close()
        with self._lock:
            self._eff = None
        changes = {f: clean[f] for f in clean if clean[f] != cur.get(f, base["rules"][key].get(f))}
        return self.effective()["rules"][key], changes, None

    def reset(self, key=None, field=None):
        """Reset one field of one rule, one whole rule, or (key None) every rule back to the shipped file."""
        if key and field:
            cur = {f: v for f, v in self.overrides().get(key, {}).items() if f in EDITABLE and f != field}
            with self.db.lock:
                c = self.db.connect()
                try:
                    if cur:
                        c.execute("INSERT INTO notify_rules(rule, v) VALUES(?,?) ON CONFLICT(rule) DO UPDATE SET v=excluded.v", (key, json.dumps(cur)))
                    else:
                        c.execute("DELETE FROM notify_rules WHERE rule=?", (key,))
                finally:
                    c.close()
            with self._lock:
                self._eff = None
            return
        return self._reset_all(key)

    def _reset_all(self, key=None):
        with self.db.lock:
            c = self.db.connect()
            try:
                if key:
                    c.execute("DELETE FROM notify_rules WHERE rule=?", (key,))
                else:
                    c.execute("DELETE FROM notify_rules")
            finally:
                c.close()
        with self._lock:
            self._eff = None




# ---------------------------------------------------------------- scoring
def _short(n):
    """Short host name, lower-case: 'HOST01.example.com' -> 'host01'."""
    return (n or "").strip().split(".")[0].lower()


def _match(pattern, name):
    t, n = str(pattern or "").lower(), (name or "").lower()
    return n.startswith(t[:-1]) if t.endswith("*") else bool(t) and t in n


def role_of(pod_name, pol=None, overrides=None):
    """Site role of a pod: Monitoring > Settings override, else policy.sites.default patterns, else policy.sites.unmatched."""
    sites = (pol if pol is not None else policy()).get("sites") or {}
    for k, v in (overrides or {}).items():
        if v in ROLES and (k or "").lower() == (pod_name or "").lower():
            return v
    for d in sites.get("default") or []:
        if _match(d.get("match"), pod_name) and d.get("role") in ROLES:
            return d["role"]
    return sites.get("unmatched", "primary")


def is_restricted(pod_name):
    from ..reach.core import is_restricted as _is_restricted
    return _is_restricted(pod_name)


def _pod(p):
    return (p.get("infra") or {}).get("podName") or (p.get("site") or "pod")


def _cover(p, kind, cap_key=None):
    """(rows, gap) for one pod. gap is None when the data was read; otherwise the reason it is Unknown."""
    if cap_key:
        c = (p.get("capacity") or {}).get(cap_key)
        if not c:
            return [], "not reported"
        if c.get("availability") != AV_OK:
            return ([], None) if c.get("availability") == AV_NA else ([], c.get("note") or f"data {c.get('availability') or 'missing'}")
        return list(c.get("items") or []), None
    secs = [s for s in (p.get("infra") or {}).get("sections") or [] if s.get("kind") == kind]
    ok = [s for s in secs if s.get("availability") == AV_OK]
    if ok:
        return [r for s in ok for r in s.get("rows") or []], None
    if secs and all(s.get("availability") == AV_NA for s in secs):
        return [], None
    if secs:
        return [], secs[0].get("note") or f"data {secs[0].get('availability')}"
    return [], "not reported"


def _cover_all(p, rule):
    """A rule may read several sections (e.g. SAML + TrueSSO, or every certificate holder). No data only when none was read."""
    kinds = rule.get("sections") or [rule["section"]]
    if len(kinds) == 1:
        return _cover(p, kinds[0])
    items, gaps, missing = [], [], 0
    for k in kinds:
        got, gap = _cover(p, k)
        items += got
        if gap == "not reported":
            missing += 1
        elif gap:
            gaps.append(gap)
    if items:
        return items, None
    if missing == len(kinds):
        return [], "not reported"
    return [], (gaps[0] if gaps else None)


def cert_level(days, warn_days=30):
    if not isinstance(days, (int, float)) or isinstance(days, bool):
        return None
    return DOWN if days < 0 else WARN if days <= warn_days else OK


def _farm_rows(rule, p):
    farms, gap = _cover(p, None, "farms")
    if gap:
        return [], gap
    hosts, hgap = _cover(p, None, "rdsHosts")
    u = rule.get("usableHost") or {}
    states = {s.upper() for s in u.get("states") or ["AVAILABLE", "CONNECTED"]}
    bad_flags = set(u.get("unusableFlags") or ["disabled", "full", "blocked"])
    out = []
    for f in farms:
        mine = [h for h in hosts if f.get("id") is not None and str(h.get("farmId") or "").lower() == str(f["id"]).lower()]
        usable = sum(1 for h in mine if h.get("enabled") is not False and str(h.get("state") or "").upper() in states
                     and not ({x.get("code") for x in h.get("flags") or []} & bad_flags))
        n = len(mine) if not hgap else int(f.get("hosts") or 0)
        if f.get("enabled") is False or f.get("level") == DOWN or (not hgap and n > 0 and usable == 0):
            lvl = DOWN
        elif hgap:
            lvl = f.get("level")
        elif n == 0 or usable < n:
            lvl = WARN
        else:
            lvl = OK
        out.append({"name": f.get("name"), "level": lvl, "usable": None if hgap else usable, "hosts": n,
                    "checks": {"usable": None if hgap else usable, "hosts": n, "enabled": f.get("enabled") is not False,
                               "why": ("farm disabled" if f.get("enabled") is False else f"{usable}/{n} hosts usable" if not hgap else "host list not read")}})
    return out, None


def node_rows(rule, pods, pol=None, overrides=None):
    """([{name, pod, role, level, group, maint}], [gap {pod, role, why}], excluded) for a nodes rule."""
    ign = {_short(x) for x in rule.get("ignore") or []}
    score_soon = ((pol or {}).get("certificates") or {}).get("scoreExpiringSoon", False)
    rows, gaps, excluded = [], [], []
    for p in pods:
        pod = _pod(p)
        role = role_of(pod, pol, overrides) if rule.get("roleApplies", True) else "primary"
        if rule["section"] == "farms":
            items, gap = _farm_rows(rule, p)
        else:
            items, gap = _cover_all(p, rule)
            if gap is None and not items and rule["section"] != "svcacct" and not rule.get("sections") and any(
                    s.get("kind") == rule["section"] and s.get("availability") == AV_OK for s in (p.get("infra") or {}).get("sections") or []):
                gap = "the Connection Server returned 0 nodes (treated as no data, not as an outage)"
        if gap:
            gaps.append({"pod": pod, "role": role, "why": gap})
            continue
        for r in items:
            if _short(r.get("name")) in ign:
                excluded.append(r.get("name"))
                continue
            lvl = r.get("level") if score_soon else (r.get("baseLevel") or r.get("level"))
            if rule.get("certOnly"):  # certificates check: only the certificate's days left count
                lvl = cert_level(r.get("certDaysLeft"), rule.get("certWarnDays", 30))
                if lvl is None:
                    continue
            maint = bool(rule.get("excludeMaintenance") and ((r.get("metrics") or {}).get("maintenance") is True or r.get("maint")))
            rows.append({"name": r.get("name"), "pod": pod, "role": role, "level": lvl, "group": r.get("group"), "maint": maint,
                         "checks": _checks(rule, r, lvl), "type": r.get("kind") or rule["section"]})  # ignore type for the detail action
            if r.get("ignored") and not (r["ignored"] or {}).get("what"):  # listed greyed, never counted
                rows[-1]["ignored"] = r["ignored"]
    return rows, gaps, excluded


def _checks(rule, r, lvl):
    """What each node was judged on (status, services, replication, certificate)."""
    if rule.get("section") == "farms":
        return r.get("checks")
    c = {"status": r.get("status"), "level": lvl}
    if r.get("servicesTotal") is not None:
        c["services"] = f"{r.get('servicesOk')}/{r.get('servicesTotal')} OK"
        bad = [s.get("name") for s in r.get("services") or [] if s.get("level") in (DOWN, WARN)]
        if bad:
            c["servicesDown"] = bad[:10]
    if r.get("replTotal") is not None:
        c["replication"] = f"{r.get('replOk')}/{r.get('replTotal')} OK"
    if r.get("certDaysLeft") is not None:
        c["certDaysLeft"] = r.get("certDaysLeft")
    if r.get("baseLevel") and r.get("baseLevel") != r.get("level"):
        c["note"] = "certificate warning not scored (Teams only)"
    why = []
    if r.get("status") and str(r.get("status")).upper() not in ("OK", "UP", "CONNECTED", "AVAILABLE", "ACTIVE", "HEALTHY", "OK_STATUS"):
        why.append(f"status {r.get('status')}")
    if c.get("servicesDown"):
        why.append("services down: " + ", ".join(c["servicesDown"][:5]))
    if r.get("replTotal") and r.get("replOk") is not None and r["replOk"] < r["replTotal"]:
        why.append(f"replication {r['replTotal'] - r['replOk']} of {r['replTotal']} failing")
    if (r.get("metrics") or {}).get("maintenance") is True:
        why.append("in maintenance mode")
    if why:
        c["why"] = "; ".join(why)
    elif r.get("detail") and lvl in (DOWN, WARN):
        c["why"] = str(r.get("detail"))[:200]
    elif (r.get("checks") or {}).get("why") and lvl in (DOWN, WARN):
        # Collectors may already set checks.why (e.g. Edge services down)
        c["why"] = str(r["checks"]["why"])[:200]
    return c


def node_vars(rows, bad_levels):
    bad_set = {LEVEL_NAMES.get(b, b) for b in bad_levels}
    live = [r for r in rows if not r.get("maint")]
    total = len(live)
    bad = sum(1 for r in live if r["level"] in bad_set)
    return {"total": total, "bad": bad, "healthy": total - bad, "down": sum(1 for r in live if r["level"] == DOWN),
            "warn": sum(1 for r in live if r["level"] == WARN), "unknown": sum(1 for r in live if r["level"] in ("unknown", None)),
            "maint": len(rows) - total, "badPct": int(round(100.0 * bad / total)) if total else 0}


def pick(levels, typ, v):
    """First level whose condition matches -> (status, index); none -> (operational, None).
    Policy: a major level without a userImpact reason is capped at partial outage."""
    for i, lv in enumerate(levels or []):
        try:
            if matches(parse_when(lv["when"], typ), v):
                st = lv["status"]
                return (PARTIAL if st == MAJOR and not str(lv.get("userImpact") or "").strip() else st), i
        except ValueError:
            continue
    return OPERATIONAL, None


def _cap(st, cap):
    return cap if RANK.get(st, 0) > RANK.get(cap, 0) else st


def low_water_level(rule):
    """The optional pool low-water level (default OFF): Degraded when free-now % drops under pct."""
    lw = rule.get("lowWater") or {}
    if rule.get("type") != "pool" or not lw.get("enabled"):
        return None
    return {"status": lw.get("status") or DEGRADED, "when": f"freeNowPct < {int(lw.get('pct', 5))} and total > 0", "lowWater": True}


def effective_levels(rule):
    lv = list(rule.get("levels") or [])
    extra = low_water_level(rule)
    return lv + [extra] if extra else lv


def _score_group(rule, typ, role, v, pol, accepting=None):
    """-> (status, level, userImpact, toStatusPage, route). A secondary site follows the primary levels (to Monitoring) only when
    the rule sets followPrimaryWhenDown and the primary site is unavailable (accepting is False). While the
    primary accepts sessions (True) or that is unknown (None), the secondary site goes to Teams only."""
    if rule.get("unknownWhen"):
        try:
            if matches(parse_when(rule["unknownWhen"], typ), v):
                return UNKNOWN, None, None, False, "unknown"
        except ValueError:
            pass
    secondary = role == "secondary" and rule.get("roleApplies", True)
    follow = secondary and rule.get("followPrimaryWhenDown") and accepting is False
    if follow:
        secondary = False
    levels = rule.get("secondaryLevels") if secondary and rule.get("secondaryLevels") is not None else effective_levels(rule)
    st, idx = pick(levels, typ, v)
    lv = (levels or [])[idx] if idx is not None else None
    if secondary:
        st = _cap(st, ((pol or {}).get("sites") or {}).get("secondaryCap", PARTIAL))
    impact = (lv or {}).get("userImpact")
    to_status_page = (not secondary) or bool(impact)
    if secondary and rule.get("followPrimaryWhenDown"):
        to_status_page = False  # primary site available (or unknown): the secondary site is Informational, whatever the level says
    if rule.get("teamsOnly"):
        to_status_page = False
    route = ("teams-only (rule)" if rule.get("teamsOnly") else "monitoring (primary site unavailable: secondary site uses primary levels)" if follow else
             "monitoring" if to_status_page else "teams-only (secondary site, informational)")
    return st, lv, impact, to_status_page, route


def _worst(sts):
    return max((s for s in sts if s in RANK), key=lambda s: RANK[s], default=OPERATIONAL)


def _append_outage_failing(summary, groups, limit=5):
    """For partial/major, name the failing nodes (hostname, pod, why) after the site fractions."""
    fails = []
    for g in groups or []:
        if g.get("group") == "all sites" and g.get("site") is None and not g.get("failingDetail"):
            continue
        for d in g.get("failingDetail") or []:
            name = (d.get("name") or "?").strip()
            site = (d.get("site") or g.get("site") or "").strip()
            text = (d.get("text") or d.get("level") or "down").strip()
            if site and site != "all sites":
                fails.append(f"{name} ({site}): {text}")
            else:
                fails.append(f"{name}: {text}")
            if len(fails) >= limit:
                break
        if len(fails) >= limit:
            break
    if not fails:
        return summary or ""
    base = (summary or "").strip()
    return (base + " — " if base else "") + "; ".join(fails)


def _finish(rule, groups, gaps, pol, summary, has_data, extra=None):
    known = [g for g in groups if g["status"] != UNKNOWN]
    unknown = [g for g in groups if g["status"] == UNKNOWN] + [{"group": x["pod"], "why": x["why"]} for x in gaps]
    local = _worst(g["status"] for g in known)
    monitoring = _worst(g["status"] for g in known if g["toStatusPage"])
    if rule.get("teamsOnly"):
        monitoring = OPERATIONAL  # ESXi is Teams only; Monitoring keeps Operational
    why = [f"{u['group']}: {u.get('why') or 'no data'}" for u in unknown]
    if unknown and local == OPERATIONAL:
        status, status_page_status = UNKNOWN, None
    else:
        status, status_page_status = local, monitoring
    # Monitoring + Teams Detail use the same enriched summary on partial/major
    if status in (PARTIAL, MAJOR):
        summary = _append_outage_failing(summary, groups)
    out = {"status": status, "statusPageStatus": status_page_status, "summary": summary, "hasData": has_data or bool(unknown), "groups": groups,
           "unknown": why, "gaps": gaps, "teamsOnly": bool(rule.get("teamsOnly"))}
    sev = (rule.get("teamsSeverity") or {}).get(status)
    if sev:
        out["teamsSeverity"] = sev
    out.update(extra or {})
    return out


def explain(rule, pods, pool_names=None, ctx=None):
    """Score one component. ctx = {policy, siteRoles: {pod: role}, gaps: [{pod, why}]} (gaps = servers that could not be read).
    Returns {status (local / Teams, may be 'unknown'), statusPageStatus (what Monitoring may get, None = send nothing), summary, hasData,
    unknown: [reasons], groups: [{group, site, role, vars, status, matched, userImpact, toStatusPage, failing}]}."""
    ctx = ctx or {}
    pol = ctx.get("policy") if ctx.get("policy") is not None else policy()
    ov = ctx.get("siteRoles") or {}
    typ = rule["type"]
    if typ == "pool":
        return _explain_pool(rule, pods, pool_names or [], pol, ov, ctx)
    rows, gaps, excluded = node_rows(rule, pods, pol, ov)
    ignored = [r for r in rows if r.get("ignored")]  # shown in the detail list only; the tile and its counts never see them
    rows = [r for r in rows if not r.get("ignored")]
    have = {r["pod"].lower() for r in rows}
    for g in ctx.get("gaps") or []:
        if g["pod"].lower() not in have and not any(x["pod"].lower() == g["pod"].lower() for x in gaps):
            gaps.append({"pod": g["pod"], "role": role_of(g["pod"], pol, ov), "why": g["why"]})
    if not rows and not gaps:
        return {"status": OPERATIONAL, "statusPageStatus": OPERATIONAL, "summary": "", "hasData": False, "groups": [], "unknown": [], "gaps": []}
    by = rule.get("groupBy", "all")
    if by == "pod":
        by = "site"
    accepting = ctx.get("accepting")
    extra0 = {}
    if by == "farm":
        if gaps:  # a site we could not read may hold the healthy copy of a farm: Unknown, never Partial/Major
            return _finish(rule, [], gaps, pol, "a site could not be read; farms are scored across every site", True, {"excluded": excluded})
        rows, extra0 = merge_farms(rows), {"farms": True}
        by = "farm"
    groups: dict[str, list] = {}
    for r in rows:
        g = r["pod"] if by == "site" else f"{r['pod']} / {r['group'] or 'hosts'}" if by == "cluster" else "all sites"
        groups.setdefault(g, []).append(r)
    bad_set = {LEVEL_NAMES.get(b, b) for b in rule.get("bad") or []}
    out = []
    wide = by in ("all", "farm")
    for g, rs in groups.items():
        role = rs[0]["role"] if not wide else "primary"
        v = node_vars(rs, rule.get("bad") or [])
        st, lv, impact, to_status_page, route = _score_group(rule, typ, role, v, pol, accepting)
        if v["unknown"] and st != UNKNOWN:
            # A node whose check failed (Unknown) never decides the score: it can't make a group Operational (nothing
            # is claimed) or push it to an outage. Score only the nodes that were read; when those are fine, the group is Unknown.
            known_rs = [r for r in rs if r["level"] not in ("unknown", None) or r.get("maint")]
            v2 = node_vars(known_rs, rule.get("bad") or [])
            if v2["total"] == 0:
                st, lv, impact, to_status_page, route = UNKNOWN, None, None, False, "unknown (no node could be checked)"
            else:
                st, lv, impact, to_status_page, route = _score_group(rule, typ, role, v2, pol, accepting)
                if st == OPERATIONAL:
                    st, lv, impact, to_status_page, route = UNKNOWN, None, None, False, f"unknown ({v['unknown']} node(s) not checked)"
        out.append({"group": g, "site": rs[0]["pod"] if not wide else None, "role": role if not wide else None, "vars": v,
                    "status": st, "matched": lv["when"] if lv else None, "userImpact": impact, "toStatusPage": to_status_page, "route": route,
                    "failing": [r["name"] or "?" for r in rs if r["level"] in bad_set and not r["maint"]],
                    "failingDetail": [_fail_detail(r) for r in rs if r["level"] in bad_set and not r["maint"]][:50],
                    "maintenance": [r["name"] for r in rs if r["maint"]],
                    "nodes": ([_node_view(r) for r in rs] + [_node_view(r) for r in ignored if wide or r["pod"] == rs[0]["pod"]])[:200]})
    out.sort(key=lambda g: (g["role"] != "primary", g["group"]))
    # every site down -> Major (policy.sites.allSitesDown), when 2+ sites reported and none is Unknown
    asd = (pol.get("sites") or {}).get("allSitesDown") or {}
    extra = dict(extra0, excluded=excluded)
    if accepting is not None or ctx.get("acceptingInfo"):
        extra["accepting"] = ctx.get("acceptingInfo") or {"value": accepting}
    if asd.get("when") and not wide and not gaps and not any(g["status"] == UNKNOWN for g in out):
        per_site: dict[str, list] = {}
        for r in rows:
            per_site.setdefault(r["pod"], []).append(r)
        if len(per_site) >= 2:
            try:
                cond = parse_when(asd["when"], typ)
                if all(matches(cond, node_vars(rs, rule.get("bad") or [])) for rs in per_site.values()):
                    out.append({"group": "all sites", "site": None, "role": None, "vars": node_vars(rows, rule.get("bad") or []),
                                "status": asd.get("status", MAJOR), "matched": asd["when"] + " (every site)", "userImpact": asd.get("userImpact"),
                                "toStatusPage": True, "failing": [], "maintenance": []})
                    extra["allSitesDown"] = True
            except ValueError:
                pass
    return _finish(rule, out, gaps, pol, _summary(rule, out, excluded), True, extra)


def _node_view(r):
    x = {"name": r.get("name"), "site": r.get("pod"), "level": r.get("level"), "maint": r.get("maint"), "type": r.get("type")}
    if r.get("ignored"):
        x["ignored"] = r["ignored"]
    if r.get("checks"):
        x["checks"] = r["checks"]
    if r.get("sites"):
        x["sites"] = r["sites"]
    return x


def _fail_detail(r):
    """'cs01 (SiteA): down: services down: X; replication 1 of 3 failing'."""
    bits = [r.get("level") or "?"]
    c = r.get("checks") or {}
    if c.get("why"):
        bits.append(c["why"])
    if r.get("sites"):
        bits.append("; ".join(f"{s['site']}: {s['usable'] if s.get('usable') is not None else '?'}/{s.get('hosts') or 0} usable hosts" for s in r["sites"]))
    return {"name": r.get("name"), "site": r.get("pod"), "text": ": ".join(bits), "type": r.get("type"), "level": r.get("level")}


def merge_farms(rows):
    """An RDS farm is counted once across every site. Down only when it has no usable host
    at ANY site; warning when some site has it degraded or down; OK when every copy is fine."""
    by: dict[str, list] = {}
    for r in rows:
        by.setdefault((r.get("name") or "?").lower(), []).append(r)
    out = []
    for _, rs in by.items():
        lv = [r["level"] for r in rs]
        if all(x == DOWN for x in lv):
            lvl = DOWN
        elif any(x in (DOWN, WARN) for x in lv):
            lvl = WARN
        elif any(x in ("unknown", None) for x in lv):
            lvl = "unknown"
        else:
            lvl = OK
        out.append({"name": rs[0].get("name"), "pod": "all sites", "role": "primary", "level": lvl, "group": None, "maint": False,
                    "sites": [{"site": r["pod"], "level": r["level"], "usable": (r.get("checks") or {}).get("usable"),
                               "hosts": (r.get("checks") or {}).get("hosts")} for r in rs]})
    return out


def _summary(rule, groups, excluded=()):
    unit = rule.get("unit", "node")
    groups = [g for g in groups if g["group"] != "all sites" or g["site"] is None]
    tail = f", {len(excluded)} excluded" if excluded else ""
    if not groups:
        return ""
    by = rule.get("groupBy", "all")
    if rule.get("section") == "svcacct":
        g = groups[0]
        v = g["vars"]
        if v["down"]:
            return "Critical: " + ", ".join(g["failing"][:5])
        if v["warn"]:
            return "Warning: " + ", ".join(g["failing"][:5])
        return f"{v['total']} service accounts healthy"
    if by in ("site", "pod"):
        return "; ".join(f"{g['group']} {g['vars']['healthy']}/{g['vars']['total']} OK" for g in groups if g["site"]) + tail
    if by == "farm":
        v = groups[0]["vars"]
        return (f"{v['total'] - v['down']}/{v['total']} farms serving at one or more sites" + (f", {v['warn']} degraded" if v["warn"] else "")
                + (" (down everywhere: " + ", ".join(groups[0]["failing"][:3]) + ")" if v["down"] else "") + tail)
    if by == "cluster":
        tot = sum(g["vars"]["total"] for g in groups)
        down = sum(g["vars"]["down"] for g in groups)
        mt = sum(g["vars"]["maint"] for g in groups)
        return f"{tot - down}/{tot} hosts connected in {len(groups)} cluster(s)" + (f", {mt} in maintenance" if mt else "")
    g = groups[0]
    v = g["vars"]
    s = f"{v['healthy']}/{v['total']} {plural(unit)} OK"
    if v.get("maint"):
        s += f", {v['maint']} in maintenance"
    if g["failing"] and any(x != "?" for x in g["failing"]):
        s += " (failing: " + ", ".join(g["failing"][:3]) + ")"
    return s + tail


PROV_ERR = {"provisioning-error", "image-push-failed"}


def pool_vars(items):
    found = len(items)
    en = [it for it in items if it.get("enabled") is not False]
    have = [it for it in items if it.get("machines") is not None]
    free_now = head = tot = 0
    for it in en:
        c = it.get("machines")
        if c is None:
            continue
        a = it.get("availableMachines")
        if a is None and it.get("freePercent") is not None:
            a = round(c * it["freePercent"] / 100.0)
        free_now += max(0, int(a or 0))
        tot += c
        mx = it.get("maxMachines")
        if it.get("provisioningEnabled") is not False and mx:
            head += max(0, int(mx) - int(c))
    free = free_now + head
    return {"found": found, "enabled": len(en), "metrics": len(have), "free": free, "freeNow": free_now, "headroom": head, "total": tot,
            "freePct": int(round(100.0 * free / (tot + head))) if (tot + head) else 0,
            "freeNowPct": int(round(100.0 * free_now / tot)) if tot else 0,
            "provErrors": sum(1 for it in items if {f.get("code") for f in it.get("flags") or []} & PROV_ERR)}


def _explain_pool(rule, pods, pool_names, pol, ov, ctx):
    if not pool_names:
        return {"status": OPERATIONAL, "statusPageStatus": None, "summary": "no pools mapped", "hasData": False, "groups": [], "unknown": [], "gaps": []}
    scope = rule.get("scope")
    in_scope = [p for p in pods if scope != "restricted" or is_restricted(_pod(p))]
    if scope == "restricted" and pods and not in_scope:
        return {"status": "not_applicable", "statusPageStatus": None, "summary": "not applicable: pools are scored on Restricted pods only",
                "hasData": False, "groups": [], "unknown": [], "gaps": [], "notApplicable": True}
    want = {n.lower() for n in pool_names}
    items, gaps = [], []
    for p in in_scope:
        pod = _pod(p)
        got, gap = _cover(p, None, "pools")
        if gap:
            gaps.append({"pod": pod, "role": role_of(pod, pol, ov), "why": gap})
            continue
        items += [dict(it, pod=pod) for it in got if (it.get("name") or "").lower() in want]
    by = rule.get("groupBy", "all")
    sets = {"all sites": items} if by == "all" else {}
    if by != "all":
        for it in items:
            sets.setdefault(it["pod"], []).append(it)
        if not sets:
            sets = {"all sites": []}
    groups = []
    for g, its in sets.items():
        role = "primary" if g == "all sites" or not rule.get("roleApplies", True) else role_of(g, pol, ov)
        v = pool_vars(its)
        st, lv, impact, to_status_page, route = _score_group(rule, "pool", role, v, pol, ctx.get("accepting"))
        groups.append({"group": g, "site": None if g == "all sites" else g, "role": None if g == "all sites" else role, "vars": v,
                       "status": st, "matched": lv["when"] if lv else None, "userImpact": impact, "toStatusPage": to_status_page, "route": route,
                       "pools": [{"name": it.get("name"), "site": it.get("pod"), "machines": it.get("machines"), "available": it.get("availableMachines"),
                                  "freePercent": it.get("freePercent"), "enabled": it.get("enabled") is not False} for it in its][:50],
                       "failing": [it.get("name") for it in its if it.get("enabled") is False], "maintenance": []})
    if gaps and all(g["vars"]["found"] == 0 for g in groups):
        groups = []  # a site we could not read may hold the pool: Unknown, not 'not found'
    v = groups[0]["vars"] if len(groups) == 1 else None
    summary = ("pool not found in inventory" if v and not v["found"] else "capacity not reported" if v and not v["metrics"] else
               f"{v['freeNow']} of {v['total']} desktops available" + (f" (+{v['headroom']} on demand)" if v["headroom"] else "") if v else
               "; ".join(f"{g['group']} {g['vars']['freeNow']}/{g['vars']['total']} available" for g in groups))
    return _finish(rule, groups, gaps, pol, summary, True)


# ---------------------------------------------------------------- plain-language text (How it works)
def plural(unit):
    return unit if unit.endswith("s") else unit + "s"


def _say_clause(var, op, rhs, rule):
    units = plural(rule.get("unit", "node"))
    thing = VAR_TEXT.get(var, var).format(units=units)
    if isinstance(rhs, str) and rhs == "total" and op in ("==", ">=") and var in ("bad", "down", "warn"):
        return f"every {rule.get('unit', 'node')} in the group is " + {"bad": "failing", "down": "down", "warn": "in warning"}[var]
    if isinstance(rhs, str):
        return f"{thing} {op} {VAR_TEXT.get(rhs, rhs).format(units=units)}"
    if var == "healthy" and op == "==" and rhs == 0:
        return f"no healthy {units} left"
    if var == "total" and op == ">" and rhs == 0:
        return f"at least one {rule.get('unit', 'node')} reported"
    if var in ("found", "metrics") and op == "==" and rhs == 0:
        return "none of the mapped pools found" if var == "found" else "no capacity numbers reported"
    if var == "freeNowPct" and op == "<":
        return f"fewer than {rhs}% of desktops free right now"
    if var in ("free", "freeNow") and op == "<=" and rhs == 0:
        return "no desktops available now" if var == "freeNow" else "no desktops free or provisionable"
    if var.endswith("Pct"):
        return f"{rhs}% or more {thing[2:]}" if op == ">=" else f"{thing} {op} {rhs}"
    return {">=": f"{rhs} or more {thing}", ">": f"more than {rhs} {thing}", "==": f"exactly {rhs} {thing}",
            "<=": f"{rhs} or fewer {thing}", "<": f"fewer than {rhs} {thing}"}.get(op, f"{thing} is not {rhs}")


def say_when(when, rule):
    """'healthy == 0' -> 'no healthy Connection Servers left'. Falls back to the raw text."""
    try:
        alts = parse_when(when, rule["type"])
    except ValueError:
        return when
    return " or ".join(" and ".join(_say_clause(*c, rule) for c in conj) for conj in alts)


def say_group(rule):
    return {"site": "each site (pod) is scored on its own, using its role; the worst site wins",
            "pod": "each site (pod) is scored on its own, using its role; the worst site wins",
            "cluster": "each cluster is scored on its own; the worst cluster wins",
            "farm": "each RDS farm is counted once across every site: down only when it has no usable host at any site",
            "all": "every site is counted together"}.get(rule.get("groupBy"), "")


# ---------------------------------------------------------------- primary site service availability
def primary_accepting(rules, pods, pol=None, overrides=None, cs_min=1, uag_min=1, gaps=None):
    """Default (configurable): the primary site is available when at least cs_min Connection Server is
    healthy AND at least uag_min UAG is OK there. -> {value: True | False | None (unknown), cs: {...}, uag: {...}, why}.
    None (data missing) keeps the secondary site Informational: no escalation on missing data."""
    out = {"csMin": cs_min, "uagMin": uag_min}
    vals = []
    extra = list(gaps or [])
    for key, need in (("cs", cs_min), ("uag", uag_min)):
        rule = (rules or {}).get(key)
        if not rule:
            out[key] = None
            vals.append(None)
            continue
        rows, gaps_, _ = node_rows(rule, pods, pol, overrides)
        gaps = gaps_
        prim = [r for r in rows if r["role"] == "primary" and not r.get("maint") and not r.get("ignored")]
        pgaps = [g for g in gaps if g["role"] == "primary"] + [{"pod": g["pod"], "why": g.get("why")} for g in extra
                                                               if role_of(g["pod"], pol, overrides) == "primary"]
        ok = sum(1 for r in prim if r["level"] == OK)
        out[key] = {"healthy": ok, "total": len(prim), "sites": sorted({r["pod"] for r in prim}), "gaps": [f"{g['pod']}: {g['why']}" for g in pgaps]}
        if ok >= need:
            vals.append(True)
        elif pgaps or not prim:
            vals.append(None)
        else:
            vals.append(False)
    out["value"] = False if False in vals else (None if None in vals else True)
    out["why"] = ("Primary site available" if out["value"] else "Primary site unavailable" if out["value"] is False
                  else "Primary site state unknown (data missing): secondary site stays Informational")
    c, u = out.get("cs") or {}, out.get("uag") or {}
    out["text"] = f"{out['why']}: CS {c.get('healthy', '?')}/{c.get('total', '?')} healthy, UAG {u.get('healthy', '?')}/{u.get('total', '?')} OK (needs {cs_min} + {uag_min})."
    return out
