"""Shared Reach pieces: levels, status words, tolerant JSON readers, health dashboard links, small views."""
from __future__ import annotations

import datetime as dt
import re
from urllib.parse import quote_plus, urlsplit

OK, WARN, DOWN, UNKNOWN = "ok", "warn", "down", "unknown"
AV_OK, AV_NA, AV_NOPERM, AV_ERR, AV_NOTCONN, AV_NOTCFG = "ok", "not-available", "not-permitted", "error", "not-connected", "not-configured"


def rank(level) -> int:
    return {DOWN: 3, WARN: 2, OK: 1}.get(level, 0)


def worst(*levels) -> str:
    if len(levels) == 1 and not isinstance(levels[0], (str, type(None))):
        levels = tuple(levels[0])
    best = UNKNOWN
    for lv in levels:
        if rank(lv) > rank(best):
            best = lv
    return best


_DOWN = ["NOT_RESPONDING", "NOTRESPONDING", "DISCONNECTED", "CANNOT", "UNCONTACT", "INACCESS", "NOT_ACCESS", "UNREACH", "FAIL", "ERROR",
         "DOWN", "EXPIRED", "OFFLINE", "INVALID", "CRITICAL", "RED", "BROKEN", "NOT_CONNECTED", "UNAVAILABLE", "STOPPED"]
_WARN = ["WARN", "DEGRAD", "MAINT", "PARTIAL", "YELLOW", "PENDING", "EXPIRING", "PROBLEM", "ISSUE"]
_OKW = ["OK", "UP", "CONNECTED", "ACCESSIBLE", "GREEN", "HEALTHY", "ONLINE", "RUNNING", "ACTIVE", "VALID", "SUCCESS", "AVAILABLE",
        "READY", "GOOD", "TRUE", "ENABLED", "NORMAL"]


def _matches(s, w):
    if len(w) > 3:
        return w in s
    return w in [t for t in s.split("_") if t]


def level_from_status(status) -> str:
    if status is None or not str(status).strip():
        return UNKNOWN
    s = str(status).strip().upper().replace(" ", "_").replace("-", "_")
    if s in ("UNKNOWN", "DISABLED", "NOT_CONFIGURED", "NONE", "N/A"):
        return UNKNOWN
    for words, lv in ((_DOWN, DOWN), (_WARN, WARN), (_OKW, OK)):
        if any(_matches(s, w) for w in words):
            return lv
    return UNKNOWN


# ---------------------------------------------------------------- tolerant JSON readers (ReachJson)
def try_get(el, path):
    if not isinstance(el, dict):
        return False, None
    v = el
    for part in path.split("."):
        if not isinstance(v, dict):
            return False, None
        if part in v:
            v = v[part]
        else:
            lp = part.lower()
            for k in v:
                if k.lower() == lp:
                    v = v[k]
                    break
            else:
                return False, None
    return v is not None, v


def _num_text(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v) if not v.is_integer() else str(int(v)) if abs(v) < 1e15 else repr(v)
    return None


def jstr(el, *paths):
    for p in paths:
        ok, v = try_get(el, p)
        if not ok:
            continue
        s = v if isinstance(v, str) else _num_text(v)
        if s is not None and s.strip():
            return s.strip()
    return None


def jnum(el, *paths):
    for p in paths:
        ok, v = try_get(el, p)
        if not ok:
            continue
        if isinstance(v, bool):
            continue
        if isinstance(v, int):
            return v
        if isinstance(v, float):
            return int(v)
        if isinstance(v, str) and re.fullmatch(r"\s*[+-]?\d+\s*", v):
            return int(v)
    return None


def jbool(el, *paths):
    for p in paths:
        ok, v = try_get(el, p)
        if not ok:
            continue
        if isinstance(v, bool):
            return v
        if isinstance(v, str) and v.strip().lower() in ("true", "false"):
            return v.strip().lower() == "true"
    return None


def jarr(el, *paths):
    for p in paths:
        ok, v = try_get(el, p)
        if ok and isinstance(v, list):
            return v
    return []


def items(root):
    if isinstance(root, list):
        return root
    if isinstance(root, dict):
        return [root]
    return []


def _epoch(n):
    if n <= 0:
        return None
    try:
        return dt.datetime.fromtimestamp(n / 1000 if n > 100_000_000_000 else n, dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def parse_time(s: str):
    t = s.strip()
    try:
        if t.endswith("Z"):
            t = t[:-1] + "+00:00"
        d = dt.datetime.fromisoformat(t)
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y", "%Y-%m-%d %H:%M:%S", "%d %b %Y %H:%M:%S", "%a %b %d %H:%M:%S %Y"):
        try:
            return dt.datetime.strptime(t, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def jtime(el, *paths):
    for p in paths:
        ok, v = try_get(el, p)
        if not ok:
            continue
        if isinstance(v, bool):
            continue
        if isinstance(v, int):
            return _epoch(v)
        if isinstance(v, float) and v.is_integer():
            return _epoch(int(v))
        if isinstance(v, str):
            if not v.strip():
                continue
            if re.fullmatch(r"\s*[+-]?\d+\s*", v):
                return _epoch(int(v))
            d = parse_time(v)
            if d:
                return d
    return None


def cert_health(level, days, note=None):
    """Certificate expiry alone never makes a component Critical unless it has expired. A cert inside the critical
    window still raises its own critical alarm (certLevel); the component's Health stops at Warning. Only an expired cert is red."""
    # Also when Horizon reports the cert "not valid": one still in date never makes its component Critical.
    if level == DOWN and (days is None or days >= 0) and "expired" not in (note or "").lower():
        return WARN
    return level


# ---------------------------------------------------------------- views
def thresholds_view(reach) -> dict:
    t = reach.Thresholds
    return {"certWarnDays": t.CertWarnDays, "licenseWarnDays": t.LicenseWarnDays, "expiryCriticalDays": int(getattr(t, "ExpiryCriticalDays", 7)), "datastoreFreePercentMin": float(t.DatastoreFreePercentMin),
            "poolAvailablePercentMin": float(t.PoolAvailablePercentMin), "rdsHostLoadPercentMax": float(t.RdsHostLoadPercentMax),
            "rdsHostCpuPercentMax": float(getattr(t, "RdsHostCpuPercentMax", 90.0)), "rdsHostMemoryPercentMax": float(getattr(t, "RdsHostMemoryPercentMax", 90.0)),
            "serverCpuWarnPercent": float(getattr(t, "ServerCpuWarnPercent", 80.0)), "serverCpuCriticalPercent": float(getattr(t, "ServerCpuCriticalPercent", 90.0)),
            "serverMemoryWarnPercent": float(getattr(t, "ServerMemoryWarnPercent", 80.0)), "serverMemoryCriticalPercent": float(getattr(t, "ServerMemoryCriticalPercent", 90.0)),
            "sustainSamples": int(getattr(t, "SustainSamples", 3))}


def sub(name, status, level):
    return {"name": name, "status": status, "level": level}


def row(kind, id, name, status, level, detail, subs=None, certExpiresCt=None, certDaysLeft=None, certLevel=None, certNote=None, sessions=None, group=None):
    return {"kind": kind, "id": id, "name": name, "status": status, "level": level, "detail": detail, "subs": subs, "certExpiresCt": certExpiresCt,
            "certDaysLeft": certDaysLeft, "certLevel": certLevel, "certNote": certNote, "sessions": sessions, "group": group}


def section(kind, label, availability, note, level, rows, source_path, verify, linked_dashboard_url):
    return {"kind": kind, "label": label, "availability": availability, "note": note, "level": level, "rows": rows,
            "sourcePath": source_path, "verify": verify, "linkedDashboardUrl": linked_dashboard_url}


def summary_of(pod) -> str:
    if pod["scope"] == AV_NOTCONN:
        return pod["note"] or "Not connected."
    down = [s["label"] for s in pod["sections"] if s["level"] == DOWN]
    warn = [s["label"] for s in pod["sections"] if s["level"] == WARN]
    if down:
        return f"{len(down)} down: {', '.join(down)}"
    if warn:
        return f"{len(warn)} warning: {', '.join(warn)}"
    return "All components OK"


_ENV_RESOLVER = None  # set by AppContext -> callable(pod_name, broker) returning the stored Env of a pod


def set_env_resolver(fn):
    global _ENV_RESOLVER
    _ENV_RESOLVER = fn


def name_is_restricted(pod_name) -> bool:
    """Whether the pod name itself carries the restricted-environment label (used only before a pod has a stored Env)."""
    n = re.sub(r"[\s_]+", "-", (pod_name or "").lower())
    return "restricted" in n


def env_of(pod_name, broker=None) -> str:
    """The pod's stored Environment name, or '' when none is stored."""
    if _ENV_RESOLVER is not None:
        try:
            e = _ENV_RESOLVER(pod_name, broker)
            if e:
                return e
        except Exception:  # noqa: BLE001
            pass
    # Only a stored, user-chosen environment counts; nothing is guessed from the pod name.
    return ""


def is_restricted(pod_name, broker=None) -> bool:
    """True only when the stored environment is exactly the restricted one."""
    return env_of(pod_name, broker) == "Restricted"


def environment_status(r) -> dict:
    return {"generatedAtCt": r["generatedAtCt"], "timeZoneLabel": r["timeZoneLabel"], "level": r["level"],
            "pods": [{"podId": p["podId"], "podName": p["podName"], "siteKey": p["siteKey"], "siteName": p.get("siteName"), "restricted": is_restricted(p["podName"], p.get("broker")),
                      "env": env_of(p["podName"], p.get("broker")), "level": p["level"], "scope": p["scope"],
                      "sessions": p["sessions"], "summary": summary_of(p)} for p in r["pods"]]}


class Target:
    def __init__(self, pod_id, pod_name, local, server, token, not_connected_reason=None, site_id=None, site_name=None):
        self.pod_id, self.pod_name, self.local, self.server, self.token = pod_id, pod_name, local, server, token
        self.not_connected_reason = not_connected_reason
        self.site_id, self.site_name = site_id, site_name  # from the Horizon federation (/rest/federation/v1/pods + sites)

    def site_fields(self, site=None):
        """siteKey / siteName for a pod, discovered (federation site, else the pod itself); a health dashboard site entry,
        when configured, only adds its key and label."""
        # siteKey is the pod's own identity (pod ID, else pod name), so it is unique per pod. A dashboard site entry can match
        # several pods of one location, and the browser keeps one registry entry per key, so its key can't identify a pod.
        key = self.pod_id or self.pod_name
        name = self.site_name or (site.Label if site and site.Label else None) or self.pod_name
        return key, name

    def dashboard_key(self, site=None):
        """The health dashboard site key (link context only); never used as the pod's identity."""
        return site.Key if site and site.Key else None

    @property
    def connected(self) -> bool:
        return bool(self.server and str(self.server).strip()) and bool(self.token and str(self.token).strip())


class DashboardLinks:
    def __init__(self, o):
        self.o = o

    @property
    def enabled(self) -> bool:
        if not self.o.Enabled:
            return False
        try:
            u = urlsplit(self.o.BaseUrl or "")
            return u.scheme == "https" and bool(u.netloc)
        except ValueError:
            return False

    def home(self):
        return self._root() if self.enabled else None

    def match(self, *texts):
        hay = " ".join(t for t in texts if t and str(t).strip()).lower()
        if not hay:
            return None
        # The longest matching fragment wins, so a pod-specific fragment beats a location word shared by two pods.
        best, best_len = None, 0
        for site in self.o.Sites:
            for frag in site.Match:
                f = (frag or "").strip().lower()
                if f and f in hay and len(f) > best_len:
                    best, best_len = site, len(f)
        return best

    def for_site(self, site):
        if not self.enabled:
            return None
        if site is None or not (site.Pod or "").strip():
            return self._root()
        q = []
        if (site.Env or "").strip():
            q.append("env=" + quote_plus(site.Env))
        q.append("pod=" + quote_plus(site.Pod))
        return self._root() + "?" + "&".join(q)

    def all_sites(self):
        return [{"key": s.Key, "label": s.Pod if not (s.Label or "").strip() else s.Label, "url": self.for_site(s)} for s in self.o.Sites]

    def _root(self):
        b = (self.o.BaseUrl or "").rstrip("/")
        p = "/" if not (self.o.Path or "").strip() else "/" + self.o.Path.strip().lstrip("/")
        return b + p
