"""Import history from a Horizon Reach (VMware Fling 1.3.x) Local.db into the Hub database.

Reach keeps its data in one SQLite file (EF Core 2.2): entity tables (Sites, Pods, Pools, Farms, PublishedApplications,
GlobalEntitlements, vCenters, Uags) keyed by an internal IntID plus a path id ('Desktop/<b64 cluster>/<b64 id>'), per-poll
time series (*PerformanceItems) and Alarms. The source is opened read-only and copied to a temporary snapshot (VACUUM INTO);
Reach and its DB are never changed. Nothing here reads Reach's Serviceconfiguration.json or any other file next to Local.db.

Rules:
- Reach stores UTC (DateTime.UtcNow), so times are read as UTC by default; 'auto' also compares the newest Reach time with the
  file's last change and warns when they differ by more than 30 minutes. A named IANA zone is still accepted.
- Hourly roll-ups are computed in SQLite on the snapshot (GROUP BY id, hour) and written to reach_hourly, a separate table
  that is never purged automatically. The history reader shows them under the Hub's own hours (Hub hours win).
- Objects are matched by the id decoded from Reach's path id (pod GUID, lower-case pool / farm id), then by name.
- Alarms go to reach_alarm_history (raw, keyed by Reach alarmID) and reach_alarm_episodes (one per object, type and UTC day).
  They are never written to the live alarms table.
- Re-runs are idempotent (upserts on natural keys); reach_import_runs keeps per-table watermarks so a newer copy re-reads only
  the hours from the last imported row on. Session counts at or above 20,000 (or a UAG's own limit) are rejected.
  The Hub DB is backed up before anything is written."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import tempfile
import threading
import time
from collections import defaultdict

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore

log = logging.getLogger("hhd.reach_import")

SESSION_GUARD = 20_000
DEFAULT_ZONE = "UTC"
AUTO_ZONE = "auto"
ZONE_WARN_MS = 30 * 60_000
ALARM_MODES = ("episodes", "raw", "off")
ALL_DAYS = 36500
POINT_BYTES = 95      # observed size of one hourly row with its index
ALARM_BYTES = 320
# EF Core migrations of Reach 1.3.x; anything else is a newer Reach build (columns are still checked one by one)
KNOWN_MIGRATIONS = (
    "20190820151525_resourceAlarmCount", "20190925162848_ccu", "20191112230340_events", "20191113093638_moreevents",
    "20191206103005_vcenterstatistics", "20191209100259_vcenterspellingmistake", "20200214115150_UAGAddition",
    "20200214115802_UAGAddition2", "20200224114126_glboalentitlementdisconnectedsessions", "20200318210447_1st",
    "20200930095541_alarmsdb", "20201215115710_applications10")
SQLITE_MAGIC = b"SQLite format 3\x00"
REQUIRED = ("Pods", "PodPerformanceItems")
UNMATCHED_LIST_MAX = 50
BATCH = 2000

# (Reach table, what it becomes in the Hub, imported?)
TABLES = [
    ("TotalPerformanceItems", "Estate totals (total:all)", True),
    ("PodPerformanceItems", "Pod sessions, CCU, alarms and problem machines", True),
    ("SitePerformanceItems", "Site sessions, CCU and problem machines", True),
    ("ResourcePerformanceItems", "Pool, farm and app sessions and problem machines", True),
    ("GlobalEntitlementPerformanceItems", "Global entitlement sessions (hours with sessions)", True),
    ("UAGPerformanceItems", "UAG sessions, protocols and alarms", True),
    ("vCenterPerformanceItems", "vCenter CPU, memory, storage and problem hosts", True),
    ("Alarms", "Imported alarm history (not the live alarm list)", True),
]
ENTITY_TABLES = ("Sites", "Pods", "Pools", "Farms", "PublishedApplications", "GlobalEntitlements", "vCenters", "Uags")


class ReachImportError(ValueError):
    """A problem with the source path or file; the message is safe to show."""


# ---------------------------------------------------------------- helpers
def zone_of(name):
    n = (name or DEFAULT_ZONE).strip()
    if n.lower() in (AUTO_ZONE, "utc", "z"):
        return dt.timezone.utc
    try:
        return ZoneInfo(n)
    except Exception as ex:  # noqa: BLE001
        raise ReachImportError(f"Unknown time zone: {name}") from ex


_FRAC = re.compile(r"(\.\d{6})\d+")


def parse_time(v, zone):
    """EF Core SQLite DateTime ('yyyy-MM-dd HH:mm:ss.fffffff', optional offset) -> epoch ms; naive values are in `zone`."""
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        x = float(v)
        if x > 1e17:  # .NET ticks
            return int((x - 621355968000000000) / 10000)
        return int(x * 1000) if x < 1e11 else int(x)
    s = str(v).strip().replace("T", " ")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = _FRAC.sub(r"\1", s)
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if t.year < 1971:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=zone)
    return int(t.timestamp() * 1000)


def _low(s):
    return (s or "").strip().lower()


def _label(s):
    h = _low(s)
    h = re.sub(r"^[a-z]+://", "", h).split("/")[0].split(":")[0]
    return h.split(".")[0]


def _host(s):
    h = _low(s)
    return re.sub(r"^[a-z]+://", "", h).split("/")[0].split(":")[0]


def _key(*parts):
    return ":".join((p or "").strip().replace(":", "_") for p in parts)


def _num(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


# ---------------------------------------------------------------- source
def check_source(path, hub_db=None):
    """Validate the path without reading anything but the 16-byte SQLite header."""
    p = (path or "").strip().strip('"')
    if not p:
        raise ReachImportError("Enter the path to the Horizon Reach Local.db file.")
    from .upload_tmp import is_abs, path_error
    if not is_abs(p):
        raise ReachImportError("Use a full path to Local.db.")
    if (why := path_error(p)):
        raise ReachImportError(why)
    if hub_db and os.path.normcase(os.path.abspath(p)) == os.path.normcase(os.path.abspath(hub_db)):
        raise ReachImportError("That is this server's own database.")
    try:
        with open(p, "rb") as f:
            head = f.read(16)
    except OSError as ex:
        raise ReachImportError("The file can't be opened (permissions?).") from ex
    if head != SQLITE_MAGIC:
        raise ReachImportError("That file isn't a SQLite database. Choose Horizon Reach's Local.db.")
    return p


def check_tables(path):
    """An uploaded file must be a Reach Local.db (Pods / PodPerformanceItems)."""
    try:
        c = sqlite3.connect("file:" + path.replace("\\", "/").replace("?", "%3f").replace("#", "%23") + "?mode=ro", uri=True, timeout=5)
        try:
            names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            c.close()
    except sqlite3.Error as ex:
        raise ReachImportError("The file couldn't be read as a SQLite database.") from ex
    if not all(t in names for t in REQUIRED):
        raise ReachImportError("That database isn't a Horizon Reach Local.db (no Pods / PodPerformanceItems tables).")


def snapshot(path, work_dir):
    """Read-only open of the source, copied with the SQLite backup API to a temp file (consistent even while Reach runs)."""
    uri = "file:" + path.replace("\\", "/").replace("?", "%3f").replace("#", "%23") + "?mode=ro"
    try:
        src = sqlite3.connect(uri, uri=True, timeout=10)
    except sqlite3.Error as ex:
        raise ReachImportError("The file can't be opened read-only.") from ex
    os.makedirs(work_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="reach-import-", suffix=".db", dir=work_dir)
    os.close(fd)
    try:
        try:
            src.execute("VACUUM INTO ?", (tmp,))     # compact, consistent copy
        except sqlite3.Error:
            _rm(tmp)
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst)
            finally:
                dst.close()
    except sqlite3.Error as ex:
        _rm(tmp)
        raise ReachImportError("The file couldn't be read as a SQLite database.") from ex
    finally:
        src.close()
    c = sqlite3.connect(tmp)
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not all(t in names for t in REQUIRED):
        c.close()
        _rm(tmp)
        raise ReachImportError("That database isn't a Horizon Reach Local.db (no Pods / PodPerformanceItems tables).")
    return c, tmp


def _rm(p):
    for s in ("", "-wal", "-shm", "-journal"):
        try:
            os.remove(p + s)
        except OSError:
            pass


def _cols(c, table):
    return {r[1].lower(): r[1] for r in c.execute(f"PRAGMA table_info([{table}])")}


def _rows(c, table):
    """Yield dicts with lower-case keys; a missing table yields nothing."""
    cols = _cols(c, table)
    if not cols:
        return
    names = list(cols.values())
    cur = c.execute(f"SELECT {', '.join('[' + n + ']' for n in names)} FROM [{table}]")
    low = [n.lower() for n in names]
    for r in cur:
        yield dict(zip(low, r))


def _count(c, table):
    try:
        return c.execute(f"SELECT COUNT(*) FROM [{table}]").fetchone()[0]
    except sqlite3.Error:
        return 0


# ---------------------------------------------------------------- names
class HubNames:
    """Name -> Hub id, from the Hub's cached views, its alarm log, its series and (in the app) the live tree."""

    def __init__(self):
        self.pods = {}
        self.pools = {}       # (pod name, pool name) -> id
        self.pools_any = {}   # pool name -> id (None when two pods share a name)
        self.farms = {}
        self.farms_any = {}
        self.ges = {}
        self.uags = set()
        self.vcenters = set()
        self.uag_limits = {}
        self.ids = {"pod": {}, "pool": {}, "farm": {}, "ge": {}}   # lower-case Hub id -> Hub id

    def _id(self, kind, oid):
        if oid:
            self.ids[kind].setdefault(_low(str(oid)), oid)

    def by_id(self, kind, *cands):
        for x in cands:
            if x and _low(x) in self.ids[kind]:
                return self.ids[kind][_low(x)]
        return None

    def _add(self, exact, any_, pod, name, oid):
        if not name or not oid:
            return
        n = _low(name)
        if pod:
            exact[(_low(pod), n)] = oid
        if n in any_ and any_[n] != oid:
            any_[n] = None
        else:
            any_[n] = oid

    def add_pod(self, name, oid):
        if name and oid and not str(oid).startswith(("server:", "uag:", "vcenter:")):
            self.pods.setdefault(_low(name), oid)
            self._id("pod", oid)

    def add_capacity_pod(self, p):
        self.add_pod(p.get("podName"), p.get("podId"))
        for it in ((p.get("pools") or {}).get("items") or []):
            self._add(self.pools, self.pools_any, p.get("podName"), it.get("name"), it.get("id"))
            self._id("pool", it.get("id"))
            if it.get("displayName"):
                self._add(self.pools, self.pools_any, p.get("podName"), it.get("displayName"), it.get("id"))
        for it in ((p.get("farms") or {}).get("items") or []):
            self._add(self.farms, self.farms_any, p.get("podName"), it.get("name"), it.get("id"))
            self._id("farm", it.get("id"))

    @classmethod
    def from_hub(cls, conn, live_pods=None):
        import json
        h = cls()
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for p in live_pods or []:
            h.add_capacity_pod(dict(p.get("capacity") or {}, podName=p.get("podName"), podId=p.get("podId")))
        if "view_cache" in tables:
            for key, body in conn.execute("SELECT key, body FROM view_cache ORDER BY updated DESC"):
                try:
                    d = json.loads(body)
                except ValueError:
                    continue
                if not isinstance(d, dict):
                    continue
                if key.startswith(("/api/reach/capacity?", "/api/reach/infrastructure?")):
                    for p in d.get("pods") or []:
                        if isinstance(p, dict):
                            h.add_capacity_pod(p)
                elif key.startswith("/api/reach/global-sessions?"):
                    for f in d.get("federations") or []:
                        for p in f.get("pods") or []:
                            h.add_pod(p.get("podName"), p.get("podId"))
                        for e in f.get("entitlements") or []:
                            if e.get("name") and e.get("id"):
                                h.ges.setdefault(_low(e["name"]), e["id"])
                                h._id("ge", e["id"])
                elif key.startswith("/api/reach/uag"):
                    for a in d.get("appliances") or []:
                        for k in ("host", "name"):
                            if a.get(k):
                                h.uags.add(_low(a[k]))
        if "alarms" in tables:
            for kind, oid, name, pid, pname in conn.execute(
                    "SELECT object_kind, object_id, object_name, pod_id, pod_name FROM alarms ORDER BY id DESC LIMIT 20000"):
                h.add_pod(pname, pid)
                if kind == "pool":
                    h._add(h.pools, h.pools_any, None, name, oid)
                    h._id("pool", oid)
                elif kind == "farm":
                    h._add(h.farms, h.farms_any, None, name, oid)
                    h._id("farm", oid)
        if "metric_hourly" in tables:
            for (s,) in conn.execute("SELECT DISTINCT series FROM metric_hourly WHERE series LIKE 'uag:%' OR series LIKE 'vcenter:%'"):
                parts = s.split(":")
                if len(parts) >= 3:
                    (h.uags if parts[0] == "uag" else h.vcenters).add(parts[1].lower())
            for s, v in conn.execute("SELECT series, max FROM metric_hourly WHERE series LIKE 'uag:%:session_limit' ORDER BY hour_utc"):
                h.uag_limits[s.split(":")[1].lower()] = v
            for (s,) in conn.execute("SELECT DISTINCT series FROM metric_hourly WHERE series LIKE 'pod:%' OR series LIKE 'pool:%' "
                                     "OR series LIKE 'farm:%' OR series LIKE 'ge:%'"):
                parts = s.split(":")
                if len(parts) >= 3:
                    h._id(parts[0], parts[1])
        return h

    def pool(self, pod, names):
        return self._find(self.pools, self.pools_any, pod, names)

    def farm(self, pod, names):
        return self._find(self.farms, self.farms_any, pod, names)

    @staticmethod
    def _find(exact, any_, pod, names):
        for n in names:
            if n and (_low(pod), _low(n)) in exact:
                return exact[(_low(pod), _low(n))]
        for n in names:
            if n and any_.get(_low(n)):
                return any_[_low(n)]
        return None

    @staticmethod
    def _by_host(known, *names):
        """Exact host, then same short name as a known id, else the host itself (UAG / vCenter series are keyed by name)."""
        hosts = [_host(n) for n in names if _host(n)]
        for x in hosts:
            if x in known:
                return x
        for x in hosts:
            for k in sorted(known):
                if _label(k) == _label(x):
                    return k
        return hosts[0] if hosts else None

    def uag(self, *names):
        return self._by_host(self.uags, *names)

    def vcenter(self, *names):
        return self._by_host(self.vcenters, *names)

    def uag_limit(self, uid):
        lim = self.uag_limits.get(uid) or self.uag_limits.get(_label(uid))
        return min(SESSION_GUARD, lim) if lim and lim > 0 else SESSION_GUARD


# ---------------------------------------------------------------- Reach ids
KIND_OF = {"desktop": "pool", "farm": "farm", "rdsserver": "rdsserver", "connectionserver": "connectionserver",
           "virtualcenter": "vcenter", "vcenter": "vcenter", "gateway": "gateway", "uag": "uag", "pod": "pod", "site": "site",
           "application": "app", "globalentitlement": "ge"}


def decode_ref(ref):
    """'Kind/<b64>/<b64>' -> (Kind, [decoded text or None per part]). Reach drops the base64 padding."""
    if not ref or not isinstance(ref, str) or "/" not in ref or "://" in ref:
        return None, []
    kind, *parts = ref.split("/")
    out = []
    for p in parts:
        try:
            t = base64.b64decode(p + "=" * (-len(p) % 4), validate=True).decode("utf-8")
            out.append(t if t and t.isprintable() else None)
        except (ValueError, UnicodeDecodeError):
            out.append(None)
    return kind, out


def ref_id(ref):
    """The object's own id from a Reach path id: pod GUID, lower-case pool / farm / app id, entitlement GUID."""
    _, parts = decode_ref(ref)
    return parts[-1] if parts else None


def object_kind(ref, message=None):
    if not ref:
        return "reach"
    if "://" in ref:
        return "connectionserver"
    k, _ = decode_ref(ref)
    if k:
        return KIND_OF.get(k.lower(), k.lower())
    return "eventdb" if "events database" in (message or "").lower() else "host"


def _utc_day(ms):
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).strftime("%Y-%m-%d")


# ---------------------------------------------------------------- entities
UNMATCHED_BUCKET = {"pod": "pods", "pool": "pools", "farm": "farms", "ge": "entitlements", "uag": "uags", "vcenter": "vcenters"}


class Entities:
    """Reach entity rows resolved to Hub series ids. key[(kind, IntID)] is the id used in series names (None = unmatched)."""

    def __init__(self, src, names, zone, now_ms):
        raw = {t: {r.get("intid"): r for r in _rows(src, t)} for t in ENTITY_TABLES}
        self.counts = {t: len(v) for t, v in raw.items()}
        self.key, self.label, self.meta = {}, {}, {}
        self.unmatched = defaultdict(set)
        self.first, self.last = {}, {}
        self.now_ms = now_ms
        self.zone = zone
        sites, pods = raw["Sites"], raw["Pods"]

        def disp(r):
            return str(r.get("displayname") or r.get("name") or r.get("id") or "")

        def pod_of(r):
            return disp(pods.get(r.get("pod")) or {}) or None

        def site_of(r):
            return disp(sites.get(r.get("site")) or {}) or None

        # sites: names repeat across environments, so a shared name gets its pods appended
        by_name = defaultdict(list)
        for iid, r in sites.items():
            by_name[_low(disp(r))].append(iid)
        for iid, r in sites.items():
            n = disp(r) or f"#{iid}"
            if len(by_name[_low(disp(r))]) > 1:
                pn = sorted(disp(p) for p in pods.values() if p.get("site") == iid)
                n = f"{n} ({', '.join(pn)})" if pn else f"{n} #{iid}"
            self._put("site", iid, r, n, n)
        for iid, r in pods.items():
            hub = names.by_id("pod", ref_id(r.get("id"))) or names.pods.get(_low(disp(r)))
            self._put("pod", iid, r, hub, disp(r) or f"#{iid}", site=site_of(r))
        for kind, table, finder in (("pool", "Pools", names.pool), ("farm", "Farms", names.farm)):
            for iid, r in raw[table].items():
                pn = pod_of(r)
                hub = names.by_id(kind, ref_id(r.get("id"))) or finder(pn, [r.get("name"), r.get("displayname")])
                self._put(kind, iid, r, hub, f"{pn or '?'} / {disp(r) or '#' + str(iid)}", pod=pn, site=site_of(r))
        for iid, r in raw["PublishedApplications"].items():
            farm = raw["Farms"].get(r.get("farmid")) or {}
            did = ref_id(r.get("id"))
            hub = _low(did) if did else _key("reach_" + _low(disp(farm)) + "/" + _low(disp(r)))
            self._put("app", iid, r, hub, disp(r), pod=pod_of(r), site=site_of(r), parent=farm.get("id"), is_app=1)
        for iid, r in raw["GlobalEntitlements"].items():
            hub = names.by_id("ge", ref_id(r.get("id"))) or names.ges.get(_low(disp(r)))
            self._put("ge", iid, r, hub, disp(r) or f"#{iid}", is_app=1 if r.get("isapp") else 0)
        for iid, r in raw["Uags"].items():
            hub = names.uag(r.get("hostaddress"), r.get("displayname"))
            self._put("uag", iid, r, hub, disp(r) or r.get("hostaddress") or f"#{iid}", host=r.get("hostaddress"))
        for iid, r in raw["vCenters"].items():
            hub = names.vcenter(r.get("displayname"))
            self._put("vcenter", iid, r, hub, disp(r) or f"#{iid}", host=_host(r.get("displayname")))

    def _put(self, kind, iid, r, hub, label, pod=None, site=None, parent=None, host=None, is_app=None):
        self.key[(kind, iid)] = hub
        self.label[(kind, iid)] = label
        self.meta[(kind, iid)] = dict(kind=kind, reach_id=str(r.get("id") or f"#{iid}"), name=r.get("name") or r.get("displayname"),
                                      display_name=r.get("displayname"), pod_name=pod, site_name=site, parent_ref=parent, host=host,
                                      is_app=is_app, hub_id=hub, last_seen_utc=parse_time(r.get("lastseen"), self.zone),
                                      last_data_utc=parse_time(r.get("lastdatapoint"), self.zone))

    def seen(self, kind, iid, hour):
        k = (kind, iid)
        self.first[k] = min(self.first.get(k, hour), hour)
        self.last[k] = max(self.last.get(k, hour), hour)

    def miss(self, kind, iid):
        b = UNMATCHED_BUCKET.get(kind)
        if b:
            self.unmatched[b].add(self.label.get((kind, iid)) or f"#{iid}")

    def match_rates(self):
        out = {}
        for (kind, _), hub in self.key.items():
            m = out.setdefault(kind, {"total": 0, "matched": 0})
            m["total"] += 1
            m["matched"] += 1 if hub else 0
        return out

    def rows(self):
        for k, m in self.meta.items():
            yield (m["kind"], m["reach_id"], m["name"], m["display_name"], m["pod_name"], m["site_name"], m["parent_ref"], m["host"],
                   m["is_app"], m["hub_id"], self.first.get(k), m["last_seen_utc"], m["last_data_utc"], self.now_ms)


# ---------------------------------------------------------------- hourly roll-ups on the snapshot
SESS = (("active", "v", ("activeSessions",)), ("disconnected", "v", ("disconnectedSessions",)),
        ("sessions", "sum", ("activeSessions", "disconnectedSessions")))
G_SESS = ("sum_ge", ("activeSessions", "disconnectedSessions"))
G_UAG = ("uag", ("totalConnections", "blastConnections", "pcoipConnections", "tunnelConnections", "udpTunnelConnections"))

# (Reach table, entity kind, key column, row filter, metrics, guard, skip hours whose max of this metric is 0)
PASSES = (
    ("TotalPerformanceItems", "total", None, None, SESS + (("ccu", "v", ("CCU",)), ("problems", "v", ("problemMachines",)),
                                                          ("alarms", "v", ("alarms",))), None, None),
    ("PodPerformanceItems", "pod", "ID", None, SESS + (("ccu", "v", ("CCU",)), ("alarms", "v", ("alarms",)),
                                                      ("problems", "v", ("problemMachines",))), G_SESS, None),
    ("SitePerformanceItems", "site", "ID", None, SESS + (("problems", "v", ("problemMachines",)), ("ccu", "v", ("CCU",))), G_SESS, None),
    ("ResourcePerformanceItems", "pool", "PoolID", "IFNULL([PoolID],0) > 0 AND IFNULL([AppID],0) = 0",
     SESS + (("problems", "v", ("problemMachines",)),), G_SESS, None),
    ("ResourcePerformanceItems", "farm", "FarmID", "IFNULL([FarmID],0) > 0 AND IFNULL([AppID],0) = 0 AND IFNULL([PoolID],0) = 0",
     SESS + (("problems", "v", ("problemMachines",)),), G_SESS, None),
    ("ResourcePerformanceItems", "app", "AppID", "IFNULL([AppID],0) > 0", SESS, G_SESS, "sessions"),
    ("GlobalEntitlementPerformanceItems", "ge", "ID", None, SESS, G_SESS, "sessions"),
    ("UAGPerformanceItems", "uag", "ID", None, (("sessions", "v", ("totalConnections",)), ("blast", "v", ("blastConnections",)),
                                                ("pcoip", "v", ("pcoipConnections",)), ("tunnel", "v", ("tunnelConnections",)),
                                                ("udp", "v", ("udpTunnelConnections",)), ("alarms", "v", ("alarms",))), G_UAG, None),
    ("vCenterPerformanceItems", "vcenter", "ID", None, (("cpu", "pct", ("CPUUsage",)), ("mem", "pct", ("RAMUsage",)),
                                                        ("storage", "pct", ("DatastoreUsage",)), ("problem_hosts", "v", ("ProblemHosts",)),
                                                        ("problems", "v", ("problemMachines",)), ("sessions", "sum", ("activeSessions", "disconnectedSessions"))),
     None, None),
)
VALID = "[DateTime] GLOB '[12][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9][ T][0-2][0-9]*'"
SERIES_KIND = {"total": "total", "pod": "pod", "site": "site", "pool": "pool", "farm": "farm", "app": "app", "ge": "ge", "uag": "uag",
               "vcenter": "vcenter"}


def _expr(fn, cols, have):
    cs = [f"[{have[c.lower()]}]" for c in cols if c.lower() in have]
    if not cs:
        return None
    if fn == "v":
        return cs[0]
    if fn == "pct":
        return f"(CASE WHEN {cs[0]} BETWEEN 0 AND 100 THEN {cs[0]} END)"
    return f"(CASE WHEN {' AND '.join(c + ' IS NULL' for c in cs)} THEN NULL ELSE {' + '.join(f'IFNULL({c},0)' for c in cs)} END)"


def _guard(g, have):
    if not g:
        return "0"
    kind, cols = g
    cs = [f"IFNULL([{have[c.lower()]}],0)" for c in cols if c.lower() in have]
    if not cs:
        return "0"
    if kind == "uag":
        mx = cs[0] if len(cs) == 1 else f"MAX({', '.join(cs)})"
        return f"({mx} >= IFNULL((SELECT lim FROM temp._lim l WHERE l.iid = [ID]), {SESSION_GUARD}))"
    return f"(({' + '.join(cs)}) >= {SESSION_GUARD})"


class Plan:
    def __init__(self, include_apps, alarms_mode):
        self.stats = {t: {"table": t, "target": target, "imported": imp, "rows": 0, "new": 0, "existing": 0, "updated": 0, "hubHours": 0,
                          "unmatched": 0, "zeroSkipped": 0, "overLimit": 0, "tooOld": 0, "skipped": 0, "since": None}
                      for t, target, imp in TABLES}
        if not include_apps:
            self.stats["ResourcePerformanceItems"]["target"] = "Pool and farm sessions and problem machines (apps off)"
        if alarms_mode == "off":
            self.stats["Alarms"].update(imported=False, target="Not imported (--alarms off)")
        elif alarms_mode == "raw":
            self.stats["Alarms"]["target"] = "Imported alarm history, raw rows only"
        self.first_ms = self.last_ms = None
        self.points = 0
        self.alarms = []
        self.episodes = self.new_episodes = 0
        self.warnings = []
        self.watermarks = {}

    def seen(self, ms):
        if ms is None:
            return
        self.first_ms = ms if self.first_ms is None else min(self.first_ms, ms)
        self.last_ms = ms if self.last_ms is None else max(self.last_ms, ms)


IMP_DDL = ("CREATE TEMP TABLE IF NOT EXISTS _imp(tbl TEXT NOT NULL, series TEXT NOT NULL, hour_utc INTEGER NOT NULL, avg REAL, min REAL, "
           "max REAL, n INTEGER, PRIMARY KEY(series, hour_utc))")
IMP_INS = ("INSERT INTO temp._imp(tbl, series, hour_utc, avg, min, max, n) VALUES(?,?,?,?,?,?,?) ON CONFLICT(series, hour_utc) DO UPDATE SET "
           "avg=(avg*n + excluded.avg*excluded.n)/(n + excluded.n), min=MIN(min, excluded.min), max=MAX(max, excluded.max), n=n + excluded.n")


def aggregate(src, hub, ent, plan, zone, *, hour_now, hist_cut, since, include_apps, progress=None):
    """Hourly roll-ups per object in SQLite on the snapshot, staged in hub TEMP table _imp."""
    hub.execute(IMP_DDL)
    tables = {r[0].lower(): r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    hours = {}

    def hour_ms(h):
        if h not in hours:
            ms = parse_time(h + ":00:00", zone)
            hours[h] = None if ms is None else ms - ms % 3_600_000
        return hours[h]

    passes = [p for p in PASSES if include_apps or p[1] != "app"]
    handled = defaultdict(int)
    for i, (table, kind, keycol, where, metrics, guard, zero) in enumerate(passes):
        st = plan.stats[table]
        if progress:
            progress(f"Reading {table}", i, len(passes))
        if table.lower() not in tables:
            continue
        have = _cols(src, table)
        cond = [VALID]
        if since.get(table):
            cond.append("substr([DateTime],1,13) >= ?")
        args = [since[table]] if since.get(table) else []
        if keycol and keycol.lower() not in have:
            plan.warnings.append(f"{table} has no {keycol} column; that part was skipped.")
            continue
        if where:
            cond.append(where)
        exprs = [(m, _expr(fn, cols, have)) for m, fn, cols in metrics]
        for m, e in exprs:
            if e is None:
                plan.warnings.append(f"{table} has no column for {kind} {m}; that series was skipped.")
        exprs = [(m, e) for m, e in exprs if e]
        g = _guard(guard, have)
        w = " AND ".join(cond)
        over, matched = src.execute(f"SELECT SUM(CASE WHEN {g} THEN 1 ELSE 0 END), COUNT(*) FROM [{table}] WHERE {w}", args).fetchone()
        st["overLimit"] += over or 0
        handled[table] += matched or 0
        if not exprs:
            st["skipped"] += matched or 0
            continue
        cols = ", ".join(f"AVG({e}), MIN({e}), MAX({e})" for _, e in exprs)
        key = keycol and f"[{have[keycol.lower()]}]" or "'all'"
        sql = (f"SELECT {key} AS k, substr([DateTime],1,13) AS h, COUNT(*), {cols} FROM [{table}] "
               f"WHERE {w} AND NOT {g} GROUP BY k, h")
        batch = []
        zi = [m for m, _ in exprs].index(zero) if zero in [m for m, _ in exprs] else None
        for row in src.execute(sql, args):
            k, h, n = row[0], row[1], row[2]
            hr = hour_ms(h)
            if hr is None:
                st["skipped"] += n
                continue
            if hr >= hour_now:
                st["skipped"] += n          # the current hour belongs to the live poller
                continue
            if hist_cut and hr < hist_cut:
                st["tooOld"] += n
                continue
            sid = "all" if kind == "total" else ent.key.get((kind, k))
            if not sid:
                st["unmatched"] += n
                ent.miss(kind, k)
                continue
            if zi is not None and not (row[3 + zi * 3 + 2] or 0):
                st["zeroSkipped"] += n
                continue
            plan.seen(hr)
            if kind != "total":
                ent.seen(kind, k, hr)
            for j, (m, _) in enumerate(exprs):
                a, mn, mx = row[3 + j * 3: 6 + j * 3]
                if a is not None:
                    batch.append((table, _key(SERIES_KIND[kind], sid, m), hr, a, mn, mx, n))
            if len(batch) >= 5000:
                hub.executemany(IMP_INS, batch)
                batch = []
        if batch:
            hub.executemany(IMP_INS, batch)
    # rows no pass took (resource rows with no pool / farm / app, apps when off, bad DateTime)
    for table in {p[0] for p in PASSES}:
        if table.lower() not in tables:
            continue
        a = [since[table]] if since.get(table) else []
        n = src.execute(f"SELECT COUNT(*) FROM [{table}]" + (" WHERE substr([DateTime],1,13) >= ?" if a else ""), a).fetchone()[0]
        plan.stats[table]["rows"] = n
        plan.stats[table]["skipped"] += max(0, n - handled[table])
    # what the Hub already has
    for tbl, total, have_r, newer, hubh in hub.execute(
            "SELECT i.tbl, COUNT(*), SUM(r.series IS NOT NULL), SUM(r.series IS NOT NULL AND i.n > r.n), SUM(m.series IS NOT NULL) "
            "FROM temp._imp i LEFT JOIN main.reach_hourly r ON r.series = i.series AND r.hour_utc = i.hour_utc "
            "LEFT JOIN main.metric_hourly m ON m.series = i.series AND m.hour_utc = i.hour_utc GROUP BY i.tbl"):
        st = plan.stats[tbl]
        st["new"], st["existing"], st["updated"], st["hubHours"] = total - (have_r or 0), (have_r or 0) - (newer or 0), newer or 0, hubh or 0
        plan.points += total


# ---------------------------------------------------------------- alarms
ALARM_COLS = ("reach_alarm_id", "object_ref", "object_kind", "object_name", "type", "category", "is_error", "pod_name", "site_name",
              "message", "first_utc", "last_utc", "cleared_utc", "ticks", "active", "episode_key")


def _int(v):
    x = _num(v)
    return int(x) if x is not None else None


def alarm_row(r, zone):
    """Reach Alarms row -> reach_alarm_history tuple (ALARM_COLS order), or None when it has no id or start time."""
    aid, first = _int(r.get("alarmid")), parse_time(r.get("firstreported"), zone)
    if aid is None or first is None:
        return None
    last = max(first, parse_time(r.get("lastreported"), zone) or first)
    active = 1 if r.get("active") else 0
    cleared = None if active else max(first, parse_time(r.get("timecleared"), zone) or last)
    ref, msg = str(r.get("id") or ""), str(r.get("message") or "")
    typ = _int(r.get("type"))
    day = _utc_day(first)
    ep = "reach-import|" + hashlib.sha1(f"{ref.lower()}|{typ}|{day}".encode("utf-8")).hexdigest()[:24]
    name = str(r.get("name") or "") or ref or str(r.get("podname") or r.get("sitename") or "Horizon Reach")
    return (aid, ref or None, object_kind(ref, msg), name, typ, _int(r.get("category")), 1 if r.get("iserror") else 0,
            r.get("podname") or None, r.get("sitename") or None, msg[:2000], first, last, cleared, _int(r.get("alarmticks")), active, ep)


def plan_alarms(src, hub, plan, zone, alarm_cut, mode):
    st = plan.stats["Alarms"]
    if "alarms" not in {r[0].lower() for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
        return
    rows = list(_rows(src, "Alarms"))
    st["rows"] = len(rows)
    if mode == "off":
        st["skipped"] = len(rows)
        return
    have = {r[0]: r[1:] for r in hub.execute("SELECT reach_alarm_id, last_utc, cleared_utc, active, ticks FROM reach_alarm_history")}
    eps = set()
    for r in rows:
        a = alarm_row(r, zone)
        if a is None:
            st["skipped"] += 1
            continue
        if alarm_cut and (a[12] or a[11]) < alarm_cut:
            st["tooOld"] += 1
            continue
        plan.seen(a[10])
        eps.add(a[15])
        old = have.get(a[0])
        if old is None:
            st["new"] += 1
        elif old != (a[11], a[12], a[14], a[13]):
            st["updated"] += 1
        else:
            st["existing"] += 1
            continue
        plan.alarms.append(a)
    if mode == "episodes":
        plan.episodes = len(eps)
        known = {r[0] for r in hub.execute("SELECT episode_key FROM reach_alarm_episodes")}
        plan.new_episodes = len(eps - known)


# ---------------------------------------------------------------- zone evidence, EF guard, watermarks
PERF_TABLES = tuple(t for t, _, _ in TABLES if t != "Alarms")


def newest_reach(src):
    """Newest timestamp text in the Reach DB (perf tables and Alarms.lastReported)."""
    tables = {r[0].lower(): r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    vals = []
    for t, col in [(t, "DateTime") for t in PERF_TABLES] + [("Alarms", "lastReported")]:
        if t.lower() in tables and col.lower() in _cols(src, t):
            v = src.execute(f"SELECT MAX([{_cols(src, t)[col.lower()]}]) FROM [{tables[t.lower()]}] WHERE {VALID.replace('DateTime', col)}").fetchone()[0]
            if v:
                vals.append(str(v))
    return max(vals) if vals else None


def _dur(ms):
    m = round(abs(ms) / 60000)
    return f"{m} min" if m < 120 else f"{m / 60:.1f} h" if m < 2880 else f"{m / 1440:.1f} days"


def zone_evidence(newest_txt, mtime_ms, zone, label, clk=None):
    newest = parse_time(newest_txt, zone) if newest_txt else None
    ev = {"zone": label, "newestReach": _fmt(newest, clk), "fileChanged": _fmt(mtime_ms, clk), "diffMinutes": None, "ok": None}
    if newest is None or mtime_ms is None:
        return ev, None
    diff = mtime_ms - newest
    ev.update(diffMinutes=round(diff / 60000), ok=abs(diff) <= ZONE_WARN_MS)
    if ev["ok"]:
        return ev, None
    off = round(diff / 3_600_000)
    hint = (f" If Reach on that server stored local time (UTC{'-' if off > 0 else '+'}{abs(off)}), choose that time zone."
            if off and abs(off) <= 14 and abs(diff - off * 3_600_000) <= 15 * 60_000 else "")
    return ev, (f"The newest Reach time, read as {label}, is {_dur(diff)} {'before' if diff > 0 else 'after'} the file's last change "
                f"({ev['fileChanged']}).{hint} A copied or uploaded file gets a new change time, and a Reach that stopped polling "
                f"leaves a gap, so check before importing.")


def ef_guard(src):
    try:
        ids = [r[0] for r in src.execute("SELECT MigrationId FROM __EFMigrationsHistory")]
    except sqlite3.Error:
        return {"known": 0, "unknown": []}, "This Local.db has no EF migrations table; columns are checked one by one."
    unknown = sorted(set(ids) - set(KNOWN_MIGRATIONS))
    w = None
    if unknown:
        w = (f"This Local.db comes from a newer Reach build (unknown migrations: {', '.join(unknown[:5])}). "
             "Columns are checked one by one; review the dry run before importing.")
    return {"known": len(set(ids) & set(KNOWN_MIGRATIONS)), "unknown": unknown, "latest": max(ids) if ids else None}, w


def last_watermarks(hub):
    r = hub.execute("SELECT watermarks FROM reach_import_runs WHERE dry_run = 0 AND error IS NULL AND finished_utc IS NOT NULL "
                    "AND watermarks IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
    try:
        return json.loads(r[0]) if r else {}
    except ValueError:
        return {}


def watermarks_now(src):
    tables = {r[0].lower(): r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    out = {}
    for t in PERF_TABLES:
        if t.lower() in tables:
            r = src.execute(f"SELECT IntID, DateTime FROM [{tables[t.lower()]}] ORDER BY IntID DESC LIMIT 1").fetchone()
            if r:
                out[t] = [r[0], str(r[1])]
    return out


def since_hours(src, prev, opts):
    """Per table: the Reach hour text to re-read from, when the last import came from the same Reach DB with the same options."""
    if not prev or prev.get("_opts") != opts:
        return {}
    out = {}
    for t in PERF_TABLES:
        wm = prev.get(t)
        if not wm:
            continue
        try:
            r = src.execute(f"SELECT DateTime FROM [{t}] WHERE IntID = ?", (wm[0],)).fetchone()
        except sqlite3.Error:
            continue
        if r and str(r[0]) == wm[1]:
            out[t] = wm[1][:13]
    return out


# ---------------------------------------------------------------- run
def backup(db_path, now=None):
    now = now or dt.datetime.now()
    d = os.path.join(os.path.dirname(os.path.abspath(db_path)), "backups")
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, f"hub-before-reach-import-{now.strftime('%Y%m%d-%H%M%S')}.db")
    s = sqlite3.connect(db_path, timeout=10)
    try:
        b = sqlite3.connect(out)
        try:
            s.backup(b)
        finally:
            b.close()
    finally:
        s.close()
    return out


def _days(v):
    v = int(v or 0)
    return None if v <= 0 or v >= ALL_DAYS else v


def run_import(source, db_path, *, zone=DEFAULT_ZONE, dry_run=True, history_days=None, alarm_days=None, live_pods=None,
               now_ms=None, progress=None, work_dir=None, alarms="episodes", include_apps=True, full=False, actor=None, clock=None):
    """-> summary dict. Raises ReachImportError for bad input (message safe to show).
    history_days / alarm_days: None or 0 = everything in the file. alarms: episodes (raw + episodes) | raw | off."""
    t0 = time.time()
    zname = (zone or DEFAULT_ZONE).strip()
    auto = zname.lower() == AUTO_ZONE
    z = zone_of(zname)
    label = "UTC (auto)" if auto else ("UTC" if z is dt.timezone.utc else zname)
    if alarms not in ALARM_MODES:
        raise ReachImportError(f"--alarms must be one of {', '.join(ALARM_MODES)}.")
    now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
    hist_days, al_days = _days(history_days), _days(alarm_days)
    src_path = check_source(source, db_path)
    if not os.path.isfile(db_path):
        raise ReachImportError("The Hub database doesn't exist yet. Start the Hub once, then import.")
    st_src = os.stat(src_path)

    def prog(phase, done=0, total=0):
        if progress:
            progress(phase, done, total)

    prog("Copying the Reach database", 0, 0)
    src, tmp = snapshot(src_path, work_dir or os.path.join(os.path.dirname(os.path.abspath(db_path)), "tmp"))
    hub = sqlite3.connect(db_path, timeout=30, isolation_level=None)
    hub.execute("PRAGMA busy_timeout=30000")
    try:
        _ensure_hub_tables(hub)
        names = HubNames.from_hub(hub, live_pods)
        plan = Plan(include_apps, alarms)
        ev, w = zone_evidence(newest_reach(src), int(st_src.st_mtime * 1000), z, label, clock)
        plan.warnings += [w] if w else []
        mig, w = ef_guard(src)
        plan.warnings += [w] if w else []
        missing = [t for t, _, _ in TABLES if t.lower() not in {r[0].lower() for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}]
        if missing:
            plan.warnings.append("Not in this Local.db: " + ", ".join(missing) + ".")
        opts = {"zone": label, "apps": bool(include_apps), "historyDays": hist_days}
        since = {} if full else since_hours(src, last_watermarks(hub), opts)
        for t, h in since.items():
            plan.stats[t]["since"] = h
        plan.watermarks = dict(watermarks_now(src), _opts=opts)
        hour_now = now_ms - now_ms % 3_600_000
        ent = Entities(src, names, z, now_ms)
        rows = [(i, names.uag_limit(ent.key[(k, i)] or "")) for k, i in ent.key if k == "uag"]
        src.execute("CREATE TEMP TABLE _lim(iid INTEGER PRIMARY KEY, lim REAL)")
        src.executemany("INSERT OR REPLACE INTO temp._lim VALUES(?,?)", rows)
        aggregate(src, hub, ent, plan, z, hour_now=hour_now, hist_cut=hour_now - hist_days * 86_400_000 if hist_days else None,
                  since=since, include_apps=include_apps, progress=prog)
        plan_alarms(src, hub, plan, z, now_ms - al_days * 86_400_000 if al_days else None, alarms)
        reach_max = parse_time(newest_reach(src), z)
        summary = _summary(plan, ent, src_path, label, auto, ev, mig, dry_run, hist_days, al_days, alarms, include_apps, clock)
        if not dry_run and summary["totals"]["changes"] > 0:
            prog("Backing up the Hub database", 0, 0)
            summary["backup"] = backup(db_path)
            _write(hub, plan, ent, alarms, prog)
            hub.execute("INSERT INTO reach_import_runs(started_utc, finished_utc, by, dry_run, source, source_size, source_mtime_utc, "
                        "reach_max_utc, zone, watermarks, counts, error) VALUES(?,?,?,0,?,?,?,?,?,?,?,NULL)",
                        (int(t0 * 1000), int(time.time() * 1000), actor, src_path, st_src.st_size, int(st_src.st_mtime * 1000), reach_max,
                         label, json.dumps(plan.watermarks), json.dumps(summary["totals"])))
    finally:
        hub.close()
        src.close()
        _rm(tmp)
    summary["durationMs"] = int((time.time() - t0) * 1000)
    tt = summary["totals"]
    log.info("Reach import %s from %s (%s): %s new hourly points, %s updated, %s new alarms, %s episodes, %s unmatched, %s over %s sessions%s",
             "dry run" if dry_run else "run", src_path, label, tt["newHours"], tt["updatedHours"], tt["newAlarms"], summary["episodes"],
             tt["unmatched"], tt["overLimit"], SESSION_GUARD, f"; backup {summary['backup']}" if summary.get("backup") else "")
    for w in plan.warnings:
        log.warning("Reach import: %s", w)
    return summary


def _ensure_hub_tables(hub):
    names = {r[0] for r in hub.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "metric_hourly" not in names:
        raise ReachImportError("The Hub database has no history tables yet. Start the Hub once, then import.")
    from . import reach_tables
    reach_tables.ensure(hub)


def _write(c, plan, ent, alarms_mode, prog):
    from . import reach_tables
    lo, hi = c.execute("SELECT IFNULL(MIN(rowid),0), IFNULL(MAX(rowid),-1) FROM temp._imp").fetchone()
    total = max(0, hi - lo + 1) + len(plan.alarms)
    done = 0
    for a in range(lo, hi + 1, BATCH):
        c.execute("BEGIN IMMEDIATE")
        c.execute("INSERT INTO reach_hourly(series, hour_utc, avg, min, max, n) SELECT series, hour_utc, avg, min, max, n FROM temp._imp "
                  "WHERE rowid >= ? AND rowid < ? ON CONFLICT(series, hour_utc) DO UPDATE SET avg=excluded.avg, min=excluded.min, "
                  "max=excluded.max, n=excluded.n WHERE excluded.n > reach_hourly.n", (a, a + BATCH))
        c.execute("COMMIT")
        done = min(hi - lo + 1, a - lo + BATCH)
        prog("Writing history", done, total)
    c.execute("BEGIN IMMEDIATE")
    c.executemany("INSERT INTO reach_entities(kind, reach_id, name, display_name, pod_name, site_name, parent_ref, host, is_app, hub_id, "
                  "first_seen_utc, last_seen_utc, last_data_utc, imported_utc) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                  "ON CONFLICT(kind, reach_id) DO UPDATE SET name=excluded.name, display_name=excluded.display_name, pod_name=excluded.pod_name, "
                  "site_name=excluded.site_name, parent_ref=excluded.parent_ref, host=excluded.host, is_app=excluded.is_app, "
                  "hub_id=IFNULL(excluded.hub_id, reach_entities.hub_id), "
                  "first_seen_utc=COALESCE(MIN(reach_entities.first_seen_utc, excluded.first_seen_utc), reach_entities.first_seen_utc, excluded.first_seen_utc), "
                  "last_seen_utc=excluded.last_seen_utc, last_data_utc=excluded.last_data_utc, imported_utc=excluded.imported_utc", list(ent.rows()))
    c.execute("COMMIT")
    cols = ", ".join(ALARM_COLS)
    upd = ", ".join(f"{k}=excluded.{k}" for k in ALARM_COLS[1:])
    for i in range(0, len(plan.alarms), BATCH):
        c.execute("BEGIN IMMEDIATE")
        c.executemany(f"INSERT INTO reach_alarm_history({cols}) VALUES({', '.join('?' * len(ALARM_COLS))}) "
                      f"ON CONFLICT(reach_alarm_id) DO UPDATE SET {upd}", plan.alarms[i:i + BATCH])
        c.execute("COMMIT")
        done += len(plan.alarms[i:i + BATCH])
        prog("Writing alarms", done, total)
    if alarms_mode == "episodes" and plan.alarms:
        prog("Collapsing alarms into episodes", done, total)
        c.execute("BEGIN IMMEDIATE")
        reach_tables.rebuild_episodes(c)
        c.execute("COMMIT")


def _fmt(ms, clk=None):
    """Hub display stamp through the one formatter (hhd.clock), never a hard-coded zone label."""
    if ms is None:
        return None
    from .clock import DisplayClock
    return (clk or DisplayClock()).format_ms(ms)


def _summary(plan, ent, src, label, auto, ev, mig, dry_run, history_days, alarm_days, alarms, include_apps, clk=None):
    tables = list(plan.stats.values())
    keys = ("rows", "new", "existing", "updated", "hubHours", "unmatched", "zeroSkipped", "overLimit", "tooOld", "skipped")
    tot = {k: sum(t[k] for t in tables) for k in keys}
    hist = [t for t in tables if t["table"] != "Alarms"]
    tot["newHours"] = sum(t["new"] for t in hist)
    tot["updatedHours"] = sum(t["updated"] for t in hist)
    tot["newAlarms"] = plan.stats["Alarms"]["new"]
    tot["updatedAlarms"] = plan.stats["Alarms"]["updated"]
    tot["changes"] = tot["newHours"] + tot["updatedHours"] + tot["newAlarms"] + tot["updatedAlarms"]
    growth = (tot["newHours"] * POINT_BYTES + (tot["newAlarms"] + plan.new_episodes) * ALARM_BYTES) / 1e6
    return {"dryRun": dry_run, "source": src, "zone": label, "zoneMode": "auto" if auto else "fixed", "zoneEvidence": ev,
            "warnings": plan.warnings, "historyDays": history_days or 0, "alarmDays": alarm_days or 0, "alarms": alarms,
            "includeApps": bool(include_apps), "sessionLimit": SESSION_GUARD, "fromCt": _fmt(plan.first_ms, clk), "toCt": _fmt(plan.last_ms, clk),
            "tables": tables, "totals": tot, "entities": ent.counts, "entityMatch": ent.match_rates(), "migrations": mig,
            "episodes": plan.episodes, "newEpisodes": plan.new_episodes, "growthMb": round(growth, 1),
            "incremental": {t["table"]: t["since"] for t in tables if t["since"]},
            "unmatched": {k: sorted(v)[:UNMATCHED_LIST_MAX] for k, v in sorted(ent.unmatched.items())},
            "unmatchedCounts": {k: len(v) for k, v in sorted(ent.unmatched.items())}, "backup": None}


# ---------------------------------------------------------------- background job (Settings › Data import)
class ImportJob:
    def __init__(self):
        self._lock = threading.Lock()
        self.state = {"state": "idle"}

    def snapshot(self):
        with self._lock:
            return dict(self.state)

    def _set(self, **kw):
        with self._lock:
            self.state.update(kw)

    def start(self, fn, actor):
        with self._lock:
            if self.state.get("state") == "running":
                return False
            self.state = {"state": "running", "phase": "Starting", "done": 0, "total": 0, "by": actor, "startedMs": int(time.time() * 1000)}

        def prog(phase, done, total):
            self._set(phase=phase, done=done, total=total)

        def work():
            try:
                s = fn(prog)
                self._set(state="done", phase="Done", summary=s, finishedMs=int(time.time() * 1000))
            except ReachImportError as ex:
                self._set(state="failed", error=str(ex), finishedMs=int(time.time() * 1000))
            except Exception as ex:  # noqa: BLE001
                log.exception("Reach import failed")
                self._set(state="failed", error=f"Import failed: {type(ex).__name__}. See the server log.", finishedMs=int(time.time() * 1000))

        threading.Thread(target=work, name="reach-import", daemon=True).start()
        return True


def format_summary(s):
    """Plain-text summary for the CLI."""
    days = lambda d: f"{d} days" if d else "all"  # noqa: E731
    lines = [f"{'Dry run' if s['dryRun'] else 'Import'}: {s['source']} (Reach times read as {s['zone']})",
             f"Reach data from {s['fromCt'] or '-'} to {s['toCt'] or '-'}; history: {days(s['historyDays'])}, alarms: {days(s['alarmDays'])} "
             f"({s['alarms']}); apps {'on' if s['includeApps'] else 'off'}.",
             f"{'':36} {'Reach rows':>10} {'Hub hourly points':>31} {'Reach rows not imported':>44}",
             f"{'Table':36} {'':>10} {'new':>10} {'existing':>10} {'updated':>9} {'unmatched':>10} {'all-zero':>9} {'>=20k':>7} {'too old':>8} {'skipped':>8}"]
    for t in s["tables"]:
        lines.append(f"{t['table']:36} {t['rows']:>10} {t['new']:>10} {t['existing']:>10} {t['updated']:>9} {t['unmatched']:>10} "
                     f"{t['zeroSkipped']:>9} {t['overLimit']:>7} {t['tooOld']:>8} {t['skipped']:>8}" + (f"  (from {t['since']})" if t.get("since") else ""))
    tt = s["totals"]
    lines.append(f"New hourly points: {tt['newHours']}; updated: {tt['updatedHours']}; new alarms: {tt['newAlarms']}; "
                 f"alarm episodes: {s['episodes']} ({s['newEpisodes']} new). Growth about {s['growthMb']} MB. (Alarms rows count alarms.)")
    ev = s.get("zoneEvidence") or {}
    if ev.get("newestReach"):
        lines.append(f"Time zone check: newest Reach time {ev['newestReach']} (as {s['zone']}), file changed {ev['fileChanged']}, "
                     f"difference {ev['diffMinutes']} min.")
    lines.append("Matched: " + ", ".join(f"{k} {v['matched']}/{v['total']}" for k, v in sorted(s.get("entityMatch", {}).items())))
    for k, v in s["unmatched"].items():
        n = s["unmatchedCounts"][k]
        lines.append(f"Unmatched {k} ({n}): " + ", ".join(v) + (" ..." if n > len(v) else ""))
    for w in s.get("warnings") or []:
        lines.append("Warning: " + w)
    if s.get("backup"):
        lines.append(f"Backup: {s['backup']}")
    return "\n".join(lines)
