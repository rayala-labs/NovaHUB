"""Client/protocol mix, logon breakdown and Global Entitlement sessions (GET-only)."""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import math
import re
from collections import OrderedDict

from .capacity import unavailable
from .core import AV_ERR, AV_NOTCONN, AV_OK, DOWN, OK, UNKNOWN, WARN, env_of, items, jstr, jtime, rank, try_get, worst
from .infra import host_of, short_host
from .monitor_source import FORBIDDEN, OKS, UNREACH

SESSIONS_PATH = "/rest/inventory/v1/sessions"
FEDERATION_PODS_PATH = "/rest/federation/v1/pods"
GDE_PATH = "/rest/inventory/v1/global-desktop-entitlements"
GAE_PATH = "/rest/inventory/v1/global-application-entitlements"
GE_KEYS = ("global_desktop_entitlement_id", "global_application_entitlement_id", "global_entitlement_id")

DEFAULT_SEGMENTS = [
    ("logon", "Logon duration", ["logon_duration", "logon_total_time", "LogonDuration", "logonDuration", "total"]),
    ("brokering", "Brokering", ["brokering", "brokering_time", "Brokering", "brokering_duration"]),
    ("authentication", "Authentication", ["authentication", "authentication_time", "Authentication"]),
    ("vmStart", "VM start", ["vm_start", "vm_start_time", "VMStart", "VmStart"]),
    ("protocol", "Protocol connection", ["protocol_connection", "protocol_connection_time", "ProtocolConnection"]),
    ("gpo", "GPO load", ["gpo_load", "gpo_time", "GPOLoad", "GpoLoad"]),
    ("profile", "Profile load", ["profile_load", "profile_time", "ProfileLoad"]),
    ("script", "Logon script", ["logon_script", "logon_script_time", "LogonScript"]),
    ("interactive", "Interactive", ["interactive", "interactive_time", "Interactive"]),
]


def global_sessions_path(pod_id):
    from urllib.parse import quote
    return "/rest/inventory/v1/global-sessions?pod_id=" + quote(pod_id, safe="")


_PRETTY = {"BLAST": "Blast Extreme", "PCOIP": "PCoIP", "RDP": "RDP", "WINDOWS": "Windows", "MAC": "macOS", "MACOS": "macOS", "LINUX": "Linux",
           "HTML5": "HTML Access", "HTML_ACCESS": "HTML Access", "BROWSER": "HTML Access", "IOS": "iOS", "ANDROID": "Android",
           "CHROME": "ChromeOS", "CHROMEOS": "ChromeOS", "CONNECTED": "Connected", "DISCONNECTED": "Disconnected", "PENDING": "Pending",
           "UNKNOWN": "Unknown"}


def pretty(code):
    if code in _PRETTY:
        return _PRETTY[code]
    return " ".join(w[:1].upper() + w[1:] for w in code.replace("_", " ").lower().split(" "))


def compare_versions(a, b):
    def parts(v):
        out = []
        for p in re.split(r"[- +]", v)[0].split("."):
            m = re.match(r"\d*", p).group(0)
            out.append(int(m) if m else 0)
        return out
    x, y = parts(a), parts(b)
    for i in range(max(len(x), len(y))):
        xi, yi = x[i] if i < len(x) else 0, y[i] if i < len(y) else 0
        if xi != yi:
            return -1 if xi < yi else 1
    return 0


def pct(count, total):
    return 0 if total <= 0 else round(count * 1000.0 / total) / 10.0


def counts(keys, label):
    keys = list(keys)
    groups = OrderedDict()
    for k in keys:
        lk = k.lower()
        if lk not in groups:
            groups[lk] = [k, 0]
        groups[lk][1] += 1
    out = [{"key": k, "label": label(k), "count": n, "percent": pct(n, len(keys)), "level": OK} for k, n in groups.values()]
    out.sort(key=lambda c: c["key"])
    out.sort(key=lambda c: -c["count"])
    return out


def _upper(s):
    return None if s is None or not s.strip() else s.strip().upper()


def _first_label(host):
    h = short_host(host)
    i = h.find(".")
    return h[:i] if i > 0 and not h[0].isdigit() else h


def _is_ip(v):
    import ipaddress
    try:
        ipaddress.ip_address(str(v).strip())
        return True
    except ValueError:
        return False


def same_short(a, b):
    a, b = str(a or "").strip().lower(), str(b or "").strip().lower()
    return bool(a and b) and (a == b or a.split(".")[0] == b.split(".")[0]) and not a.replace(".", "").isdigit()


def facts(s):
    gw = jstr(s, "security_gateway_data.name", "security_gateway_data.host_name", "gateway_name",
              "security_gateway_data.domain_name")
    if gw is not None:
        gateway = _first_label(gw)
    else:
        gateway = jstr(s, "security_gateway_data.address") or "Direct"
    return {"protocol": _upper(jstr(s, "session_protocol", "protocol")) or "UNKNOWN",
            "clientType": _upper(jstr(s, "client_data.type", "client_type")) or "UNKNOWN",
            "clientVersion": jstr(s, "client_data.version", "client_version"),
            "state": _upper(jstr(s, "session_state", "state")) or "UNKNOWN", "gateway": gateway}


def same_host(a, b):
    x, y = host_of(a), host_of(b)
    if x is None or y is None:
        return False
    return x.lower() == y.lower() or short_host(x).lower() == short_host(y).lower()


def _sort_versions(vs):
    vs.sort(key=lambda r: -r["count"])
    vs.sort(key=lambda r: r["clientType"])
    vs.sort(key=lambda r: -rank(r["level"]))
    return vs


class ReachInsightsService:
    def __init__(self, source, fetch, reach, clock):
        self.source, self.fetch, self.o, self.clock = source, fetch, reach.Insights, clock

    async def session_users(self, t):
        """User ids of the pod's current sessions (one paged read-only GET), for the unique-users report."""
        first, its, _ = await self.fetch.paged_first(t.server, t.token, "history-users", [SESSIONS_PATH], self.max_sessions)
        if first.status != OKS:
            return None
        return [u for u in (jstr(s, "user_id", "user_sid", "user_name") for s in its) if u]

    async def logon_users_by_day(self, t, days=30, max_pages=400):
        """{CT day: {user id}} from the pod's Horizon audit events (BROKER_USERLOGGEDIN; the Events DB behind the
        REST API, read-only GETs), newest first, as far back as `days` or the Events DB retention allows."""
        import urllib.parse
        until = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
        since = until - int(days) * 86_400_000
        f = {"type": "And", "filters": [{"type": "Between", "name": "time", "fromValue": since, "toValue": until},
                                        {"type": "Equals", "name": "event_type", "value": "BROKER_USERLOGGEDIN"}]}
        fq = urllib.parse.quote(json.dumps(f, separators=(",", ":")), safe="")
        out: dict = {}
        for page in range(1, max_pages + 1):
            r = await self.source.get(t.server, t.token, f"/rest/external/v2/audit-events?page={page}&size=500&filter={fq}&sort_by=time&order_by=DESC")
            if r.status != OKS:
                if page == 1:
                    return None
                break
            its = items(r.body)
            for it in its:
                u = jstr(it, "user_id", "user_sid", "user_name")
                tm = it.get("time") if isinstance(it, dict) else None
                if not u or not isinstance(tm, (int, float)):
                    continue
                day = dt.datetime.fromtimestamp(tm / 1000, dt.timezone.utc).astimezone(self.clock.zone).strftime("%Y-%m-%d")
                out.setdefault(day, set()).add(u)
            if len(its) < 500:
                break
        return out

    async def session_states(self, t):
        """(kind, id) -> [active, disconnected, total] for the session-trend chart on detail pages; same one paged GET as above."""
        first, its, truncated = await self.fetch.paged_first(t.server, t.token, "history-states", [SESSIONS_PATH], self.max_sessions)
        if first.status != OKS:
            return None
        out = {}

        def add(kind, oid, st):
            if not oid:
                return
            v = out.setdefault((kind, oid), [0, 0, 0])
            v[2] += 1
            if st == "DISCONNECTED":
                v[1] += 1
            elif st in ("CONNECTED", "ACTIVE"):
                v[0] += 1
        for s in its:
            st = _upper(jstr(s, "session_state", "state")) or "UNKNOWN"
            add("pod", t.pod_id, st)
            add("pool", jstr(s, "desktop_pool_id", "desktop_id"), st)
            add("farm", jstr(s, "farm_id"), st)
            add("ge", next((v for v in (jstr(s, k) for k in GE_KEYS) if v), None), st)
        out.setdefault(("pod", t.pod_id), [0, 0, 0])
        try:  # keep the rows of this read so the pod / pool / farm / GE Sessions tabs show what the pod card counts
            from . import pod_sessions
            from .core import env_of
            from .infra import host_of
            pod_sessions.remember(t.pod_id, t.pod_name, env_of(t.pod_name, t.server), host_of(t.server), its)
        except Exception:  # noqa: BLE001 - the trend keeps working without the cache
            pass
        try:  # per-user session ledger, queued to a worker thread; the poll never waits for it
            from ..monitoring import activity
            if activity.ACTIVE is not None:
                from .core import env_of
                activity.ACTIVE.observe(t.pod_id, t.pod_name, env_of(t.pod_name, t.server), its, complete=not truncated and len(its) < self.max_sessions)
        except Exception:  # noqa: BLE001
            pass
        from .license_users import unique_users
        out[("_users", t.pod_id)] = unique_users(its)  # concurrent unique users (licence), from the same read
        out[("_flow", t.pod_id)] = self.session_flow_mix(its)  # same five-minute poll read; no extra CS request
        return out

    @property
    def max_sessions(self):
        return max(1, self.o.MaxSessionsPerPod)

    def _min_versions(self):
        return dict(sorted((self.o.Clients.MinVersions or {}).items(), key=lambda kv: kv[0].lower()))

    def min_for(self, ct):
        for k, v in (self.o.Clients.MinVersions or {}).items():
            if k.lower() == ct.lower() and v and v.strip():
                return v.strip()
        return None

    # ---------------------------------------------------------- clients
    async def clients(self, targets):
        pods = await asyncio.gather(*[self._clients_pod(t) for t in targets])
        total = self.merge([p["mix"] for p in pods if p["mix"] is not None])
        level = worst([p["level"] for p in pods if p["availability"] != AV_NOTCONN])
        return {"generatedAtCt": self.clock.format(self.clock.utc_now()), "timeZoneLabel": self.clock.label, "level": level,
                "minClientVersions": self._min_versions(), "total": total, "pods": list(pods)}

    def _cpod(self, t, av, broker, level, note, path, trunc, mix):
        return {"podId": t.pod_id, "podName": t.pod_name, "local": t.local, "availability": av, "broker": broker, "level": level, "note": note,
                "sourcePath": path, "truncated": trunc, "mix": mix}

    async def _clients_pod(self, t):
        broker = host_of(t.server)
        if not t.connected:
            return self._cpod(t, AV_NOTCONN, broker, UNKNOWN, t.not_connected_reason or "Connect this Pod in Settings to read its sessions.", None, False, None)
        first, its, trunc = await self.fetch.paged_first(t.server, t.token, "insight-sessions", [SESSIONS_PATH], self.max_sessions)
        if first.status != OKS:
            u = unavailable(first, False)
            return self._cpod(t, u["availability"], broker, UNKNOWN, u["note"], first.path, False, None)
        mix = self.mix(its)
        level = WARN if mix["outdatedClients"] > 0 else OK
        note = f"Stopped at {self.max_sessions} sessions (Reach:Insights:MaxSessionsPerPod)." if trunc else "No sessions." if mix["sessions"] == 0 else None
        return self._cpod(t, AV_OK, broker, level, note, SESSIONS_PATH, trunc, mix)

    _GW_IPS = {"at": 0.0, "map": {}, "rdns": {}}
    gw_components = None  # callable -> [{"kind","name","host","pod"}] (monitored UAGs and Connection Servers), set by the context

    # Every Connection Server / gateway the pods' Horizon monitor reports (short host name + pod), noted by infra builds.
    SEEN_GW = {}

    @classmethod
    def note_gateway(cls, kind, name, pod, addrs=()):
        short = str(name or "").strip().split(".")[0].lower()
        if not short or short.replace("-", "").isdigit():
            return
        e = cls.SEEN_GW.setdefault(short, {"kind": kind, "name": short, "host": str(name).strip().lower(), "pod": pod, "addrs": set()})
        e["pod"] = e["pod"] or pod
        e["addrs"].update(str(x).strip().lower() for x in addrs if x)

    def _gw_targets(self):
        """Onboarded UAGs and Connection Servers: Monitored components (host, every configured address), the UAG admin URLs, and the
        pods' Horizon monitor (CS / gateway names with their pod). Labels are always the host short name, never a display name."""
        out = []

        def add(kind, host, pod, addrs=()):
            host = str(host or "").strip().lower()
            if not host:
                return
            short = host.split(".")[0]
            hit = next((t for t in out if t["kind"] == kind and same_short(short, t["name"])) or (t for t in out if same_short(short, t["name"])), None)
            if hit:
                hit["pod"] = hit["pod"] or pod
                if "." in host and "." not in hit["host"]:
                    hit["host"] = host
                hit["addrs"].update(a for a in addrs if a)
                return
            out.append({"kind": kind, "name": short, "host": host, "pod": pod, "addrs": set(a for a in addrs if a)})
        try:
            for r in (self.gw_components() if callable(self.gw_components) else []):
                k = str(r.get("kind") or "").lower()
                k = "cs" if k in ("cs", "connectionserver", "broker", "pod") else k
                if k not in ("uag", "cs"):
                    continue
                url = str(r.get("adminUrl") or r.get("url") or "")
                uh = url.split("://")[-1].split("/")[0].split(":")[0].lower() if url else ""
                host = (r.get("host") or uh or "").strip()
                addrs = [str(x).strip().lower() for x in (r.get("addresses") or r.get("ips") or []) if x] + ([uh] if uh else [])
                if host and not _is_ip(host):
                    add(k, host, r.get("podName") or r.get("pod"), addrs)
                elif host:
                    add(k, uh if uh and not _is_ip(uh) else host, r.get("podName") or r.get("pod"), addrs + [host.lower()])
        except Exception:  # noqa: BLE001
            pass
        try:
            for a in list(self.o.Uag.Appliances or []):
                url = (getattr(a, "AdminUrl", None) or "").strip()
                host = url.split("://")[-1].split("/")[0].split(":")[0]
                if host:
                    add("uag", host, None)
        except AttributeError:
            pass
        for e in list(ReachInsightsService.SEEN_GW.values()):
            add(e["kind"], e["host"], e["pod"], e["addrs"])
        return out

    def gateway_info(self, key):
        """A gateway key from the sessions (an IP, an FQDN/short host name, any case, or 'Direct') -> {label, sub, ip, kind, tag}.
        Matches every host name and address of the onboarded UAGs / Connection Servers (configured addresses + every forward-DNS A
        record, cached 1 h), then reverse DNS of the IP (read-only). The label is always the host short name and sub is always the pod;
        an address that matches nothing onboarded shows its reverse-DNS short name (or the IP) with tag 'Not onboarded'."""
        import socket
        import time as _t
        from concurrent.futures import ThreadPoolExecutor, TimeoutError as _TO
        k = str(key or "").strip()
        if not k or k.lower() == "direct":
            return {"label": "Direct to Connection Server", "sub": None, "ip": None, "kind": "direct", "tag": None}
        c = ReachInsightsService._GW_IPS
        targets = self._gw_targets()
        sig = tuple(sorted((t["name"], tuple(sorted(t["addrs"]))) for t in targets))
        if _t.monotonic() - c["at"] > 3600 or not c["at"] or c.get("sig") != sig:
            m = {}
            for tg in targets:
                for a in tg["addrs"]:
                    if _is_ip(a):
                        m.setdefault(a, tg)
                for h in {tg["host"], *[a for a in tg["addrs"] if not _is_ip(a)]}:
                    if not h:
                        continue
                    if _is_ip(h):
                        m.setdefault(h, tg)
                        continue
                    try:
                        for ip in socket.gethostbyname_ex(h)[2]:
                            m.setdefault(ip, tg)
                    except OSError:
                        continue
            c["at"], c["map"], c["rdns"], c["sig"] = _t.monotonic(), m, c.get("rdns") or {}, sig

        def hit(tg, ip):
            return {"label": tg["name"].split(".")[0].lower(), "sub": tg["pod"], "ip": ip, "kind": tg["kind"], "tag": None}
        if not _is_ip(k):
            tg = next((t for t in targets if same_short(k, t["host"]) or same_short(k, t["name"]) or any(same_short(k, a) for a in t["addrs"])), None)
            if tg:
                return hit(tg, None)
            return {"label": k.split(".")[0].lower(), "sub": None, "ip": None, "kind": "unmatched", "tag": "Not onboarded"}
        tg = c["map"].get(k)
        if tg is not None:
            return hit(tg, k)
        if k not in c["rdns"]:
            try:
                with ThreadPoolExecutor(1) as ex:
                    c["rdns"][k] = ex.submit(socket.gethostbyaddr, k).result(timeout=1.5)[0]
            except (OSError, _TO):
                c["rdns"][k] = None
        rn = c["rdns"][k]
        if rn:
            short = rn.split(".")[0].lower()
            tg = next((t for t in targets if same_short(short, t["name"])), None) or next(
                (t for t in targets if len(t["name"]) >= 6 and short.startswith(t["name"])), None)
            if tg is not None:
                return hit(tg, k)
            return {"label": short, "sub": None, "ip": k, "kind": "unmatched", "tag": "Not onboarded"}
        return {"label": k, "sub": None, "ip": k, "kind": "unmatched", "tag": "Not onboarded"}

    def _gw_enrich(self, rows):
        for r in rows:
            i = self.gateway_info(r["key"])
            r.update(label=i["label"], sub=i["sub"], ip=i["ip"], gwKind=i["kind"], tag=i.get("tag"))
        return rows

    def gateway_label(self, key):
        """Display label for a gateway key (see gateway_info)."""
        return self.gateway_info(key)["label"] if str(key or "").lower() != "direct" else "Direct"

    def mix(self, sessions):
        fs = [facts(s) for s in sessions]
        groups = OrderedDict()
        for f in fs:
            k = (f["clientType"], f["clientVersion"] or "-")
            groups[k] = groups.get(k, 0) + 1
        vs = []
        for (ct, ver), n in groups.items():
            mn = self.min_for(ct)
            old = mn is not None and ver != "-" and compare_versions(ver, mn) < 0
            vs.append({"clientType": ct, "version": ver, "count": n, "level": WARN if old else OK, "minVersion": mn})
        _sort_versions(vs)
        return {"sessions": len(fs), "protocols": counts([f["protocol"] for f in fs if not (f["state"] == "DISCONNECTED" and f["protocol"] == "UNKNOWN")], pretty), "clientTypes": counts([f["clientType"] for f in fs], pretty),
                "states": counts([f["state"] for f in fs], pretty), "gateways": self._gw_enrich(counts([f["gateway"] for f in fs], self.gateway_label)), "versions": vs,
                "outdatedClients": sum(v["count"] for v in vs if v["level"] == WARN)}

    @staticmethod
    def session_flow_mix(sessions):
        """Compact Session Flow fields from the poll's existing session rows; avoids gateway DNS/version work."""
        fs = [facts(s) for s in sessions]
        n = len(fs)
        return {"sessions": n, "protocols": [], "clientTypes": counts([f["clientType"] for f in fs], pretty),
                "states": counts([f["state"] for f in fs], pretty), "gateways": [], "versions": [], "outdatedClients": 0}

    @staticmethod
    def merge(mixes):
        n = sum(m["sessions"] for m in mixes)

        def s(key):
            g = OrderedDict()
            for m in mixes:
                for c in m[key]:
                    lk = c["key"].lower()
                    if lk not in g:
                        g[lk] = [c["key"], c["label"], 0, {x: c[x] for x in ("sub", "ip", "gwKind") if x in c}]
                    g[lk][2] += c["count"]
            out = [dict({"key": k, "label": lb, "count": c, "percent": pct(c, n), "level": OK}, **ex) for k, lb, c, ex in g.values()]
            out.sort(key=lambda c: c["key"])
            out.sort(key=lambda c: -c["count"])
            return out
        vg = OrderedDict()
        for m in mixes:
            for v in m["versions"]:
                k = (v["clientType"], v["version"])
                if k not in vg:
                    vg[k] = dict(v)
                else:
                    vg[k]["count"] += v["count"]
        return {"sessions": n, "protocols": s("protocols"), "clientTypes": s("clientTypes"), "states": s("states"), "gateways": s("gateways"),
                "versions": _sort_versions(list(vg.values())), "outdatedClients": sum(m["outdatedClients"] for m in mixes)}

    # ---------------------------------------------------------- logon
    def segments(self):
        segs = self.o.Logon.Segments or []
        if segs:
            return [(s.Key, s.Label, list(s.Fields)) for s in segs]
        return DEFAULT_SEGMENTS

    def logon_missing(self):
        m = []
        if not self.o.Logon.TimingProfilerEnabled:
            m.append("Timing Profiler is not marked as enabled. Run vdmadmin -I -timingProfiler -enable on every Connection Server, then set Reach:Insights:Logon:TimingProfilerEnabled to true.")
        if not any(p and p.strip() for p in (self.o.Logon.Paths or [])):
            m.append("No Timing Profiler source path is set (Reach:Insights:Logon:Paths).")
        return m

    async def logon(self, targets):
        lo = self.o.Logon
        missing = self.logon_missing()
        now = self.clock.format(self.clock.utc_now())
        base = {"generatedAtCt": now, "timeZoneLabel": self.clock.label}
        if missing:
            return dict(base, configured=False, note="Logon breakdown is not configured.", missing=missing, warnSeconds=lo.WarnSeconds,
                        downSeconds=lo.DownSeconds, lookbackHours=lo.LookbackHours, pods=[])
        pods = await asyncio.gather(*[self._logon_pod(t) for t in targets])
        return dict(base, configured=True, note=None, missing=missing, warnSeconds=lo.WarnSeconds, downSeconds=lo.DownSeconds,
                    lookbackHours=lo.LookbackHours, pods=list(pods))

    def expand_logon_path(self, template):
        since = int((self.clock.utc_now() - dt.timedelta(hours=max(1, self.o.Logon.LookbackHours))).timestamp() * 1000)
        s = re.sub(r"\{sinceMs\}", str(since), template.strip(), flags=re.I)
        return re.sub(r"\{size\}", str(max(1, min(1000, self.o.Logon.MaxRows))), s, flags=re.I)

    def _lpod(self, t, av, note, level, path, rows, avgs):
        return {"podId": t.pod_id, "podName": t.pod_name, "local": t.local, "availability": av, "note": note, "level": level, "sourcePath": path,
                "rows": rows, "averages": avgs}

    async def _logon_pod(self, t):
        if not t.connected:
            return self._lpod(t, AV_NOTCONN, t.not_connected_reason or "Connect this Pod in Settings to read its logons.", UNKNOWN, None, [], [])
        paths = [self.expand_logon_path(p) for p in self.o.Logon.Paths if p and p.strip()]
        r = await self.fetch.first(t.server, t.token, "logon", paths)
        if r.status != OKS:
            u = unavailable(r, True)
            return self._lpod(t, u["availability"], u["note"], UNKNOWN, r.path, [], [])
        since = self.clock.utc_now() - dt.timedelta(hours=max(1, self.o.Logon.LookbackHours))
        got = [self.logon_row(e) for e in items(r.body)]
        got = [x for x in got if x[0] is not None and (x[1] is None or x[1] >= since)]
        mn = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
        got.sort(key=lambda x: x[1] or mn, reverse=True)
        rows = [x[0] for x in got[:max(1, min(1000, self.o.Logon.MaxRows))]]
        avgs = []
        for key, label, _ in self.segments():
            vals = sorted(v for v in (next((s["seconds"] for s in row["segments"] if s["key"] == key), None) for row in rows) if v is not None)
            avgs.append({"key": key, "label": label, "averageSeconds": round(sum(vals) / len(vals), 1) if vals else None,
                         "p90Seconds": vals[max(0, min(len(vals) - 1, math.ceil(len(vals) * 0.9) - 1))] if vals else None, "samples": len(vals)})
        level = OK if not rows else worst([x["level"] for x in rows])
        return self._lpod(t, AV_OK, f"No logons in the last {self.o.Logon.LookbackHours} h." if not rows else None, level, r.path, rows, avgs)

    def logon_row(self, e):
        bags = [e]
        for name in ("properties", "logon_timing", "logonTiming", "timing_profiler_tree"):
            ok, v = try_get(e, name)
            if not ok:
                continue
            if isinstance(v, dict):
                bags.append(v)
            elif isinstance(v, str) and v.lstrip().startswith("{"):
                try:
                    p = json.loads(v)
                    if isinstance(p, dict):
                        bags.append(p)
                except ValueError:
                    pass
        segs = []
        for key, label, fields in self.segments():
            sec = None
            for b in bags:
                sec = self._seconds(b, fields)
                if sec is not None:
                    break
            segs.append({"key": key, "label": label, "seconds": sec})
        if all(s["seconds"] is None for s in segs):
            return None, None
        total = next((s["seconds"] for s in segs if s["key"] == "logon"), None)
        if total is None and segs:
            total = segs[0]["seconds"]
        lo = self.o.Logon
        level = UNKNOWN if total is None else DOWN if total >= lo.DownSeconds else WARN if total >= lo.WarnSeconds else OK
        time = jtime(e, "time", "event_time", "timestamp")
        row = {"sessionId": jstr(e, "session_id", "sessionId"),
               "user": jstr(e, "user_name", "user_display_name", "namespaced_user_name", "user_id", "userId", "user_sid"),
               "timeCt": self.clock.format(time), "eventType": jstr(e, "event_type", "eventType", "type"), "totalSeconds": total, "level": level,
               "segments": [s for s in segs if s["key"] != "logon"],
               "pool": self._first(bags, "desktop_name", "desktop_pool_name", "pool_name", "desktopName", "poolName", "farm_name"),
               "poolId": self._first(bags, "desktop_id", "desktop_pool_id", "pool_id", "desktopId", "poolId", "farm_id"),
               "machine": self._first(bags, "machine_name", "machine_dns_name", "machineName", "rds_server_name", "host_name"),
               "timeMs": None if time is None else int(time.timestamp() * 1000)}
        return row, time

    @staticmethod
    def _first(bags, *names):
        for b in bags:
            v = jstr(b, *names)
            if v is not None:
                return v
        return None

    def _seconds(self, bag, fields):
        for f in fields:
            ok, v = try_get(bag, f)
            if not ok:
                continue
            raw = None
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                raw = float(v)
            elif isinstance(v, str):
                try:
                    raw = float(v)
                except ValueError:
                    raw = None
            if raw is None:
                continue
            return round(raw / 1000.0 if self.o.Logon.ValuesInMilliseconds else raw, 1)
        return None

    # ---------------------------------------------------------- global entitlements
    def _restricteds(self):
        return [c for c in self.o.GlobalEntitlements.RestrictedConnectionServers if c.Url and c.Url.strip()]

    def global_missing(self):
        return [] if self._restricteds() else ["Restricted Connection Server names are not set (Reach:Insights:GlobalEntitlements:RestrictedConnectionServers)."]

    @staticmethod
    def _label(c):
        if c.Name and c.Name.strip():
            return c.Name.strip() + ("" if not (c.Site or "").strip() else " (" + c.Site.strip() + ")")
        return host_of(c.Url) or c.Url

    async def global_sessions(self, signed_in, known, federations=None):
        """signed_in / known: (server, token) tuples. federations = [(server, token, key, podIds)], one signed-in broker per CPA
        federation (reach.federations.one_per_federation, primary first): every federation is read once (whatever its environment), its
        Global Entitlements de-duplicated by id inside that federation only."""
        restricteds = self._restricteds()
        sc = next((c for c in restricteds if same_host(c.Url, signed_in[0])), None)
        own = host_of(signed_in[0]) or "Connection Server"  # the env comes from the pods, not from this label
        tasks = [self.federation("signed-in", own if sc is None else self._label(sc), sc is not None, signed_in[0], signed_in[1])]
        read = [signed_in[0]]
        for srv, tok, _key, _ids in federations or []:
            if any(same_host(srv, r) for r in read):
                continue
            c = next((c for c in restricteds if same_host(c.Url, srv)), None)
            tasks.append(self.federation("fed:" + (host_of(srv) or srv).lower(), self._label(c) if c else host_of(srv) or srv, c is not None, srv, tok))
            read.append(srv)
        for c in restricteds:
            if any(same_host(c.Url, r) for r in read):
                continue
            hit = next((k for k in known if same_host(c.Url, k[0])), None)
            if hit is not None and federations:
                continue  # signed in, and its federation was already read through another of its pods
            key = "restricted:" + (host_of(c.Url) or "")
            if hit is None:
                tasks.append(_done(self._fed(key, self._label(c), True, AV_NOTCONN,
                                             "No Horizon session for this Connection Server. Sign in to it (or add it as a Pod in Settings) to read its Global Entitlement sessions.",
                                             host_of(c.Url), UNKNOWN, 0, 0, False, [], [])))
            else:
                tasks.append(self.federation(key, self._label(c), True, hit[0], hit[1]))
        feds = await asyncio.gather(*tasks)
        for f in feds:  # a federation is named after its pods only (its env is per pod), not after the connection or an env guess
            if f.get("pods"):
                names = [p.get("name") or p.get("podName") for p in f["pods"] if isinstance(p, dict)]
                names = [n for n in names if n]
                if names:
                    f["label"] = ", ".join(names[:3]) + (f" +{len(names) - 3}" if len(names) > 3 else "")
        for f in feds:  # the federation's env is its member pods' stored env, never assumed from the connection
            envs = []
            for p in f.get("pods") or []:
                e = env_of(p.get("podName"), f.get("broker") if p.get("podId") == "local" else None)
                if e and e not in envs:
                    envs.append(e)
            if envs and not f["restricted"]:  # a federation listed in Reach:Insights:GlobalEntitlements:RestrictedConnectionServers keeps its flag
                f["env"] = " / ".join(envs)
                f["restricted"] = all(e == "Restricted" for e in envs)
            else:
                f["env"] = f.get("env") or ""
        return {"generatedAtCt": self.clock.format(self.clock.utc_now()), "timeZoneLabel": self.clock.label, "restrictedConfigured": len(restricteds) > 0,
                "missing": self.global_missing(), "federations": list(feds)}

    @staticmethod
    def _fed(key, label, restricted, av, note, broker, level, sessions, without, trunc, pods, ents):
        return {"key": key, "label": label, "restricted": restricted, "availability": av, "note": note, "broker": broker, "level": level, "sessions": sessions,
                "sessionsWithoutEntitlement": without, "truncated": trunc, "pods": pods, "entitlements": ents}

    async def federation(self, key, label, restricted, server, token):
        broker = host_of(server)
        pods, gde, gae = await asyncio.gather(self.source.get(server, token, FEDERATION_PODS_PATH),
                                              self.fetch.paged_first(server, token, "ge-desktop", [GDE_PATH], 2**31 - 1),
                                              self.fetch.paged_first(server, token, "ge-app", [GAE_PATH], 2**31 - 1))
        names = OrderedDict()
        for (_, its, _), kind in ((gde, "desktop"), (gae, "application")):
            for g in its:
                gid = jstr(g, "id")
                if gid is not None:
                    names[gid.lower()] = (gid, jstr(g, "display_name", "name") or gid, kind, g.get("enabled") if isinstance(g.get("enabled"), bool) else None)
        pod_status, sessions, truncated = [], [], False
        if pods.status == OKS and items(pods.body):
            lst = [(jstr(p, "id"), jstr(p, "name", "display_name")) for p in items(pods.body)]
            lst = [p for p in lst if p[0] is not None]
            reads = await asyncio.gather(*[self.fetch.paged_first(server, token, "global-sessions", [global_sessions_path(p[0])], self.max_sessions) for p in lst])
            for (pid, pname), (first, its, tr) in zip(lst, reads):
                pname = pname or pid
                if first.status != OKS:
                    u = unavailable(first, False)
                    pod_status.append({"podId": pid, "podName": pname, "availability": u["availability"], "note": u["note"], "sessions": 0})
                    continue
                truncated |= tr
                pod_status.append({"podId": pid, "podName": pname, "availability": AV_OK, "note": "Stopped at the session cap." if tr else None, "sessions": len(its)})
                sessions.extend((pid, pname, s) for s in its)
        elif pods.status in (UNREACH, FORBIDDEN):
            u = unavailable(pods, False)
            return self._fed(key, label, restricted, u["availability"], u["note"], broker, UNKNOWN, 0, 0, False, [], [])
        else:
            first, its, tr = await self.fetch.paged_first(server, token, "insight-sessions", [SESSIONS_PATH], self.max_sessions)
            local = broker or "Local pod"
            if first.status != OKS:
                u = unavailable(first, False)
                pod_status.append({"podId": "local", "podName": local, "availability": u["availability"], "note": u["note"], "sessions": 0})
            else:
                truncated = tr
                pod_status.append({"podId": "local", "podName": local, "availability": AV_OK, "note": "Cloud Pod Architecture is not set up on this server.",
                                   "sessions": len(its)})
                sessions.extend(("local", local, s) for s in its)
        groups = OrderedDict()
        app_use = {}  # application sessions Horizon left without a GE id: (podId, app name or id) -> sessions, mapped by enrich_global
        for pid, pname, s in sessions:
            ge = jstr(s, *GE_KEYS)
            if ge is None:
                apps = [a for a in (s.get("application_names") or s.get("application_pool_ids") or s.get("application_ids") or []) if isinstance(a, str) and a]
                for a in {a.strip().lower() for a in apps}:
                    k = (pid, pname, a)
                    u = app_use.setdefault(k, [0, set(), 0, 0])
                    u[0] += 1
                    st = facts(s)["state"]  # split by state like the GE rows, not all counted as connected
                    u[2] += st == "CONNECTED"
                    u[3] += st == "DISCONNECTED"
                    if (uid := jstr(s, "user_id")):
                        u[1].add(uid.lower())
                continue
            groups.setdefault(ge.lower(), [ge, []])[1].append((pid, pname, s))
        rows = []
        for lk, (gkey, g) in groups.items():
            kn = names.get(lk)
            kind = kn[2] if kn else ("application" if jstr(g[0][2], "global_application_entitlement_id") is not None else "desktop")
            fs = [facts(x[2]) for x in g]
            by = OrderedDict()
            for pid, pname, _ in g:
                by[(pid, pname)] = by.get((pid, pname), 0) + 1
            bp = sorted(({"podId": a, "podName": b, "sessions": n} for (a, b), n in by.items()), key=lambda p: -p["sessions"])
            pids = []
            for x in g:  # local pools seen in this GE's sessions (the Local Pools tab uses them when Horizon leaves the GE id unset on a pool)
                lp = jstr(x[2], "desktop_pool_id", "local_desktop_pool_id")
                if lp and lp not in pids and len(pids) < 200:
                    pids.append(lp)
            rows.append({"id": gkey, "name": kn[1] if kn else gkey, "kind": kind, "sessions": len(g), "poolIds": pids, "connected": sum(1 for f in fs if f["state"] == "CONNECTED"),
                         "disconnected": sum(1 for f in fs if f["state"] == "DISCONNECTED"), "byPod": bp,
                         "enabled": kn[3] if kn else None, "uniqueUsers": len({u.lower() for x in g if (u := jstr(x[2], "user_id"))}),
                         # A disconnected session has no protocol; counting it as "Unknown" would repeat the Disconnected number.
                         "protocols": counts([f["protocol"] for f in fs if not (f["state"] == "DISCONNECTED" and f["protocol"] == "UNKNOWN")], pretty)})
        for lk, (gid, n, kind, en) in names.items():
            if not any(r["id"].lower() == lk for r in rows):
                rows.append({"id": gid, "name": n, "kind": kind, "sessions": 0, "poolIds": [], "connected": 0, "disconnected": 0, "byPod": [], "protocols": [],
                             "enabled": en, "uniqueUsers": 0})
        rows.sort(key=lambda r: r["name"].lower())
        rows.sort(key=lambda r: -r["sessions"])
        any_ok = any(p["availability"] == AV_OK for p in pod_status)
        av = AV_OK if any_ok else (pod_status[0]["availability"] if pod_status else AV_ERR)
        level = UNKNOWN if not any_ok else WARN if any(p["availability"] != AV_OK for p in pod_status) else OK
        note = ("Global Entitlement names could not be read; ids are shown." if not names and gde[0].status != OKS
                else "Some Pods stopped at the session cap (Reach:Insights:MaxSessionsPerPod)." if truncated else None)
        out = self._fed(key, label, restricted, av, note, broker, level, len(sessions), sum(1 for x in sessions if jstr(x[2], *GE_KEYS) is None),
                        truncated, pod_status, rows)
        out["appUse"] = [{"podId": a, "podName": b, "app": c, "sessions": n, "connected": cn, "disconnected": dn, "users": sorted(us)}
                         for (a, b, c), (n, us, cn, dn) in app_use.items()]
        return out


async def _done(v):
    return v
