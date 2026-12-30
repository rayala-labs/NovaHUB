"""UAG health over the admin REST API (port 9443, GET only, Monitoring role)."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import xml.etree.ElementTree as ET

import httpx

from ..reach.core import AV_ERR, AV_NA, AV_NOPERM, AV_NOTCFG, AV_OK, DOWN, OK, UNKNOWN, WARN, jarr, jbool, jnum, jstr, try_get, worst
from ..reach.insights import pretty
from ..reach.monitor_source import FORBIDDEN, HTTPERR, NOTFOUND, OKS, UNREACH
from ..security.secrets import dpapi_unprotect
from .directory import same_host
from .tlscert import cert_expiry

try:
    from ..reach.infra import K_GW as _K_GW
except Exception:  # noqa: BLE001
    _K_GW = "gateway"

UAG_ENTROPY = b"NovaHub.UagMonitor.v1"  # DPAPI entropy: changing it makes saved secrets unreadable
DOCS_NOTE = "Field names from the Omnissa UAG REST API docs; verify against your UAG version."
NOT_REPORTED = "Not reported"


class UagCredential:
    def __init__(self, username, password, source):
        self.username, self.password, self.source = username, password, source

    def __repr__(self):
        return f"{self.username} ({self.source})"


class ConfiguredUagCredentialSource:
    def __init__(self, reach, env=None):
        self.o = reach.Insights.Uag
        self.env = env or os.environ.get

    def resolve(self):
        user = (self.o.Username or "").strip()
        if not user:
            return None, "No UAG read-only account is set (Reach:Insights:Uag:Username)."
        if (self.o.PasswordFile or "").strip():
            path = os.path.expandvars(self.o.PasswordFile.strip())
            if not os.path.isfile(path):
                return None, f"The UAG password file was not found ({path})."
            if sys.platform != "win32":
                return None, "The DPAPI password file can only be read on Windows."
            with open(path, "rb") as fh:
                pwd = dpapi_unprotect(fh.read(), UAG_ENTROPY)
            if pwd is None:
                return None, "The UAG password file could not be decrypted on this server (re-run Set-NovaHubUagCredential.ps1)."
            pwd = pwd.rstrip("\r\n")
            if pwd:
                return UagCredential(user, pwd, "DPAPI file"), None
        name = (self.o.PasswordEnvironmentVariable or "").strip()
        if name:
            v = self.env(name)
            if v:
                return UagCredential(user, v, "environment"), None
        return None, f"No password is set for the UAG account {user} (run deploy\\Set-NovaHubUagCredential.ps1)."


class UagFetchResult:
    __slots__ = ("status", "http_status", "body", "content_type", "error", "url")

    def __init__(self, status, http_status, body, content_type, error, url):
        self.status, self.http_status, self.body, self.content_type, self.error, self.url = status, http_status, body, content_type, error, url


class UagStatsSource:
    """Plain GET with optional Basic auth. Never sends anything but GET."""

    def __init__(self, reach, transport=None):
        u = reach.Insights.Uag
        self.timeout = max(3, u.TimeoutSeconds)
        self.verify = not u.BypassCertificateValidation
        self._transport = transport
        self._c = None
        self._by_bundle = {}

    def _client(self, url=None):
        from urllib.parse import urlsplit
        from .. import tlstrust
        host = (urlsplit(url).hostname or "") if url else ""
        bundle = tlstrust.client_key(host)  # a pinned or CA-bundle host gets its own client
        if bundle and not self._transport:
            c = self._by_bundle.get(bundle)
            if c is None:
                c = self._by_bundle[bundle] = httpx.AsyncClient(timeout=self.timeout, follow_redirects=False,
                                                                 verify=tlstrust.verify_arg(self.verify, host))
            return c
        if self._c is None:
            kw = {"transport": self._transport} if self._transport else {"verify": tlstrust.verify_arg(self.verify)}
            self._c = httpx.AsyncClient(timeout=self.timeout, follow_redirects=False, **kw)
        return self._c

    async def get(self, url, cred=None):
        headers = {"Accept": "application/json, application/xml;q=0.9"}
        if cred is not None:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{cred.username}:{cred.password}".encode()).decode()
        try:
            r = await self._client(url).get(url, headers=headers)
        except (httpx.HTTPError, asyncio.TimeoutError) as ex:
            return UagFetchResult(UNREACH, None, None, None, str(ex) or type(ex).__name__, url)
        code = r.status_code
        ok = 200 <= code < 300
        st = OKS if ok else FORBIDDEN if code in (401, 403) else NOTFOUND if code == 404 else HTTPERR
        ctype = (r.headers.get("content-type") or "").split(";")[0].strip() or None
        return UagFetchResult(st, code, r.text if ok else None, ctype, None if ok else f"HTTP {code}", url)


def status_level(status):
    if status is None or not status.strip():
        return UNKNOWN
    s = status.strip().upper().replace(" ", "_")
    if s in ("RUNNING", "UP", "OK", "GREEN"):
        return OK
    if s in ("STOPPED", "DOWN", "FAILED", "ERROR", "RED"):
        return DOWN
    if s in ("DISABLED", "NOT_CONFIGURED", "NOT_ENABLED"):
        return UNKNOWN
    return WARN


def is_disabled(status):
    return status is not None and status.strip().upper().replace(" ", "_") in ("DISABLED", "NOT_CONFIGURED", "NOT_ENABLED")


SERVICE_MAP = [("blast", "Blast", ["blast", "bsg"]), ("pcoip", "PCoIP", ["pcoip"]), ("tunnel", "Tunnel", ["tunnel,rdp", "tunnel", "rdp"]),
               ("udp-tunnel", "UDP Tunnel", ["utserver", "udptunnel", "udp-tunnel", "udp_tunnel", "udptunnelserver"])]


def protocol_label(name):
    n = name.strip().lower()
    for _, label, names in SERVICE_MAP:
        if n in names:
            return label
    return pretty(name.upper())


def _service(key, label, status, reason, sessions):
    return {"key": key, "label": label, "status": status, "statusLabel": "Not enabled" if is_disabled(status) else pretty(status.upper()),
            "level": status_level(status), "reason": None if reason is None or not reason.strip() else reason.strip(), "sessions": sessions}


def services(stats):
    out = []
    if stats["edgeStatus"] is not None:
        out.append(_service("horizon", "Horizon", stats["edgeStatus"], stats["edgeReason"], stats["sessions"]))
    for key, label, names in SERVICE_MAP:
        p = next((x for x in stats["protocols"] if x["name"].strip().lower() in names and x["status"] is not None), None)
        if p:
            out.append(_service(key, label, p["status"], p["reason"], p["sessions"]))
    return out


def parse(body):
    t = body.lstrip()
    if t.startswith("{"):
        return fix_sessions(_parse_json(t))
    if t.startswith("<"):
        return fix_sessions(_parse_xml(t))
    return None


def fix_sessions(st):
    """Some UAG builds report the configured session limit (20,000) as the top-level sessionCount; the current count is
    authenticatedSessionCount. When sessionCount is far above both the authenticated count and the per-protocol total, it's the
    limit: report it as sessionLimit and use the real count."""
    if st is None:
        return None
    raw, auth = st.get("sessions"), st.get("authenticatedSessions")
    total = sum(int(p.get("sessions") or 0) for p in st.get("protocols") or [])
    limit = st.get("sessionLimit")
    if raw is not None and (auth is not None or total) and raw > max(auth or 0, total) * 2 + 100:
        limit = limit or int(raw)
        st["sessions"] = int(auth) if auth is not None else None
    elif limit is not None and raw is not None and raw >= limit:
        st["sessions"] = int(auth) if auth is not None else None
    st["sessionLimit"] = limit
    return st


def _fnum(el, *paths):
    for p in paths:
        ok, v = try_get(el, p)
        if not ok or isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str):
            try:
                return float(v.strip())
            except ValueError:
                continue
    return None


def _pct(v):
    return None if v is None else round(float(v), 1)


def _mem_pct(total, free):
    if total is None or free is None or total <= 0 or free < 0 or free > total:
        return None
    return round((total - free) * 1000.0 / total) / 10.0


def _appliance(ap):
    """CPU % and memory used % from monitor/stats applianceStats. Same GET the health poll already makes."""
    if not isinstance(ap, dict):
        return None, None
    return _pct(_fnum(ap, "totalCpuLoadPercent")), _mem_pct(_fnum(ap, "totalMemoryMb"), _fnum(ap, "freeMemoryMb"))


def _stats(status, reason, sessions, auth, protocols, es=None, er=None, limit=None, cpu=None, memory=None):
    return {"status": status, "reason": reason, "sessions": sessions, "authenticatedSessions": auth, "protocols": protocols, "edgeStatus": es, "edgeReason": er,
            "sessionLimit": limit, "cpuPercent": cpu, "memoryPercent": memory}


def _parse_json(body):
    try:
        root = json.loads(body)
    except ValueError:
        return None
    ok, inner = try_get(root, "accessPointStatusAndStats")
    if ok and isinstance(inner, dict):
        root = inner
    protocols, es, er = [], None, None
    edges = list(jarr(root, "viewEdgeServiceStats", "edgeServiceStats"))
    ok, one = try_get(root, "viewEdgeServiceStats")
    if ok and isinstance(one, dict):
        edges.append(one)
    for e in edges:
        es = es or jstr(e, "edgeServiceStatus.status", "backendStatus.status")
        er = er or jstr(e, "edgeServiceStatus.reason", "backendStatus.reason")
        lst = list(jarr(e, "protocol", "protocols"))
        ok, p1 = try_get(e, "protocol")
        if ok and isinstance(p1, dict):
            lst.append(p1)
        for p in lst:
            n = jstr(p, "name", "protocol")
            if n is not None:
                protocols.append({"name": n, "sessions": jnum(p, "sessions", "sessionCount") or 0, "status": jstr(p, "status.status", "status"),
                                  "reason": jstr(p, "status.reason", "reason")})
    cpu, mem = (None, None)
    if isinstance(root, dict):
        ok, ap = try_get(root, "applianceStats")
        cpu, mem = _appliance(ap if ok else None)
    if not isinstance(root, dict):
        return _stats(None, None, None, None, protocols, es, er)
    return _stats(jstr(root, "overAllStatus.status", "overallStatus.status", "status"), jstr(root, "overAllStatus.reason", "overallStatus.reason", "reason"),
                  jnum(root, "sessionCount"), jnum(root, "authenticatedSessionCount"), protocols, es, er,
                  jnum(root, "maxSessions", "maxSessionsAllowed", "sessionLimit", "maxConnectionsAllowed"), cpu, mem)


def _ln(e):
    return e.tag.rsplit("}", 1)[-1]


def _parse_xml(body):
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None

    def el(parent, name):
        if parent is None:
            return None
        return next((e for e in parent if _ln(e).lower() == name.lower()), None)

    def val(e):
        if e is None or len(e) > 0:
            return None
        t = "".join(e.itertext())
        return t.strip() or None

    def lng(e):
        v = val(e)
        try:
            return int(v) if v is not None else None
        except ValueError:
            return None

    def status_of(e):
        s = el(e, "status")
        return None if s is None else val(el(s, "status")) if len(s) > 0 else val(s)

    def reason_of(e):
        s = el(e, "status")
        return val(el(s, "reason") if s is not None and len(s) > 0 else el(e, "reason"))
    overall = el(root, "overAllStatus")
    if overall is None:
        overall = el(root, "overallStatus")
    protocols = []
    for e in root.iter():
        if e is root or _ln(e).lower() != "protocol":
            continue
        name = e.get("name") or val(el(e, "name"))
        if not name or not name.strip():
            continue
        s = lng(el(e, "sessions"))
        if s is None:
            s = lng(el(e, "sessionCount"))
        protocols.append({"name": name.strip(), "sessions": s or 0, "status": status_of(e), "reason": reason_of(e)})
    edge = next((e for e in root.iter() if e is not root and _ln(e).lower() == "viewedgeservicestats"), None)
    es = el(edge, "edgeServiceStatus")
    if es is None:
        es = el(edge, "backendStatus")
    st = val(el(overall, "status")) if overall is not None else None
    ap = next((e for e in root.iter() if e is not root and _ln(e).lower() == "appliancestats"), None)

    def flt(name):
        v = val(el(ap, name))
        try:
            return float(v) if v is not None else None
        except ValueError:
            return None
    cpu, mem = (None, None) if ap is None else (_pct(flt("totalCpuLoadPercent")), _mem_pct(flt("totalMemoryMb"), flt("freeMemoryMb")))
    return _stats(st or val(el(root, "status")), val(el(overall, "reason")), lng(el(root, "sessionCount")), lng(el(root, "authenticatedSessionCount")),
                  protocols, val(el(es, "status")), val(el(es, "reason")), cpu=cpu, memory=mem)


def _url(base, path, fallback):
    p = fallback if path is None or not path.strip() else path.strip()
    return base.strip().rstrip("/") + (p if p.startswith("/") else "/" + p)


def _row(t, av, level, status, reason, sessions, auth, protocols, note, svcs):
    return {"name": t["name"], "site": t["site"], "host": t["host"], "availability": av, "level": level, "status": status, "statusReason": reason,
            "sessions": sessions, "authenticatedSessions": auth, "protocols": protocols, "note": note, "services": svcs, "pod": t["pod"], "env": t["env"],
            "source": t["source"], "componentId": t["componentId"], "adminUrl": t["adminUrl"]}


# A failure on the monitoring path (certificate, sign-in, admin API) is not proof the gateway is down. When the
# Connection Servers report it serving (connections through it, or state OK), the row is Unknown, never Critical/Down.
LAST_CHECK: dict[str, dict] = {}   # host (lower) -> {"ok": bool, "reason": str | None}  (last admin API read, process-wide)
_CERT_WORDS = ("certificate", "cert_verify", "ssl", "tls", "self signed", "self-signed", "unable to get local issuer")


def check_failed_reason(r):
    """Short plain reason for a failed admin API read (never includes credentials)."""
    e = (getattr(r, "error", None) or "").strip()
    low = e.lower()
    if r.status == FORBIDDEN:
        return "UAG account refused (HTTP 401/403)"
    if any(w in low for w in _CERT_WORDS):
        return "untrusted certificate on the admin API"
    if r.status == UNREACH:
        return "admin API unreachable" + (f" ({e[:120]})" if e else "")
    if r.status == NOTFOUND:
        return "monitor/stats not available on this UAG version"
    return (e[:120] or "admin API error")


def cs_serving(snapshot, *names):
    """(serving, connections): what the Connection Servers report for this gateway (monitor/gateways) in the last poll."""
    conn, ok_ = 0, False
    if snapshot is None:
        return False, None
    try:
        pods = snapshot.pods()
    except Exception:  # noqa: BLE001
        return False, None
    seen = False
    for p in pods:
        for s in (p.get("infra") or {}).get("sections") or []:
            if s.get("kind") != _K_GW:
                continue
            for r in s.get("rows") or []:
                if any(n and (same_host(r.get("name"), n) or (r.get("id") or "").lower() == str(n).lower()) for n in names):
                    seen = True
                    conn += int(r.get("sessions") or 0)
                    ok_ = ok_ or r.get("level") == OK
    return (seen and (conn > 0 or ok_)), (conn if seen else None)


def reconcile_row(row, snapshot):
    """Admin API check failed but the data plane is serving -> Unknown ('Unknown – check failed: <reason>')."""
    why = row.get("checkFailed")
    if not why:
        return row
    serving, conn = cs_serving(snapshot, row.get("host"), row.get("name"))
    if serving:
        row["level"] = UNKNOWN
        row["monitoringPathFailed"] = True
        row["dataPlaneConnections"] = conn
        row["note"] = f"Unknown – check failed: {why}. The Connection Servers report it serving ({conn or 0} connections)."
    return row


def not_configured_row(t, note):
    return _row(t, AV_NOTCFG, UNKNOWN, None, None, None, None, [], note, [])


def row_from(t, r):
    if r.status != OKS or r.body is None:
        if r.status == FORBIDDEN:
            av, lv, note = AV_NOPERM, UNKNOWN, "The UAG account was refused (needs the Monitoring role)."
        elif r.status == NOTFOUND:
            av, lv, note = AV_NA, UNKNOWN, "monitor/stats is not available on this UAG version."
        elif r.status == UNREACH:
            av, lv, note = AV_ERR, DOWN, "Couldn't reach the UAG admin port" + ("." if not (r.error or "").strip() else ": " + r.error)
        else:
            av, lv, note = AV_ERR, DOWN, r.error or "UAG returned an error."
        row = _row(t, av, lv, None, None, None, None, [], note, [])
        row["checkFailed"] = check_failed_reason(r)
        return row
    st = parse(r.body)
    if st is None:
        return _row(t, AV_ERR, UNKNOWN, None, None, None, None, [], "The UAG reply could not be read (expected JSON or XML monitor/stats).", [])
    overall = status_level(st["status"])
    svcs = services(st)
    total = sum(p["sessions"] for p in st["protocols"])
    groups = {}
    order = []
    for p in st["protocols"]:
        k = p["name"].lower()
        if k not in groups:
            groups[k] = [p["name"], 0]
            order.append(k)
        groups[k][1] += p["sessions"]
    protos = [{"key": groups[k][0], "label": protocol_label(groups[k][0]), "count": int(groups[k][1]),
               "percent": 0 if total <= 0 else round(groups[k][1] * 1000.0 / total) / 10.0, "level": OK} for k in order]
    protos.sort(key=lambda c: -c["count"])
    level = worst([overall] + [s["level"] for s in svcs])
    row = _row(t, AV_OK, level, st["status"], st["reason"], st["sessions"], st["authenticatedSessions"], protos, DOCS_NOTE, svcs)
    row["sessionLimit"] = st.get("sessionLimit")
    row["cpuPercent"] = st.get("cpuPercent")
    row["memoryPercent"] = st.get("memoryPercent")
    return row


class UagHealthService:
    def __init__(self, source, credentials, reach, clock, directory, cert_probe=None):
        self.source, self.credentials, self.o, self.clock, self.directory = source, credentials, reach.Insights.Uag, clock, directory
        self.reach, self.cert_probe = reach, cert_probe or cert_expiry
        self.relay_result = None

    snapshot = None  # set by the app context (the health tree snapshot), to cross-check the data plane

    def _remember(self, row):
        reconcile_row(row, self.snapshot)
        h = (row.get("host") or row.get("name") or "").lower()
        if h and row.get("availability") != AV_NOTCFG:
            LAST_CHECK[h] = {"ok": not row.get("checkFailed"), "reason": row.get("checkFailed"), "limit": row.get("sessionLimit"),
                             "sessions": row.get("sessions")}
        return row

    @property
    def cert_warn_days(self):
        return int(self.reach.Thresholds.CertWarnDays)

    @property
    def cert_critical_days(self):
        return int(getattr(self.reach.Thresholds, "ExpiryCriticalDays", 7))

    async def _extras(self, t, row, cred):
        """Poller-only extras: quiesce mode (one GET of config/system) and the user-facing certificate expiry (TLS handshake only)."""
        if getattr(self.o, "CheckQuiesce", True):
            j = _json(await self.source.get(_url(t["adminUrl"], self.o.SystemPath, "/rest/v1/config/system"), cred))
            if j is not None:
                row["quiesced"] = jbool(j, "quiesceMode")
        if getattr(self.o, "CheckCertificate", True) and (t["host"] or "").strip():
            exp = await self.cert_probe(t["host"], int(getattr(self.o, "CertificatePort", 443) or 443))
            if exp is not None:
                row["certExpiresCt"] = self.clock.format(exp)
                row["certDaysLeft"] = int((exp - self.clock.utc_now()).total_seconds() // 86400)

    def targets(self):
        return self.directory.uags()

    def stats_url(self, t):
        return _url(t["adminUrl"], self.o.StatsPath, "/rest/v1/monitor/stats")

    async def get(self, extras=False):
        now = self.clock.format(self.clock.utc_now())
        missing = []
        lst = self.targets()
        if not lst:
            missing.append("No UAGs are set. Add them in Settings > Monitored components (or Reach:Insights:Uag:Appliances, each with Name and AdminUrl, e.g. https://uag01:9443).")
        shared, reason = self.credentials.resolve()
        if shared is None and all(t["credential"] is None for t in lst):
            missing.append(reason or "No UAG read-only account is set.")
        base = {"generatedAtCt": now, "timeZoneLabel": self.clock.label}
        if missing:
            return dict(base, configured=False, note="UAG health is not configured.", missing=missing, level=UNKNOWN,
                        appliances=[not_configured_row(t, t["credentialNote"] or "Not configured: no Monitoring account.") for t in lst])

        async def one(t):
            cred = _cred(t)
            if cred is None and t.get("credentialNote"):  # the account picked for this UAG can't be used; never fall back to the shared one
                return not_configured_row(t, t["credentialNote"])
            cred = cred or shared
            if cred is None:
                return not_configured_row(t, t["credentialNote"] or "Not configured: no Monitoring account.")
            relay = self.relay_result(t) if self.relay_result is not None else None
            if relay is None:
                fetched = await self.source.get(self.stats_url(t), cred)
            elif relay.get("payload") is None:
                fetched = UagFetchResult(UNREACH, None, None, None, relay.get("error") or "No Relay sample has been received.",
                                         self.stats_url(t))
            else:
                fetched = UagFetchResult(OKS, 200, json.dumps(relay["payload"]), "application/json", None, self.stats_url(t))
            row = row_from(t, fetched)
            if relay is not None:
                row["collectedBy"] = relay.get("relayName") or "Relay"
                row["collectedUtc"] = relay.get("collectedUtc")
                row["receivedUtc"] = relay.get("receivedUtc")
                row["ageSeconds"] = relay.get("ageSeconds")
                if relay.get("stale"):
                    age = int(relay.get("ageSeconds") or 0) // 60
                    row["availability"], row["level"] = AV_ERR, DOWN
                    row["checkFailed"] = f"Relay sample is stale ({age} min)."
                    row["note"] = f"Relay sample is stale ({age} min); last-good data shown."
            if extras and relay is None and row["availability"] == AV_OK:
                try:
                    await self._extras(t, row, cred)
                except Exception:  # noqa: BLE001 - extras never break the health read
                    pass
            return row
        rows = list(await asyncio.gather(*[one(t) for t in lst]))
        for r in rows:
            self._remember(r)
        return dict(base, configured=True, note=None, missing=missing, level=worst([r["level"] for r in rows]), appliances=rows)

    async def detail(self, host):
        t = next((x for x in self.targets() if same_host(x["host"], host) or x["name"].lower() == (host or "").lower()), None)
        if t is None:
            return None
        now = self.clock.format(self.clock.utc_now())
        cred = _cred(t)
        if cred is None and t.get("credentialNote"):
            return dict({"generatedAtCt": now, "timeZoneLabel": self.clock.label}, appliance=not_configured_row(t, t["credentialNote"]), system=[], horizon=[],
                        note=t["credentialNote"], sourceNote=DOCS_NOTE)
        cred = cred or self.credentials.resolve()[0]
        base = {"generatedAtCt": now, "timeZoneLabel": self.clock.label}
        if cred is None:
            return dict(base, appliance=not_configured_row(t, t["credentialNote"] or "Not configured: no Monitoring account."), system=[], horizon=[],
                        note="Not configured: add a Monitoring account to read this UAG.", sourceNote=DOCS_NOTE)
        stats, sysr, nic, edge = await asyncio.gather(
            self.source.get(self.stats_url(t), cred), self.source.get(_url(t["adminUrl"], self.o.SystemPath, "/rest/v1/config/system"), cred),
            self.source.get(_url(t["adminUrl"], self.o.NicPath, "/rest/v1/config/nic"), cred),
            self.source.get(_url(t["adminUrl"], self.o.EdgeServicePath, "/rest/v1/config/edgeservice"), cred))
        note = None
        if sysr.status == FORBIDDEN or edge.status == FORBIDDEN:
            note = "The Monitoring account can't read the UAG settings; only health and sessions are shown."
        elif sysr.status != OKS and edge.status != OKS:
            note = "The UAG settings couldn't be read" + (f" ({sysr.error})." if sysr.error else ".")
        row = self._remember(row_from(t, stats))
        ej = _json(edge)
        return dict(base, appliance=row, system=system_fields(_json(sysr), _json(nic)), horizon=horizon_fields(ej), edgeServices=edge_services(ej, row),
                    edgeSummary=edge_summary(ej, row, await self._ext_cert(ej)),
                    note=note, sourceNote=DOCS_NOTE)

    async def _ext_cert(self, ej):
        """CN + expiry of the certificate the Blast/Tunnel external URL presents (TLS handshake only, no verify, 3 s)."""
        v = _view_edge(ej)
        url = next((jstr(v, k) for k in ("tunnelExternalUrl", "blastExternalUrl") if v is not None and jstr(v, k)), None)
        if not url:
            return None
        hp = url.split("://")[-1].split("/")[0]
        host, _, port = hp.partition(":")
        from .tlscert import cert_cn_expiry
        try:
            c = await cert_cn_expiry(host, int(port or 443))
        except Exception:  # noqa: BLE001
            return None
        if not c:
            return None
        exp = c["notAfter"]
        return {"cn": c["cn"], "expires": self.clock.format(exp).split(" ")[0] if exp is not None else "unknown"}


def _cred(t):
    c = t.get("credential")
    return None if c is None else UagCredential(c[0], c[1], c[2])


def _json(r):
    if r.status != OKS or r.body is None or not r.body.lstrip().startswith("{"):
        return None
    try:
        return json.loads(r.body)
    except ValueError:
        return None


def _f(label, value):
    return {"label": label, "value": value}


def system_fields(system, nic):
    s = system if isinstance(system, dict) else None
    n = None
    if nic is not None:
        lst = jarr(nic, "nicSettingsList", "nics")
        n = next((x for x in lst if (jstr(x, "nic") or "").lower() == "eth0"), None)
        if not isinstance(n, dict):
            n = lst[0] if lst else nic
    n = n if isinstance(n, dict) else None

    def v(el, *p):
        return (jstr(el, *p) or NOT_REPORTED) if el is not None else NOT_REPORTED

    def yn(el, *p):
        b = jbool(el, *p) if el is not None else None
        return NOT_REPORTED if b is None else ("On" if b else "Off")
    return [_f("Display Name", v(s, "uagName", "displayName", "name")), _f("Quiesce Mode", yn(s, "quiesceMode")),
            _f("Address", v(s, "address", "hostName", "uagAddress")), _f("Internal Hostname", v(s, "internalHostname", "hostname", "systemHostName")),
            _f("IP Mode", v(n, "ipMode", "ipAllocationMode", "allocationMode")), _f("IP Address", v(n, "ipv4Address", "ipAddress", "address")),
            _f("Subnet Mask", v(n, "ipv4Netmask", "netmask", "subnetMask")), _f("IP Gateway", v(n, "ipv4DefaultGateway", "defaultGateway", "gateway")),
            _f("DNS Suffix", v(s, "dnsSearch", "dnsSuffix", "dnsSearchDomains")), _f("Locale", v(s, "locale"))]


_AUTH = {"sp-auth": "Passthrough", "saml-auth": "SAML", "certificate-auth": "Certificate", "securid-auth": "RSA SecurID", "radius-auth": "RADIUS"}


def horizon_fields(edge):
    v = None
    if edge is not None:
        lst = edge if isinstance(edge, list) else jarr(edge, "edgeServiceSettingsList", "edgeServiceSettings")
        v = next((x for x in lst if (jstr(x, "identifier") or "").lower() == "view"), None)
        if not isinstance(v, dict) and isinstance(edge, dict) and jstr(edge, "identifier") is not None:
            v = edge
    has = isinstance(v, dict)

    def s(*p):
        return (jstr(v, *p) or NOT_REPORTED) if has else NOT_REPORTED

    def enabled(flag, url):
        on = jbool(v, flag) if has else None
        if on is None:
            return NOT_REPORTED
        if not on:
            return "Not enabled"
        u = jstr(v, url)
        return f"Enabled · {u}" if u is not None else "Enabled"

    def auth():
        if not has:
            return NOT_REPORTED
        a = jstr(v, "authMethods")
        if a is None:
            return "Passthrough"
        parts = [m.strip() for m in a.replace("&", ",").split(",") if m.strip()]
        return ", ".join(_AUTH.get(m, m) for m in parts)

    def loc():
        g = jstr(v, "gatewayLocation") if has else None
        return NOT_REPORTED if g is None else "External" if g.lower() == "external" else "Internal" if g.lower() == "internal" else g

    def udp():
        u = jbool(v, "udpTunnelServerEnabled") if has else None
        return NOT_REPORTED if u is None else ("Enabled" if u else "Not enabled")
    return [_f("Auth Method", auth()), _f("Horizon URL", s("proxyDestinationUrl")), _f("Gateway Location", loc()),
            _f("Blast", enabled("blastEnabled", "blastExternalUrl")), _f("PCoIP", enabled("pcoipEnabled", "pcoipExternalUrl")),
            _f("Tunnel", enabled("tunnelEnabled", "tunnelExternalUrl")), _f("UDP Tunnel", udp())]


def _view_edge(edge):
    if edge is None:
        return None
    lst = edge if isinstance(edge, list) else jarr(edge, "edgeServiceSettingsList", "edgeServiceSettings")
    v = next((x for x in lst if isinstance(x, dict) and (jstr(x, "identifier") or "").lower() == "view"), None)
    if not isinstance(v, dict) and isinstance(edge, dict) and jstr(edge, "identifier") is not None:
        v = edge
    return v if isinstance(v, dict) else None


_EDGE = [("blast", "Blast", "blastEnabled", "blastExternalUrl"), ("pcoip", "PCoIP", "pcoipEnabled", "pcoipExternalUrl"),
         ("tunnel", "Tunnel", "tunnelEnabled", "tunnelExternalUrl"), ("udp-tunnel", "UDP Tunnel", "udpTunnelServerEnabled", None)]


def edge_services(edge, row):
    """Each Horizon edge service as a health status, derived from the UAG's enabled settings
    (config/edgeservice) plus the monitor/stats probe: Up / Down / Disabled / Unknown, the external URL (PCoIP: configured value +
    resolved host name), and the per-service session count. The auth method is not a service (see edge_summary)."""
    v = _view_edge(edge)
    svcs = {s["key"]: s for s in (row or {}).get("services") or []}
    check_failed = bool((row or {}).get("checkFailed")) or (row or {}).get("availability") != AV_OK
    out = []
    for key, label, flag, url in _EDGE:
        on = jbool(v, flag) if v is not None else None
        s = svcs.get(key)
        ext = jstr(v, url) if (v is not None and url) else None
        if key == "pcoip" and ext:
            ext = _with_host(ext)
        if on is False or (key == "udp-tunnel" and on is None and v is not None):
            st, lv, why = "Disabled", UNKNOWN, None
        elif key == "udp-tunnel" and v is None and (s is None or not s.get("sessions")):
            st, lv, why = "Disabled" if s is None or is_disabled(s.get("status")) else "Unknown", UNKNOWN, None
        elif s is not None:
            lvl = s["level"]
            st = "Up" if lvl == OK else "Down" if lvl == DOWN else "Disabled" if is_disabled(s["status"]) else "Warning" if lvl == WARN else "Unknown"
            lv, why = lvl, (None if st in ("Up", "Disabled") else (s.get("reason") or s.get("statusLabel")))
        else:
            st, lv = "Unknown", UNKNOWN
            why = "monitor/stats couldn't be read" if check_failed else "monitor/stats doesn't report this service"
        out.append({"key": key, "label": label, "status": st, "level": lv, "secondary": ext, "reason": why,
                    "sessions": None if s is None or st == "Disabled" else s.get("sessions")})
    return out


def _with_host(v):
    """'10.1.2.3:4172' -> '10.1.2.3:4172 (host)' when reverse DNS names it (read-only lookup, 1 s)."""
    import ipaddress
    import socket
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as _TO
    h = v.split("://")[-1].split("/")[0].rsplit(":", 1)[0].strip("[]")
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return v
    try:
        with ThreadPoolExecutor(1) as ex:
            n = ex.submit(socket.gethostbyaddr, h).result(timeout=1.0)[0]
        return f"{v} ({n.split('.')[0].lower()})"
    except (OSError, _TO):
        return v


def edge_summary(edge, row, cert=None):
    """The auth line, the UAG's own session stat as the Total (not a sum of the protocol rows: a Tunnel session also
    carries its Blast/PCoIP display session), and the Horizon edge service details."""
    v = _view_edge(edge)
    auth = horizon_fields(edge)[0]["value"] if v is not None else NOT_REPORTED
    idp = jstr(v, "idpEntityID", "idpEntityId", "samlIdpEntityId", "identityProviderEntityId") if v is not None else None
    if idp and "://" in idp:
        idp = idp.split("://", 1)[1].split("/")[0]
    hz = {s["key"]: s for s in (row or {}).get("services") or []}.get("horizon")
    def g(*p):
        return jstr(v, *p) if v is not None else None
    ext = [x for x in (g("blastExternalUrl"), g("pcoipExternalUrl"), g("tunnelExternalUrl")) if x]
    hc = "Up" if hz and hz["level"] == OK else "Down" if hz and hz["level"] == DOWN else "Warning" if hz and hz["level"] == WARN else "Unknown"
    details = [
        {"label": "Destination (Connection Server)", "value": g("proxyDestinationUrl") or NOT_REPORTED},
        {"label": "Health check", "value": hc + (f" · {hz.get('reason')}" if hz and hz.get("reason") and hc != "Up" else "")},
        {"label": "External URL certificate", "value": (f"{cert['cn']} · expires {cert['expires']}" if cert and cert.get("cn") else NOT_REPORTED)},
        {"label": "Gateway location", "value": horizon_fields(edge)[2]["value"]},
        {"label": "External URLs", "value": " · ".join(dict.fromkeys(ext)) or NOT_REPORTED},
        {"label": "Session limit", "value": f"{int(row['sessionLimit']):,}" if (row or {}).get("sessionLimit") else NOT_REPORTED},
    ]
    return {"auth": auth, "idp": idp, "total": (row or {}).get("sessions"), "sessionLimit": (row or {}).get("sessionLimit"), "details": details}
