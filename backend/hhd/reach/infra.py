"""Pod health (Connection Servers, gateways, vCenter, ESXi, AD, SAML, TrueSSO, events DB, licence) from Horizon monitor APIs."""
from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlsplit

from .core import (cert_health, is_restricted, env_of, AV_ERR, AV_NA, AV_NOPERM, AV_NOTCONN, AV_OK, DOWN, OK, UNKNOWN, WARN, DashboardLinks, items, jarr, jbool, jnum, jstr,
                   jtime, level_from_status, rank, row, section, sub, thresholds_view, try_get, worst)
from .monitor_source import FORBIDDEN, HTTPERR, NOTFOUND, OKS, UNREACH, FetchResult
from .vipcert import POD as VIP_POD

K_CS, K_GW, K_VC, K_ESX, K_AD, K_SAML, K_TSSO, K_EVDB = ("connection-server", "gateway", "virtual-center", "esxi-host", "ad-domain", "saml",
                                                         "true-sso", "events-db")
NOT_AVAILABLE_NOTE = "Not available on this Horizon version."
# Horizon monitor/v4+ connection-servers carry cpu_usage_percentage / memory_usage_percentage; older versions don't.
CS_METRICS_NOTE = "Not reported by this Horizon version."


def ladder(area, resource, versions, unversioned=True):
    """Newest-first candidate paths for one endpoint (step down on 400/404/405/501; the winner is remembered)."""
    return [f"/rest/{area}/v{v}/{resource}" for v in versions] + ([f"/rest/{area}/{resource}"] if unversioned else [])


CS_PATHS = ladder("monitor", "connection-servers", [6, 5, 4, 3, 2])
GW_PATHS = ladder("monitor", "gateways", [5, 4, 3, 2])
VC_PATHS = ladder("monitor", "virtual-centers", [5, 4, 3, 2, 1])
SECTIONS = [
    (K_CS, "Connection Servers", CS_PATHS, False, True),
    (K_GW, "Gateways", GW_PATHS, False, True),
    (K_VC, "vCenter", VC_PATHS, False, True),
    (K_ESX, "ESXi hosts", ["/rest/monitor/v3/esx-hosts", "/rest/monitor/v2/esx-hosts", "/rest/monitor/v1/esx-hosts", "/rest/monitor/v1/esx-servers"], True, False),
    (K_AD, "AD domains", ladder("monitor", "ad-domains", [4, 3, 2, 1]), False, True),
    (K_SAML, "SAML", ladder("monitor", "saml-authenticators", [4, 3, 2, 1]), False, True),
    (K_TSSO, "TrueSSO", ladder("monitor", "true-sso", [2, 1]), False, True),
    (K_EVDB, "Events DB", ladder("monitor", "event-database", [3, 2, 1]), True, True),
]
VC_HOST_KEYS = ("hosts_v4", "hosts_v3", "hosts_v2", "hosts", "esx_hosts")
LICENSE_PATHS = ladder("config", "licenses", [4, 3, 2, 1], False) + ["/rest/monitor/v1/license", "/rest/config/v1/license"]
LICENSE_USAGE_PATHS = ["/rest/monitor/v1/licenses/usage-metrics"]
HEALTH_PATHS = ["/rest/monitor/v1/health-metrics"]
SYSTEM_PATHS = ladder("monitor", "system-metrics", [2, 1], False)
STEP_DOWN = (400, 404, 405, 501)


def short_host(name: str) -> str:
    n = name.strip()
    try:
        u = urlsplit(n)
        if u.scheme and u.hostname:
            return u.hostname
    except ValueError:
        pass
    return n


def host_of(server):
    if server is None or not str(server).strip():
        return None
    try:
        u = urlsplit(server)
        if u.scheme and u.hostname:
            return u.hostname
    except ValueError:
        pass
    return server


def _join(parts):
    return None if not parts else " · ".join(parts)


def _lw(level):
    return {OK: "OK", WARN: "WARN", DOWN: "DOWN"}.get(level, "-")


def sort_rows(rows):
    rows.sort(key=lambda r: (-rank(r["level"]), r["name"].lower()))


def _sub_summary(subs, noun):
    bad = sum(1 for s in subs if s["level"] in (DOWN, WARN))
    return f"{len(subs)}/{len(subs)} {noun} OK" if bad == 0 else f"{bad} of {len(subs)} {noun} failing"


def _broker_subs(item):
    out = []
    for x in jarr(item, "connection_servers_v3", "connection_servers", "connection_server_status", "details.connection_servers"):
        st = jstr(x, "status", "state", "connection_status", "trust_relationship")
        out.append(sub(short_host(jstr(x, "name", "connection_server_name", "server_name") or "broker"), st, level_from_status(st)))
    return out


HEALTH_LABELS = {"CONNECTION_SERVER": "Connection Servers", "EVENT_DATABASE": "Event database", "GATEWAY": "Gateways", "SAML_AUTHENTICATOR": "SAML",
                 "TRUE_SSO": "TrueSSO", "VIRTUAL_CENTER": "vCenter", "ESX_HOST": "ESXi hosts", "DATASTORE": "Datastores", "AD_DOMAIN": "AD domains",
                 "RDS_SERVER": "RDS hosts", "VIEW_COMPOSER": "View Composer", "LICENSE": "License", "POD": "Pods", "APP_VOLUMES_MANAGER": "App Volumes"}


def _cert_cap(comp, level):
    """A Horizon-reported certificate component never shows Critical (Horizon may send error); it is capped at Warning."""
    return WARN if level == DOWN and "CERT" in (comp or "").upper() else level


def parse_health_metrics(body):
    """monitor/v1/health-metrics, one row per component with healthy / warning / error / unknown of total."""
    out = []
    for h in items(body):
        comp = jstr(h, "component")
        if comp is None:
            continue
        err, warn, unk = jnum(h, "error_count") or 0, jnum(h, "warning_count") or 0, jnum(h, "unknown_count") or 0
        out.append({"component": comp, "label": HEALTH_LABELS.get(comp.upper(), comp.replace("_", " ").title()), "total": jnum(h, "total_count"),
                    "healthy": jnum(h, "healthy_count"), "warning": warn, "error": err, "unknown": unk,
                    "level": _cert_cap(comp, DOWN if err else WARN if warn else UNKNOWN if unk and not jnum(h, "healthy_count") else OK)})
    return out


def parse_system_metrics(body):
    """monitor/v2 (or v1) system-metrics: pod-wide event counts, problem VMs / RDS hosts, sessions."""
    if not isinstance(body, dict):
        return None
    return {"sessions": jnum(body, "sessions_count"), "eventErrors": jnum(body, "event_error_count"), "eventWarnings": jnum(body, "event_warning_count"),
            "problemVcVms": jnum(body, "problem_vcenter_vms_count"), "problemRdsHosts": jnum(body, "problem_rds_hosts_count"),
            "problemCpVms": jnum(body, "problem_capacity_provider_vms_count")}


log = logging.getLogger("hhd.infra")


class ReachInfraService:
    def __init__(self, source, reach, clock):
        self.source, self.reach, self.clock = source, reach, clock
        self.vc_direct = None  # VcDirectService (read-only vCenter), set by context when the component store exists
        self.dell_ome = None  # DellOmeService, set by context. Off until a URL and credential set are saved.
        self.vip_cert = None  # VipCertCheck, set by context
        self.dashboards = DashboardLinks(reach.LinkedDashboard)
        self._picked = {}  # (server, first candidate) -> the path version that answered, tried first next cycle

    def thresholds_view(self):
        return thresholds_view(self.reach)

    def config_view(self):
        return {"timeZone": self.clock.zone_id, "timeZoneLabel": self.clock.label, "thresholds": self.thresholds_view(),
                "linkedDashboardEnabled": self.dashboards.enabled, "linkedDashboardUrl": self.dashboards.home(), "sites": self.dashboards.all_sites()}

    async def build(self, targets):
        pods = list(await asyncio.gather(*(self.build_pod(t) for t in targets)))
        scored = [p["healthScore"] for p in pods if p["healthScore"] is not None]
        overall = min(scored) if scored else None
        return {"generatedAtCt": self.clock.format(self.clock.utc_now()), "timeZoneLabel": self.clock.label, "healthScore": overall,
                "level": UNKNOWN if overall is None else self.score_level(overall), "pods": pods, "thresholds": self.thresholds_view(),
                "linkedDashboardUrl": self.dashboards.home()}

    async def build_pod(self, t):
        tok = VIP_POD.set(str(t.pod_id or ""))  # the Connection Server VIP names are per pod
        try:
            return await self._build_pod(t)
        finally:
            VIP_POD.reset(tok)

    async def _build_pod(self, t):
        site = self.dashboards.match(t.pod_name, t.server)
        link = self.dashboards.for_site(site)
        t.dashboard_site_key = t.dashboard_key(site)
        broker = host_of(t.server)
        key, site_name = t.site_fields(site)
        if not t.connected:
            return self._pod(t, AV_NOTCONN, broker, key, None, UNKNOWN, None, t.not_connected_reason or "Connect this Pod in Settings to read its health.", [], None, link)
        defs = [d for d in SECTIONS if d[0] != K_ESX]
        # Plus license usage, health-metrics and system-metrics (one GET each per cycle, on the pod's primary only).
        results = await asyncio.gather(*(self.first(t.server, t.token, d[2]) for d in defs), self.first(t.server, t.token, LICENSE_USAGE_PATHS),
                                       self.first(t.server, t.token, HEALTH_PATHS), self.first(t.server, t.token, SYSTEM_PATHS),
                                       self.first(t.server, t.token, LICENSE_PATHS))
        usage_r, health_r, system_r = results[-4], results[-3], results[-2]
        fetched = {d[0]: r for d, r in zip(defs, results)}
        sections = []
        for d in SECTIONS:
            if d[0] == K_ESX:
                sections.append(await self._esxi(d, fetched[K_VC], t.server, t.token))
            else:
                sections.append(self.build_section(d, fetched[d[0]], link))
        if self.vc_direct is not None and any(s["kind"] == K_ESX and s["availability"] == AV_OK for s in sections):
            try:  # CPU / memory / hardware from the vCenter read (one read per interval, shared by every pod). Runs in the background.
                self.vc_direct.start_refresh()
                self.vc_direct.overlay(sections)
            except Exception as ex:  # noqa: BLE001 - a vCenter problem never blocks the Horizon health read
                log.warning("vCenter direct read skipped: %s", ex)
        if self.dell_ome is not None and any(s["kind"] == K_ESX and s["availability"] == AV_OK for s in sections):
            try:  # Dell OME health, firmware and iDRAC, matched to these hosts. Read in the background, never waited on here.
                names, serials = [], []
                for s in sections:
                    if s["kind"] != K_ESX:
                        continue
                    for r in s.get("rows") or []:
                        names.append(r.get("name"))
                        serials.append((r.get("hardware") or {}).get("serial"))
                env = env_of(t.pod_name, t.server)
                self.dell_ome.start_refresh(names, serials, env)
                self.dell_ome.overlay(sections, env)
            except Exception as ex:  # noqa: BLE001
                log.warning("Dell OME read skipped: %s", ex)
        if self.vip_cert is not None:
            self.vip_cert.note_broker(broker)
            self.vip_cert.kick()
        lic = self.build_license(results[-1], link)
        self.license_usage(lic, usage_r)
        try:  # remember every CS / gateway this pod reports, so session gateway keys map to a short name + pod.
            from .insights import ReachInsightsService
            for s_ in sections:
                if s_["kind"] in (K_CS, K_GW):
                    for r_ in s_["rows"]:
                        ReachInsightsService.note_gateway("cs" if s_["kind"] == K_CS else "uag", r_.get("host") or r_.get("name"), t.pod_name, r_.get("addresses") or ())
        except Exception:  # noqa: BLE001
            pass
        cs = next(s for s in sections if s["kind"] == K_CS)
        sessions = sum(r["sessions"] or 0 for r in cs["rows"]) if any(r["sessions"] is not None for r in cs["rows"]) else None
        note = None
        if cs["availability"] == AV_ERR and not cs["rows"]:
            score, level, note = 0, DOWN, "Broker did not answer: " + (cs["note"] or "unreachable")
        else:
            score = self.health_score(sections, lic)
            level = self.score_level(score)
        out = self._pod(t, "local" if t.local else "direct", broker, key, score, level, sessions, note, sections, lic, link)
        out["horizonHealth"] = parse_health_metrics(health_r.body) if health_r.status == OKS else None
        out["system"] = parse_system_metrics(system_r.body) if system_r.status == OKS else None
        out["apiPaths"] = {d[1]: self.picked(t.server, d[2]) for d in defs} | {"License": self.picked(t.server, LICENSE_PATHS),
                                                                               "System metrics": self.picked(t.server, SYSTEM_PATHS)}
        return out

    @staticmethod
    def license_usage(lic, r):
        """monitor/v1/licenses/usage-metrics: current and highest concurrent sessions / connections / named users."""
        if lic is None or r is None or r.status != OKS or not isinstance(r.body, dict):
            return
        cur, hi = r.body.get("current_usage") or {}, r.body.get("highest_usage") or {}
        def n(d, k):
            v = d.get(k) if isinstance(d, dict) else None
            return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
        lic["usage"] = {"sessions": n(cur, "total_concurrent_sessions"), "sessionsPeak": n(hi, "total_concurrent_sessions"),
                        "connections": n(cur, "total_concurrent_connections"), "connectionsPeak": n(hi, "total_concurrent_connections"),
                        "namedUsers": n(cur, "total_named_users"), "namedUsersPeak": n(hi, "total_named_users"),
                        "appSessions": n(cur, "concurrent_application_sessions"), "desktopSessions": n(cur, "concurrent_full_vm_sessions")}
        # Sessions are not users; keep the session count under its own name (the licence report counts unique users)
        if lic.get("currentSessions") is None:
            lic["currentSessions"] = lic["usage"]["sessions"]

    @staticmethod
    def _pod(t, scope, broker, site_key, score, level, sessions, note, sections, lic, link):
        return {"podId": t.pod_id, "podName": t.pod_name, "local": t.local, "scope": scope, "broker": broker, "siteKey": site_key, "dashboardKey": getattr(t, "dashboard_site_key", None), "healthScore": score,
                "level": level, "sessions": sessions, "note": note, "sections": sections, "license": lic, "linkedDashboardUrl": link,
                "siteName": t.site_fields()[1], "siteId": getattr(t, "site_id", None), "restricted": is_restricted(t.pod_name, t.server), "env": env_of(t.pod_name, t.server)}

    async def first(self, server, token, paths) -> FetchResult:
        """Newest version first; the version that answered is remembered per server and tried first next time."""
        if not paths:
            return FetchResult(NOTFOUND, "")
        mk = ((host_of(server) or server or "").lower(), paths[0])
        hit = self._picked.get(mk)
        order = paths if hit not in paths else [hit] + [p for p in paths if p != hit]
        forbidden = error = last = None
        for p in order:
            r = await self.source.get(server, token, p)
            last = r
            if r.status == OKS:
                self._picked[mk] = p
                return r
            if r.status == UNREACH:
                return r
            if r.status == FORBIDDEN and forbidden is None:
                forbidden = r
            if r.status == HTTPERR and error is None:
                error = r
        return forbidden or error or last or FetchResult(NOTFOUND, paths[0])

    def picked(self, server, paths):
        return self._picked.get(((host_of(server) or server or "").lower(), paths[0]))

    def build_section(self, d, r, pod_link):
        kind, label, _paths, verify, pulse = d
        link = pod_link if pulse else None
        if r.status != OKS:
            return self._unavailable(d, r, link)
        rows = [self.parse_row(kind, it) for it in items(r.body)]
        sort_rows(rows)
        return section(kind, label, AV_OK, "None configured." if not rows else None, worst([x["level"] for x in rows]), rows, r.path, verify, link)

    @staticmethod
    def _unavailable(d, r, link):
        if r.status == NOTFOUND:
            av, note = AV_NA, NOT_AVAILABLE_NOTE
        elif r.status == FORBIDDEN:
            av, note = AV_NOPERM, "Your Horizon role can't read this."
        elif r.status == UNREACH:
            av, note = AV_ERR, "Couldn't reach the broker" + ("." if not (r.error or "").strip() else ": " + r.error)
        else:
            av, note = AV_ERR, r.error or "Horizon returned an error."
        return section(d[0], d[1], av, note, UNKNOWN, [], r.path, d[3], link)

    async def _esxi(self, d, vc_result, server, token):
        if vc_result.status == OKS:
            nested, saw = [], False
            for vc in items(vc_result.body):
                vc_name = jstr(vc, "name", "details.name", "server_name") or "vCenter"
                for key in VC_HOST_KEYS + ("host_data",):
                    ok, arr = try_get(vc, key)
                    if not ok or not isinstance(arr, list):
                        continue
                    saw = True
                    nested.extend(self.parse_esxi(h, vc_name) for h in arr)
                    break
            if saw:
                sort_rows(nested)
                return section(d[0], d[1], AV_OK, "None reported." if not nested else None, worst([x["level"] for x in nested]), nested,
                               vc_result.path + " (hosts)", False, None)
        r = await self.first(server, token, d[2])
        if r.status != OKS:
            return self._unavailable(d, r, None)
        rows = [self.parse_esxi(h, jstr(h, "vc_name", "virtual_center_name", "vcenter")) for h in items(r.body)]
        sort_rows(rows)
        return section(d[0], d[1], AV_OK, "None reported." if not rows else None, worst([x["level"] for x in rows]), rows, r.path, d[3], None)

    def parse_row(self, kind, it):
        f = {K_CS: self.parse_cs, K_GW: self.parse_gateway, K_VC: self.parse_vc, K_AD: self.parse_ad, K_SAML: self.parse_saml,
             K_TSSO: self.parse_truesso, K_EVDB: self.parse_eventsdb}.get(kind)
        if f:
            return f(it)
        st = jstr(it, "status")
        return row(kind, jstr(it, "id"), jstr(it, "name") or kind, st, level_from_status(st), None)

    def certificate(self, it, vip_ok=False):
        valid_to = jtime(it, "certificate.valid_to", "certificate.expiration_time", "certificate.valid_until", "certificate_valid_to", "cert_expiry")
        valid = jbool(it, "certificate.valid", "certificate_valid")
        if valid is False and vip_ok:
            valid = None
        is_default = jbool(it, "default_certificate", "certificate.default_certificate", "certificate.is_default")
        if valid_to is None and valid is None and is_default is None:
            return None, None, None, None
        days = None if valid_to is None else self.clock.days_until(valid_to)
        level, note = OK, None
        if days is not None and days < 0:
            level, note = DOWN, "Certificate expired"
        elif days is not None and days <= self.reach.Thresholds.ExpiryCriticalDays:
            level, note = WARN, f"Certificate expires in {days} days"  # expiry is never Critical; only an expired cert is red
        elif days is not None and days <= self.reach.Thresholds.CertWarnDays:
            level, note = WARN, f"Certificate expires in {days} days"
        if valid is False:
            # Horizon's certificate.valid=false (often an untrusted chain) is amber on its own; only the day thresholds
            # (expired, or <= ExpiryCriticalDays) make a certificate red.
            level = worst(level, WARN)
            note = note or "Certificate not valid"
        if is_default is True:
            level = worst(level, WARN)
            note = "Default self-signed certificate" if note is None else note + "; default self-signed certificate"
        return self.clock.format(valid_to), days, level, note

    def parse_cs(self, cs):
        name = jstr(cs, "name", "details.name", "server_name") or "Connection Server"
        status = jstr(cs, "status", "details.status")
        version = jstr(cs, "details.version", "version")
        sessions = jnum(cs, "connection_count", "connection_data.num_connections", "num_connections", "session_count")
        repl = []
        for x in jarr(cs, "cs_replications_v2", "cs_replications", "replications", "replication_status"):
            st = jstr(x, "status", "state")
            repl.append(sub(short_host(jstr(x, "server_name", "name", "peer") or "peer"), st, level_from_status(st)))
        services = jarr(cs, "services")
        bad_services = [jstr(s, "service_name", "name") or "service" for s in services if level_from_status(jstr(s, "status")) in (DOWN, WARN)]
        vip = None
        pending = False
        if self.vip_cert is not None:
            flagged = jbool(cs, "certificate.valid", "certificate_valid") is False
            self.vip_cert.want(name, flagged)
            vip = self.vip_cert.verified(name) if flagged else None
            # Not read yet (first poll after a restart) is no reason for a Warning; the background check decides by the next poll.
            pending = flagged and vip is None and self.vip_cert.reason(name) == "certificate check pending"
        exp, days, clevel, cnote = self.certificate(cs, vip_ok=vip is not None or pending)
        if vip and cnote is None:
            cnote = f"VIP certificate: {vip}"
        elif pending and cnote is None:
            cnote = "Certificate check pending"
        elif self.vip_cert is not None and vip is None and cnote and "not valid" in cnote.lower():
            why = self.vip_cert.reason(name)
            cnote = cnote + (f" · {why}" if why else "")
        parts = []
        if version is not None:
            parts.append("v" + version)
        if sessions is not None:
            parts.append(f"{sessions} sessions")
        if services:
            parts.append(f"services {len(services)}/{len(services)} OK" if not bad_services else "services down: " + ", ".join(bad_services))
        if repl:
            bad = sum(1 for r in repl if r["level"] in (DOWN, WARN))
            parts.append(f"replication {len(repl)}/{len(repl)} OK" if bad == 0 else f"replication {bad} of {len(repl)} failing")
        level = worst(level_from_status(status), worst([r["level"] for r in repl]), WARN if bad_services else None, cert_health(clevel, days, cnote))
        r = row(K_CS, jstr(cs, "id"), short_host(name), status, level, _join(parts), repl, exp, days, clevel, cnote, sessions)
        # "up" = the Connection Server itself reports a healthy status; why the row is not OK is kept separately so a CS that
        # is running but has an invalid cert or failing replication is counted up and shows the reason instead of reading as down.
        st_lv = level_from_status(status)
        why = []
        if st_lv != OK:
            why.append(f"Status {status or 'not reported'}")
        if any(x["level"] in (DOWN, WARN) for x in repl):
            why.append("Replication " + ", ".join(f"{x['name']} {x['status'] or '?'}" for x in repl if x["level"] in (DOWN, WARN)))
        if bad_services:
            why.append("Services down: " + ", ".join(bad_services))
        if cnote and cert_health(clevel, days, cnote) in (DOWN, WARN):
            why.append(cnote)
        r["up"] = st_lv == OK
        r["reasons"] = why
        r["baseLevel"] = _base_level(level, worst(level_from_status(status), worst([x["level"] for x in repl]), WARN if bad_services else None), clevel)
        svc = [{"name": jstr(s, "service_name", "name") or "service", "status": jstr(s, "status"), "level": level_from_status(jstr(s, "status"))} for s in services]
        r.update({"version": version, "build": jstr(cs, "details.build", "build"), "services": svc,
                  "servicesOk": sum(1 for s in svc if s["level"] == OK) if svc else None, "servicesTotal": len(svc) if svc else None,
                  "replOk": sum(1 for x in repl if x["level"] == OK) if repl else None, "replTotal": len(repl) if repl else None,
                  "tunnelSessions": jnum(cs, "tunnel_connection_count"), "sessionThreshold": jnum(cs, "session_threshold"),
                  "protocols": [{"protocol": jstr(x, "session_protocol"), "sessions": jnum(x, "session_count")} for x in jarr(cs, "session_protocol_data")] or None,
                  "lastUpdatedCt": None if (lu := jtime(cs, "last_updated_timestamp")) is None else self.clock.format(lu),
                  "connectionsPeak": jnum(cs, "connection_count_high"), "osVersion": jstr(cs, "os_version"),
                  "gatewayed": {"blast": jnum(cs, "num_bsg_sessions"), "pcoip": jnum(cs, "num_psg_sessions"), "rdp": jnum(cs, "num_rdp_gatewayed_sessions")},
                  "replication": [{"partner": x["name"], "status": x["status"], "level": x["level"]} for x in repl] or None,
                  "certValid": True if vip else jbool(cs, "certificate.valid"), "certVipName": vip, "certValidTo": None if (cv := jtime(cs, "certificate.valid_to")) is None else self.clock.format(cv),
                  "brokerMemory": {"freeMb": jnum(cs, "broker_free_memory"), "totalMb": jnum(cs, "broker_total_memory")},
                  "disk": {"iops": jnum(cs, "disk_iops"), "queue": jnum(cs, "disk_queue_length"), "procQueue": jnum(cs, "proc_queue_length")},
                  # Monitor v4+ (cpu_usage_percentage / memory_usage_percentage); the older names stay as fallbacks.
                  # Some builds nest the v6 stats (details / stats / connection_server_stats); read those too.
                  "metrics": {"cpuPercent": jnum(cs, "cpu_usage_percentage", "cpu_usage_percent", "cpu_percentage", "details.cpu_usage_percentage",
                                                 "stats.cpu_usage_percentage", "connection_server_stats.cpu_usage_percentage"),
                              "memoryPercent": jnum(cs, "memory_usage_percentage", "memory_usage_percent", "memory_utilization_percentage",
                                                    "details.memory_usage_percentage", "stats.memory_usage_percentage",
                                                    "connection_server_stats.memory_usage_percentage")}})
        if r["metrics"]["cpuPercent"] is None and r["metrics"]["memoryPercent"] is None:
            r["metricsNote"] = CS_METRICS_NOTE
        return r

    def parse_gateway(self, gw):
        name = jstr(gw, "name", "details.name", "gateway_name") or "Gateway"
        status = jstr(gw, "status", "details.status")
        typ = jstr(gw, "details.type", "type", "gateway_type")
        version = jstr(gw, "details.version", "version")
        active = jnum(gw, "active_connection_count", "connection_data.active_connection_count", "details.active_connection_count", "connection_count")
        blast = jnum(gw, "blast_connection_count", "connection_data.blast_connection_count")
        pcoip = jnum(gw, "pcoip_connection_count", "connection_data.pcoip_connection_count")
        tunnel = jnum(gw, "tunnel_connection_count", "connection_data.tunnel_connection_count", "secure_tunnel_connection_count")
        parts = []
        if typ is not None:
            parts.append(typ.replace("_GATEWAY", "").replace("_", " "))
        if version is not None:
            parts.append("v" + version)
        if active is not None:
            parts.append(f"{active} sessions (Blast {blast or 0}, PCoIP {pcoip or 0})" if blast is not None or pcoip is not None else f"{active} sessions")
        exp, days, clevel, cnote = self.certificate(gw)
        level = level_from_status(status)
        hl = cert_health(clevel, days, cnote)
        if hl is not None and rank(hl) > rank(level):
            level = hl
        r = row(K_GW, jstr(gw, "id"), short_host(name), status, level, _join(parts), None, exp, days, clevel, cnote, active)
        r["baseLevel"] = _base_level(level, level_from_status(status) if status is not None else level, clevel)
        # The UAGs page table (Blast / PCoIP / tunnel, version, address) without parsing the detail text.
        r.update({"blast": blast, "pcoip": pcoip, "tunnel": tunnel, "version": version, "gatewayType": typ,
                  "address": jstr(gw, "details.address", "address"), "internal": jbool(gw, "details.internal", "internal"),
                  "lastContactCt": None if (lu := jtime(gw, "last_updated_timestamp")) is None else self.clock.format(lu),
                  "serviceErrors": [jstr(x, "service_name") or "service" for x in jarr(gw, "service_error_infos")] or None})
        return r

    def parse_vc(self, vc):
        name = jstr(vc, "name", "details.name", "server_name") or "vCenter"
        status = jstr(vc, "status", "details.status")
        version = jstr(vc, "details.version", "version")
        hosts = jarr(vc, *VC_HOST_KEYS)
        dss = jarr(vc, "datastores_v2", "datastores")
        cs = []
        for x in jarr(vc, "connection_servers_v3", "connection_servers"):
            st = jstr(x, "status")
            cs.append(sub(short_host(jstr(x, "name", "connection_server_name") or "broker"), st, level_from_status(st)))
        exp, days, clevel, cnote = self.certificate(vc)
        parts = []
        if version is not None:
            parts.append("v" + version)
        if hosts:
            parts.append(f"{len(hosts)} hosts")
        if dss:
            parts.append(f"{len(dss)} datastores")
        level = worst(level_from_status(status), worst([c["level"] for c in cs]), cert_health(clevel, days, cnote))
        r = row(K_VC, jstr(vc, "id"), short_host(name), status, level, _join(parts), cs or None, exp, days, clevel, cnote)
        r["baseLevel"] = _base_level(level, worst(level_from_status(status), worst([x["level"] for x in cs])), clevel)
        r["hostCount"] = len(hosts) if hosts else None
        r.update({"version": version, "build": jstr(vc, "details.build"), "apiVersion": jstr(vc, "details.api_version"),
                  "machines": jnum(vc, "details.num_machines"), "desktops": jnum(vc, "details.num_desktops"),
                  "poolsAndFarms": jnum(vc, "desktop_pools_and_farms_count"), "datastoreCount": len(dss) if dss else None})
        return r

    @staticmethod
    def parse_esxi(h, vc_name):
        name = jstr(h, "name", "details.name", "host_name") or "ESXi host"
        status = jstr(h, "status", "connection_state", "details.connection_state", "state")
        cluster = jstr(h, "details.cluster_name", "cluster_name", "cluster")
        version = jstr(h, "details.version", "version")
        maint = jbool(h, "maintenance_mode", "details.maintenance_mode", "in_maintenance_mode")
        if maint is None:
            ms = jstr(h, "maintenance_status", "details.maintenance_status")
            if ms is not None and "MAINT" in ms.upper() and "NOT" not in ms.upper():
                maint = True
        parts = []
        if cluster is not None:
            parts.append(cluster)
        if version is not None:
            parts.append("v" + version)
        if maint is True:
            parts.append("Maintenance mode")
        level = level_from_status(status)
        if maint is True:
            level = worst(level, WARN)
        r = row(K_ESX, jstr(h, "id"), short_host(name), status, level, _join(parts), group=cluster or (None if vc_name is None else short_host(vc_name)))
        r["metrics"] = ReachInfraService.esxi_metrics(h, maint)
        r["vCenter"] = None if vc_name is None else short_host(vc_name)
        r["version"] = version  # Compliance falls back to this when the vCenter read is off
        return r

    @staticmethod
    def esxi_metrics(h, maint):
        """CPU / memory / VM count when the Horizon monitor data (read-only) carries them; None where it doesn't."""
        # Monitor virtual-centers hosts_v2..v4 fields (cpu_core_count, cpu_mhz, overall_cpu_usage_mhz, memory_size_mb, overall_memory_usage_mb)
        cores = jnum(h, "cpu_core_count", "details.num_cpu_cores", "details.cpu_cores", "num_cpu_cores", "cpu_cores")
        mhz = jnum(h, "cpu_mhz", "details.cpu_mhz", "details.cpu_core_mhz")
        cpu_used = jnum(h, "overall_cpu_usage_mhz", "cpu_usage_mhz", "details.cpu_usage_mhz", "cpu_used_mhz")
        mem_mb = jnum(h, "memory_size_mb", "details.memory_size_mb", "details.memory_mb", "memory_mb")
        mem_used = jnum(h, "overall_memory_usage_mb", "memory_usage_mb", "details.memory_usage_mb", "memory_used_mb")
        cpu_pct = jnum(h, "cpu_usage_percent", "details.cpu_usage_percent")
        mem_pct = jnum(h, "memory_usage_percent", "details.memory_usage_percent")
        # Host total MHz = cores x MHz per core. Without the core count the per-core MHz is not the host total.
        # A total of 100000 MHz or more is already the host total.
        total_mhz = mhz if mhz is not None and mhz >= 100000 else (cores * mhz if cores and mhz else None)
        if cpu_pct is None and cpu_used is not None and total_mhz:
            cpu_pct = round(100.0 * cpu_used / total_mhz, 1)
            if not 0 <= cpu_pct <= 100:
                cpu_pct = None
        if mem_pct is None and mem_used is not None and mem_mb:
            mem_pct = round(100.0 * mem_used / mem_mb, 1)
        vms = jnum(h, "num_machines", "details.num_machines", "vm_count", "details.vm_count", "num_vms", "details.num_vms")
        return {"cpuPercent": cpu_pct, "memoryPercent": mem_pct, "cpuCores": cores, "cpuMhz": mhz, "cpuUsedMhz": cpu_used, "memoryUsedGb": round(mem_used / 1024.0, 1) if mem_used else None, "memoryGb": round(mem_mb / 1024.0, 1) if mem_mb else None,
                "vmCount": int(vms) if vms is not None else None, "maintenance": maint}

    @staticmethod
    def parse_ad(d):
        name = jstr(d, "dns_name", "name", "netbios_name", "nt_name", "nt4_domain") or "Domain"
        status = jstr(d, "status", "trust_status")
        subs = _broker_subs(d)
        parts = []
        nt = jstr(d, "netbios_name", "nt4_domain", "nt_name")
        if nt is not None and nt.lower() != name.lower():
            parts.append(nt)
        trust = jstr(d, "domain_type", "trust_relationship", "trust_type")
        if trust is not None:
            parts.append(trust.replace("_", " ").lower())
        if subs:
            parts.append(_sub_summary(subs, "brokers"))
        sl = worst([s["level"] for s in subs])
        level = sl if status is None else worst(level_from_status(status), sl)
        return row(K_AD, jstr(d, "id"), name, status or _lw(level), level, _join(parts), subs or None)

    @staticmethod
    def parse_saml(s):
        name = jstr(s, "label", "name", "details.label") or "SAML authenticator"
        status = jstr(s, "status", "details.status")
        enabled = jbool(s, "enabled", "details.enabled")
        subs = _broker_subs(s)
        parts = []
        if enabled is False:
            parts.append("Disabled")
        if subs:
            parts.append(_sub_summary(subs, "brokers"))
        sl = worst([x["level"] for x in subs])
        level = UNKNOWN if enabled is False else (sl if status is None else worst(level_from_status(status), sl))
        return row(K_SAML, jstr(s, "id"), name, status or ("DISABLED" if enabled is False else _lw(level)), level, _join(parts), subs or None)

    @staticmethod
    def parse_truesso(t):
        name = jstr(t, "ad_domain_dns_name", "domain", "active_directory_domain", "name", "details.domain") or "TrueSSO"
        status = jstr(t, "status", "details.status")
        enabled = jbool(t, "enabled")
        subs = []
        for key in ("primary_enrollment_server", "secondary_enrollment_server"):
            ok, es = try_get(t, key)
            if not ok:
                continue
            if isinstance(es, str):
                subs.append(sub(short_host(es or key), None, UNKNOWN))
                continue
            st = jstr(es, "status", "state")
            subs.append(sub(short_host(jstr(es, "dns_name", "name") or key), st, level_from_status(st)))
        for ca in jarr(t, "certificate_server_details", "certificate_servers"):
            st = jstr(ca, "status")
            subs.append(sub(jstr(ca, "name", "dns_name") or "CA", st, level_from_status(st)))
        parts = []
        if enabled is False:
            parts.append("Disabled")
        tpl = jstr(t, "template_name", "certificate_template", "details.template_name")
        if tpl is not None:
            parts.append("template " + tpl)
        if subs:
            parts.append(_sub_summary(subs, "enrollment / CA"))
        for key, label in (("ad_domain_status", "AD domain"), ("template_status", "Template")):
            st = jstr(t, key)
            if st is not None:
                subs.append(sub(label, st, level_from_status(st)))
        level = UNKNOWN if enabled is False else worst(level_from_status(status), worst([x["level"] for x in subs]))
        return row(K_TSSO, jstr(t, "id"), name, status or _lw(level), level, _join(parts), subs or None)

    @staticmethod
    def parse_eventsdb(e):
        server = jstr(e, "server_name", "server", "host_name", "details.server_name")
        status = jstr(e, "status", "state", "details.status")
        db = jstr(e, "database_name", "details.database_name", "database")
        port = jnum(e, "port", "details.port")
        prefix = jstr(e, "prefix", "table_prefix", "details.prefix")
        events = jnum(e, "event_count", "events_count", "details.event_count")
        parts = []
        if db is not None:
            parts.append("db " + db)
        if port is not None:
            parts.append(f"port {port}")
        if prefix is not None:
            parts.append("prefix " + prefix)
        if events is not None:
            parts.append(f"{events} events")
        err = jstr(e, "error")
        if err:
            parts.append(err.replace("_", " ").lower())
        r = row(K_EVDB, jstr(e, "id"), "Events database" if server is None else short_host(server), status, level_from_status(status), _join(parts))
        r["events"] = events
        return r

    def build_license(self, r, pod_link):
        def lic(av, note, level, edition=None, mode=None, usage=None, exp=None, days=None, health=None, support=None):
            return {"availability": av, "note": note, "level": level, "edition": edition, "mode": mode, "usageModel": usage, "expiresCt": exp,
                    "daysLeft": days, "health": health, "supportExpiresCt": support, "linkedDashboardUrl": pod_link}
        if r.status != OKS:
            if r.status == NOTFOUND:
                return lic(AV_NA, NOT_AVAILABLE_NOTE, UNKNOWN)
            if r.status == FORBIDDEN:
                return lic(AV_NOPERM, "Your Horizon role can't read the license.", UNKNOWN)
            return lic(AV_ERR, r.error or "Horizon returned an error.", UNKNOWN)
        its = items(r.body)
        l = its[0] if its else None
        if not isinstance(l, dict):
            return lic(AV_OK, "No license data returned.", UNKNOWN)
        edition = jstr(l, "license_edition", "edition", "product_edition", "license_type")
        mode = jstr(l, "license_mode", "mode")
        usage = jstr(l, "usage_model", "usage")
        expires = jtime(l, "expiration_time", "expiry_time", "license_expiry", "expiration_date")
        support = jtime(l, "support_expiration_time", "support_expiry_time")
        expired = jbool(l, "expired", "is_expired")
        health = jstr(l, "license_health", "license_key_status", "status")
        cu = l.get("current_usage") if isinstance(l.get("current_usage"), dict) else {}
        current = cu.get("total_concurrent_sessions")  # a session count, not users
        current = int(current) if isinstance(current, (int, float)) and not isinstance(current, bool) else None
        days = None if expires is None else self.clock.days_until(expires)
        level = level_from_status(health)
        note = None
        if expired is True or (days is not None and days < 0):
            level, note = DOWN, "License expired."
        elif days is not None and days <= self.reach.Thresholds.ExpiryCriticalDays:
            level, note = DOWN, f"License expires in {days} days."
        elif days is not None and days <= self.reach.Thresholds.LicenseWarnDays:
            level, note = worst(level, WARN), f"License expires in {days} days."
        elif level == UNKNOWN:
            level = OK
        if expires is None:
            note = note or "No expiry date reported."
        out = lic(AV_OK, note, level, edition, mode, usage, self.clock.format(expires), days, health, self.clock.format(support))
        out["currentSessions"] = current
        return out

    def health_score(self, sections, lic):
        o = self.reach.HealthScore
        score = 100
        for s in sections:
            if s["availability"] != AV_OK:
                continue
            for r in s["rows"]:
                if r["level"] == DOWN:
                    score -= o.DownPenalty
                elif r["level"] == WARN:
                    score -= o.WarnPenalty
        if lic and lic["availability"] == AV_OK:
            if lic["level"] == DOWN:
                score -= o.DownPenalty
            elif lic["level"] == WARN:
                score -= o.WarnPenalty
        return max(0, min(100, score))

    def score_level(self, score):
        o = self.reach.HealthScore
        if score >= o.OkAtOrAbove:
            return OK
        if score >= o.WarnAtOrAbove:
            return WARN
        return DOWN


def _base_level(level, without_cert, clevel):
    """Monitoring scoring: the row level without an expiring-soon certificate (expired/invalid certs are DOWN and still count)."""
    return without_cert if clevel in (WARN, DOWN) and rank(level) <= rank(WARN) and without_cert is not None and rank(without_cert) < rank(WARN) else level
