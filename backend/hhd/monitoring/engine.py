"""Component reachability tests and the background UAG / vCenter health check."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging

from ..reach.alarm_store import OPEN
from ..reach.alarms import alarming, new_obs, scope_of
from ..reach.checks import disabled_checks, drop_disabled
from ..reach.core import AV_ERR, AV_OK, DOWN, OK, UNKNOWN, WARN
from ..reach.monitor_source import FORBIDDEN, NOTFOUND, OKS, UNREACH
from .history import HistoryStore
from .store import CS, NUTANIX, VCENTER
from .uag import UagCredential, parse, status_level

log = logging.getLogger("hhd.components")


def path(base, p, fallback):
    p = fallback if p is None or not p.strip() else p.strip()
    return base.rstrip("/") + (p if p.startswith("/") else "/" + p)


def plain(s):
    if s is None or not s.strip():
        return "no answer."
    s = s.replace("\r", " ").replace("\n", " ").strip()
    return s[:200]


def _res(ok, level, message, http_status, url):
    return {"ok": ok, "level": level, "message": message, "httpStatus": http_status, "url": url}


_PURGED: set[str] = set()  # hosts whose bad session-limit samples were purged this process

class ComponentProbe:
    def __init__(self, http, shared, directory, reach, options):
        self.http, self.shared, self.directory, self.o, self.uag = http, shared, directory, options, reach.Insights.Uag

    def vcenter_url(self, c):
        return path(c["url"], self.o.VCenterProbePath, "/sdk/vimServiceVersions.xml")

    def uag_url(self, c):
        return path(c["url"], self.uag.StatsPath, "/rest/v1/monitor/stats")

    async def test(self, c):
        if c["kind"] in (VCENTER, CS):
            cs = c["kind"] == CS
            url = path(c["url"], self.o.ConnectionServerProbePath, "/") if cs else self.vcenter_url(c)
            what = "Connection Server" if cs else "vSphere API"
            r = await self.http.get(url, None)
            account = "" if not (c.get("username") or "").strip() else \
                " The account is saved but not checked: checking it needs a sign-in, which is not a read-only GET."
            if r.status == OKS:
                return _res(True, OK, f"Reachable. The {what} answered." + account, r.http_status, url)
            if r.status in (FORBIDDEN, NOTFOUND):
                return _res(True, OK, f"Reachable (HTTP {r.http_status}). The server answered on this address." + account, r.http_status, url)
            if r.status == UNREACH:
                return _res(False, DOWN, "Not reachable: " + plain(r.error), None, url)
            return _res(False, DOWN, f"The server answered with an error ({r.error}).", r.http_status, url)
        if c["kind"] == NUTANIX:
            return await self._test_nutanix(c)
        url = self.uag_url(c)
        own_t, note = self.directory.credential_for(c)
        own = UagCredential(*own_t) if own_t else None
        if own is None and note:  # a credential that was picked but can't be used is reported, never swapped for the shared account
            return _res(False, WARN, note, None, url)
        cred = own or self.shared.resolve()[0]
        r = await self.http.get(url, cred)
        who = f" as {own.username} ({own_t[2]})" if own else f" as {cred.username} (shared Monitoring account)" if cred else ""
        extra = "" if note is None else " " + note
        if r.status == OKS:
            st = None if r.body is None else parse(r.body)
            if st is None:
                return _res(True, WARN, f"Reachable{who}, but the reply couldn't be read as UAG monitor/stats.", r.http_status, url)
            lv = status_level(st["status"])
            s = st["sessions"]
            sess = "" if s is None else f", {s} session{'' if s == 1 else 's'}"
            return _res(True, OK if lv == UNKNOWN else lv, f"Reachable{who}. Status {st['status'] or 'not reported'}{sess}.", r.http_status, url)
        if r.status == FORBIDDEN and cred is None:
            return _res(True, WARN, "Reachable. Sign-in needed: add a Monitoring account to read health." + extra, r.http_status, url)
        if r.status == FORBIDDEN:
            return _res(False, WARN, f"Reachable, but the account was refused{who} (it needs the Monitoring role).", r.http_status, url)
        if r.status == NOTFOUND:
            return _res(False, WARN, "Reachable, but monitor/stats isn't available at this address. Check the port (usually 9443).", r.http_status, url)
        if r.status == UNREACH:
            return _res(False, DOWN, "Not reachable: " + plain(r.error), None, url)
        return _res(False, DOWN, f"The UAG answered with an error ({r.error}).", r.http_status, url)

    nutanix_transport = None

    async def _test_nutanix(self, c):
        """One signed-in read-only GET with this component's own account; the shared Monitoring account is never tried here."""
        import httpx
        from ..reach import nutanix as N
        url = c["url"] + N.CLUSTERS
        own, note = self.directory.credential_for(c)
        if own is None:
            return _res(False, WARN, note or "Pick a credential set with a read-only Prism Central account.", None, url)
        try:
            n = await N.check(c["url"], own[0], own[1], host=c["host"], transport=self.nutanix_transport)
        except N.NutanixError as ex:
            return _res(False, WARN if ex.kind in ("signin", "forbidden", "missing") else DOWN, str(ex), None, url)
        except httpx.HTTPError as ex:
            return _res(False, DOWN, "Not reachable: " + plain(str(ex) or type(ex).__name__), None, url)
        return _res(True, OK, f"Reachable as {own[0]} ({own[2]}). {n} cluster{'' if n == 1 else 's'}.", 200, url)


class ComponentMonitorStatus:
    def __init__(self):
        self.state, self.reason, self.last_run_utc, self.next_run_utc, self.uags, self.vcenters = "starting", None, None, None, 0, 0


KIND_UAG, KIND_VCENTER_PROBE = "uag", "vcenter-probe"
CAT_UAG, CAT_VCENTER = "UAG", "vCenter"


def uag_pod_id(host):
    return "uag:" + host.lower()


def vcenter_pod_id(host):
    return "vcenter:" + host.lower()


def _word(s):
    return "not reported" if s is None or not s.strip() else s.replace("_", " ").lower()


def evaluate_uag(row, cert_warn_days=30, cert_critical_days=7):
    host = row["host"] or row["name"]
    pid, pname = uag_pod_id(host), row.get("pod") or row["name"]

    def o(code, level, msg):
        return new_obs(pid, pname, CAT_UAG, KIND_UAG, host, row["name"], code, level, msg)
    covered = row["availability"] in (AV_OK, AV_ERR)
    out = []
    if row["availability"] == AV_ERR and row["level"] == DOWN:
        out.append(o("unreachable", DOWN, f"UAG {row['name']} not reachable: {row['note'] or 'no answer on the admin port'}"))
        return out, covered
    if row["availability"] != AV_OK:
        return out, covered
    overall = status_level(row["status"])
    if alarming(overall):
        out.append(o("status", overall, f"UAG {row['name']} status {_word(row['status'])}" + (f": {row['statusReason']}" if row["statusReason"] is not None else "")))
    for s in row.get("services") or []:
        if alarming(s["level"]):
            out.append(o("service-" + s["key"], s["level"], f"UAG {row['name']}: {s['label']} service {_word(s['status'])}" + (f" ({s['reason']})" if s["reason"] is not None else "")))
    if row.get("quiesced") is True:
        out.append(o("quiesced", WARN, f"UAG {row['name']} is in quiesce mode (not taking new sessions)"))
    days = row.get("certDaysLeft")
    if days is not None and days <= cert_warn_days:
        lvl = DOWN if days < 0 else WARN  # expiry is never Critical; only an expired certificate is red
        when = "has expired" if days < 0 else f"expires in {days} day{'' if days == 1 else 's'}"
        out.append(o("cert", lvl, f"UAG {row['name']} certificate {when} ({row.get('certExpiresCt')})"))
    return out, covered


class ComponentHealthEngine:
    alarm_sink = None  # callable(now) -> Teams alerts for Hub alarms
    def __init__(self, uag, probe, store, alarms, status, history=None, now=None):
        self.uag, self.probe, self.store, self.alarms, self.status, self.history = uag, probe, store, alarms, status, history
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))
        self._lock = asyncio.Lock()

    async def run_once(self):
        if self._lock.locked():
            return None
        async with self._lock:
            observations, covered, samples, known = [], set(), [], set()
            uag = await self.uag.get(extras=True)
            for row in uag["appliances"]:
                host = row["host"] or row["name"]
                pid = uag_pod_id(host)
                known.add(pid)
                obs, cov = evaluate_uag(row, getattr(self.uag, "cert_warn_days", 30), getattr(self.uag, "cert_critical_days", 7))
                observations.extend(obs)
                if cov:
                    covered.add(scope_of(pid, KIND_UAG))
                if row.get("monitoringPathFailed"):
                    pass  # the check failed but the gateway is serving; no up/down sample (Unknown, not Down)
                elif row["availability"] in (AV_OK, AV_ERR):
                    samples.append((HistoryStore.key("uag", host, "up"), 1 if row["availability"] == AV_OK and row["level"] != DOWN else 0))
                    if row["sessions"] is not None:
                        # never store a value at/above the session limit, or >10x the CS-reported connections, as sessions
                        from ..reach.period_reports import session_sample_ok
                        from .uag import cs_serving
                        _srv, cs_conn = cs_serving(getattr(self.uag, "snapshot", None), row.get("host"), row.get("name"))
                        if session_sample_ok(row["sessions"], row.get("sessionLimit"), cs_conn):
                            samples.append((HistoryStore.key("uag", host, "sessions"), row["sessions"]))
                        else:
                            log.warning("UAG %s: session sample %s rejected (limit %s, CS-reported %s)", host, row["sessions"], row.get("sessionLimit"), cs_conn)
                    if row.get("sessionLimit"):
                        samples.append((HistoryStore.key("uag", host, "session_limit"), row["sessionLimit"]))
                    for metric, field in (("cpu", "cpuPercent"), ("mem", "memoryPercent")):
                        if row.get(field) is not None:
                            samples.append((HistoryStore.key("uag", host, metric), row[field]))
                    if row.get("sessionLimit") and self.history is not None and host.lower() not in _PURGED:
                        # stored points at the session limit (20,000) are not session counts; drop them once per process
                        for nm in {host, host.split(".")[0], row.get("name") or host}:
                            self.history.drop_at_or_above(HistoryStore.key("uag", nm, "sessions"), row["sessionLimit"])
                        _PURGED.add(host.lower())
                    for p in row.get("protocols") or []:
                        if (p["key"] or "").strip():
                            samples.append((HistoryStore.key("uag", host, "proto", p["key"]), p["count"]))
            vcs = [c for c in self.store.list() if c["kind"] == VCENTER and c["enabled"]]
            for vc in vcs:
                pid = vcenter_pod_id(vc["host"])
                known.add(pid)
                covered.add(scope_of(pid, KIND_VCENTER_PROBE))
                t = await self.probe.test(vc)
                samples.append((HistoryStore.key("vcenter", vc["host"], "up"), 1 if t["ok"] else 0))
                if not t["ok"]:
                    observations.append(new_obs(pid, vc.get("pod") or vc["name"], CAT_VCENTER, KIND_VCENTER_PROBE, vc["host"], vc["name"], "unreachable", DOWN,
                                                f"vCenter {vc['name']} not reachable: {t['message'].replace('Not reachable: ', '')}"))
            for a in self.alarms.list(OPEN, None, None, 10_000):
                if a["objectKind"] in (KIND_UAG, KIND_VCENTER_PROBE) and a["podId"] not in known:
                    covered.add(a["scope"])
            now = self._now()
            from .ignores import drop_ignored
            applied = self.alarms.apply(drop_ignored(drop_disabled(observations, disabled_checks(self.alarms))), covered, now)
            if self.alarm_sink is not None:
                try:
                    await asyncio.to_thread(self.alarm_sink, now)
                except Exception as ex:  # noqa: BLE001
                    log.warning("Teams alarm alerts failed: %s", ex)
            if self.history is not None:
                self.history.record(samples, int(now.timestamp() * 1000))
            s = self.status
            s.last_run_utc, s.uags, s.vcenters, s.state = now, len(uag["appliances"]), len(vcs), "ok"
            s.reason = None if uag["configured"] or vcs else "No UAG Monitoring account or vCenter is set, so nothing is checked yet."
            return {"uags": len(uag["appliances"]), "vcenters": len(vcs), "opened": applied["opened"], "cleared": applied["cleared"], "uagRows": uag["appliances"]}


class ComponentHealthPoller:
    def __init__(self, engine_factory, options, status, now=None):
        self.factory, self.o, self.status = engine_factory, options, status
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))

    @property
    def interval_seconds(self):
        return max(60, self.o.PollIntervalSeconds)

    async def run(self):
        if not self.o.Enabled:
            self.status.state, self.status.reason = "disabled", "Component checks are turned off in config (Reach:Components:Enabled = false)."
            return
        try:
            engine = self.factory()
        except Exception as ex:  # noqa: BLE001
            self.status.state, self.status.reason = "disabled", "The component store could not be opened: " + str(ex)
            log.error("Component checks disabled: %s", ex)
            return
        delay = max(0, min(3600, self.o.InitialDelaySeconds))
        self.status.state = "waiting"
        self.status.next_run_utc = self._now() + dt.timedelta(seconds=delay)
        await asyncio.sleep(delay)
        from ..perf import JOBS
        while True:
            try:
                with JOBS.track("Component check"):
                    r = await engine.run_once()
                if r is not None:
                    log.info("Component check: %s UAG(s), %s vCenter(s), %s opened, %s cleared", r["uags"], r["vcenters"], r["opened"], r["cleared"])
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                self.status.state, self.status.reason = "error", plain(str(ex))
                log.warning("Component check failed: %s", ex)
            self.status.next_run_utc = self._now() + dt.timedelta(seconds=self.interval_seconds)
            await asyncio.sleep(self.interval_seconds)
