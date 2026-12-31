"""LVSI continuous tests from the Hub.

Results: every poll reads each added test, its runs, the user sessions and events since the watermark (all sessions, the
ones the Hub started and the ones LVSI's own schedule started), and maps the latest finished sessions to a Hub state and a Monitoring
component status. Monitoring goes through the existing notifier: staged (logged, not sent) unless Publishing is on and the test's
Monitoring send switch is on.

Actions (audited in le_actions and the Hub audit log): kick (PUT start, which also turns the schedule on), enable, disable
after the current session (default) or now (aborts the session in flight), LVSI time slots, and one-off schedules
(start -> watch the first new session to the end -> disable; a watch that runs out of time is left for the operator, never
disabled blind). Writes to LVSI are never retried. The interval is never changed.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime

from ..perf import JOBS
from ..push.mask import install, mask
from . import status as ST
from .client import LeClient, LeError, is_terminal
from .store import LeConfigError, ms, targets_of

log = logging.getLogger("hhd.le")
install("hhd.le")
FIRST_IMPORT_DAYS = 45
OVERLAP_MS = 5 * 60_000
MATCH_MS = 2 * 60_000
START_GRACE_MS = 10 * 60_000
WATCH_EXTRA_MS = 15 * 60_000
HEARTBEAT_MS = 15 * 60_000
STALE_MS = 24 * 3_600_000
UNREACHABLE_POLLS = 3
IDLE_POLL_S = 300
TICK_S = 30
ST_LABEL = {"ok": "OK", "warning": "Warning", "down": "Down", "infra": "Rig problem", "unknown": "Unknown", "disabled": "Off"}
SRC_LABEL = {"hub_kick": "Hub run now", "hub_schedule": "Hub one-off", "le_schedule": "LVSI schedule"}


class LeActionError(RuntimeError):
    def __init__(self, message, status=409):
        super().__init__(message)
        self.status = status


def iso(t_ms):
    return datetime.fromtimestamp(t_ms / 1000, UTC).isoformat().replace("+00:00", "Z")


def on_fail(t, monitoring):
    """The tile's On fail status replaces a partial / major outage (auto keeps the scored one)."""
    pick = t.get("status_page_fail_status")
    return pick if pick and monitoring in (ST.PARTIAL, ST.MAJOR) else monitoring


def to_ms(v):
    if not v:
        return None
    try:
        return int(datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return None


def _secs(a, b):
    return None if a is None or b is None else round((b - a) / 1000.0, 1)


class LeService:
    def __init__(self, store, token_for, notifier=None, clock=None, client_factory=None, now=ms, audit=None):
        """token_for(ref) -> the token (raises with a safe message). client_factory(settings, token) -> LeClient."""
        self.store, self.token_for, self.notifier, self.clock = store, token_for, notifier, clock
        self.client_factory, self.now, self.audit = client_factory, now, audit
        self.kick_event = None
        self._last_poll = 0.0
        self.last_error = None

    # --------------------------------------------------------------- plumbing
    def settings(self):
        return self.store.settings()

    def client(self, s=None, target_id=None):
        s = dict(s or self.settings())
        if target_id:
            row = next((x for x in targets_of(s) if x["id"] == target_id), None)
            if row is None:
                raise LeActionError("That LVSI URL is no longer configured.", 400)
            s["baseUrl"], s["tokenRef"], s["certSha256"] = row["baseUrl"], row["tokenRef"], row["certSha256"]
            s["caBundle"] = row.get("caBundle") or ""
        if not (s["baseUrl"] and s["tokenRef"]):
            raise LeActionError("Set the LVSI URL and the token first.", 400)
        if not (s["certSha256"] or s["caBundle"]):
            raise LeActionError("Trust the LVSI certificate first.", 400)
        token = self.token_for(s["tokenRef"])
        if self.client_factory is not None:
            return self.client_factory(s, token)
        return LeClient(s["baseUrl"], token, pin=s["certSha256"] or None, ca_bundle=s["caBundle"] or None)

    def _cli(self, t, s=None):
        return self.client(s, target_id=(t or {}).get("target_id") or None)

    def _ct(self, t_ms):
        if t_ms is None:
            return None
        return self.clock.format_ms(t_ms) if self.clock is not None else iso(t_ms)

    def _test(self, tid):
        t = self.store.test(tid)
        if t is None:
            raise LeActionError("That test is not in the Hub.", 404)
        return t

    def _audit(self, actor, action, tid, detail):
        if self.audit is not None:
            try:
                self.audit(actor or "system", "le." + action, f"LVSI test {tid}", mask(detail)[:1500])
            except Exception:  # noqa: BLE001
                pass

    def _record(self, tid, action, actor, summary, result, http_status=None, failed_ids=None, at_ms=None):
        aid = self.store.act(tid, action, actor, summary, http_status, failed_ids, result, at_ms or self.now())
        self._audit(actor, action, tid, f"{summary}; {result}")
        return aid

    # --------------------------------------------------------------- reads
    def check(self):
        """Settings > Test: version, the token's permissions, and each added test (GET only). One pass per LVSI URL."""
        steps, clients = [], {}
        rows = targets_of(self.settings()) or [{"id": None, "name": ""}]
        many = len(rows) > 1

        def probe(cli, prefix):
            def tests_detail():
                kinds = [ST.kind_of(x) for x in cli.list_tests()]
                return f"{kinds.count('continuous')} continuous, {kinds.count('load')} load, {kinds.count('application')} application"

            def launchers_detail():
                ls = cli.list_launchers()
                return f"{sum(1 for x in ls if x.get('online'))} online of {len(ls)}"
            for label, fn in (("Version", lambda: (lambda d: f"{d.get('currentVersion')} (latest {d.get('latestVersion')})")(cli.system_version() or {})),
                              ("Tests", tests_detail), ("Accounts", lambda: f"{cli.accounts_total()} accounts"), ("Launchers", launchers_detail)):
                step = f"{prefix}{label}" if prefix else label
                try:
                    steps.append({"step": step, "ok": True, "detail": mask(str(fn()))[:300]})
                except LeError as ex:
                    steps.append({"step": step, "ok": False, "error": str(ex)[:300],
                                  "note": "This token cannot read it (HTTP 403): give it a role with read access" if ex.status == 403 else None})

        for row in rows:
            prefix = f"{row.get('name') or 'LVSI'}: " if many else ""
            try:
                cli = self.client(target_id=row.get("id") or None)
            except Exception as ex:  # noqa: BLE001
                steps.append({"step": (row.get("name") or "Token"), "ok": False, "error": mask(str(ex))[:300]})
                continue
            clients[row.get("id")] = cli
            probe(cli, prefix)
        for t in self.store.tests():
            cli = clients.get(t.get("target_id")) or (next(iter(clients.values())) if not t.get("target_id") and clients else None)
            if cli is None:
                steps.append({"step": f"Test {t['le_test_id'][:8]}", "ok": False, "error": "That LVSI URL is no longer configured."})
                continue
            try:
                d = cli.get_test(t["le_test_id"])
                steps.append({"step": f"Test {t['le_test_id'][:8]}", "ok": True, "detail": f"{d.get('name')}; enabled {d.get('isEnabled')}"})
            except LeError as ex:
                steps.append({"step": f"Test {t['le_test_id'][:8]}", "ok": False, "error": str(ex)[:300]})
        return {"ok": all(s["ok"] for s in steps) and bool(steps), "steps": steps}

    def add_test(self, tid, actor, status_page_name=None, status_page_component_id=None, target_id=None):
        """Add a test after reading it from LVSI (proves the id and the token, and gives the type). Continuous and load only."""
        tid = str(tid or "").strip().lower()
        target_id = str(target_id or "").strip().lower() or None
        cli = self.client(target_id=target_id)
        try:
            d = cli.get_test(tid)
        except LeError as ex:
            raise LeActionError(f"LVSI did not return that test: {ex}", 404 if ex.status == 404 else 502) from ex
        kind = ST.kind_of(d)
        if kind == "application":
            raise LeActionError("Application tests are not supported. Add a continuous or load test.", 400)
        t = self.store.add_test(tid, actor, status_page_name or d.get("name"), status_page_component_id, kind, d.get("name"), target_id)
        self.store.act(tid, "test_add", actor, f"{kind}; monitoring {t.get('status_page_component_id') or '-'}", None, None, "added")
        self._audit(actor, "test.add", tid, f"{kind} {d.get('name')}; Monitoring component {t.get('status_page_component_id') or '-'}; send off")
        return t

    def catalog(self, target_id=None):
        """Every test configured on one LVSI URL, with whether the Hub follows it."""
        cli = self.client(target_id=str(target_id or "").strip().lower() or None)
        have = {t["le_test_id"] for t in self.store.tests()}
        out = []
        for x in cli.list_tests():
            kind = ST.kind_of(x)
            dur = sum(x.get(k) or 0 for k in ("rampUpDurationInMinutes", "testDurationInMinutes", "rampDownDurationInMinutes")) or None
            out.append({"id": x.get("id"), "name": x.get("name"), "kind": kind, "enabled": x.get("isEnabled") if kind == "continuous" else None,
                        "state": x.get("state"), "scheduleType": x.get("scheduleType"), "intervalMin": x.get("intervalInMinutes"),
                        "sessions": x.get("numberOfSessions"), "durationMin": dur if kind == "load" else None,
                        "monitored": str(x.get("id") or "").lower() in have, "supported": kind != "application"})
        return out

    def accounts(self):
        """Accounts configured in LVSI with enabled / in use, and which of them the followed tests use. One read per URL."""
        used = {}
        for t in self.store.tests():
            for g in (self._res(t).get("accountGroups") or []):
                for m in g.get("members") or []:
                    used.setdefault((m.get("domain"), m.get("username")), []).append(t.get("status_page_name") or t.get("name") or t["le_test_id"][:8])
        rows, failed = [], None
        targets = targets_of(self.settings()) or [{"id": None, "name": ""}]
        for row in targets:
            try:
                cli = self.client(target_id=row.get("id") or None)
            except LeActionError as ex:
                failed = ex
                continue
            for a in cli.list_accounts():
                names = [g.get("name") for g in (a.get("groups") or []) if g.get("type") != "Filter" and g.get("name")]
                rows.append({"username": a.get("username"), "domain": a.get("domain"), "enabled": bool(a.get("enabled")), "inUse": bool(a.get("inUse")),
                             "groups": names, "usedBy": used.get((a.get("domain"), a.get("username")), []), "source": row.get("name") or ""})
        if not rows and failed is not None:
            raise failed
        return rows

    @staticmethod
    def _res(t):
        try:
            return json.loads(t.get("resources") or "{}")
        except ValueError:
            return {}

    @staticmethod
    def _resources(d):
        """Accounts and launchers a test uses, from its connection resources. Never the connector (its command line can carry
        placeholders for secrets) or the workload."""
        cr = d.get("connectionResources") or {}
        ag = [{"name": g.get("name"), "members": [{"username": m.get("username"), "domain": m.get("domain"), "enabled": bool(m.get("enabled")),
                                                    "inUse": bool(m.get("inUse"))} for m in (g.get("members") or [])]} for g in cr.get("accountGroups") or []]
        lg = [{"name": g.get("name"), "members": [{"name": m.get("machineName"), "online": bool(m.get("online")), "sessions": m.get("sessions"),
                                                    "version": next((p.get("value") for p in (m.get("properties") or []) if p.get("propertyId") == "LauncherVersion"), None)}
                                                   for m in (g.get("members") or [])]} for g in cr.get("launcherGroups") or []]
        return {"accountGroups": ag, "launcherGroups": lg}

    def poll_once(self, force=False):
        s = self.settings()
        if not s["enabled"] and not force:
            return {"skipped": "LVSI is off"}
        tests = self.store.tests()
        if not tests:
            return {"skipped": "no tests"}
        out, groups = {}, {}
        for t in tests:
            groups.setdefault(t.get("target_id") or "", []).append(t)
        for key, group in groups.items():
            try:
                cli = self.client(s, target_id=key or None)
            except Exception as ex:  # noqa: BLE001
                why = mask(str(ex))[:300]
                self._unreachable(group, why)
                for t in group:
                    out[t["le_test_id"]] = {"error": why}
                continue
            for t in group:
                try:
                    out[t["le_test_id"]] = self.sync_test(cli, t)
                except LeError as ex:
                    self._unreachable([t], str(ex)[:300])
                    out[t["le_test_id"]] = {"error": str(ex)[:300]}
                except Exception as ex:  # noqa: BLE001
                    log.warning("LVSI sync %s failed: %s", t["le_test_id"][:8], type(ex).__name__)
                    self._unreachable([t], type(ex).__name__)
                    out[t["le_test_id"]] = {"error": type(ex).__name__}
        return out

    def _unreachable(self, tests, why):
        for t in tests:
            n = int(t.get("fail_count") or 0) + 1
            if why != t.get("last_error"):
                self.store.log(t["le_test_id"], "error", f"Read failed: {why}", None, self.now())
            cols = {"fail_count": n, "last_error": why, "last_sync_ms": self.now()}
            if n >= UNREACHABLE_POLLS:
                cols.update(status="unknown", status_detail="LVSI not reachable")
                if n == UNREACHABLE_POLLS:
                    self._teams(t, "LVSI not reachable", f"{n} polls failed: {why}")
            self.store.set_test(t["le_test_id"], **cols)

    def sync_test(self, cli, t):
        tid, now = t["le_test_id"], self.now()
        d = cli.get_test(tid)
        if t.get("last_error"):
            self.store.log(tid, "read", "Read OK again", None, now)
        kind = ST.kind_of(d)
        res = json.dumps(self._resources(d))
        if kind == "load":
            dur = sum(d.get(k) or 0 for k in ("rampUpDurationInMinutes", "testDurationInMinutes", "rampDownDurationInMinutes")) or None
            self.store.set_test(tid, name=d.get("name"), test_type="load", resources=res, duration_min=dur, is_enabled_cached=None,
                                number_of_sessions=d.get("numberOfSessions") or d.get("numberOfUsers"))
            return self._sync_load(cli, tid, now)
        slots = d.get("activeTimeSlots") if isinstance(d.get("activeTimeSlots"), dict) else {}
        self.store.set_test(tid, name=d.get("name"), is_enabled_cached=1 if d.get("isEnabled") else 0, interval_min=d.get("intervalInMinutes"),
                            schedule_type=d.get("scheduleType"), number_of_sessions=d.get("numberOfSessions"),
                            engine_start_timeout=d.get("engineStartTimeout"), time_slots_mode=slots.get("mode"),
                            test_type="continuous", resources=res)
        wm = t.get("watermark_ms") or now - FIRST_IMPORT_DAYS * 86_400_000
        since, until = iso(wm - OVERLAP_MS), iso(now + 60_000)
        runs = cli.list_test_runs(tid, 5)
        seen = set()
        for r in runs:
            self.store.upsert_run(tid, r)
            fin = to_ms(r.get("finished"))
            if fin is not None and fin < wm - OVERLAP_MS:
                continue
            evs = cli.list_events(r["id"], since, until)
            self.store.put_events([(e.get("id"), r["id"], e.get("userSessionId"), e.get("eventType"), to_ms(e.get("timestamp")), (e.get("title") or "")[:200])
                                   for e in evs if e.get("id")])
            for s in cli.list_user_sessions(r["id"], since, until):
                self._upsert(tid, r["id"], s)
                seen.add(s.get("id"))
        for row in self.store.open_sessions(tid):
            if row["user_session_id"] in seen or not row.get("test_run_id"):
                continue
            try:
                self._upsert(tid, row["test_run_id"], cli.get_user_session(row["test_run_id"], row["user_session_id"]))
            except LeError as ex:
                log.info("LVSI session %s not re-read: %s", row["user_session_id"][:8], ex)
        if not t.get("last_sync_ms"):
            self.store.log(tid, "read", f"First read: {len(self.store.sessions(tid, 1000))} session(s) imported", None, now)
        still = self.store.open_sessions(tid)
        new_wm = min([r["created_ms"] for r in still if r.get("created_ms")] or [now])
        self.store.set_test(tid, watermark_ms=new_wm, last_sync_ms=now, last_error=None, fail_count=0)
        self._pending_disable(cli, self.store.test(tid))
        return self._score(self.store.test(tid))

    def _sync_load(self, cli, tid, now):
        """Load tests have no sessions to follow: each run carries its own counts, so read the recent runs whole."""
        for r in cli.list_test_runs(tid, 10):
            old = self.store.run(r["id"])
            if old and old.get("outcome") in ("pass", "fail", "aborted") and (r.get("state") or "").lower() == (old.get("state") or "").lower():
                continue
            self._upsert_run(tid, cli.get_run(r["id"]) or r)
        self.store.set_test(tid, last_sync_ms=now, last_error=None, fail_count=0)
        return self._score_load(self.store.test(tid))

    def _upsert_run(self, tid, r):
        created, fin = to_ms(r.get("created")), to_ms(r.get("finished"))
        lc, ec, ac = (r.get(k) or {} for k in ("loginCounts", "engineCounts", "appExecutionCounts"))
        eux = r.get("euxScore") if isinstance(r.get("euxScore"), dict) else {}
        vsi = r.get("vsiMax") if isinstance(r.get("vsiMax"), dict) else {}
        old = self.store.run(r.get("id")) or {}
        self.store.put_run({
            "test_run_id": r.get("id"), "le_test_id": tid, "created": r.get("created"), "started": r.get("started"), "finished": r.get("finished"),
            "counter": r.get("counter"), "num_events": r.get("numberOfEvents"), "comment": r.get("comment") or None, "synced_ms": self.now(),
            "state": r.get("state"), "result": r.get("result"), "created_ms": created, "finished_ms": fin,
            "login_ok": lc.get("successCount"), "login_total": lc.get("totalCount"), "engine_ok": ec.get("successCount"), "engine_total": ec.get("totalCount"),
            "app_ok": ac.get("successCount"), "app_total": ac.get("totalCount"),
            "eux_score": eux.get("score", r.get("euxScore") if isinstance(r.get("euxScore"), (int, float)) else None),
            "vsimax": vsi.get("vsiMax", vsi.get("value")), "active_sessions": r.get("activeSessions"),
            "outcome": ST.run_outcome(r), "source": old.get("source") or self._source(tid, created)})
        oc = ST.run_outcome(r)
        if oc != old.get("outcome"):
            row = self.store.run(r.get("id"))
            text = ST.run_summary(row, row.get("source"), self._short_ct(fin)) if oc != "running" else f"Run {r.get('counter') or '-'} started ({SRC_LABEL.get(row.get('source'), row.get('source'))})"
            self.store.log(tid, "result", text, {"run": r.get("id")}, self.now())

    def _score_load(self, t):
        rows = self.store.runs(t["le_test_id"], 20)
        state, monitoring, detail = ST.load_tile(rows)
        monitoring = on_fail(t, monitoring)
        self._state_log(t, state, detail)
        self.store.set_test(t["le_test_id"], status=state, status_detail=detail)
        last = next((r for r in rows if r["outcome"] in ("pass", "fail")), None)
        sent = None
        if last is not None and (last.get("status_page_send_state") or "none") == "none" and self.now() - (last.get("finished_ms") or 0) <= STALE_MS:
            if t.get("status_page_mode") == "pass_only" and last["outcome"] != "pass":
                self.store.put_run({"test_run_id": last["test_run_id"], "le_test_id": t["le_test_id"], "status_page_send_state": "skipped"})
                self.store.log(t["le_test_id"], "monitoring", f"skipped: {ST.STATUS_PAGE_LABEL.get(monitoring, monitoring)} (Send on Pass only)", None, self.now())
            else:
                sent = self.send_status_page(t, monitoring, last, run=True)
        return {"state": state, "monitoring": monitoring, "detail": detail, "sent": sent}

    def _upsert(self, tid, run_id, s):
        sid = s.get("id")
        if not sid:
            return
        old = self.store.session(sid)
        created = to_ms(s.get("created"))
        ls, le, se, mod = (to_ms(s.get(k)) for k in ("loginStartTime", "loginEndTime", "sessionEndTime", "stateLastModified"))
        term = is_terminal(s)
        evs = self.store.events_for(sid)
        start = ls or created or 0
        rig = [e["event_type"] for e in self.store.events_between(run_id, start - 60_000, (se or mod or start) + 60_000) if not e.get("user_session_id")]
        oc = ST.outcome(s, [e["event_type"] for e in evs], rig)
        etype, etitle = ST.first_error(evs)
        row = {"user_session_id": sid, "test_run_id": run_id, "le_test_id": tid, "created_ms": created, "login_state": s.get("loginState"),
               "session_state": s.get("sessionState"), "login_start_ms": ls, "login_end_ms": le, "session_end_ms": se, "state_modified_ms": mod,
               "login_sec": _secs(ls, le), "duration_sec": _secs(ls, se or mod) if term else None, "account_id": s.get("accountId"),
               "launcher": s.get("launcherName"), "error_event_type": etype, "error_title": etitle, "outcome": oc,
               "source": (old or {}).get("source") or self._source(tid, created), "terminal": 1 if term else 0}
        self.store.put_session(row)
        if term and old is not None and not old.get("terminal"):
            self.store.log(tid, "result", ST.summary(row, row["source"], self._short_ct(se or mod)), {"session": sid}, self.now())
        elif old is None and not term:
            self.store.log(tid, "result", f"Session {sid[:8]} started ({SRC_LABEL.get(row['source'], row['source'])})", {"session": sid}, self.now())

    def _source(self, tid, created_ms):
        if created_ms is None:
            return "le_schedule"
        for a in self.store.starts_since(tid, created_ms - MATCH_MS):
            if abs(a["at_ms"] - created_ms) <= MATCH_MS:
                return "hub_schedule" if "sched:" in (a.get("request_summary") or "") else "hub_kick"
        return "le_schedule"

    def in_flight(self, tid):
        """A session not finished yet, or a Hub start in the last 10 minutes whose session hasn't finished (or shown up)."""
        load = (self.store.test(tid) or {}).get("test_type") == "load"
        if self.store.open_runs(tid) if load else self.store.open_sessions(tid):
            return True
        now = self.now()
        for a in self.store.starts_since(tid, now - START_GRACE_MS):
            if load:
                done = [r for r in self.store.runs(tid, 10) if (r.get("created_ms") or 0) >= a["at_ms"] - MATCH_MS]
            else:
                done = [s for s in self.store.sessions(tid, 10) if s["terminal"] and (s.get("created_ms") or 0) >= a["at_ms"] - MATCH_MS]
            if not done:
                return True
        return False

    def _score(self, t):
        rows = self.store.sessions(t["le_test_id"], 20)
        state, monitoring, detail = ST.tile([r["outcome"] for r in rows], t.get("status_page_status"), t.get("number_of_sessions") or 1)
        if not t.get("is_enabled_cached") and state == "unknown":
            state = "disabled"
        self._state_log(t, state, detail)
        self.store.set_test(t["le_test_id"], status=state, status_detail=detail)
        self._down_alert(t, state, detail)
        scored = next((r for r in rows if r["outcome"] in ("pass", "slow", "fail")), None)
        sent = None
        if monitoring and scored is not None and self.now() - (scored.get("session_end_ms") or scored.get("state_modified_ms") or 0) <= STALE_MS:
            passing = monitoring in (ST.OPERATIONAL, ST.DEGRADED)
            monitoring = on_fail(t, monitoring)
            changed = monitoring != t.get("status_page_status")
            due = bool(t.get("is_enabled_cached")) and (not t.get("status_page_sent_ms") or self.now() - t["status_page_sent_ms"] >= HEARTBEAT_MS)
            if (changed or due) and (t.get("status_page_mode") != "pass_only" or passing):
                sent = self.send_status_page(t, monitoring, scored)
            elif changed and scored.get("status_page_send_state") in (None, "none"):
                self.store.put_session({"user_session_id": scored["user_session_id"], "le_test_id": t["le_test_id"], "status_page_send_state": "skipped"})
                self.store.log(t["le_test_id"], "monitoring", f"skipped: {ST.STATUS_PAGE_LABEL.get(monitoring, monitoring)} (Send on Pass only)", None, self.now())
        infra = rows[0] if rows and rows[0]["outcome"] == "infra" else None
        if infra is not None and not self.store.one("SELECT id FROM le_actions WHERE le_test_id = ? AND action = 'infra_alert' AND result = ?",
                                                    (t["le_test_id"], infra["user_session_id"])):
            self.store.act(t["le_test_id"], "infra_alert", "system", "Teams", None, None, infra["user_session_id"], self.now())
            self._teams(t, "LVSI test rig problem", ST.summary(infra, infra.get("source"), self._short_ct(infra.get("session_end_ms"))))
        return {"state": state, "monitoring": monitoring, "detail": detail, "sent": sent}

    def _state_log(self, t, state, detail):
        if state != t.get("status") or (detail != t.get("status_detail") and state not in ("unknown", "disabled")):
            self.store.log(t["le_test_id"], "state", f"{ST_LABEL.get(t.get('status'), t.get('status') or 'New')} -> {ST_LABEL.get(state, state)}: {detail}",
                           None, self.now())

    def _short_ct(self, t_ms):
        txt = self._ct(t_ms)
        return txt[5:] if txt and len(txt) > 10 and txt[4] == "-" else txt

    # --------------------------------------------------------------- Monitoring / Teams
    def tile(self, t):
        return {"key": "lvsi:" + t["le_test_id"][:8], "name": t.get("status_page_name") or t.get("name") or "LVSI test", "componentId": t.get("status_page_component_id"),
                "groupId": t.get("status_page_group_id"), "teamsOn": True, "webhooks": []}

    def _payload(self, t, status, latest, run=False):
        """(tile, body, kind, settings): the exact Monitoring body for this result. No key or header is in it."""
        from ..notify import monitoring as CC
        n = self.notifier
        tile = self.tile(t)
        if run:
            text = ST.run_summary(latest, latest.get("source"), self._short_ct(latest.get("finished_ms")))
        else:
            text = ST.summary(latest, latest.get("source"), self._short_ct(latest.get("session_end_ms") or latest.get("state_modified_ms")))
        s = dict(n.cfg()) if n is not None else {}
        s["components"] = dict(s.get("components") or {}, **{tile["key"]: bool(t.get("status_page_send"))})
        page = n.page_name(s) if n is not None else None
        return tile, CC.payload(tile, status, text, page), CC.status_page_post_kind(status), s

    def preview(self, tid):
        """What the Hub would send to Monitoring for the latest result now (nothing is sent)."""
        t = self._test(tid)
        if t.get("test_type") == "load":
            rows = self.store.runs(tid, 20)
            _state, monitoring, _d = ST.load_tile(rows)
            latest = next((r for r in rows if r["outcome"] in ("pass", "fail")), None)
        else:
            rows = self.store.sessions(tid, 20)
            _state, monitoring, _d = ST.tile([r["outcome"] for r in rows], t.get("status_page_status"), t.get("number_of_sessions") or 1)
            latest = next((r for r in rows if r["outcome"] in ("pass", "slow", "fail")), None)
        raw, monitoring = monitoring, on_fail(t, monitoring)
        kept = None
        if latest is not None and monitoring is None:
            if not t.get("status_page_status"):
                return {"body": None, "reason": "1-2 failures keep the last Monitoring status; none sent yet"}
            monitoring, kept = t["status_page_status"], "1-2 failures: the last Monitoring status is kept"
        if latest is None:
            return {"body": None, "reason": "No scored result yet"}
        tile, body, kind, s = self._payload(t, monitoring, latest, run=t.get("test_type") == "load")
        gate = None
        if self.notifier is not None and hasattr(self.notifier, "status_page_gate"):
            try:
                gate = self.notifier.status_page_gate(tile, s, kind)
            except Exception:  # noqa: BLE001
                gate = None
        if t.get("status_page_mode") == "pass_only" and (raw if raw is not None else monitoring) not in (ST.OPERATIONAL, ST.DEGRADED):
            gate = "Send on Pass only: a failure is not sent"
        reason = gate or (None if t.get("status_page_send") else "Send to Monitoring is off")
        return {"body": body, "kind": kind, "wouldSend": gate is None and bool(t.get("status_page_send")), "reason": "; ".join(x for x in (kept, reason) if x) or None}

    def send_status_page(self, t, status, latest, run=False):
        """Sends LVSI result alerts to Microsoft Teams only."""
        n = self.notifier
        if n is None:
            res = {"status": "staged", "reason": "No notifier."}
        else:
            from ..notify import monitoring as CC
            tile = self.tile(t)
            if run:
                text = ST.run_summary(latest, latest.get("source"), self._short_ct(latest.get("finished_ms")))
            else:
                text = ST.summary(latest, latest.get("source"), self._short_ct(latest.get("session_end_ms") or latest.get("state_modified_ms")))
            kind = "recovery" if status == ST.OPERATIONAL else "outage"
            card = CC.teams_card(tile, status, text[:400], self._ct(self.now()) or "", kind=kind)
            res = n.send_teams(tile, card, n.cfg(), kind=kind)
        st = res.get("status") or "staged"
        st = st if st in ("staged", "pending", "accepted", "rejected", "skipped") else "staged"
        self.store.log(t["le_test_id"], "teams", f"{st}: {ST.STATUS_PAGE_LABEL.get(status, status)}" + (f" ({res['reason']})" if res.get("reason") else ""),
                       {"status": st, "reason": res.get("reason")}, self.now())
        self.store.set_test(t["le_test_id"], status_page_status=status, status_page_sent_ms=self.now())
        if run:
            self.store.put_run({"test_run_id": latest["test_run_id"], "le_test_id": t["le_test_id"], "status_page_send_state": st, "status_page_sent_ms": self.now()})
        else:
            self.store.put_session({"user_session_id": latest["user_session_id"], "le_test_id": t["le_test_id"],
                                    "status_page_send_state": st, "status_page_sent_ms": self.now()})
        return st

    def _down_alert(self, t, state, detail):
        """With Send to Monitoring off, Teams hears when a test goes Down and when it is OK again."""
        prev = t.get("status")
        if t.get("status_page_send") or state == prev or not (state == "down" or (prev == "down" and state == "ok")):
            return
        title = "LVSI test down" if state == "down" else "LVSI test OK again"
        res = self._teams(t, title, detail, ST.MAJOR if state == "down" else ST.OPERATIONAL, "update" if state == "down" else "recovery")
        st = (res or {}).get("status") if isinstance(res, dict) else None
        self.store.log(t["le_test_id"], "action", f"Teams: {title} ({st or 'not sent'})", None, self.now())

    def _teams(self, t, title, text, status=None, kind="update"):
        n = self.notifier
        if n is None:
            return None
        try:
            from ..notify import monitoring as CC
            tile = self.tile(t)
            card = CC.teams_card(tile, status or CC.DEGRADED, f"{title}: {text}"[:400], self._ct(self.now()) or "", kind=kind)
            return n.send_teams(tile, card, n.cfg(), kind=kind)
        except Exception as ex:  # noqa: BLE001
            log.info("LVSI Teams alert not sent: %s", type(ex).__name__)
            return None

    # --------------------------------------------------------------- actions
    def _fresh(self, cli, tid):
        d = cli.get_test(tid)
        if ST.kind_of(d) == "load":
            self.store.set_test(tid, name=d.get("name"))
        else:
            self.store.set_test(tid, is_enabled_cached=1 if d.get("isEnabled") else 0, name=d.get("name"))
        return d

    def _continuous(self, tid):
        t = self._test(tid)
        if t.get("test_type") == "load":
            raise LeActionError("A load test has no schedule to turn on or off. Use Run now.", 400)
        return t

    def _polling(self):
        if not self.settings()["enabled"]:
            raise LeActionError("Turn on Poll LVSI first: results are read only while polling is on.", 409)

    def kick(self, tid, actor, source="hub"):
        t = self._test(tid)
        self._polling()
        cli = self._cli(t)
        d = self._fresh(cli, tid)
        load = ST.kind_of(d) == "load"
        if self.in_flight(tid):
            raise LeActionError("A run for this test is still going." if load else "A session for this test is still running.")
        if not load and d.get("isEnabled") and self.store.open_sessions(tid):
            raise LeActionError("The test is on and a session is running.")
        launchers = [x for x in cli.list_launchers() if x.get("online")]
        if not launchers:
            self._record(tid, "kick", actor, "preflight", "refused: no launcher online")
            raise LeActionError("No LVSI launcher is online.")
        aid = self.store.act(tid, "kick", actor, f"hub:{source}", None, None, "starting", self.now())
        comment = f"hub:{source}:{aid}"
        try:
            r = cli.start(tid, comment) or {}
        except LeError as ex:
            self.store.q(lambda c: c.execute("UPDATE le_actions SET result = ?, http_status = ? WHERE id = ?", (f"failed: {ex}"[:500], ex.status, aid)))
            self._audit(actor, "kick", tid, f"{comment}; failed: {ex}")
            self.store.log(tid, "error", f"Run now failed: {ex}", None, self.now())
            raise LeActionError(f"LVSI did not start the test: {ex}", 502) from ex
        run_id = r.get("id") if isinstance(r, dict) else None
        self.store.q(lambda c: c.execute("UPDATE le_actions SET result = ?, http_status = ?, request_summary = ? WHERE id = ?",
                                         (f"started run {run_id or '?'}", 201, comment, aid)))
        self._audit(actor, "kick", tid, f"{comment}; started run {run_id}" + ("" if load else "; the schedule is now on"))
        self.store.log(tid, "action", f"LVSI started run {str(run_id or '?')[:8]}" + ("" if load else "; LVSI schedule now on"), None, self.now())
        if not load:
            self.store.set_test(tid, is_enabled_cached=1)
        return {"actionId": aid, "testRunId": run_id, "test": t["le_test_id"]}

    def enable(self, tid, actor):
        t = self._continuous(tid)
        cli = self._cli(t)
        try:
            cli.enable([tid])
        except LeError as ex:
            self._record(tid, "enable", actor, "PATCH /tests/enable", f"failed: {ex}", ex.status)
            raise LeActionError(f"LVSI did not enable the test: {ex}", 502) from ex
        self._record(tid, "enable", actor, "PATCH /tests/enable", "enabled", 200)
        self.store.set_test(tid, is_enabled_cached=1, pending_disable=0)
        return {"enabled": True}

    def disable(self, tid, actor, mode="after_session", confirm=False):
        self._continuous(tid)
        if mode not in ("after_session", "now"):
            raise LeActionError("Mode: after_session or now.", 400)
        if mode == "now" and confirm is not True:
            raise LeActionError("Disable now aborts the session in flight. Confirm it.", 409)
        if mode == "after_session" and self.in_flight(tid):
            self.store.set_test(tid, pending_disable=1, pending_disable_by=actor, pending_disable_ms=self.now())
            self._record(tid, "disable_after", actor, "after the current session", "pending")
            return {"pending": True}
        return self._disable(self._cli(self.store.test(tid)), tid, actor, "disable_now" if mode == "now" else "disable_after")

    def _disable(self, cli, tid, actor, action):
        try:
            cli.disable([tid])
            d = self._fresh(cli, tid)
        except LeError as ex:
            self._record(tid, action, actor, "PATCH /tests/disable", f"failed: {ex}", ex.status)
            raise LeActionError(f"LVSI did not disable the test: {ex}", 502) from ex
        if d.get("isEnabled"):
            self._record(tid, action, actor, "PATCH /tests/disable", "LVSI still reports the test on", 200)
            raise LeActionError("LVSI still reports the test on.", 502)
        self._record(tid, action, actor, "PATCH /tests/disable", "disabled", 200)
        self.store.set_test(tid, is_enabled_cached=0, pending_disable=0)
        return {"disabled": True}

    def _pending_disable(self, cli, t):
        if not t or not t.get("pending_disable") or self.in_flight(t["le_test_id"]):
            return
        try:
            self._disable(cli, t["le_test_id"], t.get("pending_disable_by") or "system", "disable_after")
        except LeActionError as ex:
            log.warning("LVSI disable after the session failed: %s", ex)

    def time_slots(self, tid):
        t = self._continuous(tid)
        return self._cli(t).get_active_time_slots(tid)

    def set_time_slots(self, tid, mode, slots, actor):
        t = self._continuous(tid)
        want = {"alwaysOn": 0, "daily": 96, "weekly": 672}
        if mode not in want:
            raise LeActionError("Mode: alwaysOn, daily or weekly.", 400)
        slots = list(slots or [])
        if len(slots) != want[mode] or any(not isinstance(x, bool) for x in slots):
            raise LeActionError(f"{mode}: {want[mode]} true/false slots of 15 minutes.", 400)
        if mode != "alwaysOn" and not any(slots):
            raise LeActionError("Pick at least one 15-minute slot.", 400)
        try:
            self._cli(t).put_active_time_slots(tid, mode, slots)
        except LeError as ex:
            self._record(tid, "timeslots_set", actor, mode, f"failed: {ex}", ex.status)
            raise LeActionError(f"LVSI did not save the time slots: {ex}", 502) from ex
        self._record(tid, "timeslots_set", actor, f"{mode}; {sum(slots)} slots on", "saved", 200)
        self.store.set_test(tid, time_slots_mode=mode)
        return {"mode": mode, "on": sum(slots)}

    # --------------------------------------------------------------- one-off schedules
    def add_schedule(self, tid, run_at_ms, actor):
        self._test(tid)
        self._polling()
        if not isinstance(run_at_ms, int) or isinstance(run_at_ms, bool) or run_at_ms < self.now() + 60_000:
            raise LeActionError("Pick a time at least 1 minute from now.", 400)
        if run_at_ms > self.now() + 90 * 86_400_000:
            raise LeActionError("Up to 90 days ahead.", 400)
        sid = self.store.add_schedule(tid, run_at_ms, actor)
        self._record(tid, "schedule_set", actor, f"one-off #{sid} at {iso(run_at_ms)}", "pending")
        return self.store.schedule(sid)

    def cancel_schedule(self, sid, actor):
        s = self.store.schedule(sid)
        if s is None:
            raise LeActionError("No such schedule.", 404)
        if s["state"] != "pending":
            raise LeActionError(f"The schedule is {s['state']}; only a pending one can be cancelled.", 409)
        self.store.set_schedule(sid, state="cancelled", result=f"cancelled by {actor}")
        self._record(s["le_test_id"], "schedule_set", actor, f"one-off #{sid}", "cancelled")
        return self.store.schedule(sid)

    def tick_schedules(self):
        """Due one-offs: pre-flight, start, then watch the first new session to the end and disable. Survives a restart
        (state is in hub.db)."""
        now = self.now()
        out = []
        for s in self.store.schedules_in("running"):
            out.append(self._watch(s, now))
        for s in self.store.schedules_in("pending"):
            if s["run_at_ms"] > now:
                continue
            out.append(self._start_schedule(s, now))
        return [o for o in out if o]

    def _start_schedule(self, s, now):
        tid = s["le_test_id"]
        try:
            cli = self._cli(self.store.test(tid))
            d = self._fresh(cli, tid)
        except Exception as ex:  # noqa: BLE001
            self.store.set_schedule(s["id"], state="needs_attention", result=f"pre-flight failed: {mask(str(ex))[:300]}")
            return {"schedule": s["id"], "state": "needs_attention"}
        load = ST.kind_of(d) == "load"
        if (self.in_flight(tid) if load else d.get("isEnabled")):
            self.store.set_schedule(s["id"], state="skipped_already_enabled",
                                    result="a run was already going at the time" if load else "the test was already on at the time")
            self._record(tid, "schedule_set", "schedule", f"one-off #{s['id']}", "skipped: already enabled")
            return {"schedule": s["id"], "state": "skipped_already_enabled"}
        try:
            r = self.kick(tid, f"schedule:{s['id']}", source=f"sched:{s['id']}")
        except LeActionError as ex:
            self.store.set_schedule(s["id"], state="needs_attention", result=f"start failed: {ex}"[:500])
            self._teams(self.store.test(tid), "LVSI one-off schedule did not start", str(ex))
            return {"schedule": s["id"], "state": "needs_attention"}
        self.store.set_schedule(s["id"], state="running", started_ms=now, test_run_id=r.get("testRunId"))
        return {"schedule": s["id"], "state": "running"}

    def _watch(self, s, now):
        tid = s["le_test_id"]
        t = self.store.test(tid) or {}
        started = s.get("started_ms") or s["run_at_ms"]
        if t.get("test_type") == "load":
            runs = [r for r in reversed(self.store.runs(tid, 20)) if (r.get("created_ms") or 0) >= started - MATCH_MS]
            first = runs[0] if runs else None
            if first is not None and first["outcome"] != "running":
                self.store.set_schedule(s["id"], state="done", test_run_id=first["test_run_id"],
                                        result=f"{first['outcome']}; logins {first.get('login_ok') or 0}/{first.get('login_total') or 0}")
                return {"schedule": s["id"], "state": "done"}
            if now > started + (int(t.get("duration_min") or 0) * 60_000) + 2 * WATCH_EXTRA_MS:
                self.store.set_schedule(s["id"], state="needs_attention", test_run_id=first["test_run_id"] if first else None,
                                        result="the run did not finish in time")
                self._teams(t, "LVSI one-off schedule needs attention", "The load test run did not finish in time. Check LVSI.")
                return {"schedule": s["id"], "state": "needs_attention"}
            return None
        mine = [x for x in reversed(self.store.sessions(tid, 20)) if (x.get("created_ms") or 0) >= started - MATCH_MS]
        first = mine[0] if mine else None
        if first is not None and first["terminal"]:
            try:
                self._disable(self._cli(t), tid, f"schedule:{s['id']}", "disable_after")
            except Exception as ex:  # noqa: BLE001
                self.store.set_schedule(s["id"], state="needs_attention", user_session_id=first["user_session_id"],
                                        result=f"session ended ({first['outcome']}); disable failed: {mask(str(ex))[:300]}")
                self._teams(t, "LVSI one-off schedule needs attention", "The session ended but the test could not be turned off.")
                return {"schedule": s["id"], "state": "needs_attention"}
            self.store.set_schedule(s["id"], state="done", user_session_id=first["user_session_id"],
                                    result=f"{first['outcome']}; {first.get('error_event_type') or 'no error'}")
            return {"schedule": s["id"], "state": "done"}
        limit = started + int(t.get("engine_start_timeout") or 0) * 1000 + WATCH_EXTRA_MS
        if now > limit:
            self.store.set_schedule(s["id"], state="needs_attention", user_session_id=first["user_session_id"] if first else None,
                                    result="the session did not finish in time; the test is still on")
            self._teams(t, "LVSI one-off schedule needs attention", "No finished session in time. The test is still on; check LVSI before turning it off.")
            return {"schedule": s["id"], "state": "needs_attention"}
        return None

    # --------------------------------------------------------------- background
    def due_seconds(self):
        s = self.settings()
        busy = any(t.get("is_enabled_cached") or t.get("pending_disable") or (t.get("test_type") == "load" and self.in_flight(t["le_test_id"]))
                   for t in self.store.tests()) or self.store.schedules_in("running") \
            or any(x["run_at_ms"] - self.now() < 10 * 60_000 for x in self.store.schedules_in("pending"))
        return int(s["pollSeconds"]) if busy else max(int(s["pollSeconds"]), IDLE_POLL_S)

    async def run(self):
        self.kick_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        while True:
            try:
                await asyncio.wait_for(self.kick_event.wait(), TICK_S)
            except asyncio.TimeoutError:
                pass
            self.kick_event.clear()
            try:
                if not self.settings()["enabled"]:
                    continue
                if loop.time() - self._last_poll >= self.due_seconds():
                    self._last_poll = loop.time()
                    with JOBS.track("LoginVSI read"):
                        await asyncio.to_thread(self.poll_once)
                await asyncio.to_thread(self.tick_schedules)
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                self.last_error = type(ex).__name__
                log.warning("LVSI poll failed: %s", type(ex).__name__)

    def wake(self):
        if self.kick_event is not None:
            self.kick_event.set()


__all__ = ["LeService", "LeActionError", "LeConfigError"]
