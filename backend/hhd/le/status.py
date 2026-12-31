"""One LE session -> an outcome, and the latest outcomes -> the Hub state and the Monitoring component status.

Outcomes: pass, slow (login succeeded over the login-time threshold), fail, aborted (ignored: an operator stop or a repeat
session LE cut short), infra (launcher / account / licence problem on the test rig, not the monitored environment), running.
"""
from __future__ import annotations

from .client import is_terminal

OPERATIONAL, DEGRADED, PARTIAL, MAJOR = "operational", "degraded_performance", "partial_outage", "major_outage"
STATUS_PAGE_LABEL = {OPERATIONAL: "Operational", DEGRADED: "Degraded", PARTIAL: "Partial outage", MAJOR: "Major outage"}
FAIL_EVENTS = ("connectionInitializationTimeout", "loginFailure", "sessionFailure", "applicationFailure",
               "sessionRequestEndedBeforeEngineBecameOnline")
SLOW_EVENTS = ("loginTimeThresholdExceeded",)
INFRA_EVENTS = ("launcherOffline", "accountDisabled", "licenseSessionLimit")
FAILS_FOR_OUTAGE = 3


def outcome(s, session_events, rig_events=()):
    """s: an LE UserSession (or the stored row mapped back); session_events: event types of this session; rig_events:
    test-level event types in the session's time window (no userSessionId)."""
    if not is_terminal(s):
        return "running"
    login = str(s.get("loginState") or "").lower()
    types = set(session_events or ())
    if login == "succeeded":
        return "slow" if types & set(SLOW_EVENTS) else "pass"
    if login == "aborted" and not types & set(FAIL_EVENTS):
        return "aborted"
    if not types & set(FAIL_EVENTS) and set(rig_events or ()) & set(INFRA_EVENTS):
        return "infra"
    return "fail"


def first_error(events):
    """(event type, title) of the first failure-like event of a session, else the first event."""
    order = FAIL_EVENTS + SLOW_EVENTS + INFRA_EVENTS
    hits = [e for e in events if e.get("event_type") in order]
    pick = min(hits, key=lambda e: (e.get("ts_ms") or 0)) if hits else None
    return (pick["event_type"], pick.get("title")) if pick else (None, None)


def tile(outcomes, previous=None, sessions_per_run=1):
    """outcomes: newest first. Returns (hub_state, status_page_status or None, detail). monitoring None = nothing to send."""
    scored = [o for o in outcomes if o in ("pass", "slow", "fail")]
    latest = next((o for o in outcomes if o not in ("aborted", "running")), None)
    if latest is None:
        return "unknown", previous, "No finished session yet"
    if latest == "infra":
        return "infra", previous, "Test rig problem (launcher, account or licence); Monitoring unchanged"
    if not scored:
        return "unknown", previous, "No scored session yet"
    if scored[0] == "pass":
        return "ok", OPERATIONAL, "Latest login succeeded"
    if scored[0] == "slow":
        return "warning", DEGRADED, "Login succeeded over the time threshold"
    run = 0
    for o in scored:
        if o != "fail":
            break
        run += 1
    if run < FAILS_FOR_OUTAGE:
        return "warning", previous, f"{run} failed in a row (outage at {FAILS_FOR_OUTAGE})"
    batch = scored[:max(1, int(sessions_per_run or 1))]
    status = PARTIAL if sessions_per_run and sessions_per_run > 1 and any(o != "fail" for o in batch) else MAJOR
    return "down", status, f"{run} failed in a row"


def kind_of(test):
    """LVSI test type ('ContinuousTest', 'LoadTest', 'ApplicationTest') -> continuous / load / application."""
    t = str((test or {}).get("type") or "").lower()
    return "load" if "load" in t else "application" if "application" in t else "continuous"


def run_outcome(run):
    """A load-test run: running until LVSI stamps it finished; aborted / abandoned are ignored; completed passes only when
    every login succeeded."""
    if not run.get("finished") or str(run.get("state") or "").lower() not in ("completed", ""):
        return "running"
    if str(run.get("result") or "").lower() in ("aborted", "abandoned"):
        return "aborted"
    lc = run.get("loginCounts") or {}
    total, ok = lc.get("totalCount") or 0, lc.get("successCount") or 0
    return "pass" if total > 0 and ok == total else "fail"


def load_tile(runs):
    """runs: stored rows newest first. A load test is on demand, so the latest finished run decides at once (no debounce)."""
    last = next((r for r in runs if r.get("outcome") in ("pass", "fail")), None)
    if last is None:
        return "unknown", None, "No finished run yet"
    if last["outcome"] == "pass":
        return "ok", OPERATIONAL, "Latest run passed"
    ok, total = last.get("login_ok") or 0, last.get("login_total") or 0
    return "down", (PARTIAL if ok > 0 else MAJOR), f"Latest run: {ok} of {total} logins succeeded"


def run_summary(r, source, clock_text):
    """Monitoring summary line for a load-test run (120 characters max after the Monitoring trim)."""
    res = {"pass": "PASS", "fail": "FAIL", "aborted": "ABORTED"}.get(r.get("outcome"), "RUNNING")
    eux = f" | EUX {r['eux_score']:.1f}" if r.get("eux_score") is not None else ""
    return f"{res} run {r.get('counter') if r.get('counter') is not None else '-'} | {clock_text or '-'} | logins {r.get('login_ok') or 0}/{r.get('login_total') or 0}{eux} | {source or '-'}"


def summary(s, source, clock_text):
    """Monitoring summary line (Monitoring keeps 120 characters; the component name is sent separately), e.g.
    'FAIL connectionInitializationTimeout | session 3dc848d9 | 11-16 13:05 CT | login 0s / total 59s | le_schedule'."""
    res = {"pass": "PASS", "slow": "SLOW", "fail": "FAIL", "infra": "INFRA", "aborted": "ABORTED"}.get(s.get("outcome"), "RUNNING")
    err = f" {s['error_event_type']}" if s.get("error_event_type") and res != "PASS" else ""

    def sec(v):
        return "-" if v is None else f"{int(round(v))}s"
    return (f"{res}{err} | session {str(s.get('user_session_id') or '')[:8]} | {clock_text or '-'} | "
            f"login {sec(s.get('login_sec'))} / total {sec(s.get('duration_sec'))} | {source or '-'}")
