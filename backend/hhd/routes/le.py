"""Monitoring > LoginVSI (tests) and Monitoring > Configuration > LVSI (connection, accounts). Reading needs reach.config.read (or settings.write); every LVSI write, setting and test
change needs settings.write. Every action is audited."""
from __future__ import annotations

import asyncio
import datetime as dt
from urllib.parse import urlsplit

from fastapi import APIRouter, Request

from ..le.client import presented_certificate
from ..le.service import LeActionError
from ..le.store import LeConfigError, targets_of, validate_settings
from ..security import permissions as P
from ..security.authz import app_user
from ..web import CI, body, err, ok, unauthorized

router = APIRouter()


def ctx(request):
    return request.app.state.ctx


def guard(request, *perms):
    return ctx(request).authz.require_any(request, *perms)


def actor(request):
    u = app_user(request)
    return u.username if u and (u.username or "").strip() else None


def _le(c):
    return getattr(c, "le", None)


def _token_label(c, ref):
    kind, _, v = str(ref or "").partition(":")
    if kind == "set" and v.isdigit():
        s = c.components_store.get_set(int(v))
        return s["name"] if s else f"#{v} (missing)"
    return ("Env " + v) if kind == "env" else None


def _session(c, s):
    f = c.clock.format_ms
    return {"id": s["user_session_id"], "createdCt": f(s.get("created_ms")),
            "endCt": f(s.get("session_end_ms") or s.get("state_modified_ms")), "loginState": s.get("login_state"), "sessionState": s.get("session_state"),
            "loginSec": s.get("login_sec"), "durationSec": s.get("duration_sec"), "error": s.get("error_event_type"), "errorTitle": s.get("error_title"),
            "outcome": s.get("outcome"), "source": s.get("source"), "launcher": s.get("launcher"), "terminal": bool(s.get("terminal")),
            "monitoring": s.get("status_page_send_state")}


TREND_DAYS = 14


def _trend(c, tid):
    """Per local day, last 14 days: pass / slow / fail and the average login time of passed sessions."""
    day = 86_400_000
    now = c.le.now()
    days = [dt.datetime.fromtimestamp((now - i * day) / 1000, c.clock.zone).strftime("%m-%d") for i in range(TREND_DAYS - 1, -1, -1)]
    agg = {d: {"day": d, "pass": 0, "slow": 0, "fail": 0, "loginSum": 0.0, "loginN": 0} for d in days}
    for s in c.le.store.scored_since(tid, now - TREND_DAYS * day):
        a = agg.get(dt.datetime.fromtimestamp(s["created_ms"] / 1000, c.clock.zone).strftime("%m-%d"))
        if a is None:
            continue
        a[s["outcome"]] += 1
        if s["outcome"] != "fail" and s.get("login_sec") is not None:
            a["loginSum"] += float(s["login_sec"])
            a["loginN"] += 1
    return [{"day": a["day"], "pass": a["pass"], "slow": a["slow"], "fail": a["fail"],
             "loginSec": round(a["loginSum"] / a["loginN"], 1) if a["loginN"] else None} for a in agg.values()]


def _run(c, r):
    f = c.clock.format_ms
    return {"id": r["test_run_id"], "counter": r.get("counter"), "createdCt": f(r.get("created_ms")), "endCt": f(r.get("finished_ms")),
            "state": r.get("state"), "result": r.get("result"), "outcome": r.get("outcome"), "loginOk": r.get("login_ok"), "loginTotal": r.get("login_total"),
            "engineOk": r.get("engine_ok"), "engineTotal": r.get("engine_total"), "appOk": r.get("app_ok"), "appTotal": r.get("app_total"),
            "euxScore": r.get("eux_score"), "vsiMax": r.get("vsimax"), "source": r.get("source"), "monitoring": r.get("status_page_send_state")}


def _page(c):
    n = getattr(c, "notifier", None)
    try:
        return n.page_name(n.cfg()) if n is not None else None
    except Exception:  # noqa: BLE001
        return None


def _view(c):
    le = c.le
    f = c.clock.format_ms
    st = le.store
    s = st.settings()
    tests = []
    for t in st.tests():
        tid = t["le_test_id"]
        if t.get("test_type") == "load":
            last = next((x for x in st.runs(tid, 10) if x.get("outcome") not in (None, "running")), None)
            last_out, last_ct = (last["outcome"], f(last.get("finished_ms"))) if last else (None, None)
        else:
            last = next((x for x in st.sessions(tid, 10) if x.get("terminal")), None)
            last_out, last_ct = (last["outcome"], f(last.get("session_end_ms") or last.get("state_modified_ms"))) if last else (None, None)
        tests.append({"lastOutcome": last_out, "lastCt": last_ct, "id": tid, "name": t.get("name"), "statusPageName": t.get("status_page_name"), "statusPageComponentId": t.get("status_page_component_id"),
                      "targetId": t.get("target_id"), "statusPageSend": bool(t.get("status_page_send")),
                      "statusPageGroupId": t.get("status_page_group_id"), "statusPageFailStatus": t.get("status_page_fail_status"),
                      "enabled": None if t.get("is_enabled_cached") is None else bool(t["is_enabled_cached"]),
                      "intervalMin": t.get("interval_min"), "scheduleType": t.get("schedule_type"), "sessionsPerRun": t.get("number_of_sessions"),
                      "timeSlotsMode": t.get("time_slots_mode"), "pendingDisable": bool(t.get("pending_disable")), "status": t.get("status"),
                      "statusDetail": t.get("status_detail"), "statusPageStatus": t.get("status_page_status"), "statusPageSentCt": f(t.get("status_page_sent_ms")),
                      "lastSyncCt": f(t.get("last_sync_ms")), "lastError": t.get("last_error"), "inFlight": le.in_flight(tid),
                      "kind": t.get("test_type") or "continuous", "statusPageMode": t.get("status_page_mode") or "every", "durationMin": t.get("duration_min"),
                      "resources": le._res(t),
                      "sessions": [_session(c, x) for x in st.sessions(tid, 20)] if t.get("test_type") != "load" else [],
                      "trend": _trend(c, tid) if t.get("test_type") != "load" else [],
                      "runs": [_run(c, x) for x in st.runs(tid, 10)] if t.get("test_type") == "load" else [],
                      "schedules": [{"id": x["id"], "runAtCt": f(x["run_at_ms"]), "state": x["state"], "result": x.get("result")}
                                    for x in st.schedules(tid, 20)]})
    rows = [{"id": x["id"], "name": x["name"], "baseUrl": x["baseUrl"], "tokenRef": x["tokenRef"], "tokenLabel": _token_label(c, x["tokenRef"]),
             "certSha256": x["certSha256"], "caBundle": x.get("caBundle") or ""} for x in targets_of(s)]
    return {"settings": {"enabled": s["enabled"], "baseUrl": s["baseUrl"], "tokenRef": s["tokenRef"], "tokenLabel": _token_label(c, s["tokenRef"]),
                         "certSha256": s["certSha256"], "caBundle": s["caBundle"], "pollSeconds": s["pollSeconds"],
                         "disableDefaultMode": s["disableDefaultMode"], "targets": rows},
            "tests": tests, "page": _page(c), "sending": bool((c.notifier.cfg() or {}).get("sending")) if getattr(c, "notifier", None) else False,
            "credentialSets": [{"id": x["id"], "name": x["name"], "hasPassword": x["hasPassword"]} for x in c.components_store.list_sets() if x.get("kind") == "apikey"]}


def _need(request, write=True):
    if (r := guard(request, *((P.SETTINGS_WRITE,) if write else (P.REACH_CONFIG_READ, P.SETTINGS_WRITE)))):
        return r, None, None
    c = ctx(request)
    if _le(c) is None:
        return err("LVSI continuous tests are unavailable.", 503), None, None
    by = actor(request) if write else "viewer"
    if by is None:
        return unauthorized(), None, None
    return None, c, by


def _fail(ex):
    if isinstance(ex, LeActionError):
        return err(str(ex), ex.status)
    if isinstance(ex, LeConfigError):
        return err(str(ex), 404 if "no longer" in str(ex) else 400)
    return err(f"LVSI call failed: {type(ex).__name__}", 502)


async def _do(c, fn, *a, **k):
    try:
        out = await asyncio.to_thread(fn, *a, **k)
    except (LeActionError, LeConfigError) as ex:
        return _fail(ex)
    c.le.wake()
    return ok({"result": out, "view": _view(c)})


@router.get("/api/app/le")
def le_view(request: Request):
    r, c, _ = _need(request, write=False)
    return r or ok(_view(c))


def _with_presented_certs(old, targets):
    """A URL with no certificate is trusted as the certificate that server presents now. An unchanged URL keeps its certificate."""
    prev = {t.get("id"): t for t in (old.get("targets") or []) if isinstance(t, dict)}
    out = []
    for t in targets:
        row = dict(t)
        if str(row.get("certSha256") or "").strip() or str(row.get("caBundle") or "").strip() or not str(row.get("baseUrl") or "").strip():
            out.append(row)
            continue
        url = str(row["baseUrl"]).strip().rstrip("/")
        try:
            row["certSha256"] = presented_certificate(url)["sha256"]
        except OSError:
            keep = prev.get(row.get("id"))
            if keep and keep.get("baseUrl") == url and keep.get("certSha256"):
                row["certSha256"] = keep["certSha256"]
            else:
                host = urlsplit(url).hostname or "that server"
                raise LeConfigError(f"Could not read the certificate from {host}.") from None
        out.append(row)
    return out


@router.put("/api/app/le/settings")
async def le_settings(request: Request):
    r, c, by = _need(request)
    if r:
        return r
    b = CI(await body(request) or {})
    patch = {k: b[k] for k in ("enabled", "baseUrl", "tokenRef", "certSha256", "caBundle", "pollSeconds", "disableDefaultMode", "targets") if k in b}
    refs = [str(patch.get("tokenRef") or "")]
    if isinstance(patch.get("targets"), list):
        refs += [str((x or {}).get("tokenRef") or "") for x in patch["targets"] if isinstance(x, dict)]
    for ref in refs:
        if ref.startswith("set:") and ref[4:].isdigit():
            got = c.components_store.get_set(int(ref[4:]))
            if got is None or got.get("kind") != "apikey":
                return err("Pick an API key / token credential set.", 400)
    try:
        if isinstance(patch.get("targets"), list):
            draft = validate_settings(c.le_store.settings(), {**patch, "enabled": False})
            patch["targets"] = await asyncio.to_thread(_with_presented_certs, c.le_store.settings(), draft["targets"])
        s = c.le_store.save_settings(patch)
    except LeConfigError as ex:
        return err(str(ex), 400)
    except OSError:
        return err("Could not read the certificate.", 502)
    urls = ", ".join(x["baseUrl"] for x in (s.get("targets") or []) if x.get("baseUrl")) or (s["baseUrl"] or "-")
    c.identity.audit(by, "le.settings", "LVSI", f"enabled {s['enabled']}; {urls}; token {s['tokenRef'] or '-'}; "
                     f"pin {(s['certSha256'] or '-')[:16]}; poll {s['pollSeconds']} s")
    c.le.wake()
    return ok(_view(c))


@router.post("/api/app/le/certificate")
async def le_certificate(request: Request):
    """The certificate the LVSI URL presents now (no token sent), for the operator to trust."""
    r, c, by = _need(request)
    if r:
        return r
    b = CI(await body(request, required=False) or {})
    url = str(b.get("baseUrl") or c.le_store.settings()["baseUrl"] or "")
    try:
        url = validate_settings(c.le_store.settings(), {"baseUrl": url, "enabled": False})["baseUrl"]
        if not url:
            return err("Set the LVSI URL first.", 400)
        got = await asyncio.to_thread(presented_certificate, url)
    except LeConfigError as ex:
        return err(str(ex), 400)
    except OSError as ex:
        return err(f"Could not read the certificate: {type(ex).__name__}", 502)
    c.identity.audit(by, "le.certificate.read", "LVSI", f"{url} SHA-256 {got['sha256'][:16]}…")
    return ok(got)


@router.post("/api/app/le/check")
async def le_check(request: Request):
    r, c, by = _need(request)
    if r:
        return r
    out = await asyncio.to_thread(c.le.check)
    c.identity.audit(by, "le.check", "LVSI", "OK" if out["ok"] else "; ".join(f"{s['step']}: {s.get('error')}" for s in out["steps"] if not s["ok"])[:1000])
    return ok(out)


@router.post("/api/app/le/sync")
async def le_sync(request: Request):
    """Read now (GET only)."""
    r, c, _ = _need(request)
    if r:
        return r
    out = await asyncio.to_thread(c.le.poll_once, True)
    return ok({"result": out, "view": _view(c)})


@router.post("/api/app/le/tests")
async def le_add_test(request: Request):
    r, c, by = _need(request)
    if r:
        return r
    b = CI(await body(request) or {})
    try:
        await asyncio.to_thread(c.le.add_test, b.get("id"), by, b.get("statusPageName"), b.get("statusPageComponentId"), b.get("targetId"))
    except (LeConfigError, LeActionError) as ex:
        return _fail(ex)
    c.le.wake()
    return ok(_view(c))


@router.get("/api/app/le/catalog")
async def le_catalog(request: Request):
    """Every test configured in LVSI (reads LVSI), with whether the Hub follows it."""
    r, c, _ = _need(request)
    if r:
        return r
    try:
        return ok({"tests": await asyncio.to_thread(c.le.catalog, request.query_params.get("target"))})
    except (LeActionError, LeConfigError) as ex:
        return _fail(ex)
    except Exception as ex:  # noqa: BLE001
        return err(f"LVSI call failed: {type(ex).__name__}", 502)


@router.get("/api/app/le/tests/{tid}/log")
def le_log(tid: str, request: Request):
    """Per-test log: reads, state changes, results, Monitoring payloads (with the body), actions."""
    r, c, _ = _need(request, write=False)
    if r:
        return r
    t = c.le_store.test(tid)
    if t is None:
        return err("That test is not in the Hub.", 404)
    kind = request.query_params.get("kind") or None
    if kind not in (None, "read", "error", "state", "result", "monitoring", "action"):
        return err("kind: read, error, state, result, monitoring or action.", 400)
    f = c.clock.format_ms
    return ok({"items": [{"id": x["id"], "atCt": f(x["at_ms"]), "kind": x["kind"], "text": x["text"], "data": x["data"]}
                         for x in c.le_store.logs(t["le_test_id"], 200, kind)]})


@router.get("/api/app/le/tests/{tid}/payload")
async def le_payload(tid: str, request: Request):
    """The Monitoring body the Hub would send now for the latest result (nothing is sent)."""
    r, c, _ = _need(request, write=False)
    if r:
        return r
    try:
        return ok(await asyncio.to_thread(c.le.preview, tid))
    except (LeActionError, LeConfigError) as ex:
        return _fail(ex)


@router.get("/api/app/le/mon-components")
async def le_status_page_components(request: Request):
    """LVSI test labels (Teams alerting); remote Monitoring catalog removed."""
    r, c, _ = _need(request)
    if r:
        return r
    used = {t["status_page_component_id"]: (t.get("name") or t["le_test_id"][:8]) for t in c.le_store.tests() if t.get("status_page_component_id")}
    items = [{"id": tid, "name": name, "group": None, "groupId": None, "status": None, "lvsiTest": name} for tid, name in used.items()]
    return ok({"items": items, "error": None, "fetchedCt": None})


@router.get("/api/app/le/accounts")
async def le_accounts(request: Request):
    """Accounts configured in LVSI: enabled, in use, groups, and the followed tests that use them."""
    r, c, _ = _need(request)
    if r:
        return r
    try:
        return ok({"accounts": await asyncio.to_thread(c.le.accounts)})
    except (LeActionError, LeConfigError) as ex:
        return _fail(ex)
    except Exception as ex:  # noqa: BLE001
        return err(f"LVSI call failed: {type(ex).__name__}", 502)


@router.put("/api/app/le/tests/{tid}")
async def le_update_test(tid: str, request: Request):
    r, c, by = _need(request)
    if r:
        return r
    b = CI(await body(request) or {})
    patch = {k: b[k] for k in ("statusPageName", "statusPageComponentId", "statusPageSend", "statusPageMode", "statusPageGroupId", "statusPageFailStatus") if k in b}
    try:
        t = c.le_store.update_test(tid, patch)
    except LeConfigError as ex:
        return err(str(ex), 404 if "no longer" in str(ex) else 400)
    c.le_store.act(t["le_test_id"], "test_update", by, ", ".join(f"{k}={v}" for k, v in patch.items()), None, None, "saved")
    c.identity.audit(by, "le.test.update", f"LVSI test {t['le_test_id']}", ", ".join(f"{k}={v}" for k, v in patch.items())[:1000])
    return ok(_view(c))


@router.delete("/api/app/le/tests/{tid}")
def le_delete_test(tid: str, request: Request):
    r, c, by = _need(request)
    if r:
        return r
    t = c.le_store.delete_test(tid)
    if t is None:
        return err("That test is not in the Hub.", 404)
    c.identity.audit(by, "le.test.delete", f"LVSI test {t['le_test_id']}", "removed from the Hub (nothing changed in LVSI)")
    return ok(_view(c))


@router.post("/api/app/le/tests/{tid}/kick")
async def le_kick(tid: str, request: Request):
    r, c, by = _need(request)
    return r or await _do(c, c.le.kick, tid, by)


@router.post("/api/app/le/tests/{tid}/enable")
async def le_enable(tid: str, request: Request):
    r, c, by = _need(request)
    return r or await _do(c, c.le.enable, tid, by)


@router.post("/api/app/le/tests/{tid}/disable")
async def le_disable(tid: str, request: Request):
    r, c, by = _need(request)
    if r:
        return r
    b = CI(await body(request, required=False) or {})
    mode = request.query_params.get("mode") or b.get("mode") or c.le_store.settings()["disableDefaultMode"]
    return await _do(c, c.le.disable, tid, by, mode, b.get("confirm") is True)


@router.get("/api/app/le/tests/{tid}/schedule")
async def le_time_slots(tid: str, request: Request):
    r, c, _ = _need(request, write=False)
    if r:
        return r
    try:
        return ok(await asyncio.to_thread(c.le.time_slots, tid))
    except (LeActionError, LeConfigError) as ex:
        return _fail(ex)


@router.put("/api/app/le/tests/{tid}/schedule")
async def le_set_time_slots(tid: str, request: Request):
    r, c, by = _need(request)
    if r:
        return r
    b = CI(await body(request) or {})
    return await _do(c, c.le.set_time_slots, tid, b.get("mode"), b.get("timeSlots"), by)


@router.post("/api/app/le/schedules")
async def le_add_schedule(request: Request):
    r, c, by = _need(request)
    if r:
        return r
    b = CI(await body(request) or {})
    return await _do(c, c.le.add_schedule, str(b.get("testId") or "").lower(), b.get("runAtMs"), by)


@router.delete("/api/app/le/schedules/{sid}")
async def le_cancel_schedule(sid: int, request: Request):
    r, c, by = _need(request)
    return r or await _do(c, c.le.cancel_schedule, sid, by)
