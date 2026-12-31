"""Help Desk actions with the signed-in admin's own Horizon login, the action log and Send message templates.

Gates on every action: helpdesk.actions (path rule), HelpDesk:Actions:Enabled, the X-Hub-Request header (no cross-site posts), an
unlocked Horizon login for the pod (routes never fall back to the read-only service account), and RATE_MAX targets per RATE_WINDOW
per admin. Every target is written to hub.db helpdesk_actions and the audit log, ok or failed. Passwords and tokens are never logged.
"""
from __future__ import annotations

import asyncio
import collections
import time

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from ..helpdesk_log import SWITCH_SETTING
from ..horizon.client import ActionsDisabled, HorizonError
from ..horizon.client_people import ENTITLEMENT_PATHS, MACHINE_VERBS, SESSION_VERBS, action_failures
from ..horizon.user_broker import Locked, NoPod
from ..security import permissions as P
from ..security.authz import ACCESS_KEY, app_user
from ..web import body, err, ok, q_int, q_str
from .tls_admin import is_cert_admin

router = APIRouter()
RATE_MAX, RATE_WINDOW, BULK_MAX = 60, 600, 50
VERIFY_AFTER = 4.0
_rate: dict[str, collections.deque] = {}
VERB_LABEL = {"disconnect": "Disconnect", "logoff": "Log off", "logoff-forced": "Force log off", "reset": "Reset", "restart": "Restart",
              "recover": "Recover", "rebuild": "Rebuild", "enter-maintenance-mode": "Enter maintenance", "exit-maintenance-mode": "Exit maintenance",
              "send-message": "Send message", "end-process": "End process", "unassign-user": "Unassign user", "fix-stuck": "Fix stuck session",
              "assign-user": "Assign user", "entitlement-add": "Add entitlement", "entitlement-remove": "Remove entitlement",
              "rds-enable": "Enable RDS host", "rds-disable": "Disable RDS host", "ad-unlock": "Unlock AD account", "fslogix-close": "Close profile handle",
              "screenconnect": "ScreenConnect"}


def ctx(request: Request):
    return request.app.state.ctx


def _sid(request):
    c = ctx(request)
    return c.authz.session_id(request)


def _actor(request):
    a = ctx(request).authz.resolve(request)
    return a.principal if a else None


def _guard(request, n=1):
    """None to continue, or the refusal response."""
    c = ctx(request)
    if c.authz.authorize(request, P.HELPDESK_ACTIONS)[0] != "allowed":
        return err("Help Desk actions need the helpdesk.actions permission.", 403)
    if not c.actions_enabled:
        return err("Help Desk actions are turned off on this server (Settings › General).", 403, actionsDisabled=True)
    if request.headers.get("X-Hub-Request") != "1":
        return err("Missing request header.", 403)
    if n > BULK_MAX:
        return err(f"At most {BULK_MAX} per request.", 400)
    p = _actor(request)
    q = _rate.setdefault(p.username.lower(), collections.deque())
    now = time.monotonic()
    while q and now - q[0] > RATE_WINDOW:
        q.popleft()
    if len(q) + n > RATE_MAX:
        return err(f"Rate limit: {RATE_MAX} actions per {RATE_WINDOW // 60} minutes. Try again shortly.", 429)
    q.extend([now] * n)
    return None


async def _broker(request, pod_id, pod_name=None):
    c = ctx(request)
    await c.user_brokers.sweep()
    return await c.user_brokers.broker(_sid(request), pod_id, pod_name)


def _locked(ex):
    return err(str(ex), 400) if isinstance(ex, NoPod) else err(str(ex), 409, locked=True)


def _record(c, actor, verb, rows, failures, ms, extra=None):
    """One log row per target + one audit row per request. Returns the log ids by target id."""
    bad = {str(f["id"]): f["error"] for f in failures if f.get("id") is not None}
    whole = next((f["error"] for f in failures if f.get("id") is None), None)
    ids = {}
    for r in rows:
        e = bad.get(str(r.get("id"))) or whole
        ids[str(r.get("id"))] = c.helpdesk_log.add(actor, verb, "failed" if e else "ok", pod_id=r.get("podId"), pod_name=r.get("podName"),
                                                   target_kind=r.get("kind"), target_id=r.get("id"), target_name=r.get("name"), user_name=r.get("user"),
                                                   machine=r.get("machine"), pool=r.get("pool"), detail=(extra or {}).get("detail"), error=e, ms=ms)
    nbad = sum(1 for r in rows if bad.get(str(r.get("id"))) or whole)
    try:
        names = ", ".join(str(r.get("name") or r.get("user") or r.get("id")) for r in rows[:6]) + ("…" if len(rows) > 6 else "")
        c.identity.audit(actor, f"helpdesk.{verb}", names, f"{len(rows) - nbad} ok, {nbad} failed" + (f": {whole}" if whole else ""))
    except Exception:  # noqa: BLE001
        pass
    return ids


async def _run(c, fn):
    """(result, failures, ms): Horizon errors become one failure for every target."""
    t0 = time.monotonic()
    try:
        res = await fn()
        fails = action_failures(res)
    except ActionsDisabled:
        raise
    except (HorizonError, ValueError, Exception) as ex:  # noqa: BLE001
        res, fails = None, [{"id": None, "error": (str(ex) or type(ex).__name__)[:300]}]
    return res, fails, int((time.monotonic() - t0) * 1000)


async def _state(c, server, token, kind, oid):
    """Current state of a session / machine after an action ("gone" on 404), or None when unreadable."""
    try:
        doc = await c.horizon.get_json(server, token, f"/rest/inventory/v1/{'sessions' if kind == 'session' else 'machines'}/{oid}")
    except HorizonError as ex:
        return "gone" if "404" in str(ex) or "not found" in str(ex).lower() else None
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict):
        return None
    return str((doc.get("session_state") or doc.get("state")) if kind == "session" else doc.get("state") or "").upper()


def _verified(verb, state):
    if state is None:
        return "Not confirmed"
    if verb in ("logoff", "logoff-forced"):
        return "Session ended" if state == "gone" else f"Still {state.lower()}"
    if verb == "disconnect":
        return "Disconnected" if state in ("DISCONNECTED", "gone") else f"Still {state.lower()}"
    if verb in ("enter-maintenance-mode",):
        return "In maintenance" if state == "MAINTENANCE" else f"State {state.lower()}"
    if verb in ("exit-maintenance-mode",):
        return "Out of maintenance" if state not in ("MAINTENANCE", "gone") else f"State {state.lower()}"
    return f"State {state.lower()}" if state != "gone" else "Gone"


async def _verify(c, server, token, verb, kind, rows, ids, failed):
    if verb in ("send-message", "end-process"):
        return {}
    await asyncio.sleep(VERIFY_AFTER)
    out = {}
    for r in rows[:10]:
        if str(r.get("id")) in failed:
            continue
        v = _verified(verb, await _state(c, server, token, kind, r["id"]))
        out[str(r["id"])] = v
        if ids.get(str(r["id"])):
            c.helpdesk_log.set_verified(ids[str(r["id"])], v)
    return out


def _rows(items, kind, pod_id, pod_name):
    out = []
    for x in items if isinstance(items, list) else []:
        if isinstance(x, dict) and str(x.get("id") or "").strip():
            out.append({"id": str(x["id"]).strip(), "kind": kind, "name": x.get("name") or x.get("machine") or None, "user": x.get("user"),
                        "machine": x.get("machine"), "pool": x.get("pool"), "podId": pod_id, "podName": pod_name})
    return out


def _result(verb, rows, failures, verified):
    bad = {str(f["id"]): f["error"] for f in failures if f.get("id") is not None}
    whole = next((f["error"] for f in failures if f.get("id") is None), None)
    res = [{"id": r["id"], "name": r.get("name") or r.get("user"), "ok": not (bad.get(r["id"]) or whole), "error": bad.get(r["id"]) or whole,
            "verified": verified.get(r["id"])} for r in rows]
    return {"verb": verb, "label": VERB_LABEL.get(verb, verb), "requested": len(rows), "ok": sum(1 for r in res if r["ok"]), "results": res}


# ------------------------------------------------------------------ unlock / lock
@router.get("/api/helpdesk/login")
async def login_status(request: Request):
    c = ctx(request)
    await c.user_brokers.sweep()
    p = _actor(request)
    can = c.authz.authorize(request, P.HELPDESK_ACTIONS)[0] == "allowed"
    return ok({**c.user_brokers.status(_sid(request)), "enabled": bool(c.actions_enabled), "canAct": can,
               "domainAccount": bool(p and not p.is_local and "\\" in p.username), "user": p.username if p else None})


@router.post("/api/helpdesk/login")
async def unlock(request: Request):
    c = ctx(request)
    if c.authz.authorize(request, P.HELPDESK_ACTIONS)[0] != "allowed":
        return err("Help Desk actions need the helpdesk.actions permission.", 403)
    if not c.actions_enabled:
        return err("Help Desk actions are turned off on this server (Settings › General).", 403, actionsDisabled=True)
    if request.headers.get("X-Hub-Request") != "1":
        return err("Missing request header.", 403)
    b = await body(request)
    p = _actor(request)
    out = await c.user_brokers.unlock(_sid(request), p, b.str("password") or "")
    try:
        c.identity.audit(p.username, "helpdesk.unlock" if out["ok"] else "helpdesk.unlock.failed",
                         ", ".join(r["podName"] or r["host"] for r in out["pods"]) or "-",
                         f"{sum(1 for r in out['pods'] if r['ok'])} pod(s) signed in" if out["ok"] else (out.get("error") or "Sign-in refused")[:200])
    except Exception:  # noqa: BLE001
        pass
    if not out["ok"]:
        return err(out.get("error") or "Sign-in refused.", 429 if out.get("blocked") else 401, pods=out["pods"])
    return ok({**out, **c.user_brokers.status(_sid(request))})


@router.post("/api/helpdesk/lock")
async def lock(request: Request):
    c = ctx(request)
    p = _actor(request)
    if await c.user_brokers.lock(_sid(request)) and p:
        c.identity.audit(p.username, "helpdesk.lock", "-", "Locked by user")
    return ok({"unlocked": False})


# ------------------------------------------------------------------ actions
@router.post("/api/helpdesk/session/{verb}")
async def session_action(verb: str, request: Request):
    """disconnect | logoff | logoff-forced | reset | restart | send-message. Body {podId, podName, sessions: [{id, user, machine, pool}],
    message?, severity?}."""
    c = ctx(request)
    v = (verb or "").lower()
    if v not in (*SESSION_VERBS, "logoff-forced", "send-message"):
        return err("Action: disconnect, logoff, logoff-forced, reset, restart or send-message.", 400)
    b = await body(request)
    raw = b
    pod_id, pod_name = b.str("podId"), b.str("podName")
    rows = _rows(raw.get("sessions"), "session", pod_id, pod_name)
    if not rows:
        return err("sessions required.", 400)
    stop = _guard(request, len(rows))
    if stop:
        return stop
    msg, sev = (b.str("message") or "").strip(), b.str("severity") or "INFO"
    if v == "send-message" and not msg:
        return err("message required.", 400)
    try:
        server, token, actor = await _broker(request, pod_id, pod_name)
    except Locked as ex:
        return _locked(ex)
    ids_ = [r["id"] for r in rows]
    if v == "send-message":
        fn = lambda: c.horizon.send_session_message(server, token, ids_, msg[:1000], sev)  # noqa: E731
    else:
        fn = lambda: c.horizon.invoke_session_action(server, token, "logoff" if v == "logoff-forced" else v, ids_, forced=v == "logoff-forced")  # noqa: E731
    try:
        _res, fails, ms = await _run(c, fn)
    except ActionsDisabled as ex:
        return err(str(ex), 403, actionsDisabled=True)
    ids = _record(c, actor, v, rows, fails, ms, {"detail": msg[:200] if v == "send-message" else None})
    failed = {str(f["id"]) for f in fails if f.get("id") is not None} | ({r["id"] for r in rows} if any(f.get("id") is None for f in fails) else set())
    verified = await _verify(c, server, token, v, "session", rows, ids, failed)
    return ok(_result(v, rows, fails, verified))


@router.post("/api/helpdesk/machine/{verb}")
async def machine_action(verb: str, request: Request):
    """reset | restart | recover | rebuild | enter-maintenance-mode | exit-maintenance-mode. Body {podId, podName, machines: [{id, name, user, pool}]}."""
    c = ctx(request)
    v = (verb or "").lower()
    if v not in MACHINE_VERBS:
        return err("Action: " + ", ".join(MACHINE_VERBS) + ".", 400)
    b = await body(request)
    pod_id, pod_name = b.str("podId"), b.str("podName")
    return await run_machine(request, v, _rows(b.get("machines"), "machine", pod_id, pod_name), pod_id)


async def run_machine(request, v, rows, pod_id):
    """Machine action for rows of one pod (also /api/machines/action/{verb}, the Problem Machines bulk buttons)."""
    c = ctx(request)
    for r in rows:
        r["machine"] = r.get("machine") or r.get("name")
    if not rows:
        return err("machines required.", 400)
    stop = _guard(request, len(rows))
    if stop:
        return stop
    try:
        server, token, actor = await _broker(request, pod_id, rows[0].get("podName"))
    except Locked as ex:
        return _locked(ex)
    try:
        _res, fails, ms = await _run(c, lambda: c.horizon.invoke_machine_action(server, token, v, [r["id"] for r in rows]))
    except ActionsDisabled as ex:
        return err(str(ex), 403, actionsDisabled=True)
    ids = _record(c, actor, v, rows, fails, ms)
    failed = {str(f["id"]) for f in fails if f.get("id") is not None} | ({r["id"] for r in rows} if any(f.get("id") is None for f in fails) else set())
    verified = await _verify(c, server, token, v, "machine", rows, ids, failed)
    return ok(_result(v, rows, fails, verified))


@router.post("/api/helpdesk/machine-unassign")
async def unassign(request: Request):
    """Body {podId, podName, machine: {id, name, pool}, users: [{id, name}]} (dedicated desktops)."""
    c = ctx(request)
    b = await body(request)
    raw = b
    m = raw.get("machine") if isinstance(raw.get("machine"), dict) else {}
    users = [u for u in (raw.get("users") or []) if isinstance(u, dict) and str(u.get("id") or "").strip()]
    if not str(m.get("id") or "").strip() or not users:
        return err("machine and users required.", 400)
    stop = _guard(request, 1)
    if stop:
        return stop
    pod_id, pod_name = b.str("podId"), b.str("podName")
    try:
        server, token, actor = await _broker(request, pod_id, pod_name)
    except Locked as ex:
        return _locked(ex)
    try:
        _res, fails, ms = await _run(c, lambda: c.horizon.unassign_machine_users(server, token, str(m["id"]), [str(u["id"]) for u in users]))
    except ActionsDisabled as ex:
        return err(str(ex), 403, actionsDisabled=True)
    rows = [{"id": str(m["id"]), "kind": "machine", "name": m.get("name"), "machine": m.get("name"), "pool": m.get("pool"),
             "user": ", ".join(str(u.get("name") or u["id"]) for u in users), "podId": pod_id, "podName": pod_name}]
    fails = [{"id": None, "error": f["error"]} for f in fails] if fails else []
    _record(c, actor, "unassign-user", rows, fails, ms)
    return ok(_result("unassign-user", rows, fails, {}))


@router.post("/api/helpdesk/process-end")
async def end_process(request: Request):
    """Body {podId, podName, sessionId, processId, createTime, name, user, machine} (Horizon Help Desk API)."""
    c = ctx(request)
    b = await body(request)
    raw = b
    sid, name = b.str("sessionId"), b.str("name")
    if not sid or not name:
        return err("sessionId and name required.", 400)
    stop = _guard(request, 1)
    if stop:
        return stop
    pod_id, pod_name = b.str("podId"), b.str("podName")
    try:
        server, token, actor = await _broker(request, pod_id, pod_name)
    except Locked as ex:
        return _locked(ex)
    pid, cts = raw.get("processId"), raw.get("createTime")
    try:
        _res, fails, ms = await _run(c, lambda: c.horizon.end_remote_process(server, token, sid, pid, cts, name))
    except ActionsDisabled as ex:
        return err(str(ex), 403, actionsDisabled=True)
    rows = [{"id": str(pid if pid is not None else name), "kind": "process", "name": name, "user": b.str("user"), "machine": b.str("machine"),
             "podId": pod_id, "podName": pod_name}]
    fails = [{"id": None, "error": f["error"]} for f in fails] if fails else []
    _record(c, actor, "end-process", rows, fails, ms, {"detail": f"session {sid}"})
    return ok(_result("end-process", rows, fails, {}))


@router.post("/api/helpdesk/fix-stuck")
async def fix_stuck(request: Request):
    """Stuck session: disconnect, log off (forced), then reset the VM, stopping at the first step that ends the session.
    Body {podId, podName, session: {id, user, machine, machineId, pool}}."""
    c = ctx(request)
    b = await body(request)
    raw = b
    s = raw.get("session") if isinstance(raw.get("session"), dict) else {}
    if not str(s.get("id") or "").strip():
        return err("session required.", 400)
    stop = _guard(request, 3)
    if stop:
        return stop
    pod_id, pod_name = b.str("podId"), b.str("podName")
    try:
        server, token, actor = await _broker(request, pod_id, pod_name)
    except Locked as ex:
        return _locked(ex)
    row = {"id": str(s["id"]), "kind": "session", "name": s.get("user"), "user": s.get("user"), "machine": s.get("machine"), "pool": s.get("pool"),
           "podId": pod_id, "podName": pod_name}
    steps = []
    plan = [("disconnect", lambda: c.horizon.invoke_session_action(server, token, "disconnect", [row["id"]])),
            ("logoff-forced", lambda: c.horizon.invoke_session_action(server, token, "logoff", [row["id"]], forced=True)),
            ("reset", lambda: c.horizon.invoke_session_action(server, token, "reset", [row["id"]]))]
    for v, fn in plan:
        try:
            _res, fails, ms = await _run(c, fn)
        except ActionsDisabled as ex:
            return err(str(ex), 403, actionsDisabled=True)
        ids = _record(c, actor, v, [row], fails, ms, {"detail": "Fix stuck session"})
        state = None if fails else await _wait_state(c, server, token, row["id"], v)
        verified = _verified(v, state) if not fails else None
        if ids.get(row["id"]) and verified:
            c.helpdesk_log.set_verified(ids[row["id"]], verified)
        steps.append({"verb": v, "label": VERB_LABEL[v], "ok": not fails, "error": fails[0]["error"] if fails else None, "verified": verified})
        if state == "gone" or (v == "reset" and not fails):
            break
    done = any(x["verified"] in ("Session ended", "Gone") for x in steps) or (steps and steps[-1]["verb"] == "reset" and steps[-1]["ok"])
    return ok({"steps": steps, "fixed": bool(done)})


async def _wait_state(c, server, token, sid, verb):
    """Session state after a step: up to 3 reads, VERIFY_AFTER apart; returns as soon as the step took effect."""
    state = None
    for _ in range(3):
        await asyncio.sleep(VERIFY_AFTER)
        state = await _state(c, server, token, "session", sid)
        if state == "gone" or (verb == "disconnect" and state == "DISCONNECTED"):
            break
    return state


# ------------------------------------------------------------------ Assign user, entitlements, RDS hosts
async def _single(request, c, verb, row, pod_id, call, extra=None):
    """One Horizon write for one logged row (no per-id answer): guard, broker, run, record, result."""
    stop = _guard(request, 1)
    if stop:
        return stop
    try:
        server, token, actor = await _broker(request, pod_id, (row or {}).get("podName"))
    except Locked as ex:
        return _locked(ex)
    try:
        res, fails, ms = await _run(c, lambda: call(server, token))
    except ActionsDisabled as ex:
        return err(str(ex), 403, actionsDisabled=True)
    fails = [{"id": None, "error": f["error"]} for f in fails] if fails else []
    _record(c, actor, verb, [row], fails, ms, extra)
    return ok(_result(verb, [row], fails, {}))


def _principals(raw):
    return [{"id": str(u["id"]).strip(), "name": u.get("name")} for u in (raw or []) if isinstance(u, dict) and str(u.get("id") or "").strip().upper().startswith("S-1-")]


@router.post("/api/helpdesk/machine-assign")
async def assign(request: Request):
    """Body {podId, podName, machine: {id, name, pool}, users: [{id: SID, name}]} (dedicated desktops)."""
    c = ctx(request)
    b = await body(request)
    m = b.get("machine") if isinstance(b.get("machine"), dict) else {}
    users = _principals(b.get("users"))
    if not str(m.get("id") or "").strip() or not users:
        return err("machine and user SIDs required.", 400)
    pod_id, pod_name = b.str("podId"), b.str("podName")
    row = {"id": str(m["id"]), "kind": "machine", "name": m.get("name"), "machine": m.get("name"), "pool": m.get("pool"),
           "user": ", ".join(str(u["name"] or u["id"]) for u in users), "podId": pod_id, "podName": pod_name}
    return await _single(request, c, "assign-user", row, pod_id,
                         lambda s, t: c.horizon.assign_machine_users(s, t, row["id"], [u["id"] for u in users]))


@router.post("/api/helpdesk/entitlement/{op}")
async def entitlement(op: str, request: Request):
    """add | remove. Body {podId, podName, kind: desktop|application|global-desktop|global-application, resource: {id, name},
    principals: [{id: SID, name}]}."""
    c = ctx(request)
    o = (op or "").lower()
    if o not in ("add", "remove"):
        return err("Action: add or remove.", 400)
    b = await body(request)
    kind = (b.str("kind") or "").lower()
    if kind not in ENTITLEMENT_PATHS:
        return err("kind: desktop, application, global-desktop or global-application.", 400)
    res = b.get("resource") if isinstance(b.get("resource"), dict) else {}
    who = _principals(b.get("principals"))
    if not str(res.get("id") or "").strip() or not who:
        return err("resource and user or group SIDs required.", 400)
    pod_id, pod_name = b.str("podId"), b.str("podName")
    label = {"desktop": "Desktop pool", "application": "Application", "global-desktop": "Global desktop", "global-application": "Global application"}[kind]
    row = {"id": str(res["id"]), "kind": kind, "name": res.get("name") or str(res["id"]), "pool": res.get("name"),
           "user": ", ".join(str(u["name"] or u["id"]) for u in who), "podId": pod_id, "podName": pod_name}
    return await _single(request, c, "entitlement-" + o, row, pod_id,
                         lambda s, t: c.horizon.change_entitlement(s, t, kind, o == "add", row["id"], [u["id"] for u in who]), {"detail": label})


@router.post("/api/helpdesk/rds/{op}")
async def rds_host(op: str, request: Request):
    """enable | disable (drain). Body {podId, podName, hosts: [{id, name, farm}]}."""
    c = ctx(request)
    o = (op or "").lower()
    if o not in ("enable", "disable"):
        return err("Action: enable or disable.", 400)
    b = await body(request)
    pod_id, pod_name = b.str("podId"), b.str("podName")
    hosts = [h for h in (b.get("hosts") or []) if isinstance(h, dict) and str(h.get("id") or "").strip()]
    rows = [{"id": str(h["id"]).strip(), "kind": "rds", "name": h.get("name"), "machine": h.get("name"), "pool": h.get("farm"),
             "podId": pod_id, "podName": pod_name} for h in hosts]
    if not rows:
        return err("hosts required.", 400)
    stop = _guard(request, len(rows))
    if stop:
        return stop
    try:
        server, token, actor = await _broker(request, pod_id, pod_name)
    except Locked as ex:
        return _locked(ex)
    fails, t0 = [], time.monotonic()
    for r in rows:
        try:
            _res, f, _ms = await _run(c, lambda r=r: c.horizon.set_rds_enabled(server, token, r["id"], o == "enable"))
        except ActionsDisabled as ex:
            return err(str(ex), 403, actionsDisabled=True)
        fails += [{"id": r["id"], "error": x["error"]} for x in f]
    v = "rds-" + o
    ids = _record(c, actor, v, rows, fails, int((time.monotonic() - t0) * 1000))
    verified = {}
    for r in rows[:10]:
        if any(str(f["id"]) == r["id"] for f in fails):
            continue
        try:
            doc = await c.horizon.get_json(server, token, f"/rest/inventory/v1/rds-servers/{r['id']}")
            on = doc.get("enabled") if isinstance(doc, dict) else None
            verified[r["id"]] = "Not confirmed" if on is None else ("Enabled" if on else "Disabled")
        except Exception:  # noqa: BLE001
            verified[r["id"]] = "Not confirmed"
        if ids.get(r["id"]):
            c.helpdesk_log.set_verified(ids[r["id"]], verified[r["id"]])
    return ok(_result(v, rows, fails, verified))


# ------------------------------------------------------------------ AD unlock and FSLogix (the admin's own AD credentials)
async def _cred(request):
    c = ctx(request)
    await c.user_brokers.sweep()
    return await c.user_brokers.credential(_sid(request))


def _domain_dns(c, hint):
    h = (hint or "").strip().lower()
    for d in c.identity.domains():
        if h and h in ((d.get("netbios") or "").lower(), (d.get("dnsDomain") or "").lower()):
            return d.get("dnsDomain") or d.get("netbios")
    return hint


@router.post("/api/helpdesk/ad-unlock")
async def ad_unlock(request: Request):
    """Body {sid, user, domain}. Clears lockoutTime on the user, bound as the admin (AD checks the admin's right to unlock)."""
    c = ctx(request)
    b = await body(request)
    sid, user = (b.str("sid") or "").strip(), b.str("user")
    if not sid.upper().startswith("S-1-"):
        return err("User SID required.", 400)
    stop = _guard(request, 1)
    if stop:
        return stop
    try:
        dom, usr, pw = await _cred(request)
    except Locked as ex:
        return _locked(ex)
    actor = _actor(request).username
    t0 = time.monotonic()
    r = await run_in_threadpool(c.ad_write_runner, {"domain": _domain_dns(c, b.str("domain")), "sid": sid,
                                                     "credential": {"user": usr, "domain": dom, "password": pw}})
    del pw
    r = r if isinstance(r, dict) else {}
    e = None if r.get("ok") else (str(r.get("error") or "AD unlock failed."))[:300]
    row = {"id": sid, "kind": "user", "name": user or sid, "user": user, "podId": None, "podName": r.get("dc")}
    ids = _record(c, actor, "ad-unlock", [row], [{"id": None, "error": e}] if e else [], int((time.monotonic() - t0) * 1000))
    v = None if e else ("Still locked" if r.get("locked") else "Unlocked")
    if v and ids.get(sid):
        c.helpdesk_log.set_verified(ids[sid], v)
    return ok(_result("ad-unlock", [row], [{"id": None, "error": e}] if e else [], {sid: v} if v else {}))


def _fslogix_roots(c):
    from .. import shares as S
    e = S.ShareSettings(c).effective()
    return list(e["fsLogixContainerRoots"] or []), e["fsLogixFolderPattern"] or "{username}"


@router.post("/api/helpdesk/fslogix/check")
async def fslogix_check(request: Request):
    """Body {sam, sid, hasSession}. The user's containers (read as the admin), and for each locked VHD the open handles and client machines."""
    from .. import shares as S
    from ..fileserver import client_host, file_tail, split_unc
    c = ctx(request)
    b = await body(request)
    sam = (b.str("sam") or "").strip()
    if not sam:
        return err("sam required.", 400)
    stop = _guard(request, 0)
    if stop:
        return stop
    try:
        cred = await _cred(request)
    except Locked as ex:
        return _locked(ex)
    roots, pattern = _fslogix_roots(c)
    fs = c.file_server

    def work():
        probe = S.probe_fslogix_user(sam, b.str("sid"), roots, pattern, bool(b.get("hasSession")))
        vhds = []
        for e in probe.get("entries") or []:
            if e.get("section") != "VHD":
                continue
            row = {"path": e["path"], "name": e["name"], "length": e["length"], "lastWrite": e["lastWrite"], "locked": bool(e.get("isLocked")),
                   "status": e.get("status"), "handles": [], "clients": [], "error": None}
            server, _share = split_unc(e["path"])
            if row["locked"] and server:
                try:
                    row["handles"] = fs.open_files(server, file_tail(e["path"]))
                    seen = set()
                    for h in row["handles"]:
                        for s in fs.sessions(server, (h.get("user") or "").split("\\")[-1] or None):
                            k = (s.get("client") or "").lower()
                            if k and k not in seen:
                                seen.add(k)
                                row["clients"].append({"client": s["client"].lstrip("\\"), "host": client_host(s["client"]), "user": s.get("user")})
                except Exception as ex:  # noqa: BLE001
                    row["error"] = str(ex)[:300]
            vhds.append(row)
        return {"status": probe.get("status"), "message": probe.get("message"), "path": probe.get("path"), "vhds": vhds}

    try:
        out = await run_in_threadpool(fs.run_as, cred, work)
    except Exception as ex:  # noqa: BLE001
        return err(str(ex)[:300] or "File server read failed.", 502)
    return ok(out)


@router.post("/api/helpdesk/fslogix/close")
async def fslogix_close(request: Request):
    """Body {path, user}. Closes every open handle on that VHD(X) on its file server, as the admin. The path must be a .vhd / .vhdx
    below a configured FSLogix container root."""
    from .. import shares as S
    from ..fileserver import file_tail, split_unc, under_roots
    c = ctx(request)
    b = await body(request)
    path = (b.str("path") or "").strip()
    roots, _ = _fslogix_roots(c)
    if not under_roots(path, roots):
        return err("Path must be a .vhd / .vhdx file below a configured FSLogix container root.", 400)
    server, _share = split_unc(path)
    stop = _guard(request, 1)
    if stop:
        return stop
    try:
        cred = await _cred(request)
    except Locked as ex:
        return _locked(ex)
    fs, name = c.file_server, path.split("\\")[-1]
    actor = _actor(request).username

    def work():
        hs = fs.open_files(server, file_tail(path))
        closed, errors = 0, []
        for h in hs:
            try:
                fs.close(server, h["id"])
                closed += 1
            except Exception as ex:  # noqa: BLE001
                errors.append(str(ex)[:200])
        time.sleep(VERIFY_AFTER / 4)
        return len(hs), closed, errors, S.vhd_locked(path)

    t0 = time.monotonic()
    try:
        found, closed, errors, still = await run_in_threadpool(fs.run_as, cred, work)
    except Exception as ex:  # noqa: BLE001
        found, closed, errors, still = 0, 0, [str(ex)[:300] or "File server call failed."], None
    e = "; ".join(errors) if errors else (None if found else "No open handle on the file server for this file.")
    row = {"id": path, "kind": "file", "name": name, "user": b.str("user"), "machine": server, "podId": None, "podName": server}
    ids = _record(c, actor, "fslogix-close", [row], [{"id": None, "error": e}] if e else [], int((time.monotonic() - t0) * 1000),
                  {"detail": f"{closed} of {found} handle(s) closed"})
    v = None if still is None else ("Still locked" if still else "Unlocked")
    if v and ids.get(path):
        c.helpdesk_log.set_verified(ids[path], v)
    return ok(_result("fslogix-close", [row], [{"id": None, "error": e}] if e else [], {path: v} if v else {}))


# ------------------------------------------------------------------ On / off switch (local Administrator)
SWITCH = "/api/app/admin/helpdesk-actions"


def _switch_view(request):
    c = ctx(request)
    saved = c.alarm_store.get_setting(SWITCH_SETTING)
    access = getattr(request.state, ACCESS_KEY, None)
    return {"enabled": bool(c.actions_enabled), "source": "hub" if saved else "config",
            "changedBy": saved[1] if saved else None, "changedCt": c.clock.format(saved[2]) if saved and saved[2] else None,
            "canChange": is_cert_admin(access)}


@router.get(SWITCH)
def switch_get(request: Request):
    if (r := ctx(request).authz.require_any(request, P.SETTINGS_WRITE, P.HELPDESK_READ)):
        return r
    return ok(_switch_view(request))


@router.put(SWITCH)
async def switch_put(request: Request):
    """Body {enabled}. Local accounts with the built-in Administrator role only; saved in hub.db, takes effect at once, audited.
    Turning it off locks every unlocked admin (Horizon logout)."""
    c = ctx(request)
    if (r := c.authz.require_any(request, P.SETTINGS_WRITE)):
        return r
    me = app_user(request)
    who = me.username if me else "unknown"
    if not is_cert_admin(getattr(request.state, ACCESS_KEY, None)):
        c.identity.audit(who, "helpdesk.switch.denied", "Help Desk actions", "Refused: only a local Administrator can turn Help Desk actions on or off.")
        return err("Only a local administrator can turn Help Desk actions on or off.", 403, code="local_admin_only")
    if request.headers.get("X-Hub-Request") != "1":
        return err("Missing request header.", 403)
    b = await body(request)
    on = b.get("enabled")
    if not isinstance(on, bool):
        return err("enabled must be true or false.", 400)
    c.alarm_store.set_setting(SWITCH_SETTING, "1" if on else "0", who, c.clock.utc_now())
    c.actions_enabled = on
    locked = 0 if on else await c.user_brokers.lock_all()
    c.identity.audit(who, "helpdesk.switch.on" if on else "helpdesk.switch.off", "Help Desk actions",
                     "Turned on" if on else f"Turned off; {locked} unlocked admin(s) locked")
    return ok(_switch_view(request))


# ------------------------------------------------------------------ log + templates
@router.get("/api/helpdesk/actions")
def action_log(request: Request):
    c = ctx(request)
    rows = c.helpdesk_log.list(hours=max(1, min(24 * 400, q_int(request, "hours") or 168)), user=q_str(request, "user"),
                               machine=q_str(request, "machine"), actor=q_str(request, "actor"), limit=q_int(request, "limit") or 2000)
    for r in rows:
        r["atCt"] = c.clock.format_ms(r["at_utc"] * 1000)
        r["label"] = VERB_LABEL.get(r["verb"], r["verb"])
    return ok({"rows": rows, "timeZoneLabel": c.clock.label})


@router.get("/api/helpdesk/templates")
def templates(request: Request):
    return ok({"templates": ctx(request).helpdesk_log.templates()})


@router.post("/api/helpdesk/templates")
async def save_template(request: Request):
    c = ctx(request)
    if c.authz.authorize(request, P.SETTINGS_WRITE)[0] != "allowed":
        return err("Editing templates needs the settings.write permission.", 403)
    b = await body(request)
    p = _actor(request)
    raw = b
    try:
        tid = c.helpdesk_log.save_template(raw.get("id"), b.str("label"), b.str("text"), b.str("severity"), p.username)
    except ValueError as ex:
        return err(str(ex), 400)
    except KeyError:
        return err("Template not found.", 404)
    c.identity.audit(p.username, "helpdesk.template.save", b.str("label") or "-", f"Template {tid}")
    return ok({"id": tid, "templates": c.helpdesk_log.templates()})


@router.delete("/api/helpdesk/templates/{tid}")
def delete_template(tid: int, request: Request):
    c = ctx(request)
    if c.authz.authorize(request, P.SETTINGS_WRITE)[0] != "allowed":
        return err("Editing templates needs the settings.write permission.", 403)
    p = _actor(request)
    if not c.helpdesk_log.delete_template(tid):
        return err("Template not found.", 404)
    c.identity.audit(p.username, "helpdesk.template.delete", str(tid), "Template deleted")
    return ok({"templates": c.helpdesk_log.templates()})
