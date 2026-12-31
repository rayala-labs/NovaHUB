"""Settings > Monitored components > Events DB (connections per pod) and Push targets (add / edit / test / drain / clear /
delete). No Horizon reads."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request

from ..push import config as PC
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


def _sources(c):
    return getattr(c, "events_db_sources", None)


def _view(c, s):
    out = dict(s)
    cs = s.get("credentialSetId")
    got = c.components_store.get_set(cs) if cs is not None else None
    out["credentialSetName"] = got["name"] if got else (None if cs is None else f"#{cs} (missing)")
    out["run"] = c.events_db.view(s) if getattr(c, "events_db", None) is not None else None
    if out["run"] and out["run"]["lastRun"]:
        out["run"]["lastRun"]["atCt"] = c.clock.format_ms(out["run"]["lastRun"]["atMs"])
    if out.get("test"):
        out["test"] = dict(out["test"], atCt=c.clock.format_ms(out["test"]["utc"]))
    out["updatedCt"] = c.clock.format_ms(s.get("updatedUtc"))
    return out


def _audit(c, by, action, s, detail=""):
    c.identity.audit(by, action, s.get("pod") or "Events DB",
                     f"{s.get('server')}/{s.get('database')} prefix {s.get('prefix')}; enabled {bool(s.get('enabled'))}; "
                     f"credential set {s.get('credentialSetId') or 'Hub service account'}{('; ' + detail) if detail else ''}"[:1500])


@router.get("/api/app/events-db")
def list_events_db(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    c = ctx(request)
    if _sources(c) is None:
        return err("Events DB connections are unavailable.", 503)
    sets = [{"id": s["id"], "name": s["name"]} for s in c.components_store.list_sets() if s.get("kind") != "apikey"
            and "\\" not in (s.get("username") or "")] if hasattr(c.components_store, "list_sets") else []
    return ok({"connections": [_view(c, s) for s in _sources(c).list()], "credentialSets": sets, "sites": list(_sources(c).sites),
               "timeZoneLabel": c.clock.label})


@router.post("/api/app/events-db")
async def create_events_db(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c, b = ctx(request), await body(request)
    if _sources(c) is None:
        return err("Events DB connections are unavailable.", 503)
    s, e = _sources(c).save(None, CI(b or {}), by)
    if e:
        return err(e, 400)
    _audit(c, by, "eventsdb.create", s)
    return ok(_view(c, s))


@router.put("/api/app/events-db/{sid}")
async def update_events_db(sid: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c, b = ctx(request), await body(request)
    if _sources(c) is None:
        return err("Events DB connections are unavailable.", 503)
    s, e = _sources(c).save(sid, CI(b or {}), by)
    if e:
        return err(e, 404 if "no longer exists" in e else 400)
    _audit(c, by, "eventsdb.update", s)
    return ok(_view(c, s))


@router.delete("/api/app/events-db/{sid}")
def delete_events_db(sid: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    if _sources(c) is None:
        return err("Events DB connections are unavailable.", 503)
    s, e = _sources(c).delete(sid)
    if e:
        return err(e, 404)
    if getattr(c, "events_db", None) is not None:
        c.events_db.forget(sid)
    c.relays.forget_component(sid, ("events-db",))
    _audit(c, by, "eventsdb.delete", s)
    return ok({"deleted": sid})


async def _test(c, by, src, sid=None):
    if getattr(c, "events_db", None) is None:
        return err("Events DB connections are unavailable.", 503)
    good, msg = await asyncio.to_thread(c.events_db.test, src)
    if sid is not None:
        _sources(c).record_test(sid, good, msg)
    _audit(c, by, "eventsdb.test", src, ("OK" if good else "failed") + ": " + (msg or ""))
    return ok({"ok": good, "message": msg})


@router.post("/api/app/events-db/test")
async def test_unsaved_events_db(request: Request):
    """The dialog's values before Save (one SELECT MAX(EventID))."""
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c, b = ctx(request), CI(await body(request, required=False) or {})
    if _sources(c) is None:
        return err("Events DB connections are unavailable.", 503)
    cur = _sources(c).get(b.get("id")) if b.get("id") not in (None, "") else None
    row, e = _sources(c).validate(b, cur)
    if e:
        return err(e, 400)
    src = {"pod": row["pod"], "server": row["server"], "database": row["database_name"], "prefix": row["prefix"],
           "credentialSetId": row["credential_set_id"]}
    return await _test(c, by, src)


@router.post("/api/app/events-db/{sid}/test")
async def test_events_db(sid: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    s = _sources(c).get(sid) if _sources(c) is not None else None
    if s is None:
        return err("That Events DB connection no longer exists.", 404)
    return await _test(c, by, s, sid)


def _push(c):
    return getattr(c, "push", None)


def _auth_label(c, a):
    if a.get("method") != "bearer":
        return "Entra certificate"
    kind, _, v = str(a.get("ref") or "").partition(":")
    if kind == "set":
        s = c.components_store.get_set(int(v))
        return s["name"] if s else f"#{v} (missing)"
    return {"env": "Env ", "delinea": "Delinea "}.get(kind, "") + v


def _decorate(c, t):
    f = c.clock.format_ms
    t["lastOkCt"], t["lastErrorCt"], t["oldestQueuedCt"], t["updatedCt"] = f(t["lastOkMs"]), f(t["lastErrorMs"]), f(t["oldestQueuedMs"]), f(t["updatedUtc"])
    t["authLabel"] = _auth_label(c, t["auth"])
    for p in t["pods"].values():
        p["atCt"] = f(p.get("atMs"))
    if t.get("checkNow"):
        t["checkNow"] = dict(t["checkNow"], atCt=f(t["checkNow"].get("atMs")))
    return t


def _one(c, name):
    return _decorate(c, next(x for x in c.push.status()["targets"] if x["name"] == name))


def _target_audit(c, by, action, t, detail=""):
    a = t.auth
    c.identity.audit(by, action, f"Push target {t.name}",
                     f"{t.type} {t.url}; enabled {t.enabled}; auth {a.get('ref') or ('entra ' + str(a.get('clientId')))}; "
                     f"sections {','.join(k + '=' + v for k, v in sorted(t.sections.items()) if v != 'poll')}{('; ' + detail) if detail else ''}"[:1500])


@router.get("/api/app/push-targets")
def push_targets(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    c = ctx(request)
    if _push(c) is None:
        return err("Push targets are unavailable.", 503)
    st = c.push.status()
    st["targets"] = [_decorate(c, t) for t in st["targets"]]
    if st.get("lastBuild"):
        st["lastBuild"] = dict(st["lastBuild"], atCt=c.clock.format_ms(st["lastBuild"].get("atMs")))
    d = c.push.defaults
    st["credentialSets"] = [{"id": s["id"], "name": s["name"], "hasPassword": s["hasPassword"]} for s in c.components_store.list_sets()
                            if s.get("kind") == "apikey"]
    st["defaults"] = {"urls": d.urls, "entraAuth": {k: v for k, v in d.entra_auth.items() if k in ("tenantId", "clientId", "scope", "certStore")},
                      "sections": dict(PC.DEFAULT_CADENCE)}
    st["sections"], st["cadences"], st["watermarked"] = list(PC.SECTIONS), list(PC.CADENCES), list(PC.WATERMARKED)
    return ok(st)


def _entra_gate(t, before, b):
    """Turning a certificate-authenticated target on needs confirmEntra: true (the UI asks a second time)."""
    if t.type == "entra" and t.enabled and not (before and before.enabled) and b.get("confirmEntra") is not True:
        return "Confirm turning the push on."
    return None


async def _save_target(request, name):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c, raw = ctx(request), await body(request)
    if _push(c) is None:
        return err("Push targets are unavailable.", 503)
    if not isinstance(raw, dict):
        return err("Send a JSON object.", 400)
    inp = {k: v for k, v in raw.items() if k != "confirmEntra"}
    before = c.push_targets.get(name) if name is not None else None
    try:
        t = PC.validate(dict((before.doc() if before else {}), **inp), c.push.defaults, c.components_store.get_set)
        if (e := _entra_gate(t, before, raw)):
            return err(e, 409)
        t, before = c.push_targets.save(name, inp, by)
    except PC.ConfigError as ex:
        return err(str(ex), 404 if "no longer exists" in str(ex) else 400)
    _target_audit(c, by, "push.create" if before is None else "push.update", t)
    c.push.kick.set()
    return ok(_one(c, t.name))


@router.post("/api/app/push-targets")
async def create_push_target(request: Request):
    return await _save_target(request, None)


@router.put("/api/app/push-targets/{name}")
async def update_push_target(name: str, request: Request):
    return await _save_target(request, name)


@router.delete("/api/app/push-targets/{name}")
def delete_push_target(name: str, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    if _push(c) is None:
        return err("Push targets are unavailable.", 503)
    t = c.push_targets.delete(name)
    if t is None:
        return err("No push target with that name.", 404)
    depth = c.push.queue(t).depth()
    c.push.forget(t.name)
    _target_audit(c, by, "push.delete", t, f"{depth} queued snapshots removed")
    return ok({"deleted": t.name})


@router.post("/api/app/push-targets/{name}/check")
async def check_push_target(name: str, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c, b = ctx(request), CI(await body(request, required=False) or {})
    if _push(c) is None:
        return err("Push targets are unavailable.", 503)
    out = await asyncio.to_thread(c.push.check, name, b.get("post") is True)
    if out is None:
        return err("No push target with that name.", 404)
    c.identity.audit(by, "push.check", name, ("OK" if out["ok"] else "failed: " + "; ".join(
        f"{s['step']} {s.get('status') or ''} {s.get('error') or ''}".strip() for s in out["steps"] if not s["ok"]))[:1000])
    return ok(out)


@router.post("/api/app/push-targets/{name}/drain")
async def drain_push_target(name: str, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    t = c.push_targets.get(name) if _push(c) is not None else None
    if t is None:
        return err("No push target with that name.", 404)
    ran = await asyncio.to_thread(c.push.drain, t)
    c.identity.audit(by, "push.drain", name, f"{'sent' if ran else 'already sending'}; {c.push.queue(t).depth()} left")
    return ok(_one(c, t.name))


@router.post("/api/app/push-targets/{name}/clear")
def clear_push_target(name: str, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    n = c.push.clear(name) if _push(c) is not None else None
    if n is None:
        return err("No push target with that name.", 404)
    c.identity.audit(by, "push.clear", name, f"{n} queued snapshots deleted")
    return ok({"cleared": n})
