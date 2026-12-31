"""Settings > Monitoring. Every route needs settings.write except /links (infrastructure readers get the two URLs
and the maintenance/ignored badges). Nothing here sends unless the master Sending toggle (and the component toggle for
status/outage/test payloads) is on; otherwise the payload is built and logged as 'staged'."""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import time

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..security import permissions as P
from ..security.authz import app_user
from ..web import err, ok, read_body
from .reach import allowed, ctx, guard

router = APIRouter()
TILE_AUDIT = ("name", "componentId", "rule", "pools", "members", "intervalMin", "teamsOn", "teamsRepeatMin", "teamsMin", "webhooks", "confirm", "targetType", "targets")


async def raw_body(request):
    try:
        d = json.loads((await read_body(request)) or b"{}")
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def who(request):
    u = app_user(request)
    return getattr(u, "username", None) or getattr(u, "name", None) or (u.get("username") if isinstance(u, dict) else None) or "app"


def audit(request, action, target, detail=""):
    try:
        ctx(request).identity.audit(who(request), action, target, detail)
    except Exception:  # noqa: BLE001
        pass


def ct_to_unix(c, v):
    """'2026-11-01T01:00' (CT wall clock from the form) -> unix seconds."""
    try:
        t = dt.datetime.fromisoformat(str(v).strip())
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=c.clock.zone)
    return int(t.timestamp())


def _with_post(c, out):
    v = full_view(c)
    accepted = out.get("status") == "accepted" or out.get("accepted") is True
    post = {"status": out.get("status"), "accepted": accepted, "reason": out.get("reason"), "http": out.get("http")}
    v["teamsPost"] = post
    v["statusPagePost"] = post  # legacy UI field; same Teams result
    return v


def full_view(c):
    v = c.notifier.view()
    fmt = c.clock.format
    v["settings"] = c.notify_settings.public()
    # Return up to MAINT_KEEP_DAYS; UI defaults to recent and offers Show older + filters.
    v["maintenance"] = [dict(m, startCt=fmt(m["startUnix"]), endCt=fmt(m["endUnix"]), startedCt=fmt(m["startedUnix"]) if m["startedUnix"] else None,
                             endedCt=fmt(m["endedUnix"]) if m["endedUnix"] else None) for m in c.notify_maint.list()]
    from ..notify.hub import MAINT_KEEP_DAYS, MAINT_RECENT_DAYS
    v["maintenanceKeepDays"] = MAINT_KEEP_DAYS
    v["maintenanceRecentDays"] = MAINT_RECENT_DAYS
    for t in v["tiles"]:
        for x in [t] + t["nodes"]:
            lp = x.get("lastPayload")
            if lp:
                lp["atCt"] = fmt(lp["atUnix"])
                lp["acceptedAtCt"] = fmt(lp["acceptedAtUnix"]) if lp.get("acceptedAtUnix") else None
    v["timeZoneLabel"] = c.clock.label
    from ..notify.hub import HUB_CHECKS, TARGET_TYPES
    v["hubChecks"] = [{"key": k, "label": lbl} for k, lbl in HUB_CHECKS]
    v["targetTypes"] = [{"key": k, "rule": r} for k, r in TARGET_TYPES.items()]
    v["statusOrder"] = [t["key"] for t in c.notify_tiles.ordered()]
    v["customTiles"] = custom_tiles(c)
    return v


async def _view(c):
    return await asyncio.to_thread(full_view, c)


def custom_tiles(c):
    """Manual tiles plus LoginVSI tests (Teams alerting; legacy status_page_* columns in hub.db)."""
    fmt = c.clock.format_ms
    out = [dict(t, sentCt=fmt(t["sentMs"]) if t.get("sentMs") else None)
           for t in c.notify_custom.list()] if getattr(c, "notify_custom", None) else []
    st = getattr(c, "le_store", None)
    for t in (st.tests() if st is not None else []):
        if not t.get("status_page_send") and not t.get("status_page_component_id"):
            continue
        out.append({"key": "lvsi:" + t["le_test_id"], "source": "lvsi", "testId": t["le_test_id"], "testName": t.get("name"),
                    "name": t.get("status_page_name") or t.get("name") or "LoginVSI test", "componentId": t.get("status_page_component_id"),
                    "publish": bool(t.get("status_page_send")), "mode": t.get("status_page_mode") or "every", "failStatus": t.get("status_page_fail_status"),
                    "sentStatus": t.get("status_page_status"), "sentCt": fmt(t["status_page_sent_ms"]) if t.get("status_page_sent_ms") else None})
    return out


@router.get("/api/reach/notify")
async def notify_view(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    await asyncio.to_thread(c.notifier.tick)
    v = await _view(c)
    v["canRunChecks"] = allowed(request, P.SETTINGS_WRITE) or allowed(request, P.HEALTH_CHECKS_RUN)
    return ok(v)


@router.get("/api/reach/notify/links")
def notify_links(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    s = c.notify_settings.get()
    tiles, nodes = c.notify_maint.active_keys(c.clock.utc_now())
    ignored = sorted(k for k, v in s["nodes"].items() if v is False)
    return ok({"statusPageUrl": s.get("statusPageUrl") or "", "maintenanceTiles": sorted(tiles), "maintenanceNodes": sorted(nodes),
               "ignoredNodes": ignored, "sending": bool(s["sending"])})


@router.put("/api/reach/notify/settings")
async def notify_settings(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    b = await raw_body(request)
    if b is None:
        return err("The request body isn't valid.", 400)
    pub, changes, e = ctx(request).notify_settings.update(b)
    if e:
        return err(e, 400)
    if changes:
        audit(request, "monitoring.settings", "Monitoring", "; ".join(changes))  # secrets are listed as 'set' / 'cleared' only
    return ok(await _view(ctx(request)))


@router.post("/api/reach/notify/test")
async def notify_test(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    b = await raw_body(request) or {}
    out, e = await asyncio.to_thread(ctx(request).notifier.send_test, str(b.get("component") or ""))
    if e:
        return err(e, 409)
    audit(request, "monitoring.test", str(b.get("component")), json.dumps({k: (v or {}).get("status") for k, v in out.items() if k != "tile"}))
    return ok(out)


@router.post("/api/reach/notify/webhooks/{hid}/test")
async def webhook_test(hid: str, request: Request):
    """Post to ONE webhook. mode 'test' (default): a '[TEST] Nova Hub – webhook test' message. mode 'sample': a TEST
    copy of a component's alert rendered from a dry run (component, optional simulated status). Never posts to Monitoring."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    n = c.notifier
    b = await raw_body(request) or {}
    mode = str(b.get("mode") or "test")
    if mode == "sample":
        key = str(b.get("component") or "")
        if n.tile(key) is None:
            return err("Pick a component for the sample.", 400)
        polled, failed, note = await _fresh_poll(c)
        d = await asyncio.to_thread(n.dry_run, polled, failed, [key], note or "live poll")
        card = n.sample_card(key, d["tiles"][0], str(b.get("status") or "") or None)
        out, e = await asyncio.to_thread(n.webhook_send, hid, card, "dryrun", who(request), key)
    elif mode == "test":
        out, e = await asyncio.to_thread(n.webhook_test, hid, who(request))
    else:
        return err("mode must be test or sample.", 400)
    if e:
        return err(e, 409)
    audit(request, "monitoring.webhook.test", out["webhook"], json.dumps({"mode": mode, "http": out["http"], "status": out["status"], "format": out["format"]}))
    return ok(out)


# ------------------------------------------------------------------ Dry run and the 24 h poll log
async def _fresh_poll(c):
    """A live read-only poll for the dry run; falls back to the last poll's data when the poller can't run."""
    note = None
    try:
        polled, failed, why = await c.alarm_engine().poll_status_page()
        if polled or failed:
            return polled, failed, None
        note = why or "The live poll returned no data"
    except Exception as ex:  # noqa: BLE001
        note = f"Live poll failed ({type(ex).__name__})"
    n = c.notifier
    return list(n.pods), [{"server": g["pod"], "why": g["why"]} for g in n.gaps], (note + "; used the last poll's data." if n.pods else note + "; no earlier poll data either.")


async def _dry(request, keys):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    if keys and c.notifier.tile(keys[0]) is None:
        return err("Not found.", 404)
    polled, failed, note = await _fresh_poll(c)
    out = await asyncio.to_thread(c.notifier.dry_run, polled, failed, keys, note or "live poll")
    out["atCt"] = c.clock.format(c.clock.utc_now())
    audit(request, "monitoring.dryrun", ",".join(keys or ["all"]), json.dumps({t["key"]: t["statusPageStatus"] for t in out["tiles"]}))
    return ok(out)


# ------------------------------------------------------------------ Run check now (manual, read-only, never sends)
async def _check(request, keys):
    if (r := guard(request, P.SETTINGS_WRITE, P.HEALTH_CHECKS_RUN)):
        return r
    c = ctx(request)
    n = c.notifier
    if keys and n.tile(keys[0]) is None:
        return err("Not found.", 404)
    slot = keys[0] if keys else "*"
    wait = n.manual_wait(slot)
    if wait:
        name = (n.tile(slot) or {}).get("name") if keys else "All components"
        gap = int((n.policy().get("manualCheck") or {}).get("minIntervalSec", 30) or 30)
        return err(f"{name} was checked in the last {gap} s. Try again in {wait} s.", 429, retryAfterSec=wait)
    n.manual_at[slot] = t_start = time.time()
    rule = (n.tile(keys[0]) or {}).get("rule") if keys else None
    if n.svc is not None and (not keys or keys[0] == "svcacct" or rule == "svcacct"):
        try:
            await asyncio.to_thread(n.svc.refresh)  # read-only LDAP search (AdProbe.ps1 op svcaccounts)
        except Exception:  # noqa: BLE001
            pass
    polled, failed, note = await _fresh_poll(c)
    poll_ms = int((time.time() - t_start) * 1000)
    out = await asyncio.to_thread(n.manual_check, polled, failed, keys, note, who(request))
    # "Took" is the whole check (live poll + scoring), not only the scoring step.
    out["scoreMs"], out["pollMs"], out["ms"] = out.get("ms"), poll_ms, int((time.time() - t_start) * 1000)
    fmt = c.clock.format
    out["atCt"] = fmt(c.clock.utc_now())
    for t in out["tiles"]:
        if t.get("manual"):
            t["manual"]["atCt"] = out["atCt"]
            t["manual"]["ms"] = out["ms"]
            if t["key"] in n.manual:
                n.manual[t["key"]]["ms"] = out["ms"]
    out["nextInSec"] = n.manual_wait(slot)
    audit(request, "monitoring.check", ",".join(keys or ["all"]), json.dumps({t["key"]: t["status"] for t in out["tiles"]}))
    return ok(out)


@router.post("/api/reach/notify/check")
async def notify_check_all(request: Request):
    return await _check(request, None)


@router.post("/api/reach/notify/check/{key}")
async def notify_check(key: str, request: Request):
    return await _check(request, [key])


@router.post("/api/reach/notify/dryrun")
async def notify_dryrun(request: Request):
    return await _dry(request, None)


@router.post("/api/reach/notify/dryrun/{key}")
async def notify_dryrun_tile(key: str, request: Request):
    return await _dry(request, [key])


@router.get("/api/reach/notify/polls")
def notify_polls(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    rows = c.notify_polls.list(500)
    for e in rows:
        e["atCt"] = c.clock.format(e["atUnix"])
    return ok({"items": rows, "timeZoneLabel": c.clock.label, "hours": 24})


@router.get("/api/reach/notify/polls.json")
def notify_polls_json(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    rows = c.notify_polls.export()
    for e in rows:
        e["atCt"] = c.clock.format(e["atUnix"])
    body = json.dumps({"hours": 24, "timeZoneLabel": c.clock.label, "items": rows}, ensure_ascii=False, indent=1, default=str)
    return Response(body, media_type="application/json", headers={"Content-Disposition": 'attachment; filename="mon-poll-log-24h.json"'})


@router.get("/api/reach/notify/polls/{pid}")
def notify_poll(pid: int, request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    e = c.notify_polls.get(pid)
    if e is None:
        return err("Not found.", 404)
    e["atCt"] = c.clock.format(e["atUnix"])
    return ok(e)


@router.get("/api/reach/notify/log")
def notify_log(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    rows = c.notify_log.list(1000)
    for e in rows:
        e["atCt"] = c.clock.format(e["atUnix"])
        e["acceptedAtCt"] = c.clock.format(e["acceptedAtUnix"]) if e["acceptedAtUnix"] else None
    return ok({"items": rows, "timeZoneLabel": c.clock.label, "hours": 24})


@router.get("/api/reach/notify/log.csv")
def notify_log_csv(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    return Response(c.notify_log.csv(c.clock.format), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="mon-payload-log-24h.csv"'})


# ------------------------------------------------------------------ maintenance
def _maint_components(b):
    """One component, or components[] (multi-tile). Deduped, order preserved."""
    keys = []
    raw = b.get("components")
    if isinstance(raw, list):
        keys.extend(str(x).strip() for x in raw if str(x).strip())
    one = str(b.get("component") or "").strip()
    if one:
        keys.append(one)
    out, seen = [], set()
    for k in keys:
        if k not in seen:
            seen.add(k)
            out.append(k)
    return out


REF_ERROR = "Reference: 1 to 40 letters, digits or . _ / # - with no spaces."


def _maint_impact(c, components, node=None):
    """Sessions/pools for the selected Monitoring tiles from the last poll (no Horizon calls)."""
    from ..notify.impact import maintenance_impact
    tiles = {t["key"]: t for t in c.notify_tiles.list()}
    pods = list(getattr(c.notifier, "pods", None) or []) or c.tree_snapshot.pods()
    windows = [m for m in c.notify_maint.list() if m.get("state") in ("scheduled", "active")]
    return maintenance_impact(components, tiles, pods, node, windows)


@router.post("/api/reach/notify/maintenance/preview")
async def maint_preview(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    b = await raw_body(request) or {}
    from ..notify.monitoring import change_ref
    ch = change_ref(b.get("change"))
    if ch is None:
        return err(REF_ERROR, 400)
    comps = _maint_components(b)
    if not comps:
        return err("Select at least one component.", 400)
    c = ctx(request)
    n = c.notifier
    for key in comps:
        if n.tile(key) is None:
            return err(f"Unknown component: {key}.", 400)
    node = (str(b.get("node")).strip() or None) if b.get("node") else None
    draft = {"change": ch, "description": str(b.get("description") or ""), "startUnix": ct_to_unix(c, b.get("startCt")), "endUnix": ct_to_unix(c, b.get("endCt"))}
    items = [] if node else [n.preview_maintenance(dict(draft, component=key), True) for key in comps]
    return ok({"change": ch, "items": items, "serverOnly": bool(node), "impact": _maint_impact(c, comps, node)})


@router.get("/api/reach/notify/maintenance/{mid}/preview")
async def maint_preview_one(mid: int, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    out, e = c.notifier.preview_maintenance_window(mid)
    if e:
        return err(e, 409 if e != "Not found." else 404)
    out = dict(out, impact=_maint_impact(c, [out["component"]], out.get("node")))
    return ok(out)


@router.get("/api/reach/notify/maintenance/{mid}")
def maint_detail(mid: int, request: Request):
    """One window: its details, every message logged for it and the start / end messages. Read-only, from hub.db; nothing is sent."""
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    m = c.notify_maint.get(mid)
    if m is None:
        return err("Not found.", 404)
    fmt = c.clock.format
    t = c.notifier.tile(m["component"]) or {}
    posts = c.notify_log.for_window(m)
    for e in posts:
        e["atCt"] = fmt(e["atUnix"])
        e["acceptedAtCt"] = fmt(e["acceptedAtUnix"]) if e["acceptedAtUnix"] else None
    built = {}
    if not m.get("node"):
        for k, start in (("start", True), ("end", False)):
            p = c.notifier.preview_maintenance(m, start)
            built[k] = p["message"] if p else None
    w = dict(m, startCt=fmt(m["startUnix"]), endCt=fmt(m["endUnix"]), startedCt=fmt(m["startedUnix"]) if m["startedUnix"] else None,
             endedCt=fmt(m["endedUnix"]) if m["endedUnix"] else None, name=t.get("name") or m["component"])
    out = {"window": w, "posts": posts, "messages": built, "timeZoneLabel": c.clock.label}
    if m["state"] in ("scheduled", "active"):
        out["impact"] = _maint_impact(c, [m["component"]], m.get("node"))
    return ok(out)


@router.post("/api/reach/notify/maintenance")
async def maint_add(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request) or {}
    from ..notify.monitoring import change_ref
    from ..notify.hub import MAINT_START_MODES
    ch = change_ref(b.get("change"))
    if ch is None:
        return err(REF_ERROR, 400)
    comps = _maint_components(b)
    if not comps:
        return err("Select at least one component.", 400)
    node = (str(b.get("node")).strip() or None) if b.get("node") else None
    if node and len(comps) > 1:
        return err("A server window is one component only.", 400)
    mode = str(b.get("startMode") or "auto").strip().lower()
    if mode not in MAINT_START_MODES:
        return err("Start mode: auto or manual.", 400)
    start, end = ct_to_unix(c, b.get("startCt")), ct_to_unix(c, b.get("endCt"))
    if start is None or end is None or end <= start:
        return err("Start and end are required and end must be after start.", 400)
    if end - start > 14 * 86400:
        return err("A window can't be longer than 14 days.", 400)
    created = []
    for comp in comps:
        t = c.notifier.tile(comp)
        if t is None:
            return err(f"Unknown component: {comp}.", 400)
        m = c.notify_maint.add(comp, node, ch, str(b.get("description") or ""), start, end, who(request), start_mode=mode)
        created.append(m)
        c.notify_log.add(component=comp, node=m["node"], direction="out:teams", kind="maintenance", status="pending", url=None, body=None, change=ch,
                         note=f"Scheduled {ch} {c.clock.format(start)} – {c.clock.format(end)} ({mode}).")
        audit(request, "monitoring.maintenance.schedule", comp + (f"/{m['node']}" if m["node"] else ""),
              f"{ch} {c.clock.format(start)} – {c.clock.format(end)} {mode}")
    await asyncio.to_thread(c.notifier.tick)
    return ok(await _view(c))


@router.post("/api/reach/notify/maintenance/{mid}/start")
async def maint_start(mid: int, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    out, e = await asyncio.to_thread(c.notifier.start_maintenance, mid)
    if e:
        return err(e, 409 if e != "Not found." else 404)
    audit(request, "monitoring.maintenance.start", str(mid), json.dumps(out))
    return ok(await asyncio.to_thread(_with_post, c, out))


@router.post("/api/reach/notify/maintenance/{mid}/end")
async def maint_end(mid: int, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    out, e = await asyncio.to_thread(c.notifier.end_maintenance, mid)
    if e:
        return err(e, 409 if e != "Not found." else 404)
    audit(request, "monitoring.maintenance.end", str(mid), json.dumps(out))
    return ok(await asyncio.to_thread(_with_post, c, out))


# ------------------------------------------------------------------ tiles
@router.post("/api/reach/notify/tiles")
async def tile_add(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request) or {}
    t, e = c.notify_tiles.add(b)
    if e:
        return err(e, 400)
    _toggles(c, t["key"], b)
    c.notify_log.add(component=t["key"], direction="config", kind="tile", status="added", note=f"Tile added: {t['name']} → {t['componentId'] or 'no Monitoring mapping'}")
    audit(request, "monitoring.tile.add", t["key"], json.dumps({k: t.get(k) for k in TILE_AUDIT}))
    return ok(await _view(c))


# ------------------------------------------------------------------ Custom tiles (manual status or a LoginVSI test)
LVSI_KEYS = {"name": "statusPageName", "componentId": "statusPageComponentId", "groupId": "statusPageGroupId", "publish": "statusPageSend", "mode": "statusPageMode", "failStatus": "statusPageFailStatus"}


def _lvsi_bind(c, request, tid, b, action):
    st = getattr(c, "le_store", None)
    if st is None:
        return err("LoginVSI tests are unavailable.", 503)
    from ..le.store import LeConfigError
    patch = {LVSI_KEYS[k]: b[k] for k in LVSI_KEYS if k in b}
    try:
        t = st.update_test(tid, patch)
    except LeConfigError as ex:
        return err(str(ex), 404 if "no longer" in str(ex) else 400)
    detail = ", ".join(f"{k}={v}" for k, v in patch.items())
    st.act(t["le_test_id"], "test_update", who(request), detail, None, None, "saved")
    audit(request, action, "lvsi:" + t["le_test_id"], detail[:1000])
    return None


def _manual_send(c, request, t):
    from ..notify.custom import send
    res = send(c.notifier, c.notify_custom, t)
    audit(request, "monitoring.custom.send", t["key"], json.dumps({"status": t["status"], "result": res.get("status"), "reason": res.get("reason")}))
    return res


@router.post("/api/reach/notify/custom-tiles")
async def custom_add(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request) or {}
    if b.get("source") == "lvsi":
        tid = str(b.get("testId") or "").strip().lower()
        if not tid:
            return err("Pick a LoginVSI test.")
        cur = c.le_store.test(tid) if getattr(c, "le_store", None) is not None else None
        if cur is not None and cur.get("status_page_component_id") and cur["status_page_component_id"] != b.get("componentId"):
            return err("That LoginVSI test already feeds another tile.", 409)
        if (r := await asyncio.to_thread(_lvsi_bind, c, request, tid, b, "monitoring.custom.add")):
            return r
        return ok(await _view(c))
    if b.get("source") != "manual":
        return err("Source: lvsi or manual.")
    t, e = c.notify_custom.add(b, who(request))
    if e:
        return err(e, 400)
    audit(request, "monitoring.custom.add", t["key"], json.dumps({k: t.get(k) for k in ("name", "componentId", "groupId", "status", "publish")}))
    if t["publish"]:
        return ok(await asyncio.to_thread(_with_post, c, await asyncio.to_thread(_manual_send, c, request, t)))
    return ok(await _view(c))


@router.put("/api/reach/notify/custom-tiles/{key}")
async def custom_edit(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request) or {}
    if key.startswith("lvsi:"):
        if (r := await asyncio.to_thread(_lvsi_bind, c, request, key[5:], b, "monitoring.custom.edit")):
            return r
        return ok(await _view(c))
    cur = c.notify_custom.get(key)
    t, e = c.notify_custom.update(key, b, who(request))
    if e:
        return err(e, 404 if e == "Not found." else 400)
    audit(request, "monitoring.custom.edit", key, json.dumps({k: t.get(k) for k in ("name", "componentId", "groupId", "status", "publish")}))
    changed = any(cur.get(k) != t.get(k) for k in ("status", "message", "componentId", "name")) or (t["publish"] and not cur["publish"])
    if t["publish"] and changed:
        return ok(await asyncio.to_thread(_with_post, c, await asyncio.to_thread(_manual_send, c, request, t)))
    return ok(await _view(c))


@router.post("/api/reach/notify/custom-tiles/{key}/send")
async def custom_send(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    t = c.notify_custom.get(key)
    if t is None:
        return err("Not found.", 404)
    return ok(await asyncio.to_thread(_with_post, c, await asyncio.to_thread(_manual_send, c, request, t)))


@router.delete("/api/reach/notify/custom-tiles/{key}")
async def custom_delete(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    if key.startswith("lvsi:"):
        if (r := await asyncio.to_thread(_lvsi_bind, c, request, key[5:], {"publish": False, "componentId": None, "groupId": None}, "monitoring.custom.delete")):
            return r
        return ok(await _view(c))
    if not c.notify_custom.delete(key):
        return err("Not found.", 404)
    audit(request, "monitoring.custom.delete", key, "")
    return ok(await _view(c))


@router.put("/api/reach/notify/tiles/{key}")
async def tile_edit(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request) or {}
    t, e = c.notify_tiles.update(key, b)
    if e:
        return err(e, 404 if e == "Not found." else 409 if "locked" in e else 400)
    _toggles(c, key, b)
    audit(request, "monitoring.tile.edit", key, json.dumps({k: t.get(k) for k in TILE_AUDIT}))
    return ok(await _view(c))


@router.put("/api/reach/notify/status-tiles/{key}")
async def status_tile(key: str, request: Request):
    """Show or remove a tile on Monitoring > Status (the component and its settings stay)."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request) or {}
    t, e = c.notify_tiles.set_shown(key, bool(b.get("shown", True)))
    if e:
        return err(e, 404)
    audit(request, "monitoring.status.tile", key, json.dumps({"shown": t["shown"]}))
    return ok(await _view(c))


@router.put("/api/reach/notify/status-order")
async def status_order(request: Request):
    """Drag order of the Monitoring > Status tiles (stored in hub.db)."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request) or {}
    keys = b.get("keys")
    if not isinstance(keys, list) or len(keys) > 500:
        return err("keys: a list of component keys.")
    order = c.notify_tiles.set_order(keys)
    audit(request, "monitoring.status.order", "Monitoring", json.dumps(order[:50]))
    return ok(await _view(c))


@router.delete("/api/reach/notify/tiles/{key}")
def tile_delete(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    cur = c.notify_tiles.get(key)
    if cur is None:
        return err("Not found.", 404)
    if (request.query_params.get("confirm") or "").strip() != cur["name"]:
        return err(f"Type the component name ({cur['name']}) to confirm the delete.", 409)
    t = c.notify_tiles.delete(key)
    if t is None:
        return err("Not found.", 404)
    s = c.notify_settings.get()
    comps = {k: v for k, v in s["components"].items() if k != key}
    nodes = {k: v for k, v in s["nodes"].items() if not k.startswith(key + "|")}
    c.notify_settings.replace_maps(comps, nodes)
    c.notifier.forget(key)
    c.notify_log.add(component=key, direction="config", kind="tile", status="deleted",
                     note=f"Component deleted: {t['name']}; Monitoring mapping {t['componentId'] or '-'} removed.")
    audit(request, "monitoring.tile.delete", key, f"{t['name']} ({t['componentId'] or 'no Monitoring mapping'})")
    return ok(full_view(c))


def _toggles(c, key, b):
    patch = {}
    if "enabled" in b:
        patch["components"] = {key: bool(b["enabled"])}
    if patch:
        c.notify_settings.update(patch)


# ------------------------------------------------------------------ Monitored service accounts (read-only AD)
def _svc_view(c):
    v = c.svc_monitor.view()
    fmt = c.clock.format
    for r in v["rows"]:
        for k in ("pwdLastSetUtc", "passwordExpiresUtc", "lastLogonUtc", "accountExpiresUtc", "lockoutTimeUtc"):
            val = r.get(k)
            r[k.replace("Utc", "Ct")] = fmt(dt.datetime.fromisoformat(val.replace("Z", "+00:00"))) if val else None
    v["atCt"] = fmt(dt.datetime.fromisoformat(v["atUtc"].replace("Z", "+00:00"))) if v["atUtc"] else None
    s = c.notify_settings.get()
    t = c.notifier.tile("svcacct")
    for r in v["rows"]:
        r["sendToStatusPage"] = c.notifier.node_send(t, r["account"], s) if t else False
    v["statusPageTile"] = bool(t)
    v["timeZoneLabel"] = c.clock.label
    return v


@router.get("/api/reach/svc-accounts")
def svc_list(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE, P.INFRASTRUCTURE_READ)):
        return r
    return ok(_svc_view(ctx(request)))


@router.post("/api/reach/svc-accounts/refresh")
async def svc_refresh(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    c = ctx(request)
    await asyncio.to_thread(c.svc_monitor.refresh)
    return ok(_svc_view(c))


@router.post("/api/reach/svc-accounts")
async def svc_add(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    c = ctx(request)
    a, e = c.svc_accounts.add(await raw_body(request) or {}, who(request))
    if e:
        return err(e, 400)
    audit(request, "svcaccount.add", a["account"], f"{a['name']}; warn {a['warnDays']} d")
    await asyncio.to_thread(c.svc_monitor.refresh)
    return ok(_svc_view(c))


@router.put("/api/reach/svc-accounts/{aid}")
async def svc_edit(aid: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    c = ctx(request)
    a, e = c.svc_accounts.update(aid, await raw_body(request) or {})
    if e:
        return err(e, 404 if e == "Not found." else 400)
    audit(request, "svcaccount.edit", a["account"], f"{a['name']}; warn {a['warnDays']} d")
    await asyncio.to_thread(c.svc_monitor.refresh)
    return ok(_svc_view(c))


@router.delete("/api/reach/svc-accounts/{aid}")
def svc_delete(aid: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    c = ctx(request)
    a = c.svc_accounts.delete(aid)
    if a is None:
        return err("Not found.", 404)
    s = c.notify_settings.get()
    c.notify_settings.replace_maps(s["components"], {k: v for k, v in s["nodes"].items() if k != f"svcacct|{a['account'].lower()}"})
    audit(request, "svcaccount.delete", a["account"], a["name"])
    return ok(_svc_view(c))


# ------------------------------------------------------------------ Health rules + how it works
def rules_view(c):
    from ..notify import rules as R
    eff = c.notifier.rules()
    out = []
    for key, r in eff["rules"].items():
        out.append({"key": key, "type": r["type"], "unit": r.get("unit"), "what": r.get("what"), "grouping": R.say_group(r),
                    "bad": r.get("bad") or [], "ignore": r.get("ignore") or [], "edited": r.get("edited") or [],
                    "roleApplies": r.get("roleApplies", True), "scope": r.get("scope"), "unknownWhen": r.get("unknownWhen"),
                    "nodeRule": r.get("nodeRule"), "ignoreNote": r.get("ignoreNote"),
                    "levels": [dict(lv, plain=R.say_when(lv["when"], r)) for lv in r.get("levels") or []],
                    "secondaryLevels": [dict(lv, plain=R.say_when(lv["when"], r)) for lv in r.get("secondaryLevels") or []],
                    "usedBy": [t["name"] for t in c.notifier.tiles() if t.get("rule") == key or (not t.get("rule") and t["key"] == key)]})
    return {"rules": out, "policy": eff["policy"], "file": "backend/hhd/notify/monitoring_rules.json", "sites": c.notifier.sites(),
            "sources": eff.get("sources") or {}, "resolved": eff.get("resolved") or [], "openItems": eff.get("openItems") or [],
            "code": eff.get("code") or [], "editable": list(R.EDITABLE), "secondaryCap": (eff["policy"].get("sites") or {}).get("secondaryCap"),
            "vars": {k: list(v) for k, v in R.VARS.items()}, "ops": list(R.OPS), "statuses": [s for s in R.STATUSES if s != R.OPERATIONAL]}


@router.get("/api/reach/notify/rules")
def notify_rules(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    return ok(rules_view(ctx(request)))


@router.put("/api/reach/notify/rules/{key}")
async def notify_rule_put(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request)
    if b is None:
        return err("The request body isn't valid.", 400)
    if key not in c.notifier.rules()["rules"]:
        return err("Not found.", 404)
    _, changes, e = c.notify_rules.put(key, b)
    if e:
        return err(e, 400)
    if changes:
        audit(request, "monitoring.rule.edit", key, json.dumps(changes))
        c.notify_log.add(component=key, direction="config", kind="rule", status="changed", note=f"Health rule '{key}' edited: {', '.join(changes)}")
        _rescore_pods(c)
    return ok(rules_view(c))


def _rescore_pods(c):
    snap = getattr(c, "tree_snapshot", None)
    if snap is not None:
        snap.rescore()  # pod Health follows the saved rule straight away


@router.delete("/api/reach/notify/rules/{key}")
def notify_rule_reset(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    if key != "all" and key not in c.notifier.rules()["rules"]:
        return err("Not found.", 404)
    field = request.query_params.get("field") or None
    if field is not None and (key == "all" or field not in R_EDITABLE()):
        return err("Unknown field.", 400)
    c.notify_rules.reset(None if key == "all" else key, field)
    what = f"{key}.{field}" if field else key
    audit(request, "monitoring.rule.reset", what, "back to monitoring_rules.json")
    c.notify_log.add(component=key, direction="config", kind="rule", status="reset", note=f"Health rule '{what}' reset to the shipped file.")
    _rescore_pods(c)
    return ok(rules_view(c))


@router.get("/api/reach/notify/how")
def notify_how(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    from ..notify.explain import how
    h = how(ctx(request))
    h["canRunChecks"] = allowed(request, P.SETTINGS_WRITE) or allowed(request, P.HEALTH_CHECKS_RUN)
    return ok(h)


@router.get("/api/reach/notify/how.md")
def notify_how_md(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    from ..notify.explain import how, markdown
    return Response(markdown(how(ctx(request))), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": 'inline; filename="mon-how-it-works.md"'})


def R_EDITABLE():  # noqa: N802
    from ..notify import rules as R
    return R.EDITABLE


# ---------------------------------------------------------------- Teams notification rules
def _rules_view(c):
    from ..notify.monitoring import nodes_of
    from ..notify.teams_rules import alarm_type
    from ..reach.alarm_store import ALL
    rows = c.teams_rules.rows()
    opts = {r["key"]: set(r["scope"]) for r in rows}
    pods = set()
    try:
        since = c.clock.utc_now() - dt.timedelta(days=7)
        for a in c.alarm_store.list(ALL, None, since, 5000):
            typ = alarm_type(a)
            if a.get("podName"):
                pods.add(a["podName"])
            if typ in opts:
                opts[typ].update(x for x in (a.get("podName"), a.get("objectName")) if x)
    except Exception:  # noqa: BLE001
        pass
    n = c.notifier
    try:
        for t in n.tiles():
            for x in nodes_of(t, n.pods_for(t, n.pods or [])):
                opts.get("monitoring:" + t["key"], set()).update(v for v in (x.get("name"), x.get("pod")) if v)
        pods.update((p.get("infra") or {}).get("podName") for p in n.pods or [] if (p.get("infra") or {}).get("podName"))
    except Exception:  # noqa: BLE001
        pass
    try:
        cfg = c.critical_config()
        opts["critical-pools"].update(x.get("name") for x in cfg.get("resolved") or [] if x.get("name"))
        opts["critical-pools"].update(str(x) for x in cfg.get("names") or [] if x)
    except Exception:  # noqa: BLE001
        pass
    try:
        opts["compliance-cve"].update(it["name"] for _k, it, _a in c.compliance._items(int(time.time())) if it.get("name"))  # noqa: SLF001
    except Exception:  # noqa: BLE001
        pass
    for k in opts:
        if k != "critical-pools":
            opts[k] |= pods
    s = c.notify_settings.get()
    hooks = [{"id": h["id"], "name": h["name"], "enabled": bool(h.get("enabled", True))} for h in c.notify_settings.webhooks(s)]
    return {"rules": [dict(r, options=sorted(opts.get(r["key"]) or [], key=str.lower)[:300]) for r in rows], "webhooks": hooks,
            "repeatDefault": int(s.get("teamsRepeatMin", 30) or 0), "teamsEnabled": bool(s.get("teamsEnabled"))}


@router.get("/api/reach/notify/teams-rules")
async def teams_rules_get(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    return ok(await asyncio.to_thread(_rules_view, ctx(request)))


@router.put("/api/reach/notify/teams-rules/{key}")
async def teams_rules_put(key: str, request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    b = await raw_body(request)
    if b is None:
        return err("Invalid body.", 400)
    rule, e = c.teams_rules.save(key, b)
    if e:
        return err(e, 404 if e == "Not found." else 400)
    audit(request, "teams.rule.edit", key, json.dumps({k: rule.get(k) for k in ("enabled", "severity", "webhooks", "repeatMin", "scope")}))
    return ok(await asyncio.to_thread(_rules_view, c))


@router.post("/api/reach/notify/teams-rules/{key}/test")
async def teams_rules_test(key: str, request: Request):
    """A [TEST] message for one rule to each of its webhooks. Never posts to Monitoring."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    c = ctx(request)
    res, e = await asyncio.to_thread(c.alarm_teams.test, key, who(request))
    if e:
        return err(e, 404 if e == "Not found." else 400)
    audit(request, "teams.rule.test", key, ", ".join(f"{x.get('webhook')} ({x.get('status')})" for x in res))
    return ok({"results": res})
