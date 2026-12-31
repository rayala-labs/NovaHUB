"""Monitoring › Compliance. Viewing needs reach.config.read (or settings.write); every change needs settings.write and is audited."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request

from ..security import permissions as P
from ..security.authz import app_user
from ..web import CI, body, err, ok, unauthorized
from .reach import ctx, guard

router = APIRouter()


def _svc(request):
    return getattr(ctx(request), "compliance", None)


def _writer(request):
    by = app_user(request)
    return None if by is None or not (by.username or "").strip() else by.username


def _audit(request, by, action, target, detail=""):
    try:
        ctx(request).identity.audit(by, action, target, detail[:1500])
    except Exception:  # noqa: BLE001
        pass


@router.get("/api/compliance")
async def get_compliance(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    return ok(await asyncio.to_thread(svc.view))


@router.get("/api/compliance/lookup")
async def lookup(request: Request, id: str = ""):
    """Search one CVE by id (any vendor): what it is and which of our components it hits. Only the CVE id leaves the Hub."""
    if (r := guard(request, P.REACH_CONFIG_READ, P.SETTINGS_WRITE)):
        return r
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    res, e = await asyncio.to_thread(svc.lookup, id)
    if e:
        return err(e, 400)
    return ok(res)


@router.put("/api/compliance/watch")
async def put_watch(request: Request):
    """Keep a searched CVE on the CVEs list (read again on every refresh)."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    cid = str((CI(await body(request) or {})).get("id") or "").strip().upper()
    res, e = await asyncio.to_thread(svc.watch, cid, by)
    if e:
        return err(e, 400)
    _audit(request, by, "compliance.watch.add", cid, "kept on the CVEs list")
    return ok(res)


@router.delete("/api/compliance/watch")
def delete_watch(request: Request, id: str = ""):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    hit = svc.unwatch(id)
    if hit is None:
        return err("Not found.", 404)
    _audit(request, by, "compliance.watch.remove", hit["cve"], "removed from the CVEs list")
    return ok({"removed": hit["cve"]})


@router.put("/api/compliance/note")
async def put_note(request: Request):
    """Notes on one CVE: the change made to fix it and additional notes. Both empty removes them."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    d = CI(await body(request) or {})
    row, e = svc.store.set_note(d, by)
    if e:
        return err(e, 400)
    cid = str(d.get("cve") or "").strip().upper()
    _audit(request, by, "compliance.note", cid, f"change: {row['change'] or '-'}; notes: {row['notes'] or '-'}" if row else "notes removed")
    return ok({"cve": cid, "note": svc.note_view(row)})


@router.put("/api/compliance/settings")
async def put_settings(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    cfg, e = svc.save_config(CI(await body(request) or {}), by)
    if e:
        return err(e, 400)
    _audit(request, by, "compliance.settings", "Compliance", f"vendor feeds {'on' if cfg['feeds'] else 'off'}")
    return ok(cfg)


def _check(svc):
    svc.checking = False
    return svc.check()


@router.post("/api/compliance/refresh")
async def refresh(request: Request):
    """The daily check now (components, feeds when on, CVE match, Teams) in the background; the page polls for the result."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    c, svc = ctx(request), _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    go, why = svc.refresh_allowed()
    if not go:
        return err(why, 409)
    svc.checking = True
    c.compliance_task = asyncio.get_running_loop().create_task(asyncio.to_thread(_check, svc))
    _audit(request, by, "compliance.refresh", "Compliance", "check now")
    return ok({"started": True})


@router.post("/api/compliance/catalog")
async def add_catalog(request: Request):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    row, e = svc.store.add_catalog(CI(await body(request) or {}), by)
    if e:
        return err(e, 400)
    _audit(request, by, "compliance.latest.add", "Compliance latest " + row["product"],
           f"{row['version']} build={row['build'] or '-'} model={row['model'] or '-'} released={row['released'] or '-'}")
    return ok(row)


@router.delete("/api/compliance/catalog/{rid}")
def delete_catalog(request: Request, rid: int):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    hit = svc.store.delete_catalog(rid)
    if hit is None:
        return err("Not found.", 404)
    _audit(request, by, "compliance.latest.delete", "Compliance latest " + hit["product"], f"{hit['version']} build={hit['build'] or '-'} removed")
    return ok({"deleted": rid})


@router.put("/api/compliance/decision")
async def put_decision(request: Request):
    """Fixed in <version / build> (from the vendor advisory) or Not affected (with a reason) for one CVE on one product."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    d, e = svc.store.set_decision(CI(await body(request) or {}), by)
    if e:
        return err(e, 400)
    what = f"fixed in {d['version']}{' build ' + d['build'] if d['build'] else ''}" if d["state"] == "fixed_in" else "not affected"
    _audit(request, by, "compliance.decision", f"{d['cve']} {d['product']}", what + (f"; {d['note']}" if d["note"] else ""))
    return ok(d)


@router.delete("/api/compliance/decision")
def delete_decision(request: Request, cve: str = "", product: str = ""):
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    if (by := _writer(request)) is None:
        return unauthorized()
    svc = _svc(request)
    if svc is None:
        return err("Compliance is unavailable.", 503)
    hit = svc.store.clear_decision(cve, product)
    if hit is None:
        return err("Not found.", 404)
    _audit(request, by, "compliance.decision.clear", f"{hit['cve']} {hit['product']}", f"{hit['state']} removed")
    return ok({"cleared": True})
