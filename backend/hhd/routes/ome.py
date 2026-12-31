"""Settings > Monitored components > Dell OME. The password stays in the credential set."""
from __future__ import annotations

from fastapi import APIRouter, Request

from ..security import permissions as P
from ..security.authz import app_user
from ..web import CI, body, err, ok, unauthorized

router = APIRouter()


def _ctx(request):
    return request.app.state.ctx


def _guard(request, *perms):
    return _ctx(request).authz.require_any(request, *perms)


@router.get("/api/app/dell-ome")
def get_dell_ome(request: Request):
    if (r := _guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    c = _ctx(request)
    svc = getattr(c.infra, "dell_ome", None)
    if svc is None:
        return err("Dell OME is unavailable.", 503)
    sets = [{"id": s["id"], "name": s["name"], "hasPassword": bool(s.get("hasPassword"))}
            for s in c.components_store.list_sets() if s.get("kind") != "apikey"] if hasattr(c.components_store, "list_sets") else []
    return ok({"omes": svc.view(), "credentialSets": sets})


@router.put("/api/app/dell-ome")
async def put_dell_ome(request: Request):
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = app_user(request)
    if by is None or not (by.username or "").strip():
        return unauthorized()
    c = _ctx(request)
    svc = getattr(c.infra, "dell_ome", None)
    if svc is None:
        return err("Dell OME is unavailable.", 503)
    before = {x["id"] for x in svc.entries()}
    doc, e = svc.save(CI(await body(request) or {}), by.username, c.clock.utc_now())
    if e:
        return err(e, 400)
    for gone in before - {x["id"] for x in svc.entries()}:
        c.relays.forget_component("ome:" + gone, ("dell-ome",))
    summary = ", ".join(f"{x['name']} ({x['env'] or 'any'}) {'on' if x['enabled'] else 'off'}" for x in doc["omes"]) or "none"
    c.identity.audit(by.username, "dellome.update", "Dell OME", summary[:1500])
    return ok({"omes": svc.view()})


@router.get("/api/app/vcenter-direct")
def get_vcenter_direct(request: Request):
    """Settings > Monitored components > vCenters > vCenter read (on/off, interval, iDRAC link) and last read per vCenter."""
    if (r := _guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    svc = getattr(_ctx(request).infra, "vc_direct", None)
    if svc is None:
        return err("vCenter read is unavailable.", 503)
    return ok(svc.view())


@router.put("/api/app/vcenter-direct")
async def put_vcenter_direct(request: Request):
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = _writer(request)
    if by is None:
        return unauthorized()
    c = _ctx(request)
    svc = getattr(c.infra, "vc_direct", None)
    if svc is None:
        return err("vCenter read is unavailable.", 503)
    item, e = svc.save(CI(await body(request) or {}), by, c.clock.utc_now())
    if e:
        return err(e, 400)
    c.identity.audit(by, "vcenterdirect.update", "vCenter read",
                     f"{'on' if item['enabled'] else 'off'}; interval={item['readIntervalSeconds']}s; timeout={item['timeoutSeconds']}s; "
                     f"idrac={'set' if item['idracUrlTemplate'] else 'none'}")
    return ok(svc.view())


@router.post("/api/app/vcenter-direct/read")
async def read_vcenter_direct(request: Request):
    """One read of every monitored vCenter now (read-only SOAP), then the per-vCenter status."""
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = _writer(request)
    if by is None:
        return unauthorized()
    c = _ctx(request)
    svc = getattr(c.infra, "vc_direct", None)
    if svc is None:
        return err("vCenter read is unavailable.", 503)
    if not svc.enabled():
        return err("Turn the vCenter read on first.", 400)
    await svc.read_now()
    c.identity.audit(by, "vcenterdirect.read", "vCenter read", "read now")
    return ok(svc.view())


def _writer(request):
    """The signed-in name for the audit log, or None (the caller answers 401)."""
    by = app_user(request)
    return None if by is None or not (by.username or "").strip() else by.username


@router.post("/api/app/dell-ome/test")
async def test_dell_ome(request: Request):
    """Sign in and list the servers with the form's values. Nothing is saved."""
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = _writer(request)
    if by is None:
        return unauthorized()
    c = _ctx(request)
    svc = getattr(c.infra, "dell_ome", None)
    if svc is None:
        return err("Dell OME is unavailable.", 503)
    raw = CI(await body(request) or {})
    res = await svc.test(raw)
    c.identity.audit(by, "dellome.test", "Dell OME " + str(raw.get("name") or raw.get("baseurl") or "")[:60], res["message"][:500])
    return ok(res)


@router.get("/api/app/dell-ome/certificate")
async def dell_ome_certificate(request: Request, id: str = ""):
    """The certificate the saved OME presents now (read-only handshake) for View & trust."""
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    svc = getattr(_ctx(request).infra, "dell_ome", None)
    if svc is None:
        return err("Dell OME is unavailable.", 503)
    info, e, st = await svc.certificate(id)
    return err(e, st) if e else ok(info)


@router.post("/api/app/dell-ome/trust")
async def trust_dell_ome(request: Request):
    """Pins exactly the SHA-256 the user reviewed. Audited."""
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = _writer(request)
    if by is None:
        return unauthorized()
    c = _ctx(request)
    svc = getattr(c.infra, "dell_ome", None)
    if svc is None:
        return err("Dell OME is unavailable.", 503)
    b = await body(request) or {}
    item, e, st = await svc.trust(str(b.get("id") or ""), b.get("sha256"), by, c.clock.utc_now())
    if e:
        return err(e, st)
    pin = item.get("pin") or {}
    c.identity.audit(by, "dellome.cert.trust", "Dell OME " + item["name"], f"sha256={pin.get('sha256')}; subject={pin.get('subject')}")
    return ok(item)


@router.delete("/api/app/dell-ome/trust")
def untrust_dell_ome(request: Request, id: str = ""):
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = _writer(request)
    if by is None:
        return unauthorized()
    c = _ctx(request)
    svc = getattr(c.infra, "dell_ome", None)
    if svc is None:
        return err("Dell OME is unavailable.", 503)
    before = next((e for e in svc.entries() if e["id"] == id and e.get("pin")), None)
    item, e, st = svc.untrust(id, by, c.clock.utc_now())
    if e:
        return err(e, st)
    if before:
        c.identity.audit(by, "dellome.cert.untrust", "Dell OME " + item["name"], f"sha256={before['pin']['sha256']} removed")
    return ok(item)
