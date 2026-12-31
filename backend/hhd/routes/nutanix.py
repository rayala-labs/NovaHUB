"""Nutanix page data, and Settings > Monitored components > Prism Central. The password stays in the credential set."""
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


def _writer(request):
    by = app_user(request)
    return None if by is None or not (by.username or "").strip() else by.username


@router.get("/api/reach/nutanix")
def nutanix_data(request: Request):
    """Clusters, AHV hosts, VMs, storage and alerts from the last read. Never calls Prism Central."""
    if (r := _guard(request, P.INFRASTRUCTURE_READ)):
        return r
    return ok(_ctx(request).nutanix.data())


@router.get("/api/app/nutanix")
def get_nutanix(request: Request):
    if (r := _guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    return ok(_ctx(request).nutanix.view())


@router.put("/api/app/nutanix")
async def put_nutanix(request: Request):
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = _writer(request)
    if by is None:
        return unauthorized()
    c = _ctx(request)
    item, e = c.nutanix.save(CI(await body(request) or {}), by, c.clock.utc_now())
    if e:
        return err(e, 400)
    c.identity.audit(by, "nutanix.update", "Prism Central read",
                     f"{'on' if item['enabled'] else 'off'}; interval={item['readIntervalSeconds']}s; timeout={item['timeoutSeconds']}s")
    return ok(c.nutanix.view())


@router.post("/api/app/nutanix/read")
async def read_nutanix(request: Request):
    """One read-only pass of every monitored Prism Central now, then the status per Prism Central."""
    if (r := _guard(request, P.COMPONENTS_WRITE)):
        return r
    by = _writer(request)
    if by is None:
        return unauthorized()
    c = _ctx(request)
    if not c.nutanix.enabled():
        return err("Turn the Prism Central read on first.", 400)
    c.identity.audit(by, "nutanix.read", "Prism Central read", "read now")
    await c.nutanix.read_now()
    return ok(c.nutanix.view())
