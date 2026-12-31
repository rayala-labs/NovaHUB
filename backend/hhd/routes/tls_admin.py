"""Settings > Certificate. Local accounts with the built-in Administrator role only (checked here, server-side)."""
from __future__ import annotations

import os

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from .. import tlscert as T
from .. import tlslinux as TL
from .. import tlsvalidate as TV
from ..security import permissions as P
from ..security.authz import ACCESS_KEY, app_user
from ..security.identity_store import ADMIN_ROLE
from ..web import body, err, ok

router = APIRouter()
BASE = "/api/app/admin/tls"


def ctx(request):
    return request.app.state.ctx


def is_cert_admin(access) -> bool:
    return bool(access and access.principal.is_local and any(r.get("id") == ADMIN_ROLE for r in access.roles))


def cert_guard(request: Request, what: str):
    if (r := ctx(request).authz.require_any(request, P.USERS_MANAGE)):
        return r
    if not is_cert_admin(getattr(request.state, ACCESS_KEY, None)):
        me = app_user(request)
        ctx(request).identity.audit(me.username if me else "unknown", "tls.denied", "TLS certificate",
                                    f"{what} refused: only a local Administrator can change the certificate.")
        return err("Only a local administrator can change the certificate.", 403, code="local_admin_only")
    return None


def _actor(request):
    u = app_user(request)
    return u.username if u else "unknown"


def _paths(request):
    return T.paths(ctx(request))


@router.get(BASE)
async def get_tls(request: Request):
    if (r := cert_guard(request, "view")):
        return r
    p = _paths(request)
    st = await run_in_threadpool(T.audit_outcome, p, ctx(request).identity)
    return ok({**T.current(p), "hosts": T.host_names(request), "status": T.status_view(st)})


@router.get(BASE + "/store")
async def get_store(request: Request):
    if (r := cert_guard(request, "list")):
        return r
    if os.name != "nt":  # no Windows certificate store on the appliance; PEM is uploaded instead
        return ok({"certificates": []})
    certs, e = await run_in_threadpool(T.store_list)
    return err(e, 502) if e else ok({"certificates": certs})


async def _checked(request: Request):
    b = await body(request)
    choice, e = T.parse_choice(b)
    if e:
        return None, None, None, err(e, 400)
    if choice.source == "pem":  # Linux appliance
        if os.name == "nt":
            return choice, None, None, err("On Windows, choose a certificate from the store or a PFX file.", 400)
        try:
            info, checks = await run_in_threadpool(TV.check_pair, choice.pem_cert, choice.pem_key, T.host_names(request))
        except TV.TlsError as ex:
            return choice, None, None, err(str(ex), 400)
        return choice, info, checks, None
    if os.name != "nt":
        return choice, None, None, err("On this appliance, upload a PEM certificate and key.", 400)
    info, e = await run_in_threadpool(T.inspect, choice)
    if e:
        return choice, None, None, err(e, 400)
    checks = T.evaluate(info, T.host_names(request))
    return choice, info, checks, None


@router.post(BASE + "/check")
async def post_check(request: Request):
    if (r := cert_guard(request, "check")):
        return r
    choice, info, checks, r = await _checked(request)
    if r:
        return r
    return ok({"certificate": T.public_cert(info), "checks": checks, "canApply": T.can_apply(checks)})


@router.post(BASE + "/apply")
async def post_apply(request: Request):
    if (r := cert_guard(request, "change")):
        return r
    choice, info, checks, r = await _checked(request)
    if r:
        return r
    c = ctx(request)
    who = _actor(request)
    if not T.can_apply(checks):
        bad = ", ".join(f"{x['label']} {x['detail']}" for x in checks if x["level"] == "error")
        c.identity.audit(who, "tls.change.refused", info.get("subject") or "TLS certificate", f"{choice.source} {info.get('thumbprint')}: {bad}"[:1500])
        return err("The certificate didn't pass the checks.", 400, checks=checks)
    if choice.source == "pem":
        st, e, code = await run_in_threadpool(TL.submit_pem, _paths(request), choice, info, who)
    else:
        st, e, code = await run_in_threadpool(T.submit, _paths(request), choice, info, who)
    warn = ", ".join(x["label"] for x in checks if x["level"] == "warn")
    c.identity.audit(who, "tls.change.requested" if not e else "tls.change.failed", info.get("subject") or "TLS certificate",
                     (f"{choice.source} {info.get('thumbprint')}" + (f"; warnings: {warn}" if warn else "") + (f"; {e}" if e else ""))[:1500])
    return err(e, code) if e else ok({"status": T.status_view(st)}, 202)
