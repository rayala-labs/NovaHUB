"""App sign-in (local accounts and directory), first-run setup and self-service password change."""
from __future__ import annotations

import asyncio
import urllib.parse
from dataclasses import replace

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from ..security import passwords as PW
from ..security.admin_cli import setup_hint
from ..security.authz import user_view
from ..security.identity_store import ADMIN_USER
from ..security.oidc import OidcError
from ..security.sessions import AppPrincipal
from ..security.signin import STATUS
from ..web import MAX_SIGNIN_BODY, body, err, is_https, is_local, ok, remote

router = APIRouter()
HZ = "hd_sid"


def ctx(request):
    return request.app.state.ctx


async def end_horizon(request, resp, c):
    hsid = request.cookies.get(HZ)
    hs = c.horizon_sessions.get(hsid)
    if hs:
        c.horizon_sessions.remove(hsid)
        try:
            await asyncio.wait_for(c.horizon.logout(hs.server, hs.access_token), 5)
        except Exception:  # noqa: BLE001
            pass
    if hsid is not None:
        resp.delete_cookie(HZ, path="/")


async def start_session(request, resp, c, principal):
    await c.user_brokers.lock(request.cookies.get(c.auth_options.cookie_name))
    c.app_sessions.remove(request.cookies.get(c.auth_options.cookie_name))
    await end_horizon(request, resp, c)
    sid = c.app_sessions.create(principal)
    resp.set_cookie(c.auth_options.cookie_name, sid, path="/", httponly=True, secure=is_https(request), samesite="strict")


@router.get("/api/app/auth/status")
def status(request: Request):
    c = ctx(request)
    o = c.auth_options
    access = c.authz.resolve(request)
    oidc_cfg, oidc_maps = c.identity.oidc_config(), c.identity.oidc_role_mappings()
    oidc_ready = c.oidc.configured(oidc_cfg, oidc_maps)
    return ok({"setupRequired": c.identity.setup_required, "setupAllowedHere": not o.setup_from_localhost_only or is_local(request),
               "signedIn": access is not None, "user": user_view(access) if access else None,
               "directory": {"enabled": c.directory.enabled},  # no domain name before sign-in
               "oidc": {"enabled": oidc_ready, "loginUrl": "/api/app/auth/oidc/start" if oidc_ready else None},
               "minPasswordLength": o.min_password_length,
               "lockout": {"maxFailedAttempts": o.max_failed_attempts, "lockoutMinutes": o.lockout_minutes}})


@router.post("/api/app/auth/setup")
async def setup(request: Request):
    c = ctx(request)
    o = c.auth_options
    if not c.identity.setup_required:
        return err("Setup is already done. Sign in instead.", 409)
    if o.setup_from_localhost_only and not is_local(request):
        return err("First-run setup only works on the server itself. Open the app at http://localhost on that server, "
                   f"or run {setup_hint()}.", 403)
    b = await body(request, limit=MAX_SIGNIN_BODY)
    pw, confirm = b.str("password"), b.str("confirm")
    if pw != confirm:
        return err("The two passwords don't match.")
    errors = PW.validate(pw, ADMIN_USER, o.min_password_length)
    if errors:
        return err(" ".join(errors), errors=errors)
    if not c.identity.complete_setup(PW.hash_password(pw, o.pbkdf2_iterations), "setup@" + remote(request)):
        return err("Setup is already done. Sign in instead.", 409)
    admin = c.identity.find_user(ADMIN_USER)
    resp = ok({"ok": True})
    await start_session(request, resp, c, AppPrincipal(admin["username"], admin["displayName"], "local", admin["id"], ()))
    return resp


@router.post("/api/app/auth/login")
async def login(request: Request):
    from starlette.concurrency import run_in_threadpool
    c = ctx(request)
    retry = c.login_throttle.attempt(remote(request))
    if retry:
        response = err("Too many sign-in requests. Try again shortly.", 429)
        response.headers["Retry-After"] = str(retry)
        return response
    b = await body(request, limit=MAX_SIGNIN_BODY)
    outcome, principal, error = await run_in_threadpool(c.signin.sign_in, b.str("username"), b.str("password"))
    if outcome != "success":
        return err(error, STATUS.get(outcome, 401), locked=outcome == "locked")
    resp = ok({"ok": True, "mustChangePassword": principal.must_change_password})
    await start_session(request, resp, c, principal)
    return resp


@router.get("/api/app/auth/oidc/start")
async def oidc_start(request: Request):
    c = ctx(request)
    retry = c.login_throttle.attempt(remote(request))
    if retry:
        response = err("Too many sign-in requests. Try again shortly.", 429)
        response.headers["Retry-After"] = str(retry)
        return response
    cfg, mappings = c.identity.oidc_config(), c.identity.oidc_role_mappings()
    if not c.oidc.configured(cfg, mappings):
        return err("Microsoft sign-in is not enabled.", 404)
    try:
        metadata = await c.oidc.metadata(cfg)
        url, txid = c.oidc.begin(cfg, metadata)
    except OidcError as ex:
        c.identity.audit("system", "signin.oidc.failed", "Microsoft Entra", str(ex))
        return err(str(ex), 503)
    response = RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})
    response.set_cookie("hd_oidc", txid, path="/api/app/auth/oidc", max_age=600, httponly=True,
                        secure=True, samesite="lax")
    return response


@router.get("/api/app/auth/oidc/callback")
async def oidc_callback(request: Request):
    c = ctx(request)
    cfg, mappings = c.identity.oidc_config(), c.identity.oidc_role_mappings()
    target = str(cfg.get("publicBaseUrl") or "").rstrip("/") + "/"
    if not c.oidc.configured(cfg, mappings):
        response = RedirectResponse(
            target + "?oidcError=" + urllib.parse.quote("Microsoft sign-in is not enabled.") + "#/",
            302, headers={"Cache-Control": "no-store"},
        )
        response.delete_cookie("hd_oidc", path="/api/app/auth/oidc")
        return response
    try:
        provider_error = request.query_params.get("error")
        if provider_error:
            raise OidcError("Microsoft sign-in was cancelled or denied.")
        tx = c.oidc.consume(request.cookies.get("hd_oidc"), request.query_params.get("state"))
        metadata = await c.oidc.metadata(cfg)
        principal = await c.oidc.exchange(cfg, metadata, tx, request.query_params.get("code") or "")
        response = RedirectResponse(target + "#/", status_code=302, headers={"Cache-Control": "no-store"})
        await start_session(request, response, c, principal)
    except OidcError as ex:
        c.identity.audit("system", "signin.oidc.denied", "Microsoft Entra", str(ex))
        response = RedirectResponse(target + "?oidcError=" + urllib.parse.quote(str(ex)[:240]) + "#/", status_code=302,
                                    headers={"Cache-Control": "no-store"})
    response.delete_cookie("hd_oidc", path="/api/app/auth/oidc")
    return response


@router.post("/api/app/auth/logout")
async def logout(request: Request):
    c = ctx(request)
    await c.user_brokers.lock(request.cookies.get(c.auth_options.cookie_name))
    c.app_sessions.remove(request.cookies.get(c.auth_options.cookie_name))
    resp = ok({"ok": True})
    await end_horizon(request, resp, c)
    resp.delete_cookie(c.auth_options.cookie_name, path="/")
    return resp


@router.post("/api/app/auth/password")
async def change_password(request: Request):
    c = ctx(request)
    o = c.auth_options
    access = c.authz.resolve(request)
    if access is None:
        return err("Sign in to Nova Hub first.", 401, appSignIn=True)
    p = access.principal
    if not p.is_local or p.local_user_id is None:
        # 403 + audit; a domain session can never set a local password, its own or anyone's.
        c.identity.audit(p.username, "localuser.denied", p.username, "Password change refused: the password is managed in Active Directory.")
        return err("Your password is managed in Active Directory.", 403, code="managed_in_ad")
    b = await body(request, limit=MAX_SIGNIN_BODY)
    cur, new = b.str("currentPassword"), b.str("newPassword")
    user = c.identity.get_user(p.local_user_id)
    if user is None or not PW.verify(cur, c.identity.password_hash_of(p.local_user_id)):
        return err("Current password is wrong.")
    if new == cur:
        return err("Pick a new password that differs from the current one.")
    errors = PW.validate(new, user["username"], o.min_password_length)
    if errors:
        return err(" ".join(errors), errors=errors)
    c.identity.set_password(p.local_user_id, PW.hash_password(new, o.pbkdf2_iterations), False, user["username"], self_service=True)
    sid = request.cookies.get(o.cookie_name)
    c.app_sessions.remove_local_user(p.local_user_id, except_sid=sid)
    if sid:
        c.app_sessions.replace(sid, replace(p, must_change_password=False))
    return ok({"ok": True})
