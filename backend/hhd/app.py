"""FastAPI application: static UI, the app sign-in gate, every /api route, SPA fallback and the background pollers."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import mimetypes
import os
import time

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.gzip import GZipMiddleware

from .perf import JOBS, ETagMiddleware, loop_lag_sampler, precompressed
from .branding import PRODUCT_NAME
from .routes import app_admin, app_auth, backup as backup_routes, directory, horizon, reach, support as support_routes, tls_admin
from .routes import notify as notify_routes
from .routes import refresh as refresh_routes
from .routes import dash
from .routes import activity as activity_routes
from .routes import push as push_routes
from .routes import le as le_routes
from .routes import nutanix as nutanix_routes
from .routes import ome as ome_routes
from .routes import about as about_routes
from .routes import compliance as compliance_routes
from .routes import ha as ha_routes
from .routes import helpdesk as helpdesk_routes
from .routes import relay as relay_routes
from .security.authz import ENDPOINT_CHECKED, EXEMPT, MUST_CHANGE, UNAUTH, required_permission
from .web import BadBody, BodyTooLarge, err

mimetypes.add_type("application/manifest+json", ".webmanifest")

log = logging.getLogger("hhd")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_web_root(env=os.environ):
    for cand in (env.get("HHD_WEB_ROOT"), os.path.join(HERE, "wwwroot"), os.path.join(HERE, "..", "web", "dist")):
        if cand and os.path.isfile(os.path.join(cand, "index.html")):
            return os.path.abspath(cand)
    return None


class AccessGate(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        ha = getattr(request.app.state.ctx, "ha", None)
        if ha is not None and ha.is_standby and standby_blocked(request.url.path):
            return JSONResponse({"error": "This Hub is the standby node. Use the active node.", "standby": True,
                                 "activeUrl": ha.cfg()["peerUrl"]}, 503)
        need = required_permission(request.method, request.url.path)
        if need == EXEMPT:
            return await call_next(request)
        authz = request.app.state.ctx.authz
        if need == ENDPOINT_CHECKED:
            access = authz.resolve(request)
            if access is None:
                return JSONResponse(UNAUTH, 401)
            if access.principal.must_change_password:
                return JSONResponse(MUST_CHANGE, 403)
            return await call_next(request)
        outcome, _ = authz.authorize(request, need)
        if outcome == "allowed":
            return await call_next(request)
        if outcome == "unauthenticated":
            return JSONResponse(UNAUTH, 401)
        if outcome == "mustchange":
            return JSONResponse(MUST_CHANGE, 403)
        return JSONResponse({"error": "You don't have permission for this.", "permission": need}, 403)


async def _maintenance_ticker(ctx, every=30):
    """Starts and completes scheduled Monitoring maintenance windows on time, and re-sends each Monitoring tile's status on its
    send schedule. Posts only when the master Sending toggle (and the tile toggle) is on; otherwise maintenance payloads are
    logged as staged and scheduled sends are skipped."""
    while True:
        await asyncio.sleep(every)
        try:
            with JOBS.track("Monitoring maintenance tick"):
                await asyncio.to_thread(ctx.notifier.tick)
        except Exception as ex:  # noqa: BLE001
            logging.getLogger("hhd.notify").warning("Maintenance tick failed (nothing sent): %s", type(ex).__name__)
        try:
            with JOBS.track("Monitoring scheduled send"):
                await asyncio.to_thread(ctx.notifier.scheduled)
        except Exception as ex:  # noqa: BLE001
            logging.getLogger("hhd.notify").warning("Scheduled Monitoring send failed: %s", type(ex).__name__)
        try:
            from .reach.pod_usage import tick_pod_usage_schedule
            with JOBS.track("Pod usage Teams schedule"):
                await asyncio.to_thread(tick_pod_usage_schedule, ctx)
        except Exception as ex:  # noqa: BLE001
            logging.getLogger("hhd.notify").warning("Pod usage scheduled Teams post failed: %s", type(ex).__name__)


async def _status_page_poller(ctx, every=15):
    """Optional Monitoring health poll (Settings > Monitoring 'Monitoring poll', default off = score on the alarm poll). Read-only."""
    last = 0.0
    while True:
        await asyncio.sleep(every)
        try:
            sec = int((ctx.notifier.cfg() or {}).get("statusPagePollSeconds") or 0)
            if sec <= 0 or asyncio.get_running_loop().time() - last < sec:
                continue
            last = asyncio.get_running_loop().time()
            polled, failed, why = await ctx.alarm_engine().poll_status_page()
            if polled or failed:
                await asyncio.to_thread(ctx.notifier.observe, polled, failed, "mon-poll")
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            logging.getLogger("hhd.notify").warning("Monitoring poll failed (nothing sent): %s", type(ex).__name__)


STANDBY_ALLOWED = ("/api/app/", "/api/ha/", "/api/settings/ha", "/api/about")
STANDBY_EXACT = ("/api/health", "/api/settings/client-config", "/api/app")


def standby_blocked(path: str) -> bool:
    p = (path or "").rstrip("/").lower()
    if not p.startswith("/api/") and p != "/api":
        return False
    return not (p in STANDBY_EXACT or p.startswith(STANDBY_ALLOWED))


def background_jobs(ctx, role: str) -> list:
    """(name, coroutine factory) started by the lifespan. A standby node runs no poller, collector or sender."""
    jobs = [("loop lag", loop_lag_sampler)]
    if getattr(ctx, "ha", None) is not None:
        jobs.append(("ha", lambda: _ha_loop(ctx)))
    if role in ("standby", "decommissioned"):
        return jobs
    for name, p in (("alarm poller", ctx.alarm_poller()), ("component poller", ctx.component_poller())):
        jobs.append((name, p.run))
    if getattr(ctx, "view_cache", None) is not None:
        jobs.append(("view cache", ctx.view_cache.run))
    jobs.append(("maintenance", lambda: _maintenance_ticker(ctx)))
    if hasattr(ctx, "alarm_engine"):
        jobs.append(("monitoring poller", lambda: _status_page_poller(ctx)))
    for name, attr in (("svc monitor", "svc_monitor"), ("ad groups", "ad_groups_collector"), ("sid names", "sid_service"),
                       ("nutanix", "nutanix"), ("push", "push"), ("events db", "events_db"), ("le", "le"), ("compliance", "compliance")):
        if getattr(ctx, attr, None) is not None:
            jobs.append((name, getattr(ctx, attr).run))
    return jobs


def _ha_peer_hello(ctx):
    from .ha import HaError, PeerClient
    try:
        with PeerClient(ctx.ha, transport=getattr(ctx, "ha_transport", None), timeout=5.0) as p:
            return p.hello()
    except HaError:
        return None


def ha_startup_role(ctx) -> str:
    """An active node whose peer is active with a newer epoch (it was promoted while this node was down) starts as standby."""
    ha = getattr(ctx, "ha", None)
    if ha is None:
        return "single"
    if ha.role in ("active", "standby") and ha.paired:
        hello = _ha_peer_hello(ctx)
        if _ha_retire_if_removed(ctx, hello):
            return ha.role
        if ha.role == "active":
            ha.step_down_if_peer_newer(hello)
    from .routes.ha import finish_pending_retire
    finish_pending_retire(ctx)
    return ha.role


def _ha_retire_if_removed(ctx, hello) -> bool:
    """The other node removed this one while it was down or cut off: decommission here too."""
    if not ctx.ha.removed_by_peer(hello):
        return False
    from .routes.ha import retire_self
    logging.getLogger("hhd.ha").warning("HA: %s removed this node from the pair; decommissioning.", hello.get("node"))
    retire_self(ctx, f"peer:{hello.get('node') or '?'}")
    return True


async def _ha_loop(ctx, every=10):
    """Standby pulls a copy every SyncSeconds; active checks the peer every 60 s and steps down if it was promoted."""
    from .ha import WATCH_S, HaError, PeerClient
    ha = ctx.ha
    start_role, last_sync, last_watch = ha.role, 0.0, 0.0
    hlog = logging.getLogger("hhd.ha")
    while True:
        await asyncio.sleep(every)
        try:
            now = time.monotonic()
            if not ha.paired:
                continue
            if ha.role in ("active", "standby") and now - last_watch >= WATCH_S:
                last_watch = now
                hello = await asyncio.to_thread(_ha_peer_hello, ctx)
                if await asyncio.to_thread(_ha_retire_if_removed, ctx, hello):
                    from .routes.backup import _restart
                    _restart(ctx)
                    continue
                if ha.role == "active" and ha.step_down_if_peer_newer(hello):
                    from .routes.backup import _restart
                    ctx.identity.audit("ha", "ha.step-down", "Nova Hub", f"Peer {hello.get('node')} is active (epoch {hello.get('epoch')})")
                    _restart(ctx)
                    continue
            if ha.role == "standby" and start_role == "standby" and now - last_sync >= int(ha.cfg()["syncSeconds"]):
                last_sync = now

                def pull():
                    with PeerClient(ha, transport=getattr(ctx, "ha_transport", None)) as p:
                        return ha.sync_once(p)
                with JOBS.track("HA sync"):
                    await asyncio.to_thread(pull)
        except asyncio.CancelledError:
            raise
        except HaError as ex:
            hlog.warning("HA: %s", ex)
        except Exception as ex:  # noqa: BLE001
            hlog.warning("HA loop failed: %s", type(ex).__name__)


def is_client_reset(context) -> bool:
    """A browser that closes its connection makes the Windows Proactor loop log ConnectionResetError (WinError 10054) from
    _ProactorBasePipeTransport._call_connection_lost; that is noise, not an app error."""
    ex = (context or {}).get("exception")
    if not isinstance(ex, (ConnectionResetError, ConnectionAbortedError)):
        return False
    msg = str((context or {}).get("message") or "") + " " + repr((context or {}).get("handle") or "") + " " + repr((context or {}).get("transport") or "")
    return getattr(ex, "winerror", None) in (10053, 10054) or "_call_connection_lost" in msg or "Proactor" in msg


def install_reset_filter(loop) -> None:
    prev = loop.get_exception_handler()

    def handler(lp, context):
        if is_client_reset(context):
            logging.getLogger("hhd.http").debug("Client closed the connection: %s", context.get("exception"))
            return
        if prev is not None:
            prev(lp, context)
        else:
            lp.default_exception_handler(context)
    loop.set_exception_handler(handler)


def create_app(ctx, start_pollers: bool = True, web_root: str | None = None) -> FastAPI:
    tasks = []

    @contextlib.asynccontextmanager
    async def lifespan(app):
        with contextlib.suppress(Exception):
            install_reset_filter(asyncio.get_running_loop())
        if start_pollers:
            role = await asyncio.to_thread(ha_startup_role, ctx)
            if role == "standby":
                log.warning("High availability: this node is the standby. Polling, collectors and senders are off.")
            for _name, start in background_jobs(ctx, role):
                tasks.append(asyncio.create_task(start()))
        if ctx.identity.setup_required:
            from .security.admin_cli import setup_hint
            log.warning("App sign-in: the admin password isn't set. Finish setup at http://localhost:<port>/ on this server, "
                        "or run %s.", setup_hint())
        try:
            yield
        finally:
            for t in tasks:
                t.cancel()
            for t in tasks:
                with contextlib.suppress(BaseException):
                    await t

    app = FastAPI(title=PRODUCT_NAME, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.ctx = ctx

    @app.exception_handler(BadBody)
    async def bad_body(_request, _exc):
        return err("The request body or query string isn't valid.", 400)

    @app.exception_handler(BodyTooLarge)
    async def body_too_large(_request, _exc):
        return err("The request is too large.", 413)

    for m in (app_auth, app_admin, reach, notify_routes, refresh_routes, backup_routes, support_routes, horizon, helpdesk_routes, relay_routes, tls_admin, directory, dash, activity_routes, push_routes, le_routes, ome_routes, nutanix_routes, about_routes, compliance_routes, ha_routes):
        app.include_router(m.router)

    selected_root = web_root if web_root is not None else find_web_root(ctx.env)
    root = os.path.realpath(os.path.abspath(selected_root)) if selected_root else None

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"], include_in_schema=False)
    async def static_or_spa(path: str, request: Request):
        if path.lower().startswith("api/") or path.lower() == "api":
            return JSONResponse({"error": "Not found."}, 404)
        if request.method not in ("GET", "HEAD"):
            return JSONResponse({"error": "Method not allowed."}, 405)
        if not root:
            return Response("The web UI isn't built. Run npm run build in web/ or set HHD_WEB_ROOT.", 404, media_type="text/plain")
        full = os.path.realpath(os.path.abspath(os.path.join(root, path)))
        try:
            inside = os.path.commonpath((os.path.normcase(full), os.path.normcase(root))) == os.path.normcase(root)
        except ValueError:
            inside = False
        if inside and full != root and os.path.isfile(full):
            hashed = "/assets/" in full.replace("\\", "/")
            cache = "public, max-age=31536000, immutable" if hashed else "no-cache"
            src, enc = precompressed(full, request.headers.get("accept-encoding")) if hashed else (full, None)
            if enc is None:
                return FileResponse(full, headers={"Cache-Control": cache})
            mt = mimetypes.guess_type(full)[0] or "application/octet-stream"
            return FileResponse(src, media_type=mt, headers={"Cache-Control": cache, "Content-Encoding": enc, "Vary": "Accept-Encoding"})
        return FileResponse(os.path.join(root, "index.html"), headers={"Cache-Control": "no-cache"})

    # Middleware order: static files are served without a sign-in, then the gate, then endpoints.
    app.add_middleware(AccessGate)
    app.add_middleware(ETagMiddleware)
    app.add_middleware(GZipMiddleware, minimum_size=800, compresslevel=5)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        t0 = time.monotonic()
        resp = await call_next(request)
        took = time.monotonic() - t0
        if took >= 2.0 and request.url.path.startswith("/api/"):  # slow calls named in the log (path only, no query or user)
            logging.getLogger("hhd.slow").warning("Slow request: %s %s %.1f s -> %s", request.method, request.url.path, took, resp.status_code)
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and resp.status_code < 400 and getattr(ctx, "view_cache", None) is not None \
                and request.url.path.startswith("/api/") and not request.url.path.startswith(("/api/me/prefs", "/api/dash/")):
            ctx.view_cache.invalidate()
        if request.url.path.startswith("/api/") and getattr(ctx, "clock", None) is not None:
            # Zone of the server's "yyyy-MM-dd HH:mm CT" stamps; the browser re-expresses them per user.
            resp.headers.setdefault("X-Hub-Zone", f"{ctx.clock.zone_id} {ctx.clock.label}")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; "
            "form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'",
        )
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        if request.url.scheme == "https":
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return resp

    return app
