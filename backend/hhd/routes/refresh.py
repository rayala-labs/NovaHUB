"""Manual Refresh (page header). An on-demand, read-only re-read of what one page or object shows. Scoped to the page's
own views, rate limited per scope (policy: 1 per 15 s), logged as MANUAL. Nothing is sent to Monitoring or Teams."""
from __future__ import annotations

import asyncio
import logging
import time

from fastapi import APIRouter, Request

from ..security import permissions as P
from ..web import body, err, ok
from .notify import audit

router = APIRouter()
log = logging.getLogger("hhd.refresh")
MIN_INTERVAL_SEC = 15
READ_PERMS = (P.HEALTH_SUMMARY, P.INFRASTRUCTURE_READ, P.CAPACITY_READ, P.INSIGHTS_READ, P.HELPDESK_READ, P.ALARMS_READ, P.HEALTH_CHECKS_RUN)
# Detail pages read the health tree; it is fed by these list views (the same read-only Horizon reads).
TREE_VIEWS = ["/api/reach/infrastructure", "/api/reach/capacity"]


def _last(c):
    return c.__dict__.setdefault("_manual_refresh_at", {})


def wait_for(c, scope, now=None):
    t = now if now is not None else time.time()
    last = _last(c).get(scope)
    return 0 if last is None else max(0, int(MIN_INTERVAL_SEC - (t - last) + 0.999))


def norm_scope(s):
    s = (s or "").strip().lstrip("#").strip("/").lower()[:200]
    return s or "page"


@router.post("/api/refresh")
async def manual_refresh(request: Request):
    c = request.app.state.ctx
    if (r := c.authz.require_any(request, *READ_PERMS)):
        return r
    b = await body(request, required=False) or {}
    scope = norm_scope(b.get("scope"))
    paths = [p for p in (b.get("paths") or []) if isinstance(p, str)][:60]
    wait = wait_for(c, scope)
    if wait:
        return err(f"This page was refreshed in the last {MIN_INTERVAL_SEC} s. Try again in {wait} s.", 429, retryAfterSec=wait)
    _last(c)[scope] = t0 = time.time()
    extra = []
    if scope.startswith("c/") or scope.startswith("overview") or scope in ("uags", "connection-servers", "vcenters", "pods"):
        extra = TREE_VIEWS
    if "uag" in scope:
        extra = extra + ["/api/reach/uag"]
    refreshed, failed, also = 0, [], []
    vc = getattr(c, "view_cache", None)
    if vc is not None:
        refreshed, failed = await vc.refresh_now(paths + extra)
    try:
        if "uag" in scope and getattr(c, "uag", None) is not None:
            await asyncio.wait_for(c.uag.get(), 60)  # admin API GET + the data-plane cross-check
            also.append("UAG admin API")
        if "certificates" in scope and getattr(c, "expiry", None) is not None:
            await asyncio.wait_for(c.expiry.refresh(force=True), 90)  # TLS handshakes only
            also.append("certificate expiry")
        svc = getattr(getattr(c, "notifier", None), "svc", None)
        directory = scope == "directory" or scope.startswith("directory/service-accounts") or scope.startswith("directory/account")
        if ("services" in scope or directory) and svc is not None:
            await asyncio.wait_for(asyncio.to_thread(svc.refresh), 60)  # read-only LDAP search
            also.append("service accounts")
    except Exception as ex:  # noqa: BLE001
        failed.append(f"{', '.join(also) or 'extra read'}: {type(ex).__name__}")
    ms = int((time.time() - t0) * 1000)
    note = f"MANUAL refresh of {scope}: {refreshed} view(s) re-read" + (f", plus {', '.join(also)}" if also else "") + (f"; {len(failed)} failed" if failed else "") + ". Nothing was sent."
    log.info(note)
    audit(request, "refresh.manual", scope, note)
    at = c.clock.format(c.clock.utc_now()) if getattr(c, "clock", None) is not None else None
    return ok({"mode": "MANUAL", "scope": scope, "refreshed": refreshed, "also": also, "failed": failed, "ms": ms, "atCt": at,
               "nextInSec": MIN_INTERVAL_SEC, "note": note, "sent": False})
