"""Settings > Backup & restore > Support bundle (Administrator only, audited). One zip for troubleshooting; see supportbundle.py."""
from __future__ import annotations

import os
import tempfile
import threading
import time

from fastapi import APIRouter, Request
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.responses import FileResponse

from .. import supportbundle as SB
from ..security import permissions as P
from ..security.authz import app_user
from ..web import body, err

router = APIRouter()
ADMIN = P.USERS_MANAGE
_lock = threading.Lock()


def _dir(c):
    d = os.path.join(c.hosting.data_dir or tempfile.gettempdir(), "support", "tmp")
    os.makedirs(d, exist_ok=True)
    for n in os.listdir(d):  # a bundle left behind by a crash
        p = os.path.join(d, n)
        try:
            if time.time() - os.path.getmtime(p) > 3600:
                os.remove(p)
        except OSError:
            pass
    return d


@router.post("/api/settings/support-bundle")
async def create(request: Request):
    c = request.app.state.ctx
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    try:
        days = int(b.get("days") or 7)
    except (TypeError, ValueError):
        return err("Days must be one of " + ", ".join(map(str, SB.DAYS)) + ".", 400)
    if days not in SB.DAYS:
        return err("Days must be one of " + ", ".join(map(str, SB.DAYS)) + ".", 400)
    settings = b.bool("settings", True)
    if not _lock.acquire(blocking=False):
        return err("A support bundle is being created.", 409)
    fd, tmp = tempfile.mkstemp(suffix=".zip", dir=_dir(c))
    os.close(fd)
    u = app_user(request)
    actor = u.username if u else "unknown"
    try:
        info = await run_in_threadpool(SB.build, c, tmp, days, settings, actor)
    except Exception:
        os.remove(tmp)
        raise
    finally:
        _lock.release()
    c.identity.audit(actor, "support.bundle", "Nova Hub",
                     f"{info['files']} files, {info['bytes']:,} bytes, {info['logFiles']} log files ({days} days)"
                     + (", settings" if settings else "") + (f", {len(info['errors'])} notes" if info["errors"] else ""))
    return FileResponse(tmp, media_type="application/zip", filename=SB.file_name(), headers={"X-Bundle-Notes": str(len(info["errors"])), "X-Bundle-Files": str(info["files"])},
                        background=BackgroundTask(os.remove, tmp))
