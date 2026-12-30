"""Settings › Backup & restore (Administrator only). Nova Hub export / import. The Horizon Reach
import is CLI only (python -m hhd import-reach / deploy\\Import-HorizonReach.ps1)."""
from __future__ import annotations

import os
import re
import tempfile
import threading
import uuid

from fastapi import APIRouter, Request
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.responses import FileResponse

from .. import backup as BK
from .. import tlscert, x509
from .. import upload_tmp as UT
from ..security import permissions as P
from ..security.authz import app_user
from ..web import body, err, ok

router = APIRouter()
ADMIN = P.USERS_MANAGE
_ID = re.compile(r"^[0-9a-f]{32}$")
_lock = threading.Lock()


def ctx(request):
    return request.app.state.ctx


def _actor(request):
    u = app_user(request)
    return u.username if u else "unknown"


def _uploads(c):
    d = os.path.join(c.hosting.data_dir or tempfile.gettempdir(), "restore", "uploads")
    os.makedirs(d, exist_ok=True)
    return d


def _restore_roots(c):
    roots = [os.path.join(c.hosting.data_dir or tempfile.gettempdir(), "backups")]
    configured = c.cfg.get("HelpDesk:Backup:AllowedRestoreRoots") if getattr(c, "cfg", None) is not None else None
    if isinstance(configured, str):
        configured = [configured]
    if isinstance(configured, list):
        roots.extend(x for x in configured if isinstance(x, str) and x.strip())
    return [os.path.realpath(os.path.abspath(os.path.expandvars(x.strip()))) for x in roots if x and os.path.isabs(os.path.expandvars(x.strip()))]


def _approved_restore_path(c, path):
    if not path.lower().endswith(BK.EXT):
        raise BK.BackupError(f"Restore files must use the {BK.EXT} extension.")
    candidate = os.path.abspath(os.path.expandvars(path))
    real = os.path.realpath(candidate)
    approved = None
    for root in _restore_roots(c):
        try:
            if os.path.commonpath((os.path.normcase(real), os.path.normcase(root))) == os.path.normcase(root):
                approved = root
                break
        except ValueError:
            continue
    if approved is None:
        raise BK.BackupError("Use Browse, or place the backup in an approved restore folder.")
    current = candidate
    is_junction = getattr(os.path, "isjunction", lambda _p: False)
    while True:
        if os.path.islink(current) or is_junction(current):
            raise BK.BackupError("Restore paths cannot use links or junctions.")
        if os.path.normcase(current) == os.path.normcase(os.path.abspath(approved)):
            break
        parent = os.path.dirname(current)
        if parent == current:
            raise BK.BackupError("Use Browse, or place the backup in an approved restore folder.")
        current = parent
    return real


def _source(c, b):
    """(path, temp) for an uploaded file id (Browse), else a path on this server (temp is None)."""
    fid = (b.str("file") or "").strip()
    if fid:
        try:
            p = UT.resolve(c, fid, BK.EXT)
        except UT.UploadError as ex:
            raise BK.BackupError(str(ex)) from None
        return p, p
    path = (b.str("path") or "").strip().strip('"')
    if not path:
        raise BK.BackupError("Choose a backup file (Browse) or enter a server path.")
    path = _approved_restore_path(c, path)
    if (why := UT.path_error(path)):
        raise BK.BackupError(why)
    return path, None


@router.get("/api/settings/backup")
def status(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    cert, _ = BK.ctx_tls(c)
    last = BK.last_result(c.hosting.data_dir)
    if last:
        last = {k: v for k, v in last.items() if k not in ("id",)}
    return ok({"version": BK.app_version(), "schema": BK.HUB_SCHEMA, "host": BK.socket.gethostname(), "tls": bool(cert and os.path.isfile(cert)),
               "pending": BK.has_pending(c.hosting.data_dir), "last": last, "minPassphrase": BK.MIN_PASSPHRASE, "extension": BK.EXT,
               "service": bool(c.hosting.is_service)})


@router.post("/api/settings/backup/export")
async def export(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    pw = b.get("passphrase")
    if not isinstance(pw, str) or len(pw) < BK.MIN_PASSPHRASE:
        return err(f"The passphrase needs at least {BK.MIN_PASSPHRASE} characters.", 400)
    if pw != b.get("confirm"):
        return err("The passphrases don't match.", 400)
    if not _lock.acquire(blocking=False):
        return err("A backup or restore is running.", 409)
    fd, tmp = tempfile.mkstemp(suffix=BK.EXT, dir=_uploads(c))
    os.close(fd)
    try:
        info = await run_in_threadpool(BK.ctx_export, c, tmp, pw, _actor(request), getattr(c, "backup_kdf", None))
    except BK.BackupError as ex:
        os.remove(tmp)
        return err(str(ex), 400)
    except Exception:
        os.remove(tmp)
        raise
    finally:
        _lock.release()
    c.identity.audit(_actor(request), "backup.export", "Nova Hub",
                     f"{sum(info['tables'].values())} rows in {len(info['tables'])} tables, {info['credentials']} credentials"
                     + (", TLS certificate" if info["tls"] else "") + f"; sha256 {info['sha256']}")
    return FileResponse(tmp, media_type="application/octet-stream", filename=BK.file_name(c),
                        headers={"X-Backup-Sha256": info["sha256"]}, background=BackgroundTask(os.remove, tmp))


@router.post("/api/settings/backup/upload")
async def upload(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    try:
        fid, dest, n = await UT.save(request, c, BK.EXT)
    except UT.UploadError as ex:
        return err(str(ex), ex.status)
    try:
        await run_in_threadpool(lambda: BK.Package(dest).close())
    except BK.BackupError as ex:
        UT.discard(dest)
        return err(str(ex), 400)
    return ok({"file": fid, "size": n, "name": (request.headers.get("x-file-name") or "")[:200]})


@router.post("/api/settings/backup/dry-run")
async def dry_run(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    tmp = None
    try:
        src, tmp = _source(c, b)
        cert, _ = BK.ctx_tls(c)
        s = await run_in_threadpool(BK.inspect, src, b.get("passphrase") or "", c.db_path, BK.app_version(), cert)
    except BK.BackupError as ex:
        return err(str(ex), 400)
    finally:
        UT.discard(tmp)
    return ok(s)


def _stage_tls(c, transit):
    """Hands the restored certificate to the '<service> Certificate' task, which swaps it in and restarts the service."""
    p = tlscert.paths(c, getattr(c, "env", None))
    pair = BK.tls_pair(c.hosting.data_dir, transit)
    if pair is None:
        return "none"
    if not os.path.isdir(p["requests"]) or not tlscert.task_exists(p["service"]) or tlscert.busy(p):
        return "notApplied"
    cert_pem, key_pem = pair
    with open(os.path.join(p["requests"], "hub-cert.pem"), "wb") as fh:
        fh.write(cert_pem)
    with open(os.path.join(p["requests"], "hub-key.pem"), "w", encoding="ascii") as fh:
        fh.write(key_pem)
    info = x509.read_pem_file(os.path.join(p["requests"], "hub-cert.pem"))
    if not info:
        return "notApplied"
    now = tlscert._now().isoformat()
    rid = uuid.uuid4().hex
    tp = info[0]["thumbprint"].upper()
    tlscert._write_json(os.path.join(p["requests"], "request.json"), {"id": rid, "source": "pfx", "thumbprint": tp, "subject": info[0].get("subject", ""),
                                                                      "requestedBy": "restore", "requestedAt": now})
    tlscert._write_json(os.path.join(p["requests"], "status.json"), {"id": rid, "state": "queued", "source": "pfx", "thumbprint": tp,
                                                                     "requestedBy": "restore", "requestedAt": now, "updatedAt": now, "message": ""})
    return "task" if tlscert.run_task(p["service"]) is None else "notApplied"


def _restart(c):
    hook = getattr(c, "restart_service", None)
    if hook is not None:
        return hook()
    if not c.hosting.is_service:
        return "manual"
    threading.Timer(2.0, os._exit, args=(0,)).start()   # NSSM / SCM restart the service (AppExit Restart, failure flag)
    return "restarting"


@router.post("/api/settings/backup/restore")
async def restore(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    if not _lock.acquire(blocking=False):
        return err("A backup or restore is running.", 409)
    transit = getattr(c, "restore_transit", None) or BK.default_transit()
    actor = _actor(request)
    tmp = None
    try:
        src, tmp = _source(c, b)
        info = await run_in_threadpool(BK.stage, src, b.get("passphrase") or "", c.hosting.data_dir, transit, actor, BK.app_version())
    except BK.BackupError as ex:
        _lock.release()
        return err(str(ex), 400)
    except Exception:
        _lock.release()
        raise
    finally:
        UT.discard(tmp)
    try:
        tls = _stage_tls(c, transit) if info.get("tls") else "none"
        c.identity.audit(actor, "backup.restore.staged", "Nova Hub",
                         f"from {info['sourceHost']} ({info['appVersion']}), schema {info['fromSchema']} to {info['toSchema']}; certificate {tls}")
        restart = "task" if tls == "task" else _restart(c)
    finally:
        _lock.release()
    return ok(dict(info, tls=tls, restart=restart), 202)


# ---------------------------------------------------------------- Data retention (manual purge only)
@router.get("/api/settings/retention")
async def retention_status(request: Request):
    from .. import retention as R
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    s = await run_in_threadpool(R.stats, c.db_path)
    return ok(dict(s, historyRetentionDays=int(getattr(c.history_options, "RetentionDays", 0) or 0),
                   alarmRetentionDays=int(getattr(c.alarm_options, "RetentionDays", 0) or 0)))


@router.post("/api/settings/retention/purge")
async def retention_purge(request: Request):
    """{set, before: yyyy-mm-dd | days: N, dryRun: bool, confirm: bool}. A real purge needs confirm=true, snapshots the
    Hub database first and is audited."""
    from .. import retention as R
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    key = (b.str("set") or "").strip()
    dry = b.get("dryRun") is not False
    try:
        cut = R.cutoff(b.str("before") or None, b.get("days"))
        if not dry and b.get("confirm") is not True:
            raise R.RetentionError("Confirm the purge first.")
        if not _lock.acquire(blocking=False):
            return err("A backup, restore or purge is running.", 409)
        try:
            res = await run_in_threadpool(R.purge, c.db_path, key, cut, dry)
        finally:
            _lock.release()
    except R.RetentionError as ex:
        return err(str(ex), 400)
    if not dry:
        c.identity.audit(_actor(request), "data.purge", res["label"], R.audit_text(res))
        res["backup"] = os.path.basename(res["backup"]) if res.get("backup") else None
    return ok(res)
