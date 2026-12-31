"""High availability routes.
/api/ha/role             public, for a load balancer health monitor: 200 on the active node, 503 on the standby.
/api/ha/peer/*           node to node only, signed with the pair key (no user session).
/api/settings/ha*        Settings › High availability (Administrator only)."""
from __future__ import annotations

import logging
import os
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from .. import backup as BK
from .. import ha as HA
from ..security import permissions as P
from ..security.authz import app_user
from ..web import body, err, ok, read_body
from .backup import _lock as backup_lock, _restart

router = APIRouter()
ADMIN = P.USERS_MANAGE
MAX_PEER_BODY = HA.CHUNK_PAGES * HA.DIGEST + 4096        # the largest peer request is one chunk of page hashes
log = logging.getLogger("hhd.ha")


def ctx(request):
    return request.app.state.ctx


def _actor(request):
    u = app_user(request)
    return u.username if u else "unknown"


def secrets_reader(c):
    def read():
        db, _bad = BK._read_secrets(c.db_path, c.protector)
        files = {n: {"path": p, "password": v} for n, (p, v) in BK._password_files(c).items()}
        return {"db": db, "files": files}
    return read


def peer_client(c):
    return HA.PeerClient(c.ha, transport=getattr(c, "ha_transport", None))


# ---------------------------------------------------------------- public
@router.get("/api/ha/role")
def role(request: Request):
    r = ctx(request).ha.role
    return JSONResponse({"role": r}, 200 if r in ("active", "single") else 503)


@router.get("/api/about/ha")
def about_ha(request: Request):
    from .about import _signed_in
    if (r := _signed_in(request)):
        return r
    s = ctx(request).ha.status()
    rep = s.get("replica") or {}
    standby = s["role"] == "standby"
    return {"role": s["role"], "node": s["nodeName"], "activeNode": (rep.get("activeNode") or "") if standby else s["nodeName"],
            "activeUrl": s["peerUrl"] if standby else "", "syncedAt": rep.get("syncedAt") if standby else None,
            "complete": bool(rep.get("complete")) if standby else None}


# ---------------------------------------------------------------- peer (signed)
async def _peer(request: Request, fn, *, binary=False):
    c = ctx(request)
    target = request.url.path + (("?" + request.url.query) if request.url.query else "")
    if (why := c.ha.precheck(target, request.headers)):
        return JSONResponse({"error": why}, 403)
    raw = await read_body(request, MAX_PEER_BODY)
    why = c.ha.verify(request.method, target, request.headers, raw)
    if why:
        return JSONResponse({"error": why}, 403)
    key = c.ha._auth()                                   # taken first: decommission deletes the pair key
    try:
        out = await run_in_threadpool(fn, c, request, raw)
    except HA.HaError as ex:
        return JSONResponse({"error": str(ex)}, 409)
    data = out if binary else HA.json.dumps(out).encode("utf-8")
    sig = HA.sign_response(key, request.headers.get("x-ha-nonce") or "", data)
    return Response(data, media_type="application/octet-stream" if binary else "application/json", headers={"X-HA-Sig": sig})


@router.post("/api/ha/peer/hello")
async def peer_hello(request: Request):
    return await _peer(request, lambda c, _r, _b: c.ha.hello())


@router.post("/api/ha/peer/manifest")
async def peer_manifest(request: Request):
    return await _peer(request, lambda c, _r, _b: c.ha.manifest(secrets_reader(c)))


@router.post("/api/ha/peer/pages")
async def peer_pages(request: Request):
    q = request.query_params
    return await _peer(request, lambda c, _r, b: c.ha.pages(q.get("sync") or "", q.get("name") or "", int(q.get("start") or 0), b), binary=True)


@router.post("/api/ha/peer/file")
async def peer_file(request: Request):
    q = request.query_params
    return await _peer(request, lambda c, _r, _b: c.ha.file(q.get("sync") or "", q.get("rel") or ""), binary=True)


@router.post("/api/ha/peer/secrets")
async def peer_secrets(request: Request):
    q = request.query_params
    return await _peer(request, lambda c, _r, _b: c.ha.secrets_blob(q.get("sync") or ""), binary=True)


@router.post("/api/ha/peer/demote")
async def peer_demote(request: Request):
    def go(c, _r, _b):
        if c.ha.role != "active":
            return {"role": c.ha.role, "restart": "none"}
        c.ha.step_down()
        c.identity.audit(f"peer:{c.ha.peer_seen.get('node') or '?'}", "ha.demote", "Nova Hub", "Stepped down to standby for the peer's Promote")
        return {"role": "standby", "restart": _restart(c)}
    return await _peer(request, go)


@router.post("/api/ha/peer/decommission")
async def peer_decommission(request: Request):
    def go(c, r, _b):
        if c.ha.role != "standby":
            raise HA.HaError("Only a standby can be decommissioned by its peer.")
        retire_self(c, f"peer:{r.headers.get('x-ha-node') or '?'}")
        return {"role": "decommissioned", "restart": _restart(c)}
    return await _peer(request, go)


@router.post("/api/ha/peer/forget")
async def peer_forget(request: Request):
    def go(c, r, _b):
        if c.ha.role != "active":
            raise HA.HaError("This node isn't active.")
        node = (r.headers.get("x-ha-node") or "")[:40]
        c.ha.forget_peer(node)
        c.identity.audit(f"peer:{node or '?'}", "ha.remove-peer", "Nova Hub", f"Peer {node or '?'} decommissioned itself; HA off")
        return {"role": c.ha.role}
    return await _peer(request, go)


# ---------------------------------------------------------------- decommission
def _password_paths(c) -> list[str]:
    out = []
    for raw in (getattr(c.alarm_options.Poller, "PasswordFile", ""), getattr(c.reach.Insights.Uag, "PasswordFile", "")):
        p = os.path.expandvars((raw or "").strip())
        if p and os.path.isfile(p):
            out.append(p)
    return out


def retire_self(c, by: str) -> dict:
    """This node leaves the pair: saved credentials, password files, replica and pair key removed; no pollers from the next
    start. The data folder itself goes with Setup -Uninstall -RemoveData."""
    import sqlite3
    with sqlite3.connect(c.db_path, timeout=30) as conn:
        rows = HA.strip_db_secrets(conn)
    files = 0
    for p in _password_paths(c):
        try:
            os.remove(p)
            files += 1
        except OSError:
            pass
    peer = c.ha.cfg()["peerUrl"]
    c.ha.retire(by)
    c.identity.audit(by, "ha.decommission", "Nova Hub", f"Decommissioned (peer {peer or '-'}): {rows} saved credentials, {files} password files removed")
    return {"credentials": rows, "passwordFiles": files}


def remove_peer(c, actor: str, confirm_down: bool) -> dict:
    """Active node: the other node decommissions itself (when it answers), then HA goes off here."""
    try:
        p = peer_client(c)
    except HA.HaError:
        p = None
    node, notes = c.ha.peer_seen.get("node") or "", []
    try:
        if p is None:
            raise HA.HaError("not paired")
        with p:
            node = p.hello().get("node") or node
            p.call("POST", "/api/ha/peer/decommission", b"{}", json_out=True)
        notes.append(f"{node or 'peer'} decommissioned")
    except HA.HaError:
        if not confirm_down:
            raise HA.HaError("CONFIRM: The other node isn't answering. It is told it was removed when it comes back.") from None
        notes.append(f"{node or 'peer'} not answering; removed here, it decommissions itself when it comes back")
    c.ha.forget_peer(node)
    c.identity.audit(actor, "ha.remove-peer", "Nova Hub", "; ".join(notes))
    return {"role": c.ha.role, "removed": node, "notes": notes}


def finish_pending_retire(c) -> None:
    """After a Promote with "decommission the old primary": runs once at startup on the new active node."""
    if c.ha.role != "active" or not c.ha.cfg().get("retirePeerPending"):
        return
    c.ha.save(retirePeerPending=False)
    try:
        remove_peer(c, "ha:promote", confirm_down=True)
    except HA.HaError as ex:
        log.warning("HA: removing the old primary failed: %s", ex)


# ---------------------------------------------------------------- settings
def _status(c):
    s = c.ha.status()
    cert, _ = BK.ctx_tls(c)
    try:
        s["thisThumbprint"] = HA.thumbprint(open(cert, encoding="ascii").read()) if cert else ""
    except (OSError, ValueError):
        s["thisThumbprint"] = ""
    s["service"] = bool(c.hosting.is_service)
    return s


@router.get("/api/settings/ha")
def get_ha(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    return ok(_status(c))


@router.put("/api/settings/ha")
async def put_ha(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    cur = c.ha.cfg()
    ch = {}
    try:
        if "peerUrl" in b:
            u = (b.str("peerUrl") or "").strip()
            ch["peerUrl"] = HA.check_peer_url(u) if u else ""
            if ch["peerUrl"] != cur["peerUrl"]:
                ch["peerCertPem"] = ""
        if "peerCertPem" in b:
            pem = b.str("peerCertPem") or ""
            if pem:
                HA.thumbprint(pem)
            ch["peerCertPem"] = pem
        if "nodeName" in b:
            n = (b.str("nodeName") or "").strip()[:40]
            if n:
                ch["nodeName"] = n
        if "syncSeconds" in b:
            ch["syncSeconds"] = max(HA.SYNC_MIN, min(HA.SYNC_MAX, int(b.get("syncSeconds") or HA.SYNC_DEFAULT)))
        if (k := b.str("pairKey") or ""):
            c.ha.set_pair_key(k)
        want_enabled = b.get("enabled") if isinstance(b.get("enabled"), bool) else cur["enabled"]
        want_role = b.str("role") or cur["role"]
        if want_role not in ("active", "standby"):
            raise HA.HaError("Role must be active or standby.")
        if cur["enabled"] and want_enabled and want_role != cur["role"]:
            raise HA.HaError("Use Promote or Make standby to change the role.")
    except (HA.HaError, ValueError, TypeError) as ex:
        return err(str(ex) if isinstance(ex, HA.HaError) else "Check the values.", 400)
    before = c.ha.is_standby
    ch.update(enabled=want_enabled, role=want_role)
    if want_enabled:
        ch.update(removedPeer=None, decommissioned=None)    # a new pair starts clean
    c.ha.save(**ch)
    after = c.ha.role
    c.identity.audit(_actor(request), "ha.settings", "Nova Hub", f"HA {'on' if want_enabled else 'off'}, role {after}, peer {c.ha.cfg()['peerUrl'] or '-'}")
    restart = _restart(c) if before != c.ha.is_standby else "none"
    return ok(dict(_status(c), restart=restart))


@router.post("/api/settings/ha/peer-cert")
async def peer_cert(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    try:
        return ok(await run_in_threadpool(HA.fetch_peer_cert, b.str("peerUrl") or c.ha.cfg()["peerUrl"]))
    except HA.HaError as ex:
        return err(str(ex), 400)


@router.post("/api/settings/ha/test")
async def test_peer(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r

    def go():
        with peer_client(c) as p:
            return p.hello()
    try:
        return ok(await run_in_threadpool(go))
    except HA.HaError as ex:
        return err(str(ex), 400)


@router.post("/api/settings/ha/sync-now")
async def sync_now(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    if not c.ha.is_standby:
        return err("Only the standby node syncs.", 409)

    def go():
        with peer_client(c) as p:
            return c.ha.sync_once(p)
    try:
        return ok(await run_in_threadpool(go))
    except HA.HaError as ex:
        return err(str(ex), 400)


def _promote(c, actor: str, confirm_down: bool, retire_peer: bool = False) -> dict:
    """Standby: final sync and step-down of the active node when it answers, then stage and restart as active."""
    notes = []
    try:
        p = peer_client(c)
        h = p.hello()
    except HA.HaError:
        p, h = None, None
    if p is None or h.get("role") != "active":
        if p is not None:
            p.close()
        if not confirm_down:
            raise HA.HaError("CONFIRM: The active node isn't answering. Confirm its NovaHub service is stopped or the server is down.")
        notes.append("active node not answering; confirmed down by " + actor)
    else:
        with p:
            c.ha.sync_once(p)                                   # any failure here stops the Promote; the active node keeps running
            p.call("POST", "/api/ha/peer/demote", b"{}", json_out=True)
            notes.append(f"{h.get('node')} stepped down")
            deadline = time.monotonic() + float(getattr(c, "ha_wait_s", 90))
            while time.monotonic() < deadline:
                time.sleep(3)
                try:
                    if p.hello().get("role") == "standby":
                        c.ha.sync_once(p)
                        notes.append("final sync done")
                        break
                except HA.HaError:
                    continue
            else:
                notes.append("final sync skipped (peer still restarting); last sync used")
    info = c.ha.stage_promote(actor, getattr(c, "restore_transit", None), retire_peer=retire_peer)
    if retire_peer:
        notes.append("old primary is decommissioned after the restart")
    info["notes"] = notes
    return info


@router.post("/api/settings/ha/promote")
async def promote(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    if c.ha.role != "standby":
        return err("This node isn't the standby.", 409)
    b = await body(request)
    if not backup_lock.acquire(blocking=False):
        return err("A backup, restore or promote is running.", 409)
    actor = _actor(request)
    try:
        info = await run_in_threadpool(_promote, c, actor, b.get("confirmPeerDown") is True, b.get("decommissionOld") is True)
    except HA.HaError as ex:
        backup_lock.release()
        msg = str(ex)
        need = msg.startswith("CONFIRM: ")
        return JSONResponse({"error": msg.removeprefix("CONFIRM: "), "needConfirm": need}, 409 if need else 400)
    except Exception:
        backup_lock.release()
        raise
    try:
        c.identity.audit(actor, "ha.promote", "Nova Hub", f"from {info.get('sourceHost') or '?'} epoch {info['epoch']}; " + "; ".join(info["notes"]))
        restart = _restart(c)
    finally:
        backup_lock.release()
    return ok(dict(info, restart=restart), 202)


@router.post("/api/settings/ha/make-standby")
async def make_standby(request: Request):
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    if c.ha.role != "active":
        return err("This node isn't active.", 409)
    if b.get("confirm") is not True:
        return err("Confirm first.", 400)
    c.ha.step_down()
    c.identity.audit(_actor(request), "ha.make-standby", "Nova Hub", "Stepped down to standby")
    return ok({"role": "standby", "restart": _restart(c)})


def _confirm_err(ex: HA.HaError):
    msg = str(ex)
    need = msg.startswith("CONFIRM: ")
    return JSONResponse({"error": msg.removeprefix("CONFIRM: "), "needConfirm": need}, 409 if need else 400)


@router.post("/api/settings/ha/remove-peer")
async def remove_peer_route(request: Request):
    """Active node: decommission the other node (standby, or an old primary) and turn HA off here."""
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    if c.ha.role != "active":
        return err("Only the active node can remove the other node.", 409)
    if b.get("confirm") is not True:
        return err("Confirm first.", 400)
    try:
        return ok(await run_in_threadpool(remove_peer, c, _actor(request), b.get("confirmPeerDown") is True))
    except HA.HaError as ex:
        return _confirm_err(ex)


@router.post("/api/settings/ha/decommission")
async def decommission_route(request: Request):
    """This node leaves the pair. The active node can't: Promote the standby first (with decommission) or remove the standby."""
    c = ctx(request)
    if (r := c.authz.require_any(request, ADMIN)):
        return r
    b = await body(request)
    if c.ha.role != "standby":
        return err("Only the standby can decommission itself. On the active node use Remove other node.", 409)
    if b.get("confirm") is not True:
        return err("Confirm first.", 400)
    actor = _actor(request)

    def go():
        note = ""
        try:
            with peer_client(c) as p:
                p.call("POST", "/api/ha/peer/forget", b"{}", json_out=True)
        except HA.HaError:
            if b.get("confirmPeerDown") is not True:
                raise HA.HaError("CONFIRM: The active node isn't answering. Decommission anyway; remove this node there later.") from None
            note = "active node not answering"
        out = retire_self(c, actor)
        return dict(out, note=note)
    try:
        out = await run_in_threadpool(go)
    except HA.HaError as ex:
        return _confirm_err(ex)
    return ok(dict(out, role="decommissioned", restart=_restart(c)))
