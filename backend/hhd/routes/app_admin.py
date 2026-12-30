"""Administration: roles, local users, AD group mappings, lockouts and the audit log."""
from __future__ import annotations

from fastapi import APIRouter, Request

from ..security import passwords as PW
from ..security import permissions as P
from ..security.authz import app_user
from ..security.bindaccount import REQUIRED, clean_ref
from ..security.identity_store import local_principal_key, validate_username
from ..security.oidc import OidcError
from ..web import body, err, ok, q_bool, q_int, q_str

router = APIRouter()


def ctx(request):
    return request.app.state.ctx


def guard(request, *perms):
    return ctx(request).authz.require_any(request, *perms)


def actor(request):
    u = app_user(request)
    return u.username if u else "unknown"


def local_cred_guard(request, target: str):
    """Only a LOCAL account with users.manage may create, change, enable/disable, reset or delete local accounts.
    A domain-mapped Administrator can list local users but gets 403 here, and the attempt is audited."""
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    me = app_user(request)
    if me is None or not me.is_local:
        who = me.username if me else "unknown"
        ctx(request).identity.audit(who, "localuser.denied", target or "local users",
                                    f"{request.method} refused: domain accounts can't change local accounts or their passwords.")
        return err("Only a local administrator can change local accounts and their passwords.", 403, code="local_admin_only")
    return None


def oidc_write_guard(request):
    """SSO changes require the built-in local Administrator, not an external identity."""
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    access = c.authz.resolve(request)
    if access is None or not access.principal.is_local or not any(x["id"] == "administrator" for x in access.roles):
        who = access.principal.username if access else "unknown"
        c.identity.audit(who, "oidc.denied", "Microsoft Entra", f"{request.method} configuration change refused.")
        return err("Only the built-in local Administrator can change Microsoft Entra SSO.", 403, code="local_admin_only")
    return None


def reply(result, view):
    return ok(view(result.value)) if result.ok else err(result.error, result.status)


def role_view(r):
    return {"id": r["id"], "name": r["name"], "description": r["description"], "permissions": r["permissions"], "builtIn": r["builtIn"]}


def user_view(c, u, locks=None):
    if locks is None:
        locks = {l["principal"].lower(): l for l in c.identity.active_lockouts()}
    key = local_principal_key(u["username"])
    lk = locks.get(key.lower())
    role = c.identity.get_role(u["roleId"])
    return {"id": u["id"], "username": u["username"], "displayName": u["displayName"], "roleId": u["roleId"],
            "roleName": role["name"] if role else u["roleId"], "builtIn": u["builtIn"], "enabled": u["enabled"],
            "hasPassword": u["hasPassword"], "mustChangePassword": u["mustChangePassword"],
            "lastSignInCt": c.clock.format(u["lastSignInUtc"]) if u["lastSignInUtc"] else None,
            "lockedUntilCt": c.clock.format(lk["lockedUntilUtc"]) if lk and lk["lockedUntilUtc"] else None, "lockKey": key}


@router.get("/api/app/admin/permissions")
def permissions(request: Request):
    if (r := guard(request, P.ROLES_MANAGE, P.USERS_MANAGE)):
        return r
    return ok(P.catalog_json())


@router.get("/api/app/admin/roles")
def roles(request: Request):
    if (r := guard(request, P.ROLES_MANAGE, P.USERS_MANAGE)):
        return r
    return ok([role_view(x) for x in ctx(request).identity.roles()])


def oidc_view(c):
    cfg = c.identity.oidc_config()
    roles = {x["id"]: x for x in c.identity.roles()}
    mappings = [{**m, "roleName": roles[m["roleId"]]["name"] if m["roleId"] in roles else m["roleId"],
                 "createdCt": c.clock.format(m["createdUtc"])} for m in c.identity.oidc_role_mappings()]
    return {**cfg, "callbackUrl": c.oidc.callback_url(cfg) if cfg["publicBaseUrl"] else "", "mappings": mappings,
            "ready": c.oidc.configured(cfg, mappings)}


@router.get("/api/app/admin/oidc")
def oidc_config(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    return ok(oidc_view(ctx(request)))


@router.put("/api/app/admin/oidc")
async def oidc_save(request: Request):
    if (r := oidc_write_guard(request)):
        return r
    c = ctx(request)
    b = await body(request)
    data = {k: b.get(k) for k in ("enabled", "tenantId", "clientId", "publicBaseUrl", "certThumbprint")}
    res = c.identity.save_oidc_config(data, actor(request))
    return ok(oidc_view(c)) if res.ok else err(res.error, res.status)


@router.post("/api/app/admin/oidc/test")
async def oidc_test(request: Request):
    if (r := oidc_write_guard(request)):
        return r
    c = ctx(request)
    cfg = c.identity.oidc_config()
    valid, error = c.identity.validate_oidc_config({**cfg, "enabled": False}, len(c.identity.oidc_role_mappings()))
    if error or not all((valid["tenantId"], valid["clientId"], valid["publicBaseUrl"], valid["certThumbprint"])):
        return err(error or "Save the directory ID, application ID, application URL and certificate thumbprint first.")
    try:
        result = await c.oidc.test(valid)
    except OidcError as ex:
        c.identity.audit(actor(request), "oidc.test.failed", "Microsoft Entra", str(ex))
        return err(str(ex), 503)
    c.identity.audit(actor(request), "oidc.test", "Microsoft Entra", "Discovery and LocalMachine certificate checks passed.")
    return ok(result)


@router.post("/api/app/admin/oidc/roles")
async def oidc_role_add(request: Request):
    if (r := oidc_write_guard(request)):
        return r
    b = await body(request)
    return reply(ctx(request).identity.add_oidc_role_mapping(b.str("entraRole"), b.str("roleId"), actor(request)), lambda x: x)


@router.delete("/api/app/admin/oidc/roles/{mid}")
def oidc_role_delete(mid: int, request: Request):
    if (r := oidc_write_guard(request)):
        return r
    return reply(ctx(request).identity.delete_oidc_role_mapping(mid, actor(request)), lambda v: {"ok": v})


@router.post("/api/app/admin/roles")
async def create_role(request: Request):
    if (r := guard(request, P.ROLES_MANAGE)):
        return r
    b = await body(request)
    return reply(ctx(request).identity.create_role(b.str("name"), b.str("description"), b.get("permissions"), actor(request)), role_view)


@router.put("/api/app/admin/roles/{id}")
async def update_role(id: str, request: Request):
    if (r := guard(request, P.ROLES_MANAGE)):
        return r
    b = await body(request)
    return reply(ctx(request).identity.update_role(id, b.str("name"), b.str("description"), b.get("permissions"), actor(request)), role_view)


@router.delete("/api/app/admin/roles/{id}")
def delete_role(id: str, request: Request):
    if (r := guard(request, P.ROLES_MANAGE)):
        return r
    return reply(ctx(request).identity.delete_role(id, actor(request)), lambda v: {"ok": v})


@router.get("/api/app/admin/users")
def users(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    locks = {l["principal"].lower(): l for l in c.identity.active_lockouts()}
    return ok([user_view(c, u, locks) for u in c.identity.users()])


@router.post("/api/app/admin/users")
async def create_user(request: Request):
    if (r := local_cred_guard(request, "new local user")):
        return r
    c = ctx(request)
    b = await body(request)
    name, pw = b.str("username"), b.str("password")
    ne = validate_username(name)
    if ne:
        return err(ne)
    errors = PW.validate(pw, name, c.auth_options.min_password_length)
    if errors:
        return err(" ".join(errors), errors=errors)
    must = b.bool("mustChangePassword")
    res = c.identity.create_user(name, b.str("displayName"), b.str("roleId"), PW.hash_password(pw, c.auth_options.pbkdf2_iterations),
                                 True if must is None else must, actor(request))
    return reply(res, lambda u: user_view(c, u))


@router.put("/api/app/admin/users/{id}")
async def update_user(id: int, request: Request):
    if (r := local_cred_guard(request, f"local user #{id}")):
        return r
    c = ctx(request)
    b = await body(request)
    before = c.identity.get_user(id)
    me = app_user(request)
    is_self = me is not None and me.local_user_id == id
    enabled, role_id = b.bool("enabled"), b.str("roleId")
    if is_self and enabled is False:
        return err("You can't disable your own account.", 409)
    if is_self and (role_id or "").strip() and before and role_id != before["roleId"]:
        return err("You can't change your own role. Ask another administrator.", 409)
    res = c.identity.update_user(id, b.str("displayName"), role_id, enabled, actor(request))
    if res.ok and before and (res.value["roleId"] != before["roleId"] or res.value["enabled"] != before["enabled"]):
        c.app_sessions.remove_local_user(id)
    return reply(res, lambda u: user_view(c, u))


@router.post("/api/app/admin/users/{id}/password")
async def reset_password(id: int, request: Request):
    if (r := local_cred_guard(request, f"local user #{id} password")):
        return r
    c = ctx(request)
    user = c.identity.get_user(id)
    if user is None:
        return err("User not found.", 404)
    b = await body(request)
    pw = b.str("password")
    errors = PW.validate(pw, user["username"], c.auth_options.min_password_length)
    if errors:
        return err(" ".join(errors), errors=errors)
    me = app_user(request)
    is_self = me is not None and me.local_user_id == id
    must = b.bool("mustChangePassword")
    res = c.identity.set_password(id, PW.hash_password(pw, c.auth_options.pbkdf2_iterations), (not is_self) and (True if must is None else must),
                                  actor(request), self_service=False)
    if res.ok:
        c.app_sessions.remove_local_user(id, except_sid=request.cookies.get(c.auth_options.cookie_name) if is_self else None)
    return reply(res, lambda u: user_view(c, u))


@router.delete("/api/app/admin/users/{id}")
def delete_user(id: int, request: Request):
    if (r := local_cred_guard(request, f"local user #{id}")):
        return r
    c = ctx(request)
    me = app_user(request)
    res = c.identity.delete_user(id, actor(request), me.local_user_id if me else None)
    if res.ok:
        c.app_sessions.remove_local_user(id)
    return reply(res, lambda v: {"ok": v})


@router.get("/api/app/admin/lockouts")
def lockouts(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    return ok([{"principal": l["principal"], "lockedUntilCt": c.clock.format(l["lockedUntilUtc"]), "lastFailedCt": c.clock.format(l["lastFailedUtc"])}
               for l in c.identity.active_lockouts()])


@router.post("/api/app/admin/lockouts/unlock")
async def unlock(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    b = await body(request)
    p = b.str("principal")
    if not (p or "").strip():
        return err("Which account?")
    return ok({"ok": True}) if ctx(request).identity.unlock(p.strip(), actor(request)) else err("That account isn't locked.", 404)


def domain_view(d: dict, auth, located: bool = True, binds=None) -> dict:
    o = auth.o
    loc = auth.located() if (located and auth.enabled) else {"servers": o.fixed_servers, "source": o.server_source}
    return {"id": d["id"], "netbios": d["netbios"], "domain": d["netbios"], "dnsDomain": d["dnsDomain"], "configuredServers": d["servers"],
            "locate": d["locate"], "servers": loc.get("servers") or [], "serverSource": loc.get("source"), "locatorDc": loc.get("locatorDc"),
            "site": loc.get("site"), "port": d["port"], "baseDn": d["baseDn"], "effectiveBaseDn": o.effective_base_dn,
            "validateServerCertificate": d["validateServerCertificate"], "timeoutSeconds": d["timeoutSeconds"],
            "enabled": d["enabled"], "configuredOn": d["enabled"], "ready": auth.enabled, "isDefault": d["isDefault"], "source": d["source"],
            **_bind_view(d, binds)}


def _bind_view(d: dict, binds) -> dict:
    """The domain's bind account as a name only (never the secret)."""
    ref = d.get("bindRef") or ""
    o = binds.describe(ref) if (binds is not None and ref) else None
    state = REQUIRED if not ref else (None if o else "Bind account missing: pick another")
    return {"bindRef": ref, "bindAccount": o["label"] if o else None, "bindState": state, "bindRequired": not o}


def _domains(c):
    return c.directory.entries() if hasattr(c.directory, "entries") else []


@router.get("/api/app/admin/groups")
def groups(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    roles = {x["id"]: x for x in c.identity.roles()}
    doms = [domain_view(d, a, binds=getattr(c, "bind_accounts", None)) for d, a in _domains(c)]
    default = next((x for x in doms if x["isDefault"]), doms[0] if doms else None)
    legacy = {"enabled": False, "configuredOn": False, "domain": "", "dnsDomain": "", "servers": [], "serverSource": "none", "port": 636,
              "baseDn": "", "validateServerCertificate": True}
    return ok({"directory": {**(default or legacy), "enabled": bool(default and default["ready"]), "baseDn": (default or legacy).get("effectiveBaseDn", "")},
               "domains": doms,
               "mappings": [{"id": m["id"], "group": m["group"], "domain": m.get("domain") or (default["netbios"] if default else ""),
                             "roleId": m["roleId"], "roleName": roles[m["roleId"]]["name"] if m["roleId"] in roles else m["roleId"],
                             "createdCt": c.clock.format(m["createdUtc"]), "createdBy": m["createdBy"],
                             "members": _gm_count(c, m.get("domain") or (default["netbios"] if default else ""), m["group"])}
                            for m in c.identity.group_mappings()]})


def _gm_count(c, domain, group):
    gm = getattr(c, "group_members", None)
    return gm.count(domain, group) if gm is not None else None


@router.get("/api/app/admin/groups/{mid}/members")
async def group_members(mid: int, request: Request, fresh: int = 0, count: int = 0):
    """Users of one mapped AD group (nested included), read from AD as the domain's bind account; Hub sign-in per user. Audited.
    count=1 (the Members column) returns the number only and is not audited."""
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    import asyncio
    c = ctx(request)
    m = next((x for x in c.identity.group_mappings() if x["id"] == mid), None)
    if m is None:
        return err("Mapping not found.", 404)
    doms = [d for d, _a in _domains(c)]
    dom = m.get("domain") or next((d["netbios"] for d in doms if d.get("isDefault")), doms[0]["netbios"] if doms else "")
    res = await asyncio.to_thread(c.group_members.get, dom, m["group"], bool(fresh))
    target = (dom + "\\" if dom else "") + m["group"]
    if count:
        return ok({"group": m["group"], "domain": dom, "ok": bool(res.get("ok")), "error": res.get("error"), "members": [],
                   "count": len(res["members"]) if res.get("ok") else None, "truncated": bool(res.get("truncated"))})
    if not res.get("ok"):
        c.identity.audit(actor(request), "group.map.members", target, f"AD read failed: {res.get('error')}")
        return ok({"group": m["group"], "domain": dom, "ok": False, "error": res.get("error"), "members": []})
    hub = {u["username"].lower(): u for u in c.identity.users()}
    rows = []
    for x in res["members"]:
        u = hub.get(f"{dom}\\{x['sam']}".lower())
        rows.append({**x, "user": f"{dom}\\{x['sam']}" if dom else x["sam"],
                     "lastSignInCt": c.clock.format(u["lastSignInUtc"]) if u and u.get("lastSignInUtc") else None,
                     "lastSignInUtc": u.get("lastSignInUtc") if u else None})
    c.identity.audit(actor(request), "group.map.members", target, f"{len(rows)} members{' (truncated)' if res['truncated'] else ''}.")
    return ok({"group": m["group"], "domain": dom, "ok": True, "dn": res["dn"], "members": rows, "truncated": res["truncated"],
               "readCt": c.clock.format_ms(int(res["readAt"] * 1000)), "cached": res["cached"]})


def _test(request, c, entry):
    d, auth = entry
    binds = getattr(c, "bind_accounts", None)
    if binds is None or not d.get("bindRef"):
        bind, label = f"{REQUIRED} for {d['netbios']}.", None
    else:
        cred, why = binds.resolve(d["bindRef"])
        bind, label = ((cred[0], cred[1]), cred[0]) if cred else (f"{d['netbios']} bind account: {why}", None)
    res = auth.test_connection(bind=bind)
    del bind
    good = [x["server"] for x in res["results"] if x.get("ok")]
    bound = [x["server"] for x in res["results"] if (x.get("bind") or {}).get("ok")]
    res["bindAccount"] = label
    res["bindError"] = None if label else (res["results"][0]["bind"]["error"] if res["results"] else f"{REQUIRED} for {d['netbios']}.")
    c.identity.audit(actor(request), "directory.test", d["netbios"] or "directory",
                     f"LDAPS {'ok' if res['ok'] else 'failed'}; {len(good)}/{len(res['results'])} DCs answered; "
                     f"bind as {label or 'none'} ok on {len(bound)}/{len(res['results'])}.")
    return ok(res)


@router.post("/api/app/admin/directory/test")
def directory_test(request: Request):
    """Locate DCs and check LDAPS (certificate as configured) + an anonymous rootDSE read, then a bind as the domain's
    bind account and a read of its own user object, per DC. Default domain."""
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    e = c.directory.default() if hasattr(c.directory, "default") else None
    if e is None:
        return err("No AD domain is added.", 404)
    return _test(request, c, e)


def _domain_body(b) -> dict:
    servers = b.get("servers")
    if isinstance(servers, str):
        servers = [x for x in servers.replace(",", "\n").split("\n")]
    return {"netbios": b.str("netbios"), "dnsDomain": b.str("dnsDomain"), "servers": servers or [], "locate": b.bool("locate") is not False,
            "port": b.get("port"), "baseDn": b.str("baseDn"), "validateServerCertificate": b.bool("validateServerCertificate") is not False,
            "timeoutSeconds": b.get("timeoutSeconds"), "enabled": b.bool("enabled") is not False, "bindRef": b.str("bindRef") or ""}


def _check_bind(c, d):
    """A domain needs a bind account picked from the credentials saved in Hub."""
    ref = clean_ref(d.get("bindRef"))
    if not ref:
        return "Pick the bind account (a credential saved in Hub)."
    binds = getattr(c, "bind_accounts", None)
    if binds is None or binds.describe(ref) is None:
        return "That bind account isn't saved in Hub any more. Pick another."
    return None


def _reread_ad(c):
    """A domain save (bind account picked / changed) re-reads Entitled Groups and service accounts now, so a stale
    "Bind account required" result does not wait for the 6-hour poll."""
    import asyncio
    col = getattr(c, "ad_groups_collector", None)
    mon = getattr(c, "svc_monitor", None)
    # Help Desk › Users account health (view cache) and cached group reads depend on the bind state; drop them.
    try:
        ad = getattr(c, "ad", None)
        if ad is not None and isinstance(getattr(ad, "_cache", None), dict):
            ad._cache.clear()
        if getattr(c, "view_cache", None) is not None:
            c.view_cache.invalidate()
    except Exception:  # noqa: BLE001
        pass
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if col is not None and not col.running:
        loop.create_task(_safe(col.refresh()))
    if mon is not None and hasattr(mon, "refresh"):
        loop.create_task(_safe(asyncio.to_thread(mon.refresh)))


async def _safe(aw):
    try:
        await aw
    except Exception as ex:  # noqa: BLE001
        import logging
        logging.getLogger("hhd.admin").warning("AD re-read after the domain save failed: %s", ex)


@router.get("/api/app/admin/domains")
def domains(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    return ok([domain_view(d, a, binds=getattr(c, "bind_accounts", None)) for d, a in _domains(c)])


@router.post("/api/app/admin/domains")
async def add_domain(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    b = await body(request)
    d = _domain_body(b)
    if (e := _check_bind(c, d)):
        return err(e)
    res = c.identity.save_domain(None, d, actor(request))
    _reread_ad(c)
    return reply(res, lambda d: domain_view(*c.directory.get(d["id"]), located=False, binds=getattr(c, "bind_accounts", None)))


@router.put("/api/app/admin/domains/{id}")
async def update_domain(id: int, request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    b = await body(request)
    d = _domain_body(b)
    if (e := _check_bind(c, d)):
        return err(e)
    res = c.identity.save_domain(id, d, actor(request))
    _reread_ad(c)
    return reply(res, lambda d: domain_view(*c.directory.get(d["id"]), located=False, binds=getattr(c, "bind_accounts", None)))


@router.get("/api/app/admin/bind-accounts")
def bind_accounts(request: Request):
    """Credentials saved in Hub that can be a domain's bind account. Names only, no secrets."""
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    binds = getattr(ctx(request), "bind_accounts", None)
    return ok([{k: o[k] for k in ("ref", "label", "account", "source", "hasPassword")} for o in (binds.options() if binds else [])])


@router.post("/api/app/admin/domains/{id}/default")
def default_domain(id: int, request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    res = c.identity.set_default_domain(id, actor(request))
    _reread_ad(c)
    return reply(res, lambda v: {"ok": v})


@router.delete("/api/app/admin/domains/{id}")
def delete_domain(id: int, request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    return reply(ctx(request).identity.delete_domain(id, actor(request)), lambda v: {"ok": v})


@router.post("/api/app/admin/domains/{id}/test")
def test_domain(id: int, request: Request):
    """Same check as directory/test, for one domain: DCs, LDAPS certificate, then a bind as the domain's bind account."""
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    e = c.directory.get(id)
    if e is None:
        return err("Domain not found.", 404)
    return _test(request, c, e)


@router.post("/api/app/admin/groups")
async def add_group(request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    c = ctx(request)
    b = await body(request)
    names = {d["netbios"].upper(): d for d, _ in _domains(c)}
    dom = (b.str("domain") or "").strip().upper() or (c.directory.domain or "").upper()
    if names and dom not in names:
        return err("Pick one of the added AD domains.")
    return reply(c.identity.add_group_mapping(b.str("group"), b.str("roleId"), dom, actor(request), domain=dom),
                 lambda m: {"id": m["id"], "group": m["group"], "domain": m["domain"], "roleId": m["roleId"]})


@router.delete("/api/app/admin/groups/{id}")
def delete_group(id: int, request: Request):
    if (r := guard(request, P.USERS_MANAGE)):
        return r
    return reply(ctx(request).identity.delete_group_mapping(id, actor(request)), lambda v: {"ok": v})


@router.get("/api/app/admin/audit")
def audit(request: Request):
    if (r := guard(request, P.AUDIT_READ)):
        return r
    c = ctx(request)
    advanced = q_bool(request, "advanced")
    if advanced is None:
        advanced = False
    return ok([{"id": a["id"], "atCt": c.clock.format(a["atUtc"]), "actor": a["actor"], "action": a["action"], "target": a["target"], "detail": a["detail"]}
               for a in c.identity.audit_entries(
                   q_int(request, "limit") or 200, q_int(request, "before"),
                   q=q_str(request, "q"), actor=q_str(request, "actor"), action=q_str(request, "action"),
                   advanced=advanced)])
