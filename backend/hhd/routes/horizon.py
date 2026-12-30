"""Horizon Connection Server views, sign-in to Horizon, sessions, people, AD probes and profile shares."""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import ntpath
import re
import time
import urllib.parse

from fastapi import APIRouter, Request

from .. import shares as S
from ..horizon.client import ActionsDisabled
from ..horizon.client_people import screenconnect_links
from ..reach.session_observation import build as build_session_observation
from ..security.authz import app_user
from ..web import BadBody, body, err, ok, q_bool, q_int, q_str, read_body

router = APIRouter()
log = logging.getLogger("hhd.routes.horizon")
AUTH_WORDS = re.compile(r"401|403|Unauthorized|Forbidden|Authentication failed|Invalid User Credential|Invalid credentials", re.I)


def ctx(request: Request):
    return request.app.state.ctx


async def session(request: Request):
    """The server-side service-account broker session. Users never sign in to Horizon from the browser."""
    return await ctx(request).service_account.session()


def no_service(request: Request):
    """Horizon reads are unavailable because no credential set works yet. Admins get a link to Settings; nobody gets a login prompt."""
    c = ctx(request)
    st = c.service_account.status()
    admin = c.authz.authorize(request, "settings.write")[0] == "allowed"
    if st["configured"]:
        bad = next((r["error"] for r in st["servers"] if r["server"] == st["server"] and r["error"]), None)
        msg = bad or "Horizon can't be read with the service account right now."
    else:
        msg = st["hint"]
    if not admin:
        msg = "Horizon data isn't available yet. An app admin needs to finish the service account setup."
    return err(msg, 503, serviceAccount="error" if st["configured"] else "missing", settingsHref=st["settingsHref"] if admin else None)


def https_url(s):
    try:
        u = urllib.parse.urlparse((s or "").strip())
    except ValueError:
        return None
    return u if u.scheme.lower() == "https" and u.netloc else None


def bad_gateway(ex):
    if isinstance(ex, ActionsDisabled):
        return err(str(ex), 403, actionsDisabled=True)
    return err(str(ex) or type(ex).__name__, 502)


def pod_broker(s, pod_id):
    if not pod_id or not pod_id.strip():
        return s.server, s.access_token
    a = next((v for k, v in s.pod_auth_map.items() if k.lower() == pod_id.lower()), None)
    if a and (a.auth_state or "").lower() == "authed" and a.base_url and a.access_token:
        return a.base_url, a.access_token
    return None


def environment(c):
    for k in ("HHD_ENVIRONMENT", "ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT"):
        v = (c.env.get(k) or "").strip()
        if v:
            return v
    return "Production"


def extract_sam(user):
    if not user or not user.strip():
        return None
    s = user.strip()
    if s.upper().startswith("S-1-"):
        return None
    i = s.rfind("\\")
    if i < 0:
        i = s.rfind("/")
    if 0 <= i < len(s) - 1:
        return s[i + 1:]
    at = s.find("@")
    return s[:at] if at > 0 else s


# ------------------------------------------------------------------ meta
@router.get("/api/health")
def health(request: Request):
    from ..context import COMMIT, VERSION
    hosting = getattr(getattr(request.app.state, "ctx", None), "hosting", None)
    return ok({"status": "ok", "service": "nova-hub-api", "version": VERSION, "commit": COMMIT,
               "hosting": "service" if getattr(hosting, "is_service", False) else "console"})   # Setup checks service=True


@router.get("/api/meta/tabs")
def tabs():
    # Mirrors NAV in web/src/nav.ts: same groups, page ids, tab ids and order. Every list has one home:
    # UAGs (CS-reported gateways + UAG admin), Clusters and Datastores under Infrastructure, RDS Hosts and the global
    # entitlements under Environment; Overview keeps only the summary views.
    from ..branding import ENVIRONMENT_LABEL, HELP_DESK_LABEL
    return ok([
        {"id": "monitor", "label": "", "children": ["dashboard", "my-dashboards", "alarms", "problem-machines"], "tabs": {"alarms": ["active", "changes"]}},
        {"id": "reports", "label": "", "children": ["reports"],
         "tabs": {"reports": ["license", "peak", "unique", "uag", "capacity", "availability", "alarms", "expiry"]}},
        # Service accounts is a view of Directory & Services; Entitled Groups is an Environment tab.
        {"id": "overview", "label": "", "children": ["overview"], "tabs": {"overview": ["services", "clients", "logon"]},
         "subs": {"overview/services": ["status", "service-accounts"]}},
        {"id": "infrastructure", "label": "Infrastructure",
         "children": ["vcenters", "clusters", "esxi-hosts", "datastores", "nutanix", "connection-servers", "uags"], "labels": {"uags": "UAGs"},
         "tabs": {"nutanix": ["clusters", "hosts", "vms", "storage", "alerts"]}},
        {"id": "resources", "label": "", "children": ["environment"], "labels": {"environment": ENVIRONMENT_LABEL},
         "tabs": {"environment": ["pods", "sites", "pools", "farms", "entitled-groups", "rds-hosts", "applications", "machines", "global-desktops", "global-apps",
                                  "dem", "fslogix"]}},
        {"id": "monitoring", "label": "", "children": ["monitoring"], "labels": {"monitoring": "Monitoring"},
         "tabs": {"monitoring": ["status", "health", "tiles", "schedule", "maintenance", "rules", "polls", "how", "lvsi", "compliance", "connection"]}},
        {"id": "bottom", "label": "", "children": ["helpdesk", "settings", "about"], "labels": {"helpdesk": HELP_DESK_LABEL, "about": "About"},
         "tabs": {"settings": ["alarms", "components", "access", "backup", "general"]}},
    ])


@router.get("/api/settings/servers")
def servers(request: Request):
    return ok(ctx(request).servers)


@router.get("/api/settings/client-config")
def client_config(request: Request):
    from ..context import VERSION
    from ..runtime_capabilities import runtime_capabilities
    c = ctx(request)
    return ok({"defaultDomain": c.default_domain, "defaultServer": c.default_server, "uagEntryHost": c.uag_entry_host,
               "version": VERSION, "environment": environment(c), "screenConnect": S.ShareSettings(c).screenconnect()["enabled"],
               "runtime": runtime_capabilities(c)})


# ------------------------------------------------------------------ Horizon access (service account only)
# The app sign-in is the only sign-in; there are no Horizon login routes for the browser.


@router.get("/api/auth/me")
def me(request: Request):
    """Service-account status for the shell. 'authenticated' is always true: the app sign-in is the only sign-in."""
    c = ctx(request)
    st = c.service_account.status()
    admin = c.authz.authorize(request, "settings.write")[0] == "allowed"
    from .reach import _demo_data_on
    # Demo marker: seeded view_cache drives the UI without a live Horizon credential.
    configured = True if _demo_data_on(c) else st["configured"]
    hint = None if configured else (st["hint"] if admin else None)
    # Never the service account or the Connection Server: those belong only in Settings > Monitored components > Credential sets.
    return ok({"authenticated": True, "mode": "service", "configured": configured, "displayName": None,
               "server": "", "domain": None, "username": None, "hint": hint,
               "settingsHref": st["settingsHref"] if admin else None})


# ------------------------------------------------------------------ Horizon reads
def _loaders(h, s):
    """GET-only, cached for 5 min in NameIndex: farms, pools and applications are cheap lists; machines are learned, never bulk-loaded here."""
    return {"farm": lambda: h.get_farms(s.server, s.access_token),
            "pool": lambda: h.get_desktop_pools(s.server, s.access_token),
            "application": lambda: h.get_application_pools(s.server, s.access_token)}


async def named(request: Request, result, s=None):
    """Every response carrying a foreign id also carries its display name (see hhd/names.py)."""
    from ..names import plain
    c = ctx(request)
    for p in c.tree_snapshot.pods():
        c.names.learn(p)
    out = await c.names.resolve(plain(result), _loaders(c.horizon, s) if s else None)
    if isinstance(out, dict) and isinstance(out.get("connectionServers"), list):
        # Machine detail lists Connection Server ids; show their names (the id only when no name is known).
        out["connectionServers"] = [c.names.get(x) or x if isinstance(x, str) else x for x in out["connectionServers"]]
    return out


async def _cached(request, path, build, window=None):
    """Answer a Horizon-backed list from the SQLite view cache (stale-while-revalidate, refreshed in the background with the
    service account). Returns a response, or None when there is no cache, so the caller reads live. window=(refresh, max_age)."""
    from .reach import fresh, view_identity
    from ..horizon.service_account import MISSING
    c = ctx(request)
    ident = view_identity(c)
    if ident is None:
        return None
    key = f"{path}?{request.url.query}|{ident}".lower()

    async def read(c, s):
        try:
            return await build(c, s)
        except Exception as ex:  # noqa: BLE001
            if not AUTH_WORDS.search(str(ex)):
                raise
        c.service_account.invalidate()  # token expired: sign in again, once
        s2 = await c.service_account.session()
        if s2 is None:
            raise RuntimeError(MISSING)
        return await build(c, s2)
    try:
        data, age = await c.view_cache.get(key, lambda: fresh(c, read), window=window)
    except BadBody:
        raise
    except Exception as ex:  # noqa: BLE001
        if str(ex) == MISSING:
            return no_service(request)
        return bad_gateway(ex)
    from ..sid_users import decorate
    r = ok(decorate(data))  # user SIDs -> names from hub.db (also names resolved after this copy was stored)
    r.headers["X-HHD-Cache-Age"] = str(int(age))
    return r


async def _named_in(c, request, fn, s):
    return await named(request, await fn(c.horizon, s, request), s)


def _simple(path, fn, cache=False, window=None):
    async def handler(request: Request):
        if cache:
            got = await _cached(request, path, lambda c, s: _named_in(c, request, fn, s), window=window)
            if got is not None:
                return got
        s = await session(request)
        if not s:
            return no_service(request)
        try:
            return ok(await named(request, await fn(ctx(request).horizon, s, request), s))
        except BadBody:
            raise
        except Exception as ex:  # noqa: BLE001
            if not AUTH_WORDS.search(str(ex)):
                return bad_gateway(ex)
        ctx(request).service_account.invalidate()  # token expired: sign the service account in again, once
        s = await session(request)
        if not s:
            return no_service(request)
        try:
            return ok(await named(request, await fn(ctx(request).horizon, s, request), s))
        except Exception as ex:  # noqa: BLE001
            return bad_gateway(ex)
    router.add_api_route(path, handler, methods=["GET"])


async def _sessions_named(h, s, r):
    out = await h.get_sessions(s.server, s.access_token, q_bool(r, "includeCpa") or False, s.pod_auth_map)
    c = ctx(r)
    return fill_session_names(out, [], c.tree_snapshot.pods(), s.server, getattr(s, "primary_pod", None), c.names)  # local sessions: pod of this broker


_simple("/api/sessions", _sessions_named)
async def _all_pods(c, s, read):
    """One inventory list across every monitored pod: each pod read through its acting primary (the service-account session),
    fully paged, rows tagged with podId / podName / env / restricted. A pod that can't be read never hides the others."""
    from ..names import plain
    from ..reach.federations import per_pod
    from .reach import resolve_targets
    targets = await resolve_targets(c, s)

    async def one(server, token):
        return plain(await read(c.horizon, server, token))
    rows, _pods = await per_pod(targets, one)
    return rows


async def _pod_server(c, s, r):
    """A detail read goes to the pod that owns the object (?pod=id or name); the signed-in primary otherwise."""
    want = (q_str(r, "pod") or "").strip().lower()
    if want:
        from .reach import resolve_targets
        t = next((t for t in await resolve_targets(c, s) if t.connected and want in (str(t.pod_id).lower(), str(t.pod_name).lower())), None)
        if t is not None:
            return t.server, t.token
    return s.server, s.access_token


async def _detail(h, s, r, fn, key):
    server, token = await _pod_server(ctx(r), s, r)
    return await fn(h, server, token, r.path_params[key])


_simple("/api/machines", lambda h, s, r: _all_pods(ctx(r), s, lambda h, a, b: h.get_machines(a, b)), cache=True)
_simple("/api/pools", lambda h, s, r: _all_pods(ctx(r), s, lambda h, a, b: h.get_desktop_pools(a, b)), cache=True)
_simple("/api/applications", lambda h, s, r: _all_pods(ctx(r), s, lambda h, a, b: h.get_application_pools(a, b)), cache=True)
_simple("/api/pools/{poolId}/detail", lambda h, s, r: _detail(h, s, r, lambda h, a, b, i: h.get_pool_detail(a, b, i), "poolId"))
_simple("/api/machines/{machineId}/detail", lambda h, s, r: _detail(h, s, r, lambda h, a, b, i: h.get_machine_detail(a, b, i), "machineId"))
_simple("/api/applications/{applicationId}/detail", lambda h, s, r: _detail(h, s, r, lambda h, a, b, i: h.get_application_detail(a, b, i), "applicationId"))
_simple("/api/farms", lambda h, s, r: _all_pods(ctx(r), s, lambda h, a, b: h.get_farms(a, b)), cache=True)
# Events are read once per pod every 5 minutes (collector), shared by every open browser through the view cache.
# A copy older than 15 minutes is not served; a manual Refresh re-reads at once.
EVENTS_WINDOW = (300, 900)


async def _events(h, s, r):
    rows = await h.get_audit_events(s.server, s.access_token, q_int(r, "hours") or 24, q_str(r, "userSid"), s.pod_auth_map)
    return [dict(e) for e in rows]


_simple("/api/events", _events, cache=True, window=EVENTS_WINDOW)
_simple("/api/infrastructure", lambda h, s, r: h.get_infrastructure(s.server, s.access_token))
_simple("/api/users/groups/catalog", lambda h, s, r: h.get_groups_catalog(s.server, s.access_token))


@router.get("/api/users/timeline")
async def user_timeline(request: Request):
    """Seven-day ledger-first timeline. Live Horizon events are read only with ?refresh=true."""
    user = (q_str(request, "user") or "").strip()
    if not user:
        return err("user is required.")
    from ..reach.user_timeline import build_user_timeline, merge_timeline, resolve_user_sid, stored_items
    c = ctx(request)
    hours = max(1, min(720, q_int(request, "hours") or 168))
    sid = (q_str(request, "sid") or "").strip() or None
    refresh = q_bool(request, "refresh") or False
    now_ms, since_ms = int(time.time() * 1000), int((time.time() - hours * 3600) * 1000)
    ids = {sid} if sid else set()
    if not ids and getattr(c, "sid_users", None) is not None:
        for r in c.sid_users.find(user[:200]):
            if r.get("sid"):
                ids.add(r["sid"])
    ledger_rows = c.activity.user_sessions(ids, since_ms) if ids and getattr(c, "activity", None) is not None else []
    audit = c.identity.audit_entries(1000) if c.authz.authorize(request, "audit.read")[0] == "allowed" else []
    alarms = c.alarm_store.list(None, None, dt.datetime.fromtimestamp(since_ms / 1000, dt.timezone.utc), 2000)
    extra, scope = stored_items(ledger_rows, audit, alarms, [], [], c.clock, since_ms, lambda x: c.names.get(x) or x)
    pool_ids = sorted({r.get("pool_id") for r in ledger_rows if r.get("pool_id")})
    image_changes = c.history.pool_image_changes(since_ms, now_ms, pool_ids) if c.history is not None and pool_ids else []
    maintenance = []
    if scope:
        from ..notify.impact import maintenance_impact
        tiles = {t["key"]: t for t in c.notify_tiles.list()}
        pods = c.tree_snapshot.pods()
        for w in c.notify_maint.list(max(1, (hours + 23) // 24)):
            impact = maintenance_impact([w["component"]], tiles, pods, w.get("node"))
            names = {str(x).lower() for p in impact["pools"] for x in (p.get("id"), p.get("name"), p.get("podId"), p.get("pod")) if x}
            names |= {str(x).lower() for n in impact["nodes"] for x in (n.get("name"), n.get("pod")) if x}
            if names & scope and w["endUnix"] * 1000 >= since_ms:
                maintenance.append(w)
    context_items, _ = stored_items([], [], [], maintenance, image_changes, c.clock, since_ms)
    sessions, events, logons, notes = [], [], [], []
    if refresh:
        s = await session(request)
        if not s:
            notes.append("Live Horizon refresh is unavailable.")
        else:
            try:
                sessions = await c.horizon.get_sessions(s.server, s.access_token, False, s.pod_auth_map)
                if not sid:
                    sid = resolve_user_sid(user, [dict(x) for x in sessions])
                if not sid:
                    people = await c.horizon.search_people(s.server, s.access_token, user.split("\\")[-1].split("@")[0], 10)
                    sid = resolve_user_sid(user, [], [dict(p) for p in people])
                events = await c.horizon.get_audit_events(s.server, s.access_token, hours, sid, s.pod_auth_map)
            except Exception as ex:  # noqa: BLE001
                notes.append(f"Live Horizon refresh failed: {str(ex) or type(ex).__name__}")
    if refresh and c.authz.authorize(request, "insights.read")[0] == "allowed" and not c.insights.logon_missing():
        try:
            from ..reach.trends import flatten
            from .reach import cached_logon
            payload = await cached_logon(c, s)
            logons = flatten(payload) if isinstance(payload, dict) else []
        except Exception as ex:  # noqa: BLE001
            notes.append(f"Logon durations couldn't be read: {str(ex) or type(ex).__name__}")
    out = build_user_timeline(user, [dict(e) for e in events], [dict(x) for x in sessions], logons, c.clock, hours, now_ms, sid)
    out = merge_timeline(out, [*extra, *context_items])
    out["notes"], out["liveRefreshed"] = notes, refresh
    return ok(out)


@router.post("/api/sessions/action/{verb}")
async def session_action(verb: str, request: Request):
    """Not used with the service account. Session actions are /api/helpdesk/session/{verb} with the admin's own login."""
    return err("Session actions moved to Help Desk (your own Horizon login).", 403, actionsDisabled=True)


@router.post("/api/machines/action/{verb}")
async def machine_action(verb: str, request: Request):
    """Problem Machines bulk reset/recover/restart/rebuild with the admin's own Horizon login (routes/helpdesk.py).
    Body {machineIds} or {podId, podName, machines: [{id, name, user, pool}]}."""
    from .helpdesk import _rows, run_machine
    v = (verb or "").strip().lower()
    if v not in ("reset", "recover", "restart", "rebuild"):
        return err("Verb: reset, recover, restart, or rebuild.", 400)
    raw = await read_body(request)
    try:
        b = json.loads(raw)
    except ValueError:
        b = {}
    if not isinstance(b, dict):
        b = {}
    pod_id, pod_name = b.get("podId"), b.get("podName")
    items = b.get("machines") or [{"id": x} for x in (b.get("machineIds") or [])]
    return await run_machine(request, v, _rows(items, "machine", pod_id, pod_name), pod_id)


async def _search(request, fn):
    s = await session(request)
    if not s:
        return no_service(request)
    q = q_str(request, "q")
    if not q or len(q.strip()) < 2:
        return err("Query must be at least 2 characters.")
    try:
        return ok(await fn(s.server, s.access_token, q, q_int(request, "max") or 50))
    except Exception as ex:  # noqa: BLE001
        return bad_gateway(ex)


@router.get("/api/users/search")
async def users_search(request: Request):
    return await _search(request, ctx(request).horizon.search_people)


@router.get("/api/users/groups/search")
async def groups_search(request: Request):
    return await _search(request, ctx(request).horizon.search_groups)


@router.get("/api/users/{id}/entitlements")
async def entitlements(id: str, request: Request):
    from ..horizon import models as M
    s = await session(request)
    if not s:
        return no_service(request)
    if not id.strip():
        return err("Person id is required.")
    c = ctx(request)
    domain, is_group = q_str(request, "domain"), q_bool(request, "isGroup")
    person = M.Person(id, q_str(request, "loginName"), None, q_str(request, "displayName"), domain, None, None, is_group, None)
    vdi, names = [], {}
    if is_group is True:
        sids = [id]
        note = "Group view: entitlements matched via this group's SID against local pools + global (GE) AD assignments."
    else:
        from starlette.concurrency import run_in_threadpool
        res = await run_in_threadpool(c.ad.resolve_user_groups, id, domain if (domain or "").strip() else s.domain)
        sids, vdi = res["sids"], res["vdiRdsGroups"]
        names = {n["sid"].lower(): n["name"] for n in res["names"]}
        note = (f"Direct AD-user matches plus group-based (LDAP tokenGroups/memberOf -> {len(sids)} group SID(s); VDI/RDS name hits {len(vdi)}) "
                "against local pools and GE AD assignments.")
    try:
        ents = await c.horizon.get_person_entitlements(s.server, s.access_token, person, sids)
        if names:
            ents = [{**e, "matchedVia": names[e["matchedVia"].lower()]} if e.get("matchedVia") and names.get(e["matchedVia"].lower()) else e for e in ents]
        from ..reach import ent_table as ET
        from ..reach.components import _items
        cp = getattr(c, "component_pages", None)
        idx = ET.pool_index(cp.snapshot.pods(), _items) if cp is not None else {}
        pod = None
        try:  # the pod these entitlements were read from (Help Desk entitlement actions go to the same pod)
            from ..horizon.service_account import _norm
            pods = c.service_account._pods
            pod = pods.get((s.server or "").lower()) or pods.get(_norm(s.server).lower())
        except Exception:  # noqa: BLE001
            pod = None
        return ok({"person": person, "entitlements": ents, "rows": ET.rows(ents, idx), "groupSidCount": len(sids), "vdiRdsGroups": vdi, "vdiRdsCount": len(vdi),
                   "groupNameCount": len(names), "note": note, "podId": pod[0] if pod else None, "podName": pod[1] if pod else None})
    except Exception as ex:  # noqa: BLE001
        return bad_gateway(ex)


# ------------------------------------------------------------------ CPA peers
# Peer pods are read with the credential set assigned to each peer Connection Server (no per-user pod sign-in).


# ------------------------------------------------------------------ session drill-downs
@router.get("/api/sessions/{sessionId}/diagnostics")
async def diagnostics(sessionId: str, request: Request):
    s = await session(request)
    if not s:
        return no_service(request)
    b = pod_broker(s, q_str(request, "podId"))
    if not b:
        return err("Remote pod is not OnPod-authed. Connect the peer in Settings, then retry Why slow?.", 409)
    try:
        return ok(await ctx(request).horizon.get_slow_session_diagnostic(b[0], b[1], sessionId))
    except Exception as ex:  # noqa: BLE001
        return bad_gateway(ex)


HINT_KEYS = ["userName", "machineName", "machineId", "protocol", "clientName", "clientAddress", "clientOs", "clientVersion", "gatewayHost", "gatewayAddress",
             "desktopName", "poolName", "desktopPoolId", "sessionState", "disconnectTime", "gatewayLocation", "gatewayDomain", "podName", "agentVersion", "sessionType"]


@router.get("/api/sessions/{sessionId}/detail")
async def session_detail(sessionId: str, request: Request):
    from starlette.concurrency import run_in_threadpool
    s = await session(request)
    if not s:
        return no_service(request)
    b = pod_broker(s, q_str(request, "podId"))
    if not b:
        return err("Remote pod is not OnPod-authed. Connect the peer in Settings.", 409)
    hint = {k: q_str(request, k) for k in HINT_KEYS}
    hint["id"] = sessionId
    hint["podId"] = q_str(request, "podId")
    c = ctx(request)
    try:
        calls = [c.horizon.get_session_detail(b[0], b[1], sessionId, hint)]
        if hint["machineId"]:
            calls.append(c.horizon.get_machine_detail(b[0], b[1], hint["machineId"]))
        results = await asyncio.gather(*calls, return_exceptions=True)
        if isinstance(results[0], Exception):
            raise results[0]
        detail = results[0]
        machine_detail = results[1] if len(results) > 1 and not isinstance(results[1], Exception) else None
        if len(results) > 1 and isinstance(results[1], Exception):
            log.info("Machine detail unavailable for session correlation: %s", type(results[1]).__name__)
    except Exception as ex:  # noqa: BLE001
        return bad_gateway(ex)
    fsl, open_files = None, None
    sam = extract_sam(hint["userName"])
    if sam:
        try:
            eff = S.ShareSettings(c).effective()
            fsl = await run_in_threadpool(S.probe_fslogix_user, sam, q_str(request, "userId"), eff["fsLogixContainerRoots"] or [],
                                          eff["fsLogixFolderPattern"] or "{username}", True)
            vhds = [e["path"] for e in fsl["entries"] or [] if isinstance(e, dict) and str(e.get("path") or "").lower().endswith((".vhdx", ".vhd"))]
            vhd = next((p for p in vhds if ntpath.basename(p).lower().startswith("profile_")), vhds[0] if vhds else None)
            if vhd:
                open_files = await run_in_threadpool(S.diagnose_open_files, vhd)
        except Exception as ex:  # noqa: BLE001
            fsl = S.probe("FSLogix", "Error", str(ex), None, [], [], None)
    detail = {**detail, "fsLogix": fsl, "openFilesDiagnose": open_files, "note": None, "machineDetail": machine_detail}
    logon_row = None
    try:
        from ..reach.trends import flatten
        cached_logon = c.view_cache.peek("/api/reach/logon") if c.view_cache is not None else None
        logon_row = next((r for r in flatten(cached_logon) if str(r.get("sessionId") or "").lower() == sessionId.lower()), None)
    except Exception:  # noqa: BLE001 - cached logon evidence is optional
        pass
    detail["observation"] = build_session_observation(
        hint, detail, machine_detail, c.tree_snapshot.pods(), int(time.time() * 1000), logon_row=logon_row
    )
    try:
        pod = next((p for p in c.tree_snapshot.pods() if str(p.get("podId") or "").lower() == str(hint.get("podId") or "").lower()
                    or str(p.get("podName") or "").lower() == str(hint.get("podName") or "").lower()), None)
        await asyncio.wait_for(
            run_in_threadpool(c.experience.put, hint, detail["observation"], (pod or {}).get("env")), timeout=1.0
        )
    except Exception as ex:  # noqa: BLE001 - score history must never block the live diagnostic
        log.warning("Experience Score history write failed: %s", type(ex).__name__)
    return ok(await named(request, detail, s))


# ------------------------------------------------------------------ read-only processes / services (no end / stop anywhere)
def _iso_ct(c, iso):
    import datetime as _dt
    try:
        return c.clock.format(_dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)) if iso else None
    except ValueError:
        return None


def _mb(v):
    if v is None:
        return None
    # Horizon helpdesk /performance/process reports memory in BYTES. Never guess the unit from the size: a small
    # process (53 KB) would read as 53 GB.
    return round(float(v) / 1048576.0, 1)


def _vm_rows(c, res):
    rows = []
    for r in res.get("rows") or []:
        rows.append({**r, "startCt": _iso_ct(c, r.get("startUtc"))})
    return rows


def _epoch_ms(v):
    """Horizon's helpdesk process create_time is epoch SECONDS on 8.x (ms elsewhere); read as ms, 1.7e9 would show as 1970-01-20."""
    v = float(v)
    return int(v * 1000) if v < 1e11 else int(v)


def horizon_process_rows(clock, procs, user):
    """RemoteProcess models are dicts: read keys, not attributes.
    The owner is Horizon's per-process user_name; the session user is NOT stamped on System/smss/services."""
    return [{"processId": p.get("processId"), "name": p.get("name"), "cpu": p.get("cpu"), "memoryMb": _mb(p.get("memory")), "disk": p.get("disk"),
             "startCt": clock.format_ms(_epoch_ms(p.get("createTime"))) if p.get("createTime") else None, "user": p.get("userName"), "path": p.get("commandLine"),
             "createTime": p.get("createTime")}
            for p in procs]


@router.get("/api/sessions/{sessionId}/processes")
async def session_processes(sessionId: str, request: Request):
    """Processes in THIS session. 1) Horizon helpdesk performance/process (broker-scoped per pod);
    2) if that is empty or fails, a read-only WinRM/CIM Win32_Process read on the session's VM, filtered to the user's Windows session."""
    from starlette.concurrency import run_in_threadpool
    from .. import remoteread as RR
    c = ctx(request)
    machine, user, force = q_str(request, "machine"), q_str(request, "user"), (q_str(request, "source") or "").lower()
    notes, horizon_err = [], None
    if force != "winrm":
        s = await session(request)
        b = pod_broker(s, q_str(request, "podId")) if s else None
        if not s:
            horizon_err = "Horizon isn't readable with the service account right now."
        elif not b:
            horizon_err = "The session's pod isn't signed in with its credential set."
        else:
            try:
                procs = await c.horizon.get_remote_processes(b[0], b[1], sessionId)
                if procs:
                    rows = horizon_process_rows(c.clock, procs, user)
                    return ok({"ok": True, "status": "Ok", "source": "horizon", "rows": rows, "computer": machine, "timeZoneLabel": c.clock.label,
                               "message": f"{len(rows)} processes reported by the Horizon agent for this session."})
                notes.append("The Horizon agent reported no processes for this session.")
            except Exception as ex:  # noqa: BLE001
                horizon_err = str(ex)[:300]
        if horizon_err:
            notes.append("Horizon process read failed: " + horizon_err)
    res = await run_in_threadpool(RR.read, c, "processes", machine, user, q_str(request, "windowsSessionId"))
    res = {**res, "rows": _vm_rows(c, res), "timeZoneLabel": c.clock.label, "notes": notes}
    if res["ok"] and not res["message"]:
        res["message"] = f"{len(res['rows'])} processes in Windows session {res.get('windowsSessionId')} on {machine} (read over WinRM)."
    return ok(res)


async def _services(request: Request):
    from starlette.concurrency import run_in_threadpool
    from .. import remoteread as RR
    c = ctx(request)
    machine = q_str(request, "machine")
    res = await run_in_threadpool(RR.read, c, "services", machine)
    if res["ok"] and not res["message"]:
        res["message"] = f"{len(res['rows'])} services on {machine} (read over WinRM)."
    return ok({**res, "timeZoneLabel": c.clock.label})


@router.get("/api/sessions/{sessionId}/services")
async def session_services(sessionId: str, request: Request):
    return await _services(request)


@router.get("/api/machines/{machineId}/services")
async def machine_services(machineId: str, request: Request):
    return await _services(request)


@router.post("/api/sessions/{sessionId}/screenconnect")
async def screenconnect(sessionId: str, request: Request):
    s = await session(request)
    if not s:
        return no_service(request)
    c = ctx(request)
    sc = S.ShareSettings(c).screenconnect()
    if not sc["enabled"]:
        return err("ScreenConnect is disabled in settings.")
    bd = await body(request, required=False)
    machine = bd.str("machineName") if bd else None
    b = pod_broker(s, bd.str("podId") if bd else None)
    procs = []
    if b:
        try:
            procs = await c.horizon.get_remote_processes(b[0], b[1], sessionId)
        except Exception as ex:  # noqa: BLE001
            log.info("ScreenConnect: process list for session failed (%s); using the machine name", type(ex).__name__)
    launch = c.horizon.build_screenconnect_launch(procs, machine, sc["baseUrl"], sc["enabled"], sc["group"])
    return _sc_result(request, launch, machine, bd.str("userName") if bd else None, bd.str("podId") if bd else None)


@router.post("/api/screenconnect/machine")
async def screenconnect_machine(request: Request):
    """Machine page link (no session): ScreenConnect host page filtered to the machine name. No Horizon call."""
    c = ctx(request)
    sc = S.ShareSettings(c).screenconnect()
    if not sc["enabled"]:
        return err("ScreenConnect is disabled in settings.")
    bd = await body(request)
    machine = bd.str("machineName")
    return _sc_result(request, screenconnect_links(sc["baseUrl"], None, machine, sc["group"]), machine, bd.str("userName"), bd.str("podId"))


def _audit_sc(request, enabled, base, group):
    u = app_user(request)
    ctx(request).identity.audit(getattr(u, "username", None) or "app", "settings.screenconnect", "ScreenConnect",
                                f"{'On' if enabled else 'Off'} · {base or '(no URL)'} · group {group}")


def _sc_result(request, launch, machine, user, pod_id):
    if launch is None:
        return err("No ScreenConnect client ID or machine name available.", 404)
    c = ctx(request)
    u = app_user(request)
    c.helpdesk_log.add(getattr(u, "username", None) or "app", "screenconnect", "ok", pod_id=pod_id, target_kind="machine", target_name=machine, user_name=user,
                       machine=machine, detail="Client ID found" if launch["mode"] == "guid" else "Machine search")
    return ok(launch)


# ------------------------------------------------------------------ AD probes
@router.get("/api/ad/connectivity")
def ad_connectivity(request: Request):
    c, d = ctx(request), (q_str(request, "domain") or "").strip()
    return ok(c.ad.probe_connectivity(d or c.default_domain or c._ad_default_dns()))  # noqa: SLF001 - configured domains only, never this computer's


@router.post("/api/users/ad-health")
async def ad_health(request: Request):
    from starlette.concurrency import run_in_threadpool
    b = await body(request, required=False)
    if not b or not (b.str("sid") or "").strip():
        return err("sid is required.")
    hint = b.str("domainHint") if (b.str("domainHint") or "").strip() else ctx(request).default_domain
    machines = [str(m) for m in (b.get("machineNames") or []) if m] if isinstance(b.get("machineNames"), list) else None
    return ok(await run_in_threadpool(ctx(request).ad.probe_user, b.str("sid"), b.str("dn"), hint, machines))


@router.get("/api/helpdesk/user-account")
async def user_account(request: Request):
    """One user's AD account health for the user view's ACCOUNT HEALTH tiles (read-only LDAP; nothing unlocks or resets)."""
    from starlette.concurrency import run_in_threadpool
    c = ctx(request)
    user = q_str(request, "user") or ""
    dom = user.split("\\")[0] if "\\" in user else None
    r = await run_in_threadpool(c.ad.account_by_name, user, dom or c.default_domain)
    return ok({"available": r["ok"], "reason": r["error"], "domainController": r.get("dc"), "domain": r.get("domain"), "account": r.get("row"),
               "expiringDays": 14, "timeZoneLabel": c.clock.label})


def fill_session_names(sessions, machines, pods, server, primary=None, names=None):
    """Desktop (VDI) sessions carry only machine_id and local sessions no pod: name them from the machines list (else the
    names index) and the pod of the broker the service account is on (pod id too, so Help Desk actions know the pod)."""
    by_id = {str(m.get("id")).lower(): m.get("name") or m.get("dnsName") for m in machines or [] if m.get("id")}
    host = str(server or "").lower().split("://")[-1].split("/")[0].split(":")[0]
    if primary and primary[0]:
        local_id, local = primary[0], primary[1]
    else:
        p = next((p for p in pods or [] if host and host in str(p.get("broker") or "").lower()), None)
        local_id, local = (p.get("podId"), p.get("podName")) if p else (None, None)
    nm = names.get if names is not None else (lambda _: None)
    for x in sessions or []:
        if not x.get("machineName") and x.get("machineId"):
            x["machineName"] = by_id.get(str(x["machineId"]).lower()) or nm(x["machineId"])
        if not x.get("poolName") and x.get("desktopPoolId"):
            x["poolName"] = nm(x["desktopPoolId"])
        if not x.get("isRemote"):
            if not x.get("podId") and local_id:
                x["podId"] = local_id
            if not x.get("podName") and local:
                x["podName"] = local
    return sessions


@router.get("/api/helpdesk/account-health")
async def account_health(request: Request):
    """AD account health for everyone with a Horizon session (read-only LDAP; full names).
    Each user carries their sessions, assigned machines and last session; entitlements load on expand (/api/users/{id}/entitlements)."""
    got = await _cached(request, "/api/helpdesk/account-health", _account_health_data)
    if got is not None:
        return got
    s = await session(request)
    if s is None:
        return no_service(request)
    try:
        return ok(await _account_health_data(ctx(request), s))
    except Exception as ex:  # noqa: BLE001
        return bad_gateway(ex)


async def _account_health_data(c, s):
    """Read once and kept in the view cache, so the Users tab paints from SQLite and refreshes behind the scenes."""
    from starlette.concurrency import run_in_threadpool
    sess = await c.horizon.get_sessions(s.server, s.access_token, False, s.pod_auth_map)
    try:
        machines = await c.horizon.get_machines(s.server, s.access_token)
    except Exception:  # noqa: BLE001 - assigned machines are a nice-to-have
        machines = []
    fill_session_names(sess, machines, c.tree_snapshot.pods(), s.server, getattr(s, "primary_pod", None), c.names)
    users = {}
    for x in sess:
        sid = (x.get("userId") or "").strip()
        if not sid:
            continue
        u = users.setdefault(sid.lower(), {"sid": sid, "userName": x.get("userName"), "sessions": [], "assignedMachines": [], "lastSessionStart": None})
        u["sessions"].append({"id": x.get("id"), "machineId": x.get("machineId"), "podId": x.get("podId"), "machineName": x.get("machineName"), "poolName": x.get("poolName"), "podName": x.get("podName"),
                              "sessionState": x.get("sessionState"), "protocol": x.get("protocol"), "startTime": x.get("startTime")})
        st = x.get("startTime")
        if st and (u["lastSessionStart"] is None or str(st) > str(u["lastSessionStart"])):
            u["lastSessionStart"] = st
    by_name = {(u["userName"] or "").lower(): u for u in users.values() if u["userName"]}
    for m in machines or []:
        un = (m.get("userName") or "").lower()
        if un and un in by_name:
            by_name[un]["assignedMachines"].append({"id": m.get("id"), "name": m.get("name"), "poolName": m.get("poolName"), "state": m.get("state")})
    ad = await run_in_threadpool(c.ad.accounts, [u["sid"] for u in users.values()], c.default_domain)
    rows = []
    for u in users.values():
        a = ad["rows"].get(u["sid"]) or {"found": False, "status": "unknown"}
        rows.append({**u, **{k: v for k, v in a.items() if k != "sid"}, "fullName": a.get("displayName") or u["userName"]})
    order = {"locked": 0, "expired": 1, "disabled": 2, "expiring": 3, "unknown": 4, "ok": 5}
    rows.sort(key=lambda r: (order.get(r.get("status"), 9), (r.get("fullName") or "").lower()))
    counts = {k: sum(1 for r in rows if r.get("status") == k) for k in ("locked", "disabled", "expired", "expiring", "ok", "unknown")}
    return {"available": ad["ok"], "reason": ad.get("error"), "domain": ad.get("domain"), "domainController": ad.get("dc"),
            "generatedAtCt": c.clock.format(c.clock.utc_now()), "expiringDays": 14, "counts": counts, "users": rows}


# ------------------------------------------------------------------ profile shares (read-only)
def _need(request):
    return None  # the app sign-in (checked by the authorizer) is the only gate; no Horizon sign-in.


@router.get("/api/shares/dem")
def shares_dem(request: Request):
    if (r := _need(request)):
        return r
    e = S.ShareSettings(ctx(request)).effective()
    return ok(S.browse_share(e["demConfigRoot"] or "", e["demConfigAppsSubdir"] or "general"))


@router.get("/api/shares/fslogix")
def shares_fslogix(request: Request):
    if (r := _need(request)):
        return r
    return ok(S.browse_share(S.ShareSettings(ctx(request)).effective()["fsLogixConfigRoot"] or "", None))


@router.get("/api/shares/fslogix/redirections")
def shares_redirections(request: Request):
    if (r := _need(request)):
        return r
    e = S.ShareSettings(ctx(request)).effective()
    root = e["fsLogixConfigRoot"] or ""
    return ok(S.list_redirections(S.join(root, e["fsLogixConfigRedirectionSubdir"] or "Redirection"), root))


@router.get("/api/users/profile/dem")
def profile_dem(request: Request):
    if (r := _need(request)):
        return r
    sam = q_str(request, "sam")
    if not (sam or "").strip():
        return err("sam required.")
    e = S.ShareSettings(ctx(request)).effective()
    return ok(S.probe_dem_user(sam.strip(), q_str(request, "sid"), list(e["demProfileShareRoots"] or []), e["demProfileFolderPattern"] or "{username}"))


@router.get("/api/users/profile/fslogix")
def profile_fslogix(request: Request):
    if (r := _need(request)):
        return r
    sam = q_str(request, "sam")
    if not (sam or "").strip():
        return err("sam required.")
    e = S.ShareSettings(ctx(request)).effective()
    return ok(S.probe_fslogix_user(sam.strip(), q_str(request, "sid"), list(e["fsLogixContainerRoots"] or []), e["fsLogixFolderPattern"] or "{username}",
                                   q_bool(request, "hasSession") or False))


@router.get("/api/users/profile/fslogix/openfiles")
def profile_openfiles(request: Request):
    if (r := _need(request)):
        return r
    path = q_str(request, "path")
    if not (path or "").strip():
        return err("path (UNC VHD) required.")
    return ok(S.diagnose_open_files(path.strip()))


def _housekeeping(request, product, key):
    if (r := _need(request)):
        return r
    roots = list(S.ShareSettings(ctx(request)).effective()[key] or [])
    ann, mx = q_bool(request, "annotateAd"), q_int(request, "maxFolders")
    return ok(S.build_summary(product, roots, True if ann is None else ann, mx or 800, ctx(request).ad))


@router.get("/api/shares/dem/housekeeping/summary")
def hk_dem(request: Request):
    return _housekeeping(request, "DEM", "demProfileShareRoots")


@router.get("/api/shares/fslogix/housekeeping/summary")
def hk_fslogix(request: Request):
    return _housekeeping(request, "FSLogix", "fsLogixContainerRoots")


# ------------------------------------------------------------------ settings (server-wide files)
@router.get("/api/settings/shares")
def get_shares(request: Request):
    if (r := _need(request)):
        return r
    st = S.ShareSettings(ctx(request))
    import os
    d, o = st.defaults(), st.overlay()
    return ok({"exists": os.path.isfile(st.shares_path), "defaults": d, "overlay": o, "effective": st.effective()})


@router.put("/api/settings/shares")
async def put_shares(request: Request):
    import json
    if (r := _need(request)):
        return r
    try:
        root = json.loads(await read_body(request))
    except ValueError:
        raise BadBody()
    if not isinstance(root, dict):
        return err("JSON object required.")
    errors = S.ShareSettings.validate(root)
    if errors:
        return err("Validation failed.", errors=errors)
    st = S.ShareSettings(ctx(request))
    saved = st.save(root)
    return ok({"ok": True, "saved": saved})


@router.delete("/api/settings/shares")
def delete_shares(request: Request):
    if (r := _need(request)):
        return r
    st = S.ShareSettings(ctx(request))
    st.reset()
    return ok({"ok": True, "reset": True})


@router.get("/api/settings/screenconnect")
def get_sc(request: Request):
    if (r := _need(request)):
        return r
    return ok(S.ShareSettings(ctx(request)).screenconnect())


@router.put("/api/settings/screenconnect")
async def put_sc(request: Request):
    if (r := _need(request)):
        return r
    b = await body(request)
    c = ctx(request)
    st = S.ShareSettings(c)
    cur = st._prefs().get("screenConnect") if isinstance(st._prefs().get("screenConnect"), dict) else {}
    enabled = cur.get("enabled") if isinstance(cur.get("enabled"), bool) else c.screenconnect_enabled
    base = cur.get("baseUrl") if isinstance(cur.get("baseUrl"), str) else c.screenconnect_base_url
    group = st.screenconnect()["group"]
    if isinstance(b.get("enabled"), bool):
        enabled = b.get("enabled")
    if isinstance(b.get("baseUrl"), str):
        u = b.get("baseUrl").strip().rstrip("/")
        if u and not S.screenconnect_url_ok(u):
            return err("ScreenConnect URL must be https://<your ScreenConnect host>.")
        base = u
    if isinstance(b.get("group"), str):
        if not S.screenconnect_group_ok(b.get("group")):
            return err("Session group: letters, digits, spaces and . & ( ) ' - _ only, up to 80.")
        group = b.get("group").strip()
    st.save_screenconnect(enabled, base, group)
    _audit_sc(request, enabled, base, group)
    return ok({"ok": True, **st.screenconnect()})


@router.get("/api/settings/licensing")
def get_licensing(request: Request):
    return ok({"licensedCcu": S.ShareSettings(ctx(request)).licensed_ccu()})


@router.put("/api/settings/licensing")
async def put_licensing(request: Request):
    b = await body(request)
    v = b.get("licensedCcu")
    if v in (None, ""):
        v = None
    elif isinstance(v, bool) or not isinstance(v, int) or v < 1 or v > 10_000_000:
        return err("licensedCcu must be a whole number above 0, or empty to clear it.")
    S.ShareSettings(ctx(request)).save_licensed_ccu(v)
    return ok({"ok": True, "licensedCcu": v})


@router.get("/api/helpdesk/user-sessions")
async def user_sessions(request: Request):
    """One user's sessions. mode=cache answers at once from the latest session list; mode=live reads every pod in parallel
    (server-side user filter, short timeout, existing tokens) and merges. Matching: SID, then UPN, then sAMAccountName (domain-
    insensitive, NetBIOS <-> DNS). The login is shown with the NetBIOS domain. Read-only."""
    from ..horizon import user_sessions as U
    c = ctx(request)
    t0 = time.perf_counter()
    user = (q_str(request, "user") or "").strip()
    sid = (q_str(request, "sid") or "").strip() or None
    upn = (q_str(request, "upn") or "").strip() or None
    if not user and not sid:
        return err("user is required.")
    try:
        al = U.aliases(c.bind_accounts.domains())
    except Exception:  # noqa: BLE001
        al = {}
    dom, sam, upn0 = U.split_user(user)
    upn = upn or upn0
    if not dom and (q_str(request, "domain") or "").strip():
        dom = q_str(request, "domain").strip()
    at, cached = U.from_cache(sid, upn, sam, dom, al)
    if not sid:
        sid = next((x.get("userId") for x in cached if str(x.get("userId") or "").upper().startswith("S-1-")), None)
    if (q_str(request, "mode") or "live") == "cache":
        out, pods, complete, src = cached, [], False, "cache"
        ps = c.service_account.primary_server()
        fill_session_names(out, [], c.tree_snapshot.pods(), ps, c.service_account.known_pod(ps), c.names)
    else:
        s = await session(request)
        if not s:
            return no_service(request)
        if not sid and sam:
            try:
                from ..reach.user_timeline import resolve_user_sid
                people = await asyncio.wait_for(c.horizon.search_people(s.server, s.access_token, sam, 10), U.LIVE_TIMEOUT_S)
                sid = resolve_user_sid(sam, [], [dict(p) for p in people])
            except Exception:  # noqa: BLE001 - name matching below
                sid = None
        if sid:
            fresh, pods = await U.live(c.horizon, s, sid)
        else:  # no SID anywhere: one bounded full read, name-matched (the safety net)
            t1 = time.perf_counter()
            try:
                rows = await asyncio.wait_for(c.horizon.get_sessions(s.server, s.access_token, True, s.pod_auth_map), U.LIVE_TIMEOUT_S * 2)
                fresh, pods = rows, [{"name": "All pods", "state": "ok", "ms": round((time.perf_counter() - t1) * 1000)}]
            except asyncio.TimeoutError:
                fresh, pods = [], [{"name": "All pods", "state": "timeout", "ms": round(U.LIVE_TIMEOUT_S * 2000)}]
            except Exception:  # noqa: BLE001
                fresh, pods = [], [{"name": "All pods", "state": "error", "ms": round((time.perf_counter() - t1) * 1000)}]
        fresh = [x for x in fresh if U.matches(x, sid, upn, sam, dom, al)]
        complete = all(p["state"] == "ok" for p in pods)
        out, src = U.merge(cached, fresh, complete), "live"
        fill_session_names(out, [], c.tree_snapshot.pods(), s.server, getattr(s, "primary_pod", None), c.names)
    if not dom:
        dom = next((U.split_user(x.get("userName"))[0] for x in out if U.split_user(x.get("userName"))[0]), None)
    login = U.netbios_login(dom, sam, al) if sam else user
    return ok({"user": {"login": login, "sid": sid, "upn": upn, "sam": sam}, "sessions": out, "pods": pods, "complete": complete, "source": src,
               "cachedAt": at or None, "ms": round((time.perf_counter() - t0) * 1000)})
