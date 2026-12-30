"""My dashboards. Every /api/dash route reads hub.db (dashboards, user_prefs, metric history, alarms, settings) and the poller
snapshot only; none of them reads Horizon, a Connection Server or a UAG."""
from __future__ import annotations

import copy

from fastapi import APIRouter, Request

from ..dash.data import BY_ID, HOURS, METRICS, STATUS_KINDS, WIDGET_PERMS, Data
from ..dash.store import MAX_DASHBOARDS, DashboardStore, clean_filters, clean_widgets
from ..security import permissions as P
from ..security.authz import app_user
from ..web import body, err, ok, q_int, q_str, unauthorized

router = APIRouter()
VIEW = (P.CAPACITY_READ, P.INFRASTRUCTURE_READ, P.ALARMS_READ, P.INSIGHTS_READ)


def ctx(request):
    return request.app.state.ctx


def guard(request, *perms):
    return ctx(request).authz.require_any(request, *perms)


def store(c) -> DashboardStore:
    s = getattr(c, "dash_store", None)
    if s is None:
        s = c.dash_store = DashboardStore(c.db_path)
    return s


class Who:
    def __init__(self, request):
        a = ctx(request).authz.resolve(request)
        u = app_user(request)
        self.name = u.username if u and (u.username or "").strip() else None
        self.perms = set(a.permissions) if a else set()
        self.roles = {str(r["id"]).lower() for r in (a.roles if a else [])}

    def can(self, *perms):
        return any(p in self.perms for p in perms)


# ------------------------------------------------------------------ built-in templates (read-only)
def _w(i, typ, w, metric=None, title=None, **kw):
    return dict({"id": f"w{i}", "type": typ, "w": w, "metric": metric, "title": title}, **kw)


TEMPLATES = [
    {"id": "tpl-noc", "name": "NOC", "filters": {"hours": 24}, "widgets": [
        _w(1, "kpi", 3, "sessions"), _w(2, "kpi", 3, "connected"), _w(3, "kpi", 3, "disconnected"), _w(4, "kpi", 3, "alarms"),
        _w(5, "trend", 7, "sessions", "Sessions by Pod", split="object"), _w(6, "table", 5, "sessions", "Top pools by sessions", n=8),
        _w(7, "status", 12, title="Infrastructure status"), _w(8, "critical", 12, title="Critical Pools")]},
    # Scoped by the header Env filter, so no environment name is fixed here.
    {"id": "tpl-env-ops", "name": "Environment ops", "filters": {"hours": 24}, "widgets": [
        _w(1, "kpi", 3, "sessions"), _w(2, "kpi", 3, "score"), _w(3, "kpi", 3, "problems"), _w(4, "kpi", 3, "csCpu"),
        _w(5, "trend", 6, "sessions", "Sessions"), _w(6, "trend", 6, "csCpu", "Connection Server CPU %", split="object"),
        _w(7, "table", 5, "poolFree", "Pools by free %", n=8, order="asc"),
        _w(8, "critical", 7, title="Critical Pools"),
        _w(9, "status", 12, title="Infrastructure status", kinds=["connection-servers", "uags", "vcenters"])]},
    # Capacity + Help Desk lead templates
    {"id": "tpl-capacity", "name": "Capacity lead", "filters": {"hours": 24}, "widgets": [
        _w(1, "kpi", 3, "sessions"), _w(2, "kpi", 3, "available"), _w(3, "kpi", 3, "poolFree"), _w(4, "kpi", 3, "problems"),
        _w(5, "bar", 6, "poolFree", "Pools by free %", n=10, order="asc"),
        _w(6, "donut", 6, "sessions", "Sessions by pool", n=8),
        _w(7, "critical", 12, title="Critical Pools"),
        _w(8, "trend", 12, "sessions", "Sessions by Pod", split="object")]},
    {"id": "tpl-helpdesk", "name": "Help Desk lead", "filters": {"hours": 6}, "widgets": [
        _w(1, "kpi", 3, "sessions"), _w(2, "kpi", 3, "connected"), _w(3, "kpi", 3, "disconnected"), _w(4, "kpi", 3, "alarms"),
        _w(5, "alarms", 6, title="Open alarms", n=12),
        _w(6, "bar", 6, "problems", "Problem machines by pod", n=8),
        _w(7, "status", 12, title="Infrastructure status", kinds=["connection-servers", "uags"])]},
    {"id": "tpl-diagnostics", "name": "Diagnostic operations", "filters": {"hours": 168}, "widgets": [
        _w(1, "insight", 3, "experience", "Experience Score"), _w(2, "insight", 3, "correlation", "Correlation health"),
        _w(3, "insight", 3, "maintenance", "Maintenance"), _w(4, "insight", 3, "idle", "Idle machines"),
        _w(5, "insight", 4, "imageDrift", "Image drift"), _w(6, "alarms", 8, title="Open alarms", n=12)]},
]


def _builtin(t):
    d = copy.deepcopy(t)
    return {"id": d["id"], "owner": None, "name": d["name"], "widgets": clean_widgets(d["widgets"]), "filters": clean_filters(d["filters"]),
            "sharedRoles": [], "template": True, "builtIn": True}


def _view(d, who):
    """The dashboard as this user sees it: what they may do with it, and which widgets their permissions allow."""
    mine = bool(d.get("owner")) and who.name is not None and d["owner"].lower() == who.name.lower()
    out = dict(d, builtIn=bool(d.get("builtIn")), mine=mine,
               canEdit=mine and who.can(P.DASH_CREATE) and (not d.get("template") or who.can(P.DASH_SHARE)),
               canShare=mine and who.can(P.DASH_SHARE), canDelete=mine)
    out["widgets"] = [dict(w, allowed=_widget_ok(w, who)) for w in d["widgets"]]
    return out


def _widget_ok(w, who):
    if not who.can(*WIDGET_PERMS[w["type"]]):
        return False
    if w["type"] in ("kpi", "trend", "table", "bar", "donut"):
        m = BY_ID.get(w.get("metric") or "")
        return m is not None and who.can(*m[4])
    return True


def _visible(d, who):
    if d.get("builtIn") or d.get("template"):
        return True
    if who.name and d["owner"].lower() == who.name.lower():
        return True
    return bool(who.roles & {str(r).lower() for r in d.get("sharedRoles") or []})


def _find(c, did, who):
    # Legacy template id: saved links still resolve.
    key = "tpl-env-ops" if did == "tpl-restricted" else did
    t = next((t for t in TEMPLATES if t["id"] == key), None)
    if t is not None:
        return _builtin(t)
    d = store(c).get(did)
    return d if d is not None and _visible(d, who) else None


def _audit(c, by, action, target, text):
    try:
        c.identity.audit(by, action, target, text)
    except Exception:  # noqa: BLE001
        pass


def _filters(request, base=None):
    f = dict(base or {})
    for k in ("env", "pod", "pool", "ge"):
        v = q_str(request, k)
        if v is not None:
            f[k] = v or None
    h = q_int(request, "hours")
    if h is not None:
        f["hours"] = h
    return clean_filters(f)


def _now_ms(c):
    return int(c.clock.utc_now().timestamp() * 1000)


def _metric(request, who):
    m = q_str(request, "metric") or ""
    if m not in BY_ID:
        return None, err("Unknown metric.")
    if not who.can(*BY_ID[m][4]):
        return None, err("You don't have permission for this.", 403, permission=" or ".join(BY_ID[m][4]))
    return m, None


def _hours(request):
    h = q_int(request, "hours") or 24
    return h if h in HOURS else None


# ------------------------------------------------------------------ catalog and widget data
@router.get("/api/dash/catalog")
def catalog(request: Request):
    if (r := guard(request, *VIEW)):
        return r
    c, who = ctx(request), Who(request)
    d = Data(c)
    roles = [{"id": x["id"], "name": x["name"]} for x in c.identity.roles()] if who.can(P.DASH_SHARE) else []
    return ok({"metrics": [{"id": m[0], "label": m[1], "unit": m[2]} for m in METRICS if who.can(*m[4])],
               "widgets": [k for k, perms in WIDGET_PERMS.items() if who.can(*perms)],
               "statusKinds": [{"id": k, "label": v[1]} for k, v in STATUS_KINDS.items()],
               "filters": d.options(), "roles": roles, "canCreate": who.can(P.DASH_CREATE), "canShare": who.can(P.DASH_SHARE),
               "historyEnabled": c.history.enabled, "timeZoneLabel": c.clock.label})


@router.get("/api/dash/series")
def series(request: Request):
    if (r := guard(request, *VIEW)):
        return r
    who = Who(request)
    m, e = _metric(request, who)
    if e:
        return e
    if (h := _hours(request)) is None:
        return err("Range must be 1H, 6H, 24H, 7D or 30D.")
    split = "object" if q_str(request, "split") == "object" else "total"
    c = ctx(request)
    return ok(Data(c).series(m, _filters(request), h, _now_ms(c), split))


@router.get("/api/dash/kpi")
def kpi(request: Request):
    if (r := guard(request, *VIEW)):
        return r
    who = Who(request)
    m, e = _metric(request, who)
    if e:
        return e
    if (h := _hours(request)) is None:
        return err("Range must be 1H, 6H, 24H, 7D or 30D.")
    c = ctx(request)
    return ok(Data(c).kpi(m, _filters(request), h, _now_ms(c)))


@router.get("/api/dash/top")
def top(request: Request):
    if (r := guard(request, *VIEW)):
        return r
    who = Who(request)
    m, e = _metric(request, who)
    if e:
        return e
    if (h := _hours(request)) is None:
        return err("Range must be 1H, 6H, 24H, 7D or 30D.")
    n = max(1, min(25, q_int(request, "n") or 10))
    c = ctx(request)
    return ok(Data(c).top(m, _filters(request), h, _now_ms(c), n, "asc" if q_str(request, "order") == "asc" else "desc"))


@router.get("/api/dash/status")
def status(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    kinds = [k for k in (q_str(request, "kinds") or "").split(",") if k in STATUS_KINDS] or list(STATUS_KINDS)
    return ok(Data(ctx(request)).status(_filters(request), kinds))


@router.get("/api/dash/critical")
def critical(request: Request):
    if (r := guard(request, P.CAPACITY_READ, P.INSIGHTS_READ)):
        return r
    if (h := _hours(request)) is None:
        return err("Range must be 1H, 6H, 24H, 7D or 30D.")
    c = ctx(request)
    fmt = c.clock.format_ms  # the one display formatter
    return ok(Data(c).critical(_filters(request), h, _now_ms(c), fmt))


@router.get("/api/dash/bar")
def bar(request: Request):
    """Top-N as bars (history only)."""
    if (r := guard(request, *VIEW)):
        return r
    who = Who(request)
    m, e = _metric(request, who)
    if e:
        return e
    if (h := _hours(request)) is None:
        return err("Range must be 1H, 6H, 24H, 7D or 30D.")
    n = max(1, min(25, q_int(request, "n") or 10))
    c = ctx(request)
    return ok(Data(c).bar(m, _filters(request), h, _now_ms(c), n, "asc" if q_str(request, "order") == "asc" else "desc"))


@router.get("/api/dash/donut")
def donut(request: Request):
    """Top-N as donut slices (history only)."""
    if (r := guard(request, *VIEW)):
        return r
    who = Who(request)
    m, e = _metric(request, who)
    if e:
        return e
    if (h := _hours(request)) is None:
        return err("Range must be 1H, 6H, 24H, 7D or 30D.")
    n = max(1, min(25, q_int(request, "n") or 8))
    c = ctx(request)
    return ok(Data(c).donut(m, _filters(request), h, _now_ms(c), n, "asc" if q_str(request, "order") == "asc" else "desc"))


@router.get("/api/dash/alarms")
def alarms_feed(request: Request):
    """Open-alarm feed under dashboard filters (alarm_store only)."""
    if (r := guard(request, P.ALARMS_READ)):
        return r
    n = max(1, min(25, q_int(request, "n") or 15))
    return ok(Data(ctx(request)).alarms_feed(_filters(request), n))


@router.get("/api/dash/insight")
def insight(request: Request):
    """Stored diagnostic cards. hub.db + poll snapshot only."""
    if (r := guard(request, *VIEW)):
        return r
    kind = q_str(request, "kind")
    labels = {"experience": "Experience Score", "correlation": "Correlation health", "maintenance": "Maintenance",
              "idle": "Idle machines", "imageDrift": "Image drift"}
    if kind not in labels:
        return err("Unknown insight.")
    c, f = ctx(request), _filters(request)
    if kind in ("experience", "correlation"):
        d = c.experience.summary(f)
        if kind == "experience":
            return ok({"kind": kind, "label": labels[kind], "value": d["value"], "status": d["band"],
                       "detail": f"p50 {d['p50']} · p95 {d['p95']} · {d['sessions']} sessions" if d["sessions"] else None,
                       "groups": d["groups"]})
        evidence = d["evidenceP25"]
        status = "Good" if evidence is not None and evidence >= 80 else "Fair" if evidence is not None and evidence >= 55 else "Poor" if evidence is not None else "Insufficient data"
        return ok({"kind": kind, "label": labels[kind], "value": evidence, "unit": "%", "status": status,
                   "detail": f"{d['sessions']} scored sessions" if d["sessions"] else None, "groups": d["groups"]})
    if kind == "imageDrift":
        d = Data(c).image_drift(f)
        return ok({"kind": kind, "label": labels[kind], "value": d["value"], "status": "Drift" if d["value"] else "Aligned",
                   "detail": f"{d['variants']} variants · {d['groups']} global desktops"})
    if kind == "maintenance":
        now = int(c.clock.utc_now().timestamp())
        rows = [w for w in c.notify_maint.list() if w["startUnix"] <= now <= w["endUnix"] and w["state"] in ("scheduled", "active")]
        return ok({"kind": kind, "label": labels[kind], "value": len(rows), "status": "Active" if rows else "None", "detail": None})
    if kind == "idle":
        return ok({"kind": kind, "label": labels[kind], "value": None, "status": "User Activity", "detail": "Ledger report"})
    return ok({"kind": kind, "label": labels[kind], "value": None, "status": "Insufficient data", "detail": None})


# ------------------------------------------------------------------ saved dashboards
@router.get("/api/dash/templates")
def templates(request: Request):
    if (r := guard(request, *VIEW)):
        return r
    c, who = ctx(request), Who(request)
    rows = [_builtin(t) for t in TEMPLATES] + [d for d in store(c).all() if d["template"]]
    return ok([_view(d, who) for d in rows])


@router.get("/api/dash/dashboards")
def dashboards(request: Request):
    if (r := guard(request, *VIEW)):
        return r
    c, who = ctx(request), Who(request)
    rows = [_view(d, who) for d in store(c).all() if not d["template"] and _visible(d, who)]
    tpls = [_view(_builtin(t), who) for t in TEMPLATES] + [_view(d, who) for d in store(c).all() if d["template"]]
    default = c.prefs.get(who.name).get("defaultDashboard") if who.name else None
    ids = {d["id"] for d in rows + tpls}
    if default not in ids:
        default = next((d["id"] for d in rows if d["mine"]), None) or TEMPLATES[0]["id"]
    return ok({"dashboards": rows, "templates": tpls, "defaultId": default,
               "canCreate": who.can(P.DASH_CREATE), "canShare": who.can(P.DASH_SHARE)})


@router.get("/api/dash/dashboards/{did}")
def dashboard(request: Request, did: str):
    if (r := guard(request, *VIEW)):
        return r
    c, who = ctx(request), Who(request)
    d = _find(c, did, who)
    if d is None:
        return err("Dashboard not found.", 404)
    return ok(_view(d, who))


def _name(v):
    return v.strip()[:60] if isinstance(v, str) and v.strip() else None


@router.post("/api/dash/dashboards")
async def create(request: Request):
    if (r := guard(request, P.DASH_CREATE)):
        return r
    c, who = ctx(request), Who(request)
    if who.name is None:
        return unauthorized()
    b = await body(request)
    name = _name(b.get("name"))
    if not name:
        return err("Name is required.")
    if store(c).count(who.name) >= MAX_DASHBOARDS:
        return err(f"You have {MAX_DASHBOARDS} dashboards. Delete one first.")
    d = store(c).create(who.name, name, b.get("widgets") or [], b.get("filters") or {})
    _audit(c, who.name, "dash.create", d["name"], f"Created dashboard {d['name']} ({len(d['widgets'])} widgets).")
    return ok(_view(d, who), 201)


@router.post("/api/dash/dashboards/{did}/clone")
async def clone(request: Request, did: str):
    """Viewers may clone a shared dashboard or a template: the copy is theirs, read-only unless they also have dash.create."""
    if (r := guard(request, *VIEW)):
        return r
    c, who = ctx(request), Who(request)
    if who.name is None:
        return unauthorized()
    src = _find(c, did, who)
    if src is None:
        return err("Dashboard not found.", 404)
    if store(c).count(who.name) >= MAX_DASHBOARDS:
        return err(f"You have {MAX_DASHBOARDS} dashboards. Delete one first.")
    b = await body(request, required=False) or {}
    name = _name(b.get("name")) or f"{src['name']} (copy)"[:60]
    d = store(c).create(who.name, name, src["widgets"], src["filters"])
    _audit(c, who.name, "dash.clone", d["name"], f"Cloned {src['name']} as {d['name']}.")
    return ok(_view(d, who), 201)


@router.put("/api/dash/dashboards/{did}")
async def update(request: Request, did: str):
    if (r := guard(request, P.DASH_CREATE)):
        return r
    c, who = ctx(request), Who(request)
    if who.name is None:
        return unauthorized()
    d = store(c).get(did)
    if d is None or not _visible(d, who):
        return err("Dashboard not found.", 404)
    v = _view(d, who)
    if not v["canEdit"]:
        return err("Only the owner can change this dashboard.", 403)
    b = await body(request)
    kw = {}
    if b.get("name") is not None:
        if not _name(b.get("name")):
            return err("Name is required.")
        kw["name"] = _name(b.get("name"))
    if b.get("widgets") is not None:
        kw["widgets"] = b.get("widgets")
    if b.get("filters") is not None:
        kw["filters"] = b.get("filters")
    if b.get("sharedRoles") is not None or b.get("template") is not None:
        if not who.can(P.DASH_SHARE):
            return err("You don't have permission for this.", 403, permission=P.DASH_SHARE)
        if b.get("sharedRoles") is not None:
            known = {str(x["id"]).lower(): x["id"] for x in c.identity.roles()}
            kw["shared_roles"] = [known[str(x).lower()] for x in b.get("sharedRoles") or [] if str(x).lower() in known]
        if b.get("template") is not None:
            kw["template"] = bool(b.get("template"))
    d = store(c).update(did, **kw)
    what = ", ".join(k.replace("shared_roles", "sharing") for k in kw) or "nothing"
    _audit(c, who.name, "dash.update", d["name"], f"Changed {what}." + (" Published as a template." if kw.get("template") else ""))
    return ok(_view(d, who))


@router.delete("/api/dash/dashboards/{did}")
def delete(request: Request, did: str):
    if (r := guard(request, *VIEW)):
        return r
    c, who = ctx(request), Who(request)
    if who.name is None:
        return unauthorized()
    d = store(c).get(did)
    if d is None or not _visible(d, who):
        return err("Dashboard not found.", 404)
    if not _view(d, who)["canDelete"]:
        return err("Only the owner can delete this dashboard.", 403)
    store(c).delete(did)
    if c.prefs.get(who.name).get("defaultDashboard") == did:
        c.prefs.save(who.name, {"defaultDashboard": None})
    _audit(c, who.name, "dash.delete", d["name"], f"Deleted dashboard {d['name']}.")
    return ok({"deleted": did})


@router.put("/api/dash/default")
async def set_default(request: Request):
    if (r := guard(request, *VIEW)):
        return r
    c, who = ctx(request), Who(request)
    if who.name is None:
        return unauthorized()
    b = await body(request)
    did = b.get("id")
    if did is not None and _find(c, str(did), who) is None:
        return err("Dashboard not found.", 404)
    p = c.prefs.save(who.name, {"defaultDashboard": did})
    return ok({"defaultId": p["defaultDashboard"]})
