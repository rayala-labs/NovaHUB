"""Active Directory page (Service Accounts, Entitled Groups). Read-only."""
from __future__ import annotations

import time

from fastapi import APIRouter, Request

from ..monitoring import adpage
from ..security import permissions as P
from ..security.bindaccount import REQUIRED
from ..web import err, ok
from .reach import ctx, guard

router = APIRouter()


def _accounts(c):
    m = c.svc_monitor
    v = m.view()
    try:
        creds = m.cred_rows() if getattr(m, "cred_rows", None) else []
    except Exception:  # noqa: BLE001
        creds = []
    rows = adpage.rows(v, m.result.get("extra") or {}, creds, c.clock.format)
    at = v.get("atUtc")
    if REQUIRED in (v.get("error") or ""):   # the domain has no bind account, so nothing was read from AD
        rows = [{**r, "health": REQUIRED, "level": "warn"} if r.get("health") == "Unknown" else r for r in rows]
    return {"rows": rows, "atCt": c.clock.format(adpage._dt(at)) if at else None, "error": v.get("error"), "dc": v.get("dc"),
            "bindRequired": _bind_required(c)}


def _bind_required(c):
    """Enabled AD domains that have no usable bind account (AD polling for them is off)."""
    b = getattr(c, "bind_accounts", None)
    if b is None:
        return []
    return [d["netbios"] for d in b.domains() if d.get("enabled", True) and not (d.get("bindRef") and b.describe(d["bindRef"]))]


@router.get("/api/reach/ad/service-accounts")
def ad_accounts(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    return ok(_accounts(ctx(request)))


@router.get("/api/reach/ad/service-accounts/{sam}")
def ad_account(sam: str, request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    v = _accounts(ctx(request))
    row = next((x for x in v["rows"] if x["key"] == sam.strip().lower()), None)
    if row is None:
        return err("Not found.", 404)
    return ok({**row, "atCt": v["atCt"], "error": v["error"]})


def _meta(c):
    m = c.ad_groups.meta()
    ok_at = int(m["okAtUnix"]) if m.get("okAtUnix") else None  # Updated = the last read that returned members
    tried = int(m["atUnix"]) if m.get("atUnix") else None
    col = getattr(c, "ad_groups_collector", None)
    return {"atCt": c.clock.format(ok_at) if ok_at else None, "attemptCt": c.clock.format(tried) if tried and tried != ok_at else None,
            "error": m.get("error") or None, "running": bool(col and col.running), "pods": (getattr(col, "last", None) or {}).get("pods") or {},
            "retentionDays": c.ad_groups._retention(), "bindRequired": _bind_required(c)}


@router.get("/api/reach/ad/groups")
def ad_groups(request: Request, pool: str = "", farm: str = "", env: str = "", pod: str = "", ge: str = ""):
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    c = ctx(request)
    return ok({"rows": c.ad_groups.rows(time.time(), pool=pool[:200], farm=farm[:200], env=env[:40], pod=pod[:200], ge=ge[:200]), **_meta(c)})  # pool / farm Entitlements tab


@router.get("/api/reach/ad/groups/{sid}")
def ad_group(sid: str, request: Request, days: int = 30):
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    c = ctx(request)
    keep = max(1, int(c.ad_groups._retention() or 90))
    g = c.ad_groups.detail(sid, max(1, min(int(days), keep)), time.time())
    if g is None:
        return err("Not found.", 404)
    fmt = c.clock.format
    for ch in g["changes"]:
        ch["atCt"] = fmt(ch["at"])
        ch["via"] = "Direct" if ch["direct"] else "Nested group"
    return ok({**g, **_meta(c)})

