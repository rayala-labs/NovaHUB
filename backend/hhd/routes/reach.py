"""Monitoring views: alarms, thresholds, health/capacity/insights, UAGs, monitored components, history and user prefs."""
from __future__ import annotations

from urllib.parse import unquote

import asyncio
import datetime as dt
import json
import logging
import os

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..monitoring.directory import merge_inventory
from ..monitoring.service import parse_csv, to_csv
from ..reach.alarm_store import OPEN, normalize_state
from ..reach.core import DOWN, UNKNOWN, WARN, Target, environment_status
from ..reach.podhealth import overlay as overlay_health
from ..reach.infra import host_of
from ..security import permissions as P
from ..security.authz import app_user
from ..web import CI, body, dumps, err, q_int, q_str, read_body, unauthorized
from ..web import ok as _ok
from .. import names as _names


def ok(obj=None, status=200):
    """Reach responses get *Name next to every *Id (learned names only; no extra Horizon reads)."""
    return _ok(_names.apply_active(obj), status)


router = APIRouter()
log = logging.getLogger("hhd.reach")
COMPONENT_LIVE_WAIT_S = 20


def ctx(request):
    return request.app.state.ctx


def guard(request, *perms):
    return ctx(request).authz.require_any(request, *perms)


def allowed(request, perm):
    return ctx(request).authz.authorize(request, perm)[0] == "allowed"


async def horizon_session(request):
    """Horizon is read server-side with the service account (credential sets); never with a browser-held token."""
    return await ctx(request).service_account.session()


def no_service(request):
    from .horizon import no_service as ns
    return ns(request)


async def fresh(c, fn):
    """Background view-cache refresh: take the current service-account session (tokens rotate), then read."""
    s = await c.service_account.session()
    if s is None and not relay_view(c, fn):
        from ..horizon.service_account import MISSING
        raise RuntimeError(MISSING)
    return await fn(c, s)


def relay_view(c, fn):
    """A page that Relay samples can fill, on a Hub that can't sign in to any Connection Server itself."""
    snap = getattr(c, "tree_snapshot", None)
    return fn in (_infra, _status, _capacity) and snap is not None and any(c.relay_owns_pod(p["podId"]) for p in snap.pods())


async def hub_targets(c, s):
    """The pods the Hub reads itself. A pod a Relay owns is left out: merge_polled adds it from the Relay's last sample."""
    return [] if s is None else [t for t in await resolve_targets(c, s) if not c.relay_owns_pod(t.pod_id)]


def actor_name(request):
    u = app_user(request)
    return u.username if u and (u.username or "").strip() else None


def utc_now(c):
    return c.clock.utc_now()


# ------------------------------------------------------------------ alarms
def duration(seconds):
    s = max(0, seconds)
    if s < 60:
        return "<1m"
    if s < 3600:
        return f"{int(s // 60)}m"
    if s < 86400:
        return f"{int(s // 3600)}h {int(s % 3600 // 60)}m"
    return f"{int(s // 86400)}d {int(s % 86400 // 3600)}h"


def alarm_view(r, clock):
    end = r["clearedUtc"] or clock.utc_now()
    return {"id": r["id"], "state": "open" if r["clearedUtc"] is None else "cleared", "level": r["level"], "peakLevel": r["peakLevel"],
            "podId": r["podId"], "podName": r["podName"], "category": r["category"], "objectKind": r["objectKind"], "objectId": r["objectId"],
            "objectName": r["objectName"], "code": r["code"], "message": r["message"], "firstSeenCt": clock.format(r["firstSeenUtc"]),
            "lastSeenCt": clock.format(r["lastSeenUtc"]), "clearedCt": clock.format(r["clearedUtc"]),
            "duration": duration((end - r["firstSeenUtc"]).total_seconds()), "seenCount": r["seenCount"], "ackBy": r["ackBy"],
            "ackCt": clock.format(r["ackUtc"]), "ackNote": r["ackNote"],
            # Epoch ms, so the menu can tell "active today" in the user's own time zone.
            "firstSeenMs": _epoch_ms(r["firstSeenUtc"]), "clearedMs": _epoch_ms(r["clearedUtc"])}


def _maintenance_tags(c, rows, views):
    """Tag an alarm only when its time and its stored poll-snapshot scope overlap a maintenance window."""
    from ..notify.impact import maintenance_impact
    windows = c.notify_maint.list()
    if not windows:
        return views
    tiles = {t["key"]: t for t in c.notify_tiles.list()}
    pods = c.tree_snapshot.pods()
    scoped = []
    for w in windows:
        impact = maintenance_impact([w["component"]], tiles, pods, w.get("node"))
        names = {str(x).lower() for p in impact["pools"] for x in (p.get("id"), p.get("name"), p.get("podId"), p.get("pod")) if x}
        names |= {str(x).lower() for n in impact["nodes"] for x in (n.get("name"), n.get("pod")) if x}
        if names:
            scoped.append((w, names))
    for raw, view in zip(rows, views):
        start = int(raw["firstSeenUtc"].timestamp())
        end = int((raw["clearedUtc"] or c.clock.utc_now()).timestamp())
        alarm_names = {str(x).lower() for x in (raw.get("objectId"), raw.get("objectName"), raw.get("podId"), raw.get("podName")) if x}
        tags = [{"id": w["id"], "change": w["change"], "state": w["state"]}
                for w, names in scoped if w["startUnix"] <= end and w["endUnix"] >= start and names & alarm_names]
        view["maintenance"] = tags
    return views


def _epoch_ms(d):
    return int(d.timestamp() * 1000) if d is not None else None


def poller_servers(o):
    seen = []
    for s in o.Poller.Servers or []:
        if s and s.strip() and s.strip().rstrip("/").lower() not in seen:
            seen.append(s.strip().rstrip("/").lower())
    return len(seen)


def poller_view(c):
    st, o = c.alarm_status, c.alarm_options
    last = c.alarm_store.last_run()
    enabled = st.state != "disabled" and bool(o.Enabled)
    return {"enabled": enabled, "state": "running" if st.running else st.state, "reason": st.reason, "account": st.account,
            "credentialSource": st.credential_source, "servers": poller_servers(o), "intervalSeconds": max(60, o.PollIntervalSeconds),
            "lastRunCt": c.clock.format(last["finishedUtc"]) if last else None, "lastRunOk": last["ok"] if last else None,
            "lastError": last["error"] if last and not last["ok"] else None, "lastRunPods": last["pods"] if last else None,
            "nextRunCt": c.clock.format(st.next_run_utc) if enabled else None, "databasePath": c.alarm_store.database_path}


def query(c, state, pod, hours):
    mx = max(50, min(50_000, c.alarm_options.MaxRows))
    window = max(1, min(24 * 400, hours or 168))
    rows = c.alarm_store.list(state, pod.strip() if (pod or "").strip() else None,
                              None if state == OPEN else utc_now(c) - dt.timedelta(hours=window), mx + 1)
    return (rows[:mx], True) if len(rows) > mx else (rows, False)


def for_object(rows, kind, obj):
    kinds = [k.strip().lower() for k in (kind or "").split(",") if k.strip()]
    o = (obj or "").strip().lower()
    if not kinds and not o:
        return rows
    return [r for r in rows if (not kinds or (r["objectKind"] or "").lower() in kinds) and
            (not o or (r["objectId"] or "").lower() == o or (r["objectName"] or "").lower() == o)]


def thresholds_effective(c):
    return c.thresholds.effective if c.thresholds else None


@router.get("/api/reach/alarms")
def alarms(request: Request):
    if (r := guard(request, P.ALARMS_READ)):
        return r
    c = ctx(request)
    s = normalize_state(q_str(request, "state"))
    rows, trunc = query(c, s, q_str(request, "pod"), q_int(request, "hours"))
    rows = for_object(rows, q_str(request, "kind"), q_str(request, "object"))
    views = _maintenance_tags(c, rows, [alarm_view(x, c.clock) for x in rows])
    return ok({"generatedAtCt": c.clock.format(utc_now(c)), "timeZoneLabel": c.clock.label, "state": s, "poller": poller_view(c),
               "thresholds": thresholds_effective(c), "counts": c.alarm_store.counts(utc_now(c)), "canAcknowledge": allowed(request, P.ALARMS_ACK),
               "me": actor_name(request), "truncated": trunc, "alarms": views})


@router.get("/api/reach/alarms/status")
def alarm_status(request: Request):
    if (r := guard(request, P.ALARMS_READ)):
        return r
    return ok(poller_view(ctx(request)))


@router.get("/api/reach/alarms/imported")
def alarms_imported(request: Request):
    """Alarm history imported from Horizon Reach (one row per object, type and UTC day). Never mixed into the live list."""
    if (r := guard(request, P.ALARMS_READ)):
        return r
    import sqlite3
    from .. import reach_tables as RT
    c = ctx(request)
    days = q_int(request, "days")
    days = 30 if days is None else max(0, days)
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime("%Y-%m-%d") if days else None
    db = sqlite3.connect(c.db_path, timeout=10)
    try:
        RT.ensure(db)
        rows, total, counts, rng = RT.episodes(db, since_day=since, kind=q_str(request, "kind") or None, text=(q_str(request, "q") or "").strip() or None,
                                               limit=min(2000, max(1, q_int(request, "limit") or 500)))
    finally:
        db.close()
    fmt = lambda ms: c.clock.format_ms(ms) if ms else None  # noqa: E731
    return ok({"timeZoneLabel": c.clock.label, "days": days, "total": total, "counts": counts, "fromCt": fmt(rng[0]), "toCt": fmt(rng[1]),
               "episodes": [{"key": e["episode_key"], "day": e["day"], "kind": e["object_kind"], "object": e["object_name"], "pod": e["pod_name"],
                             "site": e["site_name"], "code": e["code"], "level": "down" if e["is_error"] else "warn", "message": e["message"],
                             "firstCt": fmt(e["first_utc"]), "lastCt": fmt(e["last_utc"]), "clearedCt": fmt(e["cleared_utc"]),
                             "active": bool(e["active"]), "rows": e["rows"], "ticks": e["ticks"]} for e in rows]})


@router.post("/api/reach/alarms/{id}/ack")
async def ack(id: int, request: Request):
    if (r := guard(request, P.ALARMS_ACK)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request, required=False)
    note = b.str("note") if b else None
    if note and len(note) > 500:
        return err("Note is limited to 500 characters.")
    c = ctx(request)
    out = c.alarm_store.acknowledge(id, by, note, utc_now(c))
    if out == "notfound":
        return err("Alarm not found.", 404)
    if out == "alreadycleared":
        return err("This alarm has already cleared.", 409)
    return ok(alarm_view(c.alarm_store.get(id), c.clock))


@router.get("/api/reach/alarms/{id}/context")
def alarm_context(id: int, request: Request):
    """Runbook + blast radius from hub.db open alarms and the poller snapshot only."""
    if (r := guard(request, P.ALARMS_READ)):
        return r
    from ..reach.blast import blast_for
    from ..reach.runbooks import runbook_for
    c = ctx(request)
    row = c.alarm_store.get(id)
    if row is None:
        return err("Alarm not found.", 404)
    # AlarmStore has list(), not query().
    open_rows = c.alarm_store.list(OPEN, limit=5000)
    try:
        pods = c.tree_snapshot.pods()
    except Exception:  # noqa: BLE001
        pods = []
    return ok({
        "alarm": alarm_view(row, c.clock),
        "runbook": runbook_for(row),
        "blast": blast_for(row, open_rows, pods),
    })


def cell(v):
    if v is None or v == "":
        return ""
    v = str(v)
    if v[0] in "=+-@\t\r":
        v = "'" + v
    return '"' + v.replace('"', '""') + '"' if any(ch in v for ch in ',"\r\n') else v


def alarms_csv(rows):
    out = ["Id,State,Level,Peak level,Pod,Category,Object,Code,Message,First seen,Last seen,Cleared,Duration,Polls seen,"
           "Acknowledged by,Acknowledged,Ack note"]
    for r in rows:
        out.append(",".join(cell(x) for x in [str(r["id"]), r["state"], r["level"], r["peakLevel"], r["podName"], r["category"], r["objectName"],
                                               r["code"], r["message"], r["firstSeenCt"], r["lastSeenCt"], r["clearedCt"], r["duration"],
                                               str(r["seenCount"]), r["ackBy"], r["ackCt"], r["ackNote"]]))
    return "\r\n".join(out) + "\r\n"


def attachment(content: bytes, media, name):
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/api/reach/alarms/snapshot")
def snapshot(request: Request):
    if (r := guard(request, P.ALARMS_READ)):
        return r
    c = ctx(request)
    s = normalize_state(q_str(request, "state"))
    rows, trunc = query(c, s, q_str(request, "pod"), q_int(request, "hours"))
    views = [alarm_view(x, c.clock) for x in rows]
    now = utc_now(c)
    stamp = now.astimezone(c.clock.zone).strftime("%Y%m%d-%H%M") + "-" + c.clock.label
    fmt = (q_str(request, "format") or "json").strip().lower()
    if fmt == "csv":
        return attachment(b"\xef\xbb\xbf" + alarms_csv(views).encode("utf-8"), "text/csv; charset=utf-8", f"horizon-alarms-{s}-{stamp}.csv")
    if fmt != "json":
        return err("format must be json or csv.")
    doc = {"generatedAtCt": c.clock.format(now), "timeZoneLabel": c.clock.label, "state": s, "truncated": trunc, "poller": poller_view(c),
           "thresholds": thresholds_effective(c), "counts": c.alarm_store.counts(now), "alarms": views}
    return attachment(json.dumps(json.loads(dumps(doc)), indent=2).encode("utf-8"), "application/json", f"horizon-alarms-{s}-{stamp}.json")


@router.get("/api/reach/alarms/thresholds")
def get_thresholds(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ)):
        return r
    c = ctx(request)
    if not c.thresholds:
        return err("The alarm database couldn't be opened, so thresholds aren't available.", 503)
    return ok(c.thresholds.get(allowed(request, P.REACH_SETTINGS_WRITE)))


@router.put("/api/reach/alarms/thresholds")
async def put_thresholds(request: Request):
    if (r := guard(request, P.REACH_SETTINGS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    if not c.thresholds:
        return err("The alarm database couldn't be opened, so thresholds aren't available.", 503)
    b = await body(request)
    try:
        errors = c.thresholds.update(b, by)
    except (TypeError, ValueError):
        errors = ["Thresholds must be numbers."]
    if errors:
        return err(" ".join(errors), errors=errors)
    log.info("Alarm thresholds changed by %s: %s", by, c.thresholds.effective)
    c.identity.audit(by, "alarms.thresholds", "alarm thresholds", ", ".join(f"{k}={v}" for k, v in sorted((b or {}).items()) if not isinstance(v, (dict, list))))
    return ok(c.thresholds.get(True))


@router.get("/api/reach/alarms/checks")
def get_checks(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ)):
        return r
    try:
        return ok(ctx(request).checks.get(allowed(request, P.REACH_SETTINGS_WRITE)))
    except Exception:  # noqa: BLE001
        return err("The alarm database couldn't be opened, so alarm checks aren't available.", 503)


@router.put("/api/reach/alarms/checks")
async def put_checks(request: Request):
    if (r := guard(request, P.REACH_SETTINGS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    b = await body(request)
    errors = c.checks.update(b if isinstance(b, dict) else {}, by)
    if errors:
        return err(" ".join(errors), errors=errors)
    log.info("Alarm checks changed by %s: disabled %s", by, (b or {}).get("disabled"))
    c.identity.audit(by, "alarms.checks", "alarm checks", "Off: " + (", ".join(sorted((b or {}).get("disabled") or [])) or "none"))
    return ok(c.checks.get(True))


@router.delete("/api/reach/alarms/thresholds")
def delete_thresholds(request: Request):
    if (r := guard(request, P.REACH_SETTINGS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    if not c.thresholds:
        return err("The alarm database couldn't be opened, so thresholds aren't available.", 503)
    c.thresholds.reset()
    log.info("Alarm thresholds reset to defaults by %s", by)
    return ok(c.thresholds.get(True))


# ------------------------------------------------------------------ Horizon-backed monitoring
async def resolve_targets(c, s):
    fed = None
    try:
        fed = await c.horizon.get_cpa_federation(s.server, s.access_token)
    except Exception as ex:  # noqa: BLE001
        log.info("Reach: no CPA federation on %s (%s); showing the local pod only.", s.server, ex)
    from ..horizon.client import extra_pods
    local_name = host_of(s.server) or "Local pod"
    pods = (fed or {}).get("pods") or []
    lid = (fed or {}).get("localPodId") or next((p["id"] for p in pods if p.get("localPod")), None)
    if not pods:  # a standalone primary still lists the pods of every other Connection Server read directly
        prim = getattr(s, "primary_pod", None)
        pods = [{"id": prim[0], "name": prim[1], "localPod": True, "siteId": None, "siteName": None}] if prim and prim[0] else []
        lid = prim[0] if prim and prim[0] else None
        if not pods and not extra_pods([], s.pod_auth_map):
            return [Target("local", local_name, True, s.server, s.access_token)]
    pods = list(pods) + extra_pods(pods, s.pod_auth_map, lid)
    out = []
    for pod in sorted(pods, key=lambda p: (not p.get("localPod"), (p.get("name") or "").lower())):
        if pod.get("localPod"):
            out.append(Target(pod["id"], pod.get("name") or local_name, True, s.server, s.access_token, None, pod.get("siteId"), pod.get("siteName")))
            continue
        auth = s.pod_auth_map.get(pod["id"])
        if auth and (auth.auth_state or "").lower() == "authed" and auth.base_url and auth.access_token:
            out.append(Target(pod["id"], pod.get("name") or auth.pod_name or pod["id"], False, auth.base_url, auth.access_token, None, pod.get("siteId"), pod.get("siteName")))
            continue
        reason = "Pod sign-in failed in Settings. Reconnect it to read its health." if auth and (auth.auth_state or "").lower() == "failed" else None
        out.append(Target(pod["id"], pod.get("name") or pod["id"], False, None, None, reason, pod.get("siteId"), pod.get("siteName")))
    if not any(t.local for t in out):
        out.insert(0, Target("local", local_name, True, s.server, s.access_token))
    return out


def _horizon_view(path, perms, fn):
    async def handler(request: Request):
        if (r := guard(request, *perms)):
            return r
        c = ctx(request)
        ident = view_identity(c)
        if ident is None:
            s = await horizon_session(request)
            if s is None and not relay_view(c, fn):
                return no_service(request)
            ident = "relay" if s is None else f"{s.server}|{s.domain}\\{s.username}"
        try:
            if c.view_cache is None:
                return ok(await fn(c, s))
            # The key needs no Horizon sign-in, so a cold start answers from the SQLite copy and signs in behind it.
            key = f"{path}?{request.url.query}|{ident}".lower()
            data, age = await c.view_cache.get(key, lambda: fresh(c, fn))
            r = ok(data)
            r.headers["X-HHD-Cache-Age"] = str(int(age))
            return r
        except Exception as ex:  # noqa: BLE001
            from ..horizon.service_account import MISSING
            if str(ex) == MISSING:
                return no_service(request)
            return err(str(ex) or type(ex).__name__, 502)
    router.add_api_route(path, handler, methods=["GET"])


def _demo_data_on(c) -> bool:
    """Lab / screenshot installs: env HHD_DEMO_DATA=1, or a `demo-data.on` marker beside hub.db / data dir."""
    if (os.environ.get("HHD_DEMO_DATA") or "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        from pathlib import Path
        root = Path(getattr(c, "db_path", "") or "").resolve()
        for p in (root.parent / "demo-data.on", root.parent.parent / "demo-data.on"):
            if p.is_file():
                return True
    except Exception:  # noqa: BLE001
        pass
    return False


def view_identity(c):
    """Cache-key identity of the service account (no sign-in), or None when there is no cache or it can't be told yet."""
    if c.view_cache is None:
        return None
    # Serve seeded view_cache under the fixed "demo" identity (no Horizon).
    if _demo_data_on(c):
        return "demo"
    try:
        return getattr(c.service_account, "identity", lambda: None)()
    except Exception:  # noqa: BLE001
        return None


def remember_views(c, infra=None, capacity=None):
    """Detail pages read the health tree. Feed it what the list pages just read, so a detail page never says 'no poll'
    while its list shows data. The background poller writes the same tree; the newest read wins."""
    live = c.__dict__.setdefault("_live_views", {"infra": {}, "capacity": {}})
    read = {p["podId"].lower() for built in (infra, capacity) for p in (built or {}).get("pods") or [] if p.get("podId")}
    for kind, built in (("infra", infra), ("capacity", capacity)):
        for p in (built or {}).get("pods") or []:
            if p.get("podId"):
                live[kind][p["podId"].lower()] = p
    if c.tree_snapshot is None:
        return
    now = c.clock.utc_now()
    for pid, ip in live["infra"].items():
        if not ip.get("sections") or pid not in read:  # an earlier read never replaces a newer poll or Relay sample
            continue
        # A live infra read must not wipe the poller's capacity (pools, farms, RDS hosts) for a pod whose capacity
        # was not read live; keep the last recorded capacity until a newer one is read.
        prev = next((q.get("capacity") for q in c.tree_snapshot.pods() if _same_pod(q, ip)), None)
        cap = live["capacity"].get(pid) or (prev if isinstance(prev, dict) and prev.get("pools") else None) \
            or {"podId": ip["podId"], "podName": ip["podName"], "level": UNKNOWN}
        c.tree_snapshot.record(ip.get("broker"), ip, cap, now)


def _pod_keys(p):
    keys = {str(p.get("podId") or "").strip().lower(), str(p.get("podName") or "").strip().lower()}
    return {k for k in keys if k and k != "local"}


def _real_id(p):
    pid = str(p.get("podId") or "").strip().lower()
    return "" if pid == "local" or pid.startswith("server:") else pid


def _same_pod(a, b):
    """Two pods with a pod id are the same only by that id: a name is no proof, a Relay reports its own. Placeholders match by name."""
    if _real_id(a) and _real_id(b):
        return _real_id(a) == _real_id(b)
    return bool(_pod_keys(a) & _pod_keys(b))


def keeper(c):
    from ..reach.keep_listed import keeper as k
    return k(c)


def merge_polled(c, out, kind):
    """The list pages read the operator's federation live; a pod only the background poller reads (a second pod in
    another CPA federation) is added from the last poll, so every monitored pod is listed. Pod keys match case-insensitively."""
    snap = getattr(c, "tree_snapshot", None)
    if snap is None or not isinstance(out, dict):
        return out
    have = []
    for p in out.get("pods") or []:
        if p.get("availability") not in ("not-connected",) and (p.get("sections") if kind == "infra" else p.get("availability") != "not-connected"):
            have.append(p)
    keep = []
    for p in out.get("pods") or []:  # a not-connected placeholder is replaced by the polled copy of the same pod
        polled = next((q for q in snap.pods() if _same_pod(q, p)), None)
        if polled is not None and not any(_same_pod(p, h) for h in have) and isinstance(polled.get(kind), dict):
            keep.append(dict(polled[kind], source="poll"))
            have += [p, polled]
        else:
            keep.append(p)
    for q in snap.pods():
        body = q.get(kind)
        if not isinstance(body, dict) or any(_same_pod(q, h) for h in have):
            continue
        if kind == "capacity" and not body.get("pools"):
            continue
        keep.append(dict(body, source="poll", podId=body.get("podId") or q["podId"], podName=body.get("podName") or q["podName"]))
        have.append(q)
    out = dict(out, pods=keep)
    if kind == "infra" and out.get("healthScore") is None:
        scores = [p["healthScore"] for p in keep if p.get("healthScore") is not None]
        if scores:
            out.update(healthScore=min(scores), level=c.infra.score_level(min(scores)))
    if kind == "capacity" and isinstance(out.get("totals"), dict):
        bad = lambda x: x.get("level") in (WARN, DOWN)  # noqa: E731
        its = lambda p, k: ((p.get(k) or {}).get("items") or [])  # noqa: E731
        out["totals"] = {"problemMachines": sum(len(its(p, "problemMachines")) for p in keep),
                         "problemMachinesDown": sum(sum(1 for m in its(p, "problemMachines") if m.get("level") == DOWN) for p in keep),
                         "poolsFlagged": sum(sum(1 for x in its(p, "pools") if bad(x)) for p in keep),
                         "farmsFlagged": sum(sum(1 for x in its(p, "farms") if bad(x)) for p in keep),
                         "rdsHostsHot": sum(sum(1 for x in its(p, "rdsHosts") if bad(x)) for p in keep),
                         "datastoresLow": len({(str(x.get("vCenter") or p.get("podId") or "").lower(), x.get("id")) for p in keep
                                               for x in its(p, "datastores") if bad(x)})}  # one shared by two pods counts once
    return out


async def _infra(c, s):
    out = keeper(c).apply(await c.infra.build(await hub_targets(c, s)), "infra")
    remember_views(c, infra=out)
    return overlay_health(merge_polled(c, out, "infra"), getattr(c, "tree_snapshot", None))


async def _status(c, s):
    out = keeper(c).apply(await c.infra.build(await hub_targets(c, s)), "infra")
    remember_views(c, infra=out)
    return environment_status(overlay_health(merge_polled(c, out, "infra"), getattr(c, "tree_snapshot", None)))


async def _capacity(c, s):
    out = keeper(c).apply(await c.capacity.build(await hub_targets(c, s)), "capacity")
    remember_views(c, capacity=out)
    return merge_polled(c, out, "capacity")


async def _clients(c, s):
    return await c.insights.clients(await resolve_targets(c, s))


async def _logon(c, s):
    if c.insights.logon_missing():
        return await c.insights.logon([])
    return await c.insights.logon(await resolve_targets(c, s))


async def _global(c, s):
    signed = (s.server, s.access_token)
    known = [signed] + [(a.base_url, a.access_token) for a in s.pod_auth_map.values()
                        if (a.auth_state or "").lower() == "authed" and a.base_url and a.access_token]
    from ..reach.ge_pools import enrich_global
    from ..reach.federations import brokers_of, one_per_federation
    try:  # one primary per CPA federation, not the signed-in primary's federation only
        feds = await one_per_federation(c.horizon, brokers_of(s))
    except Exception as ex:  # noqa: BLE001
        log.info("Reach: federations not grouped (%s); reading the signed-in federation.", type(ex).__name__)
        feds = None
    return enrich_global(await c.insights.global_sessions(signed, known, feds), c.tree_snapshot.pods())


_horizon_view("/api/reach/infrastructure", [P.INFRASTRUCTURE_READ], _infra)
_horizon_view("/api/reach/status", [P.HEALTH_SUMMARY, P.INFRASTRUCTURE_READ], _status)
_horizon_view("/api/reach/capacity", [P.CAPACITY_READ], _capacity)
_horizon_view("/api/reach/clients", [P.INSIGHTS_READ], _clients)
_horizon_view("/api/reach/logon", [P.INSIGHTS_READ], _logon)
_horizon_view("/api/reach/global-sessions", [P.INSIGHTS_READ], _global)


@router.get("/api/reach/session-flow/history")
async def session_flow_history(request: Request):
    """Local SQLite only. `at` is an exact sample key; list mode returns slider metadata."""
    if (r := guard(request, P.INSIGHTS_READ)):
        return r
    c = ctx(request)
    at = q_int(request, "at")
    if at:
        sample = c.history.session_flow_snapshot(at)
        return ok(sample) if sample is not None else err("Session Flow sample not found.", 404)
    hours = max(1, min(c.history.session_flow_retention_hours, q_int(request, "hours") or 48))
    to_ms = _epoch_ms(c.clock.utc_now())
    from_ms = to_ms - hours * 3_600_000
    return ok({"from": from_ms, "to": to_ms, "retentionHours": c.history.session_flow_retention_hours,
               "points": c.history.session_flow_points(from_ms, to_ms)})


# ------------------------------------------------------------------ Logon trends, forecast, expiry, changes


async def cached_logon(c, s):
    """The /api/reach/logon payload through the same view-cache entry as that route (one Horizon read for all users of it)."""
    if c.view_cache is None:
        return await _logon(c, s)
    key = f"/api/reach/logon?|{s.server}|{s.domain}\\{s.username}".lower()
    payload, _ = await c.view_cache.get(key, lambda: fresh(c, _logon))
    return payload


@router.get("/api/reach/logon/trends")
async def logon_trends_route(request: Request):
    if (r := guard(request, P.INSIGHTS_READ)):
        return r
    s = await horizon_session(request)
    if s is None:
        return no_service(request)
    from ..reach.trends import logon_trends
    c = ctx(request)
    pool = (q_str(request, "pool") or "").strip() or None
    lg = c.reach.Insights.Logon
    from ..reach.trends import flatten
    try:
        payload = await cached_logon(c, s)
    except Exception as ex:  # noqa: BLE001
        return err(str(ex) or type(ex).__name__, 502)
    rows = flatten(payload) if isinstance(payload, dict) else []
    out = logon_trends(rows, c.clock, int(lg.LookbackHours), pool, float(lg.WarnSeconds))
    out["warnSeconds"], out["downSeconds"] = float(lg.WarnSeconds), float(lg.DownSeconds)
    out["generatedAtCt"], out["timeZoneLabel"] = c.clock.format(utc_now(c)), c.clock.label
    out["configured"] = not c.insights.logon_missing()
    out["missing"] = c.insights.logon_missing() or None
    out["podNotes"] = [{"podName": p.get("podName"), "note": p.get("note")} for p in (payload.get("pods") or []) if p.get("note")] if isinstance(payload, dict) else []
    return ok(out)


@router.get("/api/reach/forecast")
def forecast_route(request: Request, kind: str = "", id: str = "", days: int = 30):
    days = days if days in (7, 14, 30, 90) else 30
    c = ctx(request)
    if not (id or "").strip():
        if (r := guard(request, P.INFRASTRUCTURE_READ, P.CAPACITY_READ)):
            return r
        return ok(c.forecast.summary(days))
    if kind not in ("pool", "vcenter"):
        return err("Forecasts are for desktop pools and vCenters.", 404)
    if (r := guard(request, P.CAPACITY_READ if kind == "pool" else P.INFRASTRUCTURE_READ)):
        return r
    out = c.forecast.build(kind, id, days)
    return ok(out) if out is not None else err("Not found in the last poll.", 404)


@router.get("/api/reach/capacity-model")
def capacity_model_route(request: Request):
    """Conservative N+1 and pool headroom estimates from the poll snapshot and stored history only."""
    if (r := guard(request, P.INFRASTRUCTURE_READ, P.CAPACITY_READ)):
        return r
    from ..reach.capacity_model import build
    c = ctx(request)
    hours = max(24, min(24 * 90, q_int(request, "hours") or 24 * 30))
    return ok(build(c.tree_snapshot.pods(), c.history, int(c.clock.utc_now().timestamp() * 1000), hours,
                    q_str(request, "env"), q_str(request, "pod")))


@router.get("/api/reach/search")
def global_search_route(request: Request):
    """Fast local search. It never fans out to a Connection Server."""
    if (r := guard(request, P.HELPDESK_READ, P.INFRASTRUCTURE_READ, P.CAPACITY_READ)):
        return r
    c = ctx(request)
    access = c.authz.resolve(request)
    query = q_str(request, "q") or ""
    if len(query.strip()) < 2:
        return ok({"query": query, "results": [], "source": "local-index"})
    results = c.global_search.search(query, access.permissions if access else set(),
                                     env=q_str(request, "env"), pod=q_str(request, "pod"),
                                     limit=q_int(request, "limit") or 20)
    return ok({"query": query, "results": results, "source": "local-index"})


@router.get("/api/reach/expiry")
def expiry_route(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    c = ctx(request)
    return ok(c.expiry.build(checking=c.expiry.kick()))


@router.put("/api/reach/expiry/owner")
async def expiry_owner(request: Request):
    """Set / clear the owner on a cert or license row (hub.db only)."""
    if (r := guard(request, P.REACH_SETTINGS_WRITE, P.SETTINGS_WRITE)):
        return r
    raw = await read_body(request)
    try:
        b = json.loads(raw)
    except ValueError:
        b = {}
    if not isinstance(b, dict):
        b = {}
    k = (b.get("key") or "").strip()
    if not k and b.get("kind"):
        from ..reach.expiry_owners import key_of
        k = key_of(b.get("kind"), b.get("id"), b.get("host")) or ""
    c = ctx(request)
    who = getattr(app_user(request), "username", None) or getattr(app_user(request), "name", None) or "app"
    out, e = c.expiry_owners.set(k, b.get("owner"), by=who, now=c.clock.format(c.clock.utc_now()))
    if e:
        return err(e, 400)
    try:
        c.identity.audit(who, "expiry.owner", out["key"], out.get("owner") or "(cleared)")
    except Exception:  # noqa: BLE001
        pass
    return ok(out)


@router.post("/api/reach/expiry/nudge")
async def expiry_nudge(request: Request):
    """Teams card for runway items (≤ N days). Reuses notify webhook path; no Horizon calls."""
    if (r := guard(request, P.REACH_SETTINGS_WRITE, P.SETTINGS_WRITE)):
        return r
    raw = await read_body(request)
    try:
        b = json.loads(raw)
    except ValueError:
        b = {}
    if not isinstance(b, dict):
        b = {}
    c = ctx(request)
    try:
        days = int(b.get("days", 30))
    except (TypeError, ValueError):
        days = 30
    days = max(1, min(365, days))
    keys = {str(x).lower() for x in (b.get("keys") or []) if x}
    items = [r for r in c.expiry.items() if r.get("daysLeft") is not None and r["daysLeft"] <= days]
    if keys:
        items = [r for r in items if (r.get("key") or "").lower() in keys]
    if not items:
        return err("Nothing in the runway for that filter.", 400)
    who = getattr(app_user(request), "username", None) or getattr(app_user(request), "name", None) or "app"
    lines = [f"• {r['name']} ({r['typeLabel']}) — {_nudge_days(r['daysLeft'])}"
             + (f" · owner {r['owner']}" if r.get("owner") else "") for r in items[:40]]
    title = f"Cert & license runway · {len(items)} item{'s' if len(items) != 1 else ''} ≤ {days} days"
    card = {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": title,
            "themeColor": "C75000" if any(r["level"] == "down" for r in items) else "C9A227",
            "title": title, "text": "\n\n".join(lines),
            "sections": [{"facts": [{"name": "By", "value": who}, {"name": "Items", "value": str(len(items))}]}]}
    st = c.notify_settings
    hooks = [h for h in (st.webhooks() if st is not None else []) if h.get("enabled", True)]
    if not hooks:
        return err("No Teams webhooks configured (Settings › Monitoring › Teams).", 409)
    results = []
    for h in hooks:
        out, e = c.notifier.webhook_send(h["id"], card, kind="cert", by=who, component="expiry-runway")
        results.append({"webhook": h.get("name") or h["id"], "status": (out or {}).get("status") if out else "error", "error": e})
    try:
        c.identity.audit(who, "expiry.nudge", f"≤{days}d", f"{len(items)} items → {len(hooks)} webhook(s)")
    except Exception:  # noqa: BLE001
        pass
    ok_n = sum(1 for r in results if r.get("status") == "accepted")
    return ok({"days": days, "count": len(items), "sent": ok_n, "webhooks": results})


def _nudge_days(d):
    if d is None:
        return "unknown"
    if d < 0:
        return f"expired {-d} day{'s' if d != -1 else ''} ago"
    if d == 0:
        return "expires today"
    return f"expires in {d} day{'s' if d != 1 else ''}"


@router.get("/api/reach/changes")
async def changes_route(request: Request, hours: int = 24):
    if (r := guard(request, P.ALARMS_READ)):
        return r
    from ..reach.changes import build_changes
    c = ctx(request)
    hours = max(1, min(720, hours))
    now = utc_now(c)
    events, note = [], None
    s = await horizon_session(request)
    if s is None:
        note = "Horizon events (image pushes, pool edits, maintenance) appear once the service account is set up in Settings > Monitored components."
    elif not allowed(request, P.HELPDESK_READ):
        note = "Horizon events need the View Help Desk pages permission."
    else:
        try:
            events = await c.horizon.get_audit_events(s.server, s.access_token, hours, None, s.pod_auth_map)
        except Exception as ex:  # noqa: BLE001
            note = f"Horizon events couldn't be read: {str(ex) or type(ex).__name__}"
    audit = c.identity.audit_entries(1000) if allowed(request, P.AUDIT_READ) or allowed(request, P.SETTINGS_WRITE) else []
    alarms = c.alarm_store.list(None, None, now - dt.timedelta(hours=hours), 2000)
    out = build_changes([e if isinstance(e, dict) else dict(e) for e in events], audit, alarms, c.clock, hours,
                        int(now.timestamp() * 1000), note)
    since_s, now_s = int(now.timestamp()) - hours * 3600, int(now.timestamp())
    out["maintenance"] = [{"id": w["id"], "start": w["startUnix"] * 1000, "end": w["endUnix"] * 1000, "change": w["change"],
                           "component": w["component"], "node": w.get("node"), "state": w["state"]}
                          for w in c.notify_maint.list(max(1, (hours + 23) // 24))
                          if w["startUnix"] <= now_s and w["endUnix"] >= since_s]
    return ok(out)


@router.get("/api/reach/config")
def reach_config(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ)):
        return r
    return ok(ctx(request).infra.config_view())


@router.get("/api/reach/uag")
async def reach_uag(request: Request):
    if (r := guard(request, P.INSIGHTS_READ)):
        return r
    try:
        c = ctx(request)
        if c.view_cache is None:
            return ok(await c.uag.get())
        data, age = await c.view_cache.get("/api/reach/uag|shared", c.uag.get)
        r = ok(data)
        r.headers["X-HHD-Cache-Age"] = str(int(age))
        return r
    except Exception as ex:  # noqa: BLE001
        return err(str(ex), 502)


@router.get("/api/reach/uag/detail")
async def reach_uag_detail(request: Request):
    if (r := guard(request, P.INSIGHTS_READ)):
        return r
    host = q_str(request, "host")
    if not (host or "").strip():
        return err("Choose a UAG.")
    try:
        d = await ctx(request).uag.detail(host.strip())
        return err("That UAG isn't in the monitored list.", 404) if d is None else ok(d)
    except Exception as ex:  # noqa: BLE001
        return err(str(ex), 502)


@router.get("/api/reach/history")
def history(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ, P.HEALTH_SUMMARY, P.CAPACITY_READ, P.INSIGHTS_READ)):
        return r
    c = ctx(request)
    h = c.history
    hours = max(1, min((h.retention_days or 3650) * 24, q_int(request, "hours") or 24))  # 0 = kept forever
    to = utc_now(c)
    to_ms = int(to.timestamp() * 1000)
    names = [n.strip() for n in (q_str(request, "series") or "").split(",") if n.strip()][:50]
    prefix = q_str(request, "prefix")
    if not names:
        names = h.series_names(prefix)[:50]
    series = [h.query(n, to_ms - hours * 3_600_000, to_ms) for n in names]
    if (prefix or "").lower().startswith("ge:") and not any(s["points"] for s in series):
        series = _ge_history_fallback(c, prefix, to_ms - hours * 3_600_000, to_ms)
    return ok({"generatedAtCt": c.clock.format(to), "timeZoneLabel": c.clock.label, "enabled": h.enabled, "hours": hours,
               "rawRetentionHours": h.raw_retention_hours, "retentionDays": h.retention_days, "series": series})


def _ge_history_fallback(c, prefix, f, t):
    """A GE with no ge:<id>:* history yet: its local pools' stored history (pool:<id>:sessions|active|disconnected), returned as
    ge:<ge>:<pool>:<metric> so the chart sums them per metric."""
    from ..reach.ge_pools import pools_of
    gid = prefix[3:].rstrip(":")
    out = []
    for pid in pools_of(c.tree_snapshot.pods(), gid)[:15]:
        for m in ("sessions", "active", "disconnected"):
            q = c.history.query(c.history.key("pool", pid, m), f, t)
            if q["points"]:
                out.append(dict(q, name=f"ge:{gid}:{c.history.key(pid)}:{m}"))
    return out


@router.get("/api/reach/ge-local-pools")
def ge_local_pools(request: Request):
    """The local pools of one Global Entitlement across the federation's Pods, from the last poll (never calls Horizon)."""
    if (r := guard(request, P.INSIGHTS_READ, P.CAPACITY_READ)):
        return r
    from ..reach.ge_pools import local_pools
    gid = (q_str(request, "id") or "").strip()
    if not gid:
        return err("Choose a Global Entitlement.")
    kind = q_str(request, "kind")
    pools = [x.strip() for x in (q_str(request, "pools") or "").split(",") if x.strip()][:200]
    c = ctx(request)
    out = local_pools(c.tree_snapshot.pods(), gid, kind if kind in ("desktop", "application") else None, pools)
    u = c.tree_snapshot.updated_utc
    out["updatedCt"] = c.clock.format(u) if u else None
    return ok(out)


@router.get("/api/reach/image-changes")
def image_changes(request: Request):
    """Pool image fingerprint changes and equal-window HistoryStore KPIs. Stored data only."""
    if (r := guard(request, P.INSIGHTS_READ, P.CAPACITY_READ)):
        return r
    c = ctx(request)
    if c.history is None:
        return err("Metric history is not available.", 503)
    days = max(1, min(q_int(request, "days") or 30, 3650))
    now_ms = int(c.clock.utc_now().timestamp() * 1000)
    pool_ids = [x.strip() for x in (q_str(request, "pools") or q_str(request, "pool") or "").split(",") if x.strip()][:200]
    rows = c.history.pool_image_changes(now_ms - days * 86_400_000, now_ms, pool_ids)[:100]
    for row in rows:
        row["changed"] = c.clock.format_ms(row["changedMs"])
        row["kpis24h"] = c.history.pool_kpi_before_after(row["poolId"], row["changedMs"])
    return ok({"rows": rows, "count": len(rows), "days": days, "generatedAt": c.clock.format_ms(now_ms)})


_COMPONENT_PERMS = {"pod": P.INFRASTRUCTURE_READ, "cs": P.INFRASTRUCTURE_READ, "vcenter": P.INFRASTRUCTURE_READ, "esxi": P.INFRASTRUCTURE_READ,
                    "uag": P.INSIGHTS_READ, "pool": P.CAPACITY_READ, "farm": P.CAPACITY_READ, "rds": P.CAPACITY_READ, "datastore": P.CAPACITY_READ}


@router.get("/api/reach/components/{kind}/{id}/machines")
async def component_machines(request: Request, kind: str, id: str):
    """Every machine in a Desktop Pool (Horizon inventory GET, filtered by pool) or every RDS host in a Farm. Read-only."""
    from ..reach import pool_machines as PM
    if kind not in ("pool", "farm"):
        return err("Machines are listed for pools and farms.", 404)
    if (r := guard(request, P.CAPACITY_READ)):
        return r
    c = ctx(request)
    if kind == "farm":
        hosts = c.component_pages.farm_hosts(id)
        if hosts is None:
            return err("Farm not found in the last poll.", 404)
        rows = [PM.rds_row(h) for h in hosts]
        return ok({"rows": rows, "counts": PM.counts(rows), "truncated": False, "note": None})
    d = c.component_pages.detail("pool", id)
    s = await c.service_account.session()
    if s is None:
        return err("The service account isn't signed in.", 503)
    targets = [t for t in await resolve_targets(c, s) if t.connected]
    pod_id = (d or {}).get("podId")
    pick = [t for t in targets if pod_id and _same_id(t.pod_id, pod_id)] or targets
    pid = (d or {}).get("id") or id
    rows, trunc, tried = [], False, []
    if not targets:
        return ok({"rows": [], "counts": [], "truncated": False, "note": "No Connection Server is connected right now."})
    for t in pick:
        first, its, tr = await c.capacity.paged_first(t.server, t.token, "pool-machines", [PM.pool_filter_path(pid)], 5000)
        got = [PM.machine_row(m, c.horizon.sid_get) for m in its if _same_id(m.get("desktop_pool_id") or pid, pid)] if first.status == "ok" or its else []
        tried.append(f"{first.status}{f' HTTP {first.http_status}' if first.http_status else ''}, {len(its)} returned")
        if got:
            rows, trunc = got, tr
            if any(r["user"] is None and (r["state"] or "").upper() in ("CONNECTED", "DISCONNECTED") for r in got):
                await _fill_session_users(c, t, got)
            break
    rows.sort(key=lambda r: (r["name"] or "").lower())
    note = None if rows else "Horizon listed no machines for this pool (" + "; ".join(tried) + ")."
    return ok({"rows": rows, "counts": PM.counts(rows), "truncated": trunc, "note": note})


async def _fill_session_users(c, t, rows):
    """Floating pools have no assigned user; name the user on Connected/Disconnected machines from the live sessions (read-only)."""
    try:
        sess = await c.horizon.get_sessions(t.server, t.token, False)
    except Exception:  # noqa: BLE001
        return
    by = {str(x.get("machineId") or "").lower(): x.get("userName") for x in sess or [] if x.get("machineId") and x.get("userName")}
    for r in rows:
        if r["user"] is None:
            r["user"] = by.get((r["id"] or "").lower())


def _same_id(a, b):
    return (a or "").lower() == (b or "").lower()


@router.get("/api/reach/components/{kind}/{id}")
async def component_detail(request: Request, kind: str, id: str):
    perm = _COMPONENT_PERMS.get(kind)
    if perm is None:
        return err("Unknown component type.", 404)
    perms = [perm, P.INFRASTRUCTURE_READ] if kind == "uag" else [perm]
    if (r := guard(request, *perms)):
        return r
    c = ctx(request)
    try:
        d = c.component_pages.detail(kind, id)
    except Exception as ex:  # noqa: BLE001 - an inline message, never a bare 500
        log.warning("Component page %s/%s failed: %s", kind, id, ex)
        return err("Details for this component could not be read from the last poll.", 503, kind=kind, id=id)
    if d is None and kind != "uag" and c.tree_snapshot.updated_utc is None and c.service_account.configured:
        # Only before the first poll has filled anything, and bounded: a page never holds a request open for a poll cycle.
        try:
            await asyncio.wait_for(asyncio.gather(fresh(c, _infra), fresh(c, _capacity)), COMPONENT_LIVE_WAIT_S)
        except Exception as ex:  # noqa: BLE001 - includes the timeout; the note below explains
            log.info("Component page live read not used: %s", type(ex).__name__ if isinstance(ex, asyncio.TimeoutError) else ex)
        d = c.component_pages.detail(kind, id)
    if d is None:
        if c.tree_snapshot.updated_utc is None and kind != "uag":
            note = ("The first health poll with the service account is still running; this page fills in when it finishes."
                    if c.service_account.configured else
                    "No health poll has run: no Connection Server has a credential set yet (Settings > Monitored components > Credential sets).")
        elif kind == "pod":
            note = "This pod has not been read since the service started; it fills in on its turn in the health poll."
        else:
            note = "This component isn't in the last poll or in Settings > Monitored components."
        return err(note, 404, kind=kind, id=id)
    return ok(d)


@router.get("/api/reach/period-reports/{kind}")
def period_report(request: Request, kind: str, preset: str = "this-month", start: str = "", end: str = "", pods: str = "", uags: str = "",
                  target: str = ""):
    from ..reach.period_reports import PERIOD_KINDS
    from .. import shares as S
    if kind not in PERIOD_KINDS:
        return err("Unknown report.", 404)
    perms = ([P.ALARMS_READ] if kind == "alarms" else [P.INFRASTRUCTURE_READ, P.CAPACITY_READ] if kind in ("capacity", "pool", "pod", "gapp")
             else [P.INFRASTRUCTURE_READ])
    if (r := guard(request, *perms)):
        return r
    c = ctx(request)
    split = lambda v: [x for x in (v or "").split(",") if x.strip()][:500] or None
    extra = {}
    if kind in ("pool", "gapp"):
        from ..dash.data import Data
        t = (target or "").strip()[:200]
        extra = {"target": t if t.partition(":")[0] in (("pool", "ge") if kind == "pool" else ("gapp",)) else None, "ledger": c.activity, "ge_names": Data(c).ge_names(),
                 "show_users": allowed(request, P.USERS_EXPORT), "sid_users": getattr(c, "sid_users", None)}
    out = c.period_reports.build(kind, preset, start or None, end or None, split(pods), split(uags),
                                 S.ShareSettings(c).licensed_ccu() if kind == "license" else None, **extra)
    return ok(out)


@router.get("/api/reach/reports/{kind}")
def report(request: Request, kind: str, days: int = 7):
    from ..reach.reports import KINDS
    if kind not in KINDS:
        return err("Unknown report.", 404)
    perms = [P.ALARMS_READ] if kind == "alarms" else [P.INFRASTRUCTURE_READ, P.CAPACITY_READ] if kind == "capacity" else [P.INFRASTRUCTURE_READ]
    if (r := guard(request, *perms)):
        return r
    c = ctx(request)
    out = c.reports.build(kind, days)
    if kind in ("expiry", "licence"):
        out["expiry"] = c.expiry.build(checking=c.expiry.kick())
    elif kind == "capacity" and allowed(request, P.INFRASTRUCTURE_READ) and allowed(request, P.CAPACITY_READ):
        out["forecast"] = c.forecast.summary(30)
    return ok(out)


@router.get("/api/reach/pod-usage-monthly")
def pod_usage_monthly(request: Request, months: int = 12, target: int = 95, fresh: int = 0):
    """Monthly peak VDI % used per pod + Team KPIs from hub.db (cached 10 min, zero Connection Server load)."""
    if (r := guard(request, P.INFRASTRUCTURE_READ, P.CAPACITY_READ, P.INSIGHTS_READ)):
        return r
    from ..reach.pod_usage import build_pod_usage_monthly
    c = ctx(request)
    return ok(build_pod_usage_monthly(c.history, c.tree_snapshot, c.clock, months=months, target=target, db_path=c.db_path, use_cache=not bool(fresh)))


@router.get("/api/reach/pod-usage-monthly/schedule")
def pod_usage_schedule_get(request: Request):
    """Read the scheduled Teams post config and available Teams webhooks for Pod Usage."""
    if (r := guard(request, P.REACH_SETTINGS_WRITE, P.SETTINGS_WRITE)):
        return r
    from ..reach.pod_usage import PodUsageScheduleStore
    c = ctx(request)
    st = getattr(getattr(c, "notifier", None), "settings", None)
    hooks = [{"id": h["id"], "name": h["name"], "enabled": bool(h.get("enabled"))}
             for h in ((st.webhooks() if st is not None and hasattr(st, "webhooks") else []) or [])
             if h.get("configured")]
    cfg = PodUsageScheduleStore(c.db_path).get()
    return ok({"schedule": cfg, "webhooks": hooks})


@router.put("/api/reach/pod-usage-monthly/schedule")
async def pod_usage_schedule_put(request: Request):
    """Save the scheduled Teams post config for Pod Usage."""
    if (r := guard(request, P.REACH_SETTINGS_WRITE, P.SETTINGS_WRITE)):
        return r
    from ..reach.pod_usage import PodUsageScheduleStore
    b = await body(request)
    cfg = PodUsageScheduleStore(ctx(request).db_path).save(b if isinstance(b, dict) else {})
    return ok({"schedule": cfg})


@router.post("/api/reach/pod-usage-monthly/post-teams")
async def pod_usage_post_teams(request: Request):
    """Post the current 12-month Pod Usage scorecard to Teams webhooks now."""
    if (r := guard(request, P.REACH_SETTINGS_WRITE, P.SETTINGS_WRITE)):
        return r
    from ..reach.pod_usage import PodUsageScheduleStore, post_pod_usage_to_teams
    b = await body(request)
    c = ctx(request)
    wids = b.get("webhookIds") if isinstance(b, dict) else None
    target = int(b.get("target") or 95) if isinstance(b, dict) else 95
    u = app_user(request)
    by = u.username if u else "admin"
    out, e = await asyncio.to_thread(post_pod_usage_to_teams, c, wids, target, by)
    if e:
        return err(e, 400)
    PodUsageScheduleStore(c.db_path).save({"lastSentCt": c.clock.format(c.clock.utc_now()), "lastStatus": f"{out['sent']}/{out['total']} accepted"})
    return ok(out)


@router.get("/api/infrastructure/tree")
def tree(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ, P.CAPACITY_READ, P.INSIGHTS_READ)):
        return r
    return ok(ctx(request).tree.build())


# ------------------------------------------------------------------ monitored components
@router.get("/api/monitoring/components")
def components(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    return ok(ctx(request).components.list(allowed(request, P.COMPONENTS_WRITE)))


def _reply(request, act):
    by = actor_name(request)
    if by is None:
        return unauthorized()
    o = act(by)
    return err(o["error"], o["status"]) if o["error"] else ok(o["component"])


def _set_reply(request, act):
    by = actor_name(request)
    if by is None:
        return unauthorized()
    s, e, st = act(by)
    return err(e, st) if e else ok(s)


def _collectors_view(c):
    """Settings › Monitored components › Connection Servers: role per server, primary per pod, intervals."""
    col = c.collectors
    by_pod, unknown = {}, []
    try:
        servers = c.service_account.poll_servers()
    except Exception:  # noqa: BLE001
        servers = []
    for srv in servers:
        h = (host_of(srv) or srv).lower()
        pod = col.host_pod.get(h)
        if pod:
            by_pod.setdefault(pod[0], (pod[1], []))[1].append(h)
        else:
            unknown.append(h)
    # Lab demo: no live Horizon discovery — group onboarded Connection Servers by their configured Pod.
    if _demo_data_on(c) and not by_pod and unknown:
        try:
            import sqlite3
            import time as _time
            store = getattr(c, "components_store", None)
            comps = [m for m in (store.list() if store else []) if m.get("kind") == "cs" and m.get("enabled")]
            fed = {}
            db = sqlite3.connect(c.db_path, timeout=10)
            try:
                for pid, name in db.execute("SELECT pod_id, name FROM federation_pods").fetchall():
                    fed[str(name).lower()] = (pid, name)
            finally:
                db.close()
            by_pod = {}
            for m in comps:
                h = (m.get("host") or host_of(m.get("url") or "") or m.get("name") or "").lower()
                if not h:
                    continue
                pname = (m.get("pod") or m.get("pod_found") or "").strip()
                key = fed.get(pname.lower()) if pname else None
                if not key:
                    key = (pname or h, pname or h)
                by_pod.setdefault(key[0], (key[1], []))[1].append(h)
                col.host_pod[h] = (key[0], key[1])
            unknown = [u for u in unknown if u not in col.host_pod]
            now = _time.time()
            for pid, (_pname, hosts) in by_pod.items():
                if hosts:
                    col.acting[pid.lower()] = hosts[0]
                    col.last[(pid.lower(), "infra")] = now
                    col.checked[hosts[0]] = {"utc": now, "ok": True, "why": None}
        except Exception:  # noqa: BLE001
            pass
    g = col.global_settings()
    return {"global": {"inventorySeconds": g["inventory_s"], "monitorSeconds": g["monitor_s"], "secondarySeconds": g["secondary_s"],
                       "failoverAfter": g["failover_n"]},
            "bounds": {"minSeconds": 60, "maxSeconds": 3600, "minFailover": 1, "maxFailover": 10},
            "pods": col.snapshot(by_pod), "unassigned": unknown}


@router.get("/api/monitoring/collectors")
def collectors(request: Request):
    if (r := guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    return ok(_collectors_view(ctx(request)))


@router.put("/api/monitoring/collectors/{pod}")
async def save_collector(pod: str, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request)
    c = ctx(request)
    try:
        c.collectors.save(unquote(pod), by, b if isinstance(b, dict) else {})
    except ValueError as ex:
        return err(str(ex), 400)
    return ok(_collectors_view(c))


def _vip(c):
    return getattr(c.infra, "vip_cert", None)


@router.get("/api/monitoring/cs-certificates")
def cs_certificates(request: Request):
    """The certificates the Connection Servers present that Horizon calls not valid (issued for, issuer, expiry, thumbprint, servers),
    and which ones an administrator accepted."""
    if (r := guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    v = _vip(ctx(request))
    return ok(v.view() if v is not None else {"probe": False, "configured": [], "certificates": [], "unread": [], "nowMs": 0})


async def _cs_cert_change(request: Request, accept: bool):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    v = _vip(c)
    if v is None:
        return err("The certificate check is unavailable.", 503)
    b = await body(request)
    sha = str((b or {}).get("sha256") or "") if isinstance(b, dict) else ""
    entry, why = (v.accept if accept else v.revoke)(sha, by, utc_now(c))
    if why:
        return err(why, 400)
    c.identity.audit(by, "cscert.accept" if accept else "cscert.remove", "Connection Server certificate " + sha.lower()[:16],
                     "Issued for " + ", ".join((entry.get("sans") or [])[:5]) + (f"; issuer {entry.get('issuer')}" if entry.get("issuer") else ""))
    v.kick()
    return ok(v.view())


@router.post("/api/monitoring/cs-certificates/accept")
async def accept_cs_certificate(request: Request):
    """Accept one certificate (by SHA-256 thumbprint, only one a Connection Server presents now). Audited."""
    return await _cs_cert_change(request, True)


@router.post("/api/monitoring/cs-certificates/remove")
async def remove_cs_certificate(request: Request):
    """Stop accepting a certificate. Audited."""
    return await _cs_cert_change(request, False)

@router.post("/api/monitoring/components")
async def create_component(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    b = await body(request)
    return _reply(request, lambda by: ctx(request).components.create(b, by))


@router.put("/api/monitoring/components/{id}")
async def update_component(id: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    b = await body(request)
    return _reply(request, lambda by: ctx(request).components.update(id, b, by))


@router.delete("/api/monitoring/components/{id}")
def delete_component(id: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    out = _reply(request, lambda by: ctx(request).components.delete(id, by))
    if ctx(request).components_store.get(id) is None:
        ctx(request).relays.forget_component(id, ("horizon", "uag", "vcenter"))
    return out


@router.get("/api/monitoring/pods")
def onboarded_pods(request: Request):
    """The onboarded pods the component dialogs offer (name + env)."""
    if (r := guard(request, P.REACH_CONFIG_READ, P.COMPONENTS_WRITE)):
        return r
    return ok({"pods": [{"name": p["name"], "env": p.get("env") or ""} for p in ctx(request).components.pods()]})


@router.put("/api/monitoring/pods/{name}")
async def set_pod_env(name: str, request: Request):
    """Pod edit (Environment). Its components follow unless a user picked their own."""
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request)
    out, e = ctx(request).components.set_pod_env(name, (b or {}).get("env"), by)
    if e:
        return err(e, 400)
    c = ctx(request)
    if getattr(c, "env_resolver", None) is not None:
        c.env_resolver.invalidate()
    if c.view_cache is not None:
        c.view_cache.invalidate()
    return ok(out)


_ENV_READ = [P.HEALTH_SUMMARY, P.INFRASTRUCTURE_READ, P.REACH_CONFIG_READ, P.ALARMS_READ, P.CAPACITY_READ, P.INSIGHTS_READ, P.COMPONENTS_WRITE]


@router.get("/api/monitoring/environments")
def list_environments(request: Request):
    """The environments (top-bar Env filter and the Connection Server / pod forms) with each pod's stored Env."""
    if (r := guard(request, *_ENV_READ)):
        return r
    c = ctx(request)
    return ok({"environments": c.components.environments(),
               "pods": [{"name": p["name"], "env": p.get("env") or ""} for p in c.components.pods()]})


@router.get("/api/monitoring/federation-pods")
def federation_pods(request: Request):
    """Every pod of each polled CS's CPA federation (stored after each poll), with its sites, CSs and whether it is monitored."""
    if (r := guard(request, *_ENV_READ)):
        return r
    return ok(ctx(request).components.federation())


def _env_changed(c):
    if getattr(c, "env_resolver", None) is not None:
        c.env_resolver.invalidate()


@router.post("/api/monitoring/environments")
async def create_environment(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request)
    n, e = ctx(request).components.save_environment(None, (b or {}).get("name"), by)
    return err(e, 400) if e else ok({"name": n, "environments": ctx(request).components.environments()})


@router.put("/api/monitoring/environments/{name}")
async def rename_environment(name: str, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request)
    n, e = ctx(request).components.save_environment(name, (b or {}).get("name"), by)
    _env_changed(ctx(request))
    return err(e, 409 if e and "in use" in e else 400) if e else ok({"name": n, "environments": ctx(request).components.environments()})


@router.delete("/api/monitoring/environments/{name}")
def delete_environment(name: str, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    n, e = ctx(request).components.delete_environment(name, by)
    _env_changed(ctx(request))
    return err(e, 409 if e and "in use" in e else 400) if e else ok({"name": n, "environments": ctx(request).components.environments()})


@router.get("/api/monitoring/components/{id}/certificate")
async def component_certificate(id: int, request: Request):
    """The certificate the component presents (read-only handshake) for View & trust."""
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    info, e, st = await ctx(request).components.certificate(id)
    return err(e, st) if e else ok(info)


@router.post("/api/monitoring/components/{id}/trust")
async def trust_component_cert(id: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request)
    c, e, st = await ctx(request).components.trust(id, (b or {}).get("sha256"), by)
    return err(e, st) if e else ok(c)


@router.delete("/api/monitoring/components/{id}/trust")
def untrust_component_cert(id: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    return _set_reply(request, lambda by: ctx(request).components.untrust(id, by))


@router.post("/api/monitoring/credential-sets")
async def create_set(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    b = await body(request)
    return _set_reply(request, lambda by: ctx(request).components.save_set(None, b, by))


@router.put("/api/monitoring/credential-sets/{id}")
async def update_set(id: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    b = await body(request)
    return _set_reply(request, lambda by: ctx(request).components.save_set(id, b, by))


@router.delete("/api/monitoring/credential-sets/{id}")
def delete_set(id: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    return _set_reply(request, lambda by: ctx(request).components.delete_set(id, by))


@router.get("/api/monitoring/components/export")
def export(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    rows = ctx(request).components.export()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M")
    if (q_str(request, "format") or "").lower() == "csv":
        return attachment(to_csv(rows).encode("utf-8"), "text/csv", f"monitored-components-{stamp}.csv")
    return attachment(json.dumps(rows, indent=2).encode("utf-8"), "application/json", f"monitored-components-{stamp}.json")


@router.post("/api/monitoring/components/import")
async def import_components(request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request)
    text = b.str("text") or ""
    if len(text) > 512_000:
        return err("That file is too large (500 KB max).")
    trimmed = text.lstrip("\ufeff \r\n\t")
    nb = lambda v: v.strip() if isinstance(v, str) and v.strip() else None
    if trimmed.startswith("["):
        try:
            raw = json.loads(trimmed)
        except ValueError:
            return err("That isn't valid JSON. Use the format from Export.")
        rows = []
        for x in raw if isinstance(raw, list) else []:
            d = CI(x if isinstance(x, dict) else {})
            rows.append({"kind": d.str("kind") or "", "name": d.str("name") or "", "url": d.str("url") or "", "pod": d.str("pod"),
                         "env": d.str("env") or "", "enabled": d.get("enabled") is not False, "credentialSet": d.str("credentialSet")})
    else:
        rows = [{"kind": d.get("kind") or "", "name": d.get("name") or "", "url": d.get("url") or "", "pod": nb(d.get("pod")), "env": d.get("env") or "",
                 "enabled": (d.get("enabled") or "").lower() != "false", "credentialSet": nb(d.get("credentialset"))} for d in parse_csv(trimmed)]
    if not rows:
        return err("No rows found. The first CSV line must be the header (kind,name,url,pod,env,enabled,credentialSet).")
    return ok(ctx(request).components.import_rows(rows, b.bool("dryRun") or False, by))


@router.post("/api/monitoring/components/{id}/test")
async def test_component(id: int, request: Request):
    if (r := guard(request, P.COMPONENTS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    o = await ctx(request).components.test(id, by)
    return err(o["error"], o["status"]) if o["error"] else ok({"component": o["component"], "test": o["test"]})


@router.get("/api/monitoring/inventory")
async def inventory(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    c = ctx(request)
    pods, note = [], None
    s = await horizon_session(request)
    if s is None and not relay_view(c, _infra):
        note = "Gateways and vCenters Horizon reports appear once the service account is set up (Credential sets)."
    else:
        try:
            pods = merge_polled(c, await c.infra.build(await hub_targets(c, s)), "infra")["pods"]
        except Exception as ex:  # noqa: BLE001
            note = "Horizon couldn't be read: " + str(ex)
    items = merge_inventory(pods, c.components_store.list(), c.reach.Insights.Uag.Appliances or [])
    return ok({"note": note, "items": items})


# ------------------------------------------------------------------ per-user prefs
@router.get("/api/me/prefs")
def get_prefs(request: Request):
    who = actor_name(request)
    return ok(ctx(request).prefs.get(who)) if who else unauthorized()


@router.put("/api/me/prefs")
async def put_prefs(request: Request):
    who = actor_name(request)
    if not who:
        return unauthorized()
    b = await body(request)
    return ok(ctx(request).prefs.save(who, dict(b)))


@router.get("/api/notifications")
def notifications(request: Request):
    """Read-only view of the staged Monitoring / Teams notifier: last scored tile statuses and what would be posted. No secrets."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    return ok(ctx(request).notifier.view())


@router.get("/api/reach/credentials/status")
def credential_status(request: Request):
    """One row per used credential with its target(s), auth state from normal polling and read-only AD attributes. No secrets."""
    if (r := guard(request, P.INFRASTRUCTURE_READ)):
        return r
    c = ctx(request)
    from ..monitoring.credstatus import build
    from ..notify.hub import HttpTransport
    rows = build(c.components_store, getattr(c, "service_account", None), (getattr(c, "svc_monitor", None) and c.svc_monitor.result.get("extra")) or {},
                 HttpTransport.last_auth)
    return ok({"rows": rows, "generatedAtCt": c.clock.format(utc_now(c))})


@router.get("/api/reach/gateway-names")
async def gateway_names(request: Request):
    """Gateway keys (IPs / host names from sessions) -> UAG or Connection Server name and pod. Read-only (DNS, cached)."""
    if (r := guard(request, P.INSIGHTS_READ, P.HELPDESK_READ)):
        return r
    c = ctx(request)
    keys = [k.strip() for k in (q_str(request, "keys") or "").split(",") if k.strip()][:100]
    out = {}
    for k in keys:
        out[k] = await asyncio.to_thread(c.insights.gateway_info, k)
    return ok({"names": out})


# --------------------------------------------------------------- Pod-scoped sessions
def _pod_names(c, pod_id):
    """id -> name for pools, farms and RDS hosts of one pod, from the capacity the poller / list pages already read."""
    names = {"pool": {}, "farm": {}, "rds": {}}
    cap = None
    try:
        snap = next((p for p in (c.tree_snapshot.pods() if c.tree_snapshot is not None else []) if str(p.get("podId")).lower() == str(pod_id).lower()), None)
        cap = (snap or {}).get("capacity")
    except Exception:  # noqa: BLE001
        cap = None
    cap = c.__dict__.get("_live_views", {}).get("capacity", {}).get(str(pod_id).lower()) or cap or {}
    for kind, key in (("pool", "pools"), ("farm", "farms"), ("rds", "rdsHosts")):
        for x in ((cap.get(key) or {}).get("items") or []):
            if x.get("id") and x.get("name"):
                names[kind][str(x["id"]).lower()] = x["name"]
    return names


def _sid_names(h, raw):
    out = {}
    for i in raw or []:
        sid = (i.get("user_id") or i.get("broker_user_id")) if isinstance(i, dict) else None
        if sid and h.sid_get(sid) is not None:
            out[sid.lower()] = h.sid_get(sid)
    return out


def _cached_rows(c, p):
    from ..reach import pod_sessions as PS
    h = c.horizon
    try:
        h.warm_from_disk()
    except Exception:  # noqa: BLE001
        pass
    nb = _sid_names(h, p["raw"])
    return PS.map_rows(p["raw"], p["podId"], p["podName"], lambda it, pid, pn: h.map_session(it, nb, True, pid, pn), _pod_names(c, p["podId"]))


async def _live_pod(c, pod, targets):
    """Read one pod's sessions now through its acting primary Connection Server (collector), else the service-account pod session."""
    from ..reach import pod_sessions as PS
    from ..reach.engine import HorizonAlarmBrokerAuth
    from ..horizon.service_account import ServiceCredentialSource
    h = c.horizon
    t = next((x for x in targets if str(x.pod_id).lower() == str(pod["podId"]).lower()), None)
    try:
        servers = c.service_account.poll_servers()
    except Exception:  # noqa: BLE001
        servers = []
    col = getattr(c, "collectors", None)
    url, ah = PS.acting_server(pod["podId"], getattr(col, "acting", {}) if col else {}, servers, pod.get("host"))
    server, tok = (t.server, t.token) if t else (None, None)
    signed = False
    if ah and url and (not t or (host_of(t.server) or "").lower() != ah):
        cred = ServiceCredentialSource(c.service_account).for_server(url)
        if cred is not None:
            auth = HorizonAlarmBrokerAuth(h)
            ok_, token, _err = await auth.login(url, cred)
            if ok_ and token:
                server, tok, signed = url, token, True
    if not server or not tok:
        raise RuntimeError("no signed-in Connection Server for this pod")
    try:
        raw = await h.get_paged(server, tok, "/rest/inventory/v1/sessions", 1000, 200)
        sids = [s for s in ((i.get("user_id") or i.get("broker_user_id")) for i in raw if isinstance(i, dict)) if s]
        h.warm_from_disk()
        await h.warm_missing_sids(server, tok, sids, 300)
        nb = _sid_names(h, raw)
        rows = PS.map_rows(raw, pod["podId"], pod["podName"], lambda it, pid, pn: h.map_session(it, nb, True, pid, pn), _pod_names(c, pod["podId"]))
        try:
            rows = await h.enrich_sessions(server, tok, rows)
        except Exception:  # noqa: BLE001 - names are a nicety
            pass
        PS.remember(pod["podId"], pod["podName"], pod.get("env"), host_of(server), raw)
        return rows, (host_of(server) or "").lower()
    finally:
        if signed:
            try:
                await HorizonAlarmBrokerAuth(h).logout(server, tok)
            except Exception:  # noqa: BLE001
                pass


@router.get("/api/reach/pod-sessions")
async def pod_sessions_view(request: Request):
    """Sessions per pod from the primary collector's poll (mode=cache) or read now through each pod's acting primary (mode=live).
    pods= comma list of pod ids or names (empty = every polled pod). Never reports 0 for a pod it could not read: that pod is listed with its state."""
    if (r := guard(request, P.HELPDESK_READ, P.INFRASTRUCTURE_READ, P.CAPACITY_READ)):
        return r
    from ..reach import pod_sessions as PS
    c = ctx(request)
    want = [x.strip() for x in (q_str(request, "pods") or "").split(",") if x.strip()]
    live = (q_str(request, "mode") or "cache").lower() == "live"
    pods = [PS.find(k) for k in want] if want else [PS.find(p["podId"]) for p in PS.known()]
    missing = [k for k, p in zip(want, pods) if p is None] if want else []
    pods = [p for p in pods if p]
    targets = []
    if live:
        try:
            s = await c.service_account.session()
            targets = await resolve_targets(c, s) if s else []
        except Exception:  # noqa: BLE001
            targets = []
        for k in missing:  # a pod the poller has not read yet: live read only if a pod session knows it
            t = next((x for x in targets if k.lower() in (str(x.pod_id).lower(), str(x.pod_name).lower())), None)
            if t:
                pods.append({"podId": t.pod_id, "podName": t.pod_name, "env": None, "host": (host_of(t.server) or "").lower(), "at": None, "raw": []})
        missing = [k for k in missing if not any(k.lower() in (str(p["podId"]).lower(), str(p["podName"]).lower()) for p in pods)]

    async def one(p):
        base = {"podId": p["podId"], "podName": p["podName"], "env": p.get("env"), "cachedAt": p.get("at")}
        if not live:
            rows = _cached_rows(c, p)
            return rows, {**base, "state": "cache", "ms": 0, "count": len(rows)}
        st, res, ms = await PS.live_read(lambda: _live_pod(c, p, targets))
        if st == "ok":
            rows, host = res
            return rows, {**base, "state": "ok", "ms": ms, "count": len(rows), "via": host, "cachedAt": None}
        rows = _cached_rows(c, p) if p.get("raw") else []
        return rows, {**base, "state": "timeout" if st == "timeout" else "error", "detail": None if st == "timeout" else st[6:], "ms": ms,
                      "count": len(rows), "fallback": "cache" if p.get("raw") else None}

    got = await asyncio.gather(*(one(p) for p in pods))
    sessions = [r for rows, _ in got for r in rows]
    info = [i for _, i in got] + [{"podId": None, "podName": k, "state": "none", "count": 0} for k in missing]
    return ok({"sessions": sessions, "pods": info, "mode": "live" if live else "cache",
               "complete": all(i["state"] in ("ok", "cache") for i in info) and bool(info)})


# ---------------------------------------------------------------- Ignored health items
def _ignore_view(c, x):
    fmt = lambda t: c.clock.format(dt.datetime.fromtimestamp(t, dt.timezone.utc)) if t else None  # noqa: E731
    return dict(x, atCt=fmt(x.get("at")), untilCt=fmt(x.get("until")))


def _reapply_ignores(c):
    """Re-score the cached pod reads now so a new or restored ignore shows before the next poll."""
    from ..monitoring import ignores as IG
    col = getattr(c, "collectors", None)
    for v in list((getattr(col, "cache", None) or {}).values()):
        try:
            IG.apply_infra((v or {}).get("infra"))
        except Exception:  # noqa: BLE001
            pass


@router.get("/api/reach/ignores")
async def ignores_list(request: Request):
    if (r := guard(request, P.INFRASTRUCTURE_READ, P.ALARMS_READ)):
        return r
    c = ctx(request)
    return ok({"rows": [_ignore_view(c, x) for x in c.ignores.list()], "canEdit": allowed(request, P.ALARMS_ACK)})


@router.post("/api/reach/ignores")
async def ignores_add(request: Request):
    if (r := guard(request, P.ALARMS_ACK)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request, required=True)
    if b is None:
        return err("Body required.")
    c = ctx(request)
    row, e = c.ignores.add(b.str("type"), b.str("name"), b.str("pod") or "", b.str("reason"), by, b.int("days", 0))
    if e:
        return err(e)
    _reapply_ignores(c)
    try:
        c.identity.audit(by, "health.ignore", f"{row['type']} {row['name']}" + (f" ({row['pod']})" if row.get("pod") else ""),
                         f"Reason: {row['reason']}. Expires: {'never' if not row.get('until') else _ignore_view(c, row)['untilCt']}.")
    except Exception:  # noqa: BLE001
        pass
    return ok(_ignore_view(c, row))


@router.delete("/api/reach/ignores/{iid}")
async def ignores_remove(iid: int, request: Request):
    if (r := guard(request, P.ALARMS_ACK)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    c = ctx(request)
    row = c.ignores.remove(iid)
    if row is None:
        return err("Ignored item not found.", 404)
    _reapply_ignores(c)
    try:
        c.identity.audit(by, "health.restore", f"{row['type']} {row['name']}" + (f" ({row['pod']})" if row.get("pod") else ""), "Restored.")
    except Exception:  # noqa: BLE001
        pass
    return ok({"removed": iid})


def _critical_config(c):
    if hasattr(c, "critical_config"):
        return c.critical_config()
    d = dict(getattr(c, "critical_defaults", None) or {"names": [], "warn": 70.0, "crit": 85.0})
    d.setdefault("ids", [])
    d.setdefault("alertPct", 5.0)
    try:
        v = c.alarm_store.get_setting("critical_pools")
        if v:
            saved = json.loads(v[0])
            d.update({k: saved[k] for k in ("names", "ids", "warn", "crit", "alertPct", "alarmPct", "resolved") if k in saved})
    except Exception:  # noqa: BLE001
        pass
    return d


def _with_alarm(d):
    from ..reach.critical import DEFAULT_ALARM
    return dict(d, alarmPct=float(d.get("alarmPct") or DEFAULT_ALARM))


@router.get("/api/reach/critical-pools/config")
def critical_pools_config(request: Request):
    if (r := guard(request, P.CAPACITY_READ, P.INSIGHTS_READ)):
        return r
    return ok(dict(_with_alarm(_critical_config(ctx(request))), canEdit=allowed(request, P.SETTINGS_WRITE)))


@router.put("/api/reach/critical-pools/config")
async def critical_pools_save(request: Request):
    """The critical GE list (ids, else names) and the amber / red thresholds."""
    if (r := guard(request, P.SETTINGS_WRITE)):
        return r
    by = actor_name(request)
    if by is None:
        return unauthorized()
    b = await body(request, required=True)
    if b is None:
        return err("Body required.")
    c = ctx(request)
    cur = _critical_config(c)
    ids = b.get("ids", cur["ids"])
    names = b.get("names", cur["names"])
    try:
        warn = float(b.get("warn", cur["warn"]))
        crit = float(b.get("crit", cur["crit"]))
    except (TypeError, ValueError):
        return err("Thresholds must be numbers.")
    if not (0 < warn < crit <= 100):
        return err("Amber must be below red, both between 1 and 100.")
    try:  # Teams alert when available capacity drops below this % of max VMs
        alert = float(b.get("alertPct", cur.get("alertPct", 5.0)))
    except (TypeError, ValueError):
        return err("Teams alert must be a number.")
    if not (0 < alert <= 50):
        return err("Teams alert must be between 0.1 and 50% available.")
    try:  # the wall view flashes a group at or above this usage
        alarm = float(b.get("alarmPct", _with_alarm(cur)["alarmPct"]))
    except (TypeError, ValueError):
        return err("Flash % must be a number.")
    if not (warn <= alarm <= 100):
        return err("Flash % must be between amber and 100.")
    v = {"ids": [str(x) for x in ids or []][:50], "names": [str(x) for x in names or []][:50], "warn": warn, "crit": crit, "alertPct": alert, "alarmPct": alarm}
    if cur.get("resolved"):
        v["resolved"] = cur["resolved"]
    c.alarm_store.set_setting("critical_pools", json.dumps(v), by, utc_now(c))
    try:
        c.identity.audit(by, "settings.critical-pools", "Critical Pools", f"{len(v['ids']) or len(v['names'])} items, amber {warn:g}%, red {crit:g}%, flash {alarm:g}%, Teams alert below {alert:g}% available.")
    except Exception:  # noqa: BLE001
        pass
    return ok(v)


@router.get("/api/reach/critical-pools")
def critical_pools(request: Request):
    """?ids=<ge ids>&names=<ge names, same order>&envs=&hours=1|6|24|168|720. From the last poll + stored history only.
    Or &from=<ms>&to=<ms> for a custom range (10 minutes to 30 days, not in the future)."""
    if (r := guard(request, P.CAPACITY_READ, P.INSIGHTS_READ)):
        return r
    from ..reach import critical as CR
    c = ctx(request)
    cfg = _critical_config(c)
    f_ms, t_ms = q_int(request, "from"), q_int(request, "to")
    if f_ms is not None or t_ms is not None:
        now_ms = int(utc_now(c).timestamp() * 1000)
        if f_ms is None or t_ms is None:
            return err("Custom range needs both from and to.")
        t_ms = min(t_ms, now_ms)
        if t_ms - f_ms < 600_000:
            return err("Custom range must be at least 10 minutes and end after it starts.")
        if t_ms - f_ms > 30 * 86_400_000:
            return err("Custom range can be at most 30 days.")
        hours = max(1, round((t_ms - f_ms) / 3_600_000))
    else:
        hours = q_int(request, "hours") or 24
        if hours not in (1, 6, 24, 168, 720):
            return err("Range must be 1H, 6H, 24H, 7D or 30D.")
    split = lambda k: [x for x in (q_str(request, k) or "").split("|")]  # noqa: E731
    ids, names, envs = split("ids"), split("names"), split("envs")
    # An id is a GE id (default) or "pool:<local desktop pool id>"
    wanted = [{"id": i.strip()[5:] if i.strip().startswith("pool:") else i.strip(), "type": "pool" if i.strip().startswith("pool:") else "ge",
               "name": (names[n] if n < len(names) else "").strip() or i.strip(), "env": (envs[n] if n < len(envs) else "") or None}
              for n, i in enumerate(ids) if i.strip()][:50]
    to = utc_now(c)
    to_ms = int(to.timestamp() * 1000)
    fmt = lambda ms: c.clock.format(dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc)) if ms else None  # noqa: E731
    if not cfg.get("ids") and wanted:  # a names-only list: keep the GE ids the page resolved, so the Teams alert can watch them
        res = [{"id": w["id"], "type": w["type"], "name": w["name"], "env": w["env"]} for w in wanted]
        if res != cfg.get("resolved"):
            try:
                saved = {k: cfg[k] for k in ("ids", "names", "warn", "crit", "alertPct") if k in cfg}
                c.alarm_store.set_setting("critical_pools", json.dumps(dict(saved, resolved=res)), "system", to)
            except Exception:  # noqa: BLE001
                pass
    out = CR.build(c.tree_snapshot.pods(), c.history, wanted, float(cfg["warn"]), float(cfg["crit"]), hours, to_ms, fmt, f_ms, t_ms)
    out["alertPct"] = float(cfg.get("alertPct") or 5.0)
    out["alarmPct"] = float(cfg.get("alarmPct") or CR.DEFAULT_ALARM)
    return ok(dict(out, generatedAtCt=c.clock.format(to), timeZoneLabel=c.clock.label, historyEnabled=c.history.enabled))
