"""The local pools behind one Global Entitlement (desktop GE -> desktop pools, GAE -> application pools), across every
Pod of the CPA federation, from the last poll only (opening the tab never calls Horizon)."""
from __future__ import annotations

from .core import OK, UNKNOWN, WARN, env_of, worst

SPLIT_TYPES = {"INSTANT_CLONE": "Instant clone", "FULL_CLONES": "Full clone", "FULL_CLONE": "Full clone", "VIEW_COMPOSER": "Linked clone",
               "LINKED_CLONE": "Linked clone", "MANUAL": "Manual", "RDS": "RDS", "AUTOMATED": "Automated", "UNMANAGED": "Unmanaged"}


def _items(sec):
    return (sec or {}).get("items") or []


def _same(a, b):
    return a is not None and b is not None and str(a).lower() == str(b).lower()


def _word(v):
    return SPLIT_TYPES.get((v or "").upper(), (v or "").replace("_", " ").capitalize() or None)


def pool_type(r):
    """'Instant clone · Floating' from Horizon's pool source / type and user assignment."""
    src = _word(r.get("source")) or _word(r.get("type"))
    asg = (r.get("assignment") or "").upper()
    a = "Floating" if asg == "FLOATING" else "Dedicated" if asg == "DEDICATED" else None
    return " · ".join(x for x in (src, a) if x) or None


def _state(enabled, prov):
    if enabled is None and prov is None:
        return None
    s = "Enabled" if enabled is not False else "Disabled"
    if prov is not None:
        s += " · Provisioning " + ("on" if prov else "off")
    return s


def _pct(a, b):
    return round(100.0 * a / b, 1) if a is not None and b else None


def in_use(r):
    """Connected + disconnected when Horizon split them, else the pool's session count."""
    c, d = r.get("connected"), r.get("disconnected")
    if c is not None and d is not None:
        return c + d
    return r.get("sessions")


def available(r):
    if r.get("availableMachines") is not None:
        return r["availableMachines"]
    m, u = r.get("machines"), in_use(r)
    asg = (r.get("assignment") or "").upper()
    if m is not None and u is not None and asg in ("", "FLOATING"):
        return max(0, m - u - (r.get("problemMachines") or 0))
    return None


def desktop_row(p, r, env):
    m, u = r.get("machines"), in_use(r)
    return {"kind": "pool", "id": r["id"], "name": r["name"], "pod": p["podName"], "podId": p["podId"], "env": env, "type": pool_type(r),
            "state": _state(r.get("enabled"), r.get("provisioningEnabled")), "enabled": r.get("enabled"),
            "image": r.get("image"), "pendingImage": r.get("pendingImage"), "imageState": r.get("imageState"),
            "machines": m, "available": available(r), "inUse": u, "usedPercent": _pct(u, m),
            "connected": r.get("connected"), "disconnected": r.get("disconnected"), "problemMachines": r.get("problemMachines"),
            "maxMachines": r.get("maxMachines"), "spareMachines": r.get("spareMachines"), "level": r.get("level") or UNKNOWN,
            "health": [f["label"] for f in r.get("flags") or []]}


def app_row(p, a, env, farm):
    hosts, avail, sess, mx = a.get("hosts"), a.get("availableHosts"), a.get("sessions"), a.get("maxSessions")
    lvl = (farm or {}).get("level") or (OK if a.get("enabled") is not False else WARN)
    return {"kind": "farm" if a.get("farmId") else "pool", "id": a.get("farmId") or a.get("desktopPoolId") or a["id"], "name": a["name"],
            "poolId": a["id"], "pod": p["podName"], "podId": p["podId"], "env": env, "type": "Application pool" + (" · " + a["farm"] if a.get("farm") else ""),
            "state": _state(a.get("enabled"), None), "enabled": a.get("enabled"), "machines": hosts, "available": avail, "inUse": sess,
            "usedPercent": _pct(sess, mx), "connected": None, "disconnected": None, "problemMachines": (farm or {}).get("problemHosts"),
            "maxMachines": mx, "spareMachines": None, "level": lvl, "health": [f["label"] for f in (farm or {}).get("flags") or []]}


def _sum(rows, k):
    vals = [r[k] for r in rows if r.get(k) is not None]
    return sum(vals) if vals else None


def totals(rows):
    t = {k: _sum(rows, k) for k in ("machines", "available", "inUse", "connected", "disconnected", "problemMachines", "maxMachines", "spareMachines")}
    with_m = [r for r in rows if r.get("machines") and r.get("inUse") is not None]
    t["usedPercent"] = _pct(sum(r["inUse"] for r in with_m), sum(r["machines"] for r in with_m)) if with_m else None
    t["pools"] = len(rows)
    t["pods"] = len({(r["podId"] or "").lower() for r in rows})
    t["level"] = worst(*[r["level"] for r in rows]) if rows else UNKNOWN
    return t


def _env(p):
    return env_of(p.get("podName"), p.get("broker"))


def local_pools(pods, ge_id, kind=None, pool_ids=None):
    """pods: InfraTreeSnapshot.pods(). kind 'desktop' | 'application' | None (both). pool_ids: extra local pool ids seen in this GE's
    sessions (used when Horizon left global_desktop_entitlement_id unset)."""
    want = {str(x).lower() for x in pool_ids or [] if x}
    rows = []
    for p in pods:
        cap = p.get("capacity") or {}
        env = _env(p)
        if kind in (None, "desktop"):
            for r in _items(cap.get("pools")):
                if _same(r.get("globalEntitlementId"), ge_id) or (str(r.get("id") or "").lower() in want):
                    rows.append(desktop_row(p, r, env))
        if kind in (None, "application"):
            farms = {str(f.get("id") or "").lower(): f for f in _items(cap.get("farms"))}
            for a in _items(cap.get("appPools")):
                if _same(a.get("globalEntitlementId"), ge_id):
                    rows.append(app_row(p, a, env, farms.get(str(a.get("farmId") or "").lower())))
    rows.sort(key=lambda r: ((r["pod"] or "").lower(), (r["name"] or "").lower()))
    # Compare the immutable image identifiers already in the capacity snapshot. Names are display-only and are not fingerprints.
    fingerprints = {}
    if kind in (None, "desktop"):
        for r in rows:
            image = r.get("image") or {}
            parent, snap = image.get("parentVmId"), image.get("snapshotId")
            r["imageFingerprint"] = f"{parent or ''}|{snap or ''}" if parent or snap else None
            if r["imageFingerprint"]:
                fingerprints.setdefault(r["imageFingerprint"].lower(), []).append(r["id"])
        drift = len(fingerprints) > 1
        if drift:
            for r in rows:
                r["imageDrift"] = bool(r.get("imageFingerprint"))
                if r["imageDrift"]:
                    r["health"] = [*r["health"], "Image differs across local pools"]
                    r["level"] = worst(r["level"], WARN)
        else:
            for r in rows:
                r["imageDrift"] = False
    envs = []
    for r in rows:
        if r["env"] and r["env"] not in envs:
            envs.append(r["env"])
    return {"id": ge_id, "rows": rows, "totals": totals(rows), "envs": envs, "imageDrift": len(fingerprints) > 1,
            "imageVariants": len(fingerprints),
            "podsPolled": len(pods), "membershipKnown": any(r.get("globalEntitlementId") for p in pods for r in _items((p.get("capacity") or {}).get("pools")))}


def ge_samples(caps):
    """Per-GE history, the sum over its local pools on every Pod polled this cycle: ge:<id>:sessions|active|disconnected|machines|available."""
    from ..monitoring.history import HistoryStore
    acc = {}
    for cap in caps:
        for r in _items((cap or {}).get("pools")):
            g = r.get("globalEntitlementId")
            if not g:
                continue
            a = acc.setdefault(g.lower(), {})
            for metric, v in (("sessions", in_use(r)), ("active", r.get("connected")), ("disconnected", r.get("disconnected")),
                              ("machines", r.get("machines")), ("available", available(r))):
                if v is not None:
                    a[metric] = a.get(metric, 0) + v
        for x in _items((cap or {}).get("appPools")):
            g = x.get("globalEntitlementId")
            if g and x.get("sessions") is not None:
                a = acc.setdefault(g.lower(), {})
                a["sessions"] = a.get("sessions", 0) + x["sessions"]
    for g, ms in acc.items():
        for metric, v in ms.items():
            yield HistoryStore.key("ge", g, metric), v


def pools_of(pods, ge_id):
    """Local desktop pool ids of a GE in the last poll (the history fallback)."""
    return [r["id"] for p in pods for r in _items((p.get("capacity") or {}).get("pools")) if _same(r.get("globalEntitlementId"), ge_id)]


def map_app_sessions(fed, pods):
    """Application sessions without a GE id are counted on the Global Application Entitlement of the local application pool
    (matched on the session's pod by pool id, name or display name) that carries that GE id. Never across federations."""
    use = fed.pop("appUse", None) or []
    if not use:
        return 0
    by_pod = {}
    for p in pods:
        m = by_pod.setdefault(str(p.get("podId") or "").lower(), {})
        for a in _items((p.get("capacity") or {}).get("appPools")):
            g = a.get("globalEntitlementId")
            if not g:
                continue
            for k in (a.get("id"), a.get("name"), a.get("appName"), a.get("displayName")):
                if k:
                    m.setdefault(str(k).strip().lower(), g)
    rows = {str(e.get("id") or "").lower(): e for e in fed.get("entitlements") or []}
    n, users = 0, {}
    for u in use:
        g = by_pod.get(str(u.get("podId") or "").lower(), {}).get(u.get("app") or "")
        e = rows.get(str(g or "").lower())
        if e is None:
            continue
        e["sessions"] = (e.get("sessions") or 0) + u["sessions"]
        e["connected"] = (e.get("connected") or 0) + u.get("connected", u["sessions"])
        e["disconnected"] = (e.get("disconnected") or 0) + u.get("disconnected", 0)
        hit = next((b for b in e.setdefault("byPod", []) if b.get("podId") == u.get("podId")), None)
        if hit is None:
            e["byPod"].append({"podId": u.get("podId"), "podName": u.get("podName"), "sessions": u["sessions"]})
        else:
            hit["sessions"] += u["sessions"]
        n += u["sessions"]
        users.setdefault(id(e), (e, set()))[1].update(u.get("users") or [])
    for e, us in users.values():
        if us:
            e["uniqueUsers"] = (e.get("uniqueUsers") or 0) + len(us)
    if n:
        fed["entitlements"] = sorted(fed.get("entitlements") or [], key=lambda r: (-(r.get("sessions") or 0), (r.get("name") or "").lower()))
    return n


def session_pools(rows, pool_ids=None):
    """The local desktop pool ids whose sessions belong to a desktop GE (Local Pools rows + pools seen in the GE's global sessions)."""
    out = []
    for x in [r.get("id") for r in rows or [] if r.get("kind") == "pool"] + list(pool_ids or []):
        if x and str(x).lower() not in (y.lower() for y in out):
            out.append(str(x))
    return out


def session_apps(pods, ge_id):
    """Per pod, the application pool id / names whose sessions belong to an application GE (the keys map_app_sessions matches on)."""
    out = []
    for p in pods:
        keys = []
        for a in _items((p.get("capacity") or {}).get("appPools")):
            if _same(a.get("globalEntitlementId"), ge_id):
                for k in (a.get("id"), a.get("name"), a.get("appName"), a.get("displayName")):
                    if k and str(k).strip().lower() not in keys:
                        keys.append(str(k).strip().lower())
        if keys:
            out.append({"podId": p.get("podId"), "podName": p.get("podName"), "names": keys})
    return out


def enrich_global(res, pods):
    """Every Pod and every Global Entitlement row carries its Environment (from the Pod's stored Env, never a federation guess),
    and each GE row carries its local pools' capacity (configured, available, in use, % used) from the last poll."""
    for f in res.get("federations") or []:
        map_app_sessions(f, pods)
        for p in f.get("pods") or []:
            p["env"] = env_of(p.get("podName"), f.get("broker") if p.get("podId") == "local" else None)
        fed_envs = []
        for p in f.get("pods") or []:
            if p["env"] not in fed_envs:
                fed_envs.append(p["env"])
        for e in f.get("entitlements") or []:
            for b in e.get("byPod") or []:
                b["env"] = env_of(b.get("podName"))
            lp = local_pools(pods, e["id"], "application" if e.get("kind") == "application" else "desktop", e.get("poolIds"))
            envs = []
            for x in [b["env"] for b in e.get("byPod") or []] + lp["envs"]:
                if x and x not in envs:
                    envs.append(x)
            e["envs"] = envs or fed_envs
            e["env"] = " / ".join(e["envs"]) if e["envs"] else None
            t = lp["totals"]
            podnames = []
            for x in [b.get("podName") for b in e.get("byPod") or []] + [r["pod"] for r in lp["rows"]]:
                if x and x not in podnames:
                    podnames.append(x)
            e["podNames"] = podnames
            # Horizon's per-pod session list never carries a GE id, so the GE Sessions tab finds the GE's sessions by their local pool
            # (desktop GE) or application pool on the session's pod (application GE), from this same read.
            e["sessionPools"] = session_pools(lp["rows"], e.get("poolIds"))
            e["sessionApps"] = session_apps(pods, e["id"]) if e.get("kind") == "application" else []
            e["capacity"] = {"pools": t["pools"], "pods": t["pods"], "machines": t["machines"], "available": t["available"], "inUse": t["inUse"],
                             "usedPercent": t["usedPercent"], "problemMachines": t["problemMachines"]}
    return res
