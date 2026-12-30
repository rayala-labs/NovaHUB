"""Help Desk Entitlements as table rows: one row per entitlement with every way it is granted (direct and/or the
AD group names), its scope (local pod / Global), the pool it resolves to and that pool's enabled state. Pure, read-only."""


def _g(e, k):
    return e.get(k) if isinstance(e, dict) else getattr(e, k, None)


def pool_index(pods, items):
    """id/name (lower) -> {id, name, pod, enabled} for every Desktop Pool and Farm in the last poll."""
    out = {}
    for p in pods:
        for kind in ("pools", "farms"):
            for x in items(p["capacity"].get(kind)):
                v = {"id": x.get("id"), "name": x.get("name"), "pod": p.get("podName"), "enabled": x.get("enabled"), "kind": "pool" if kind == "pools" else "farm"}
                for k in (x.get("id"), x.get("name")):
                    if k:
                        out.setdefault(str(k).lower(), v)
    return out


def rows(ents, index):
    merged = {}
    for e in ents or []:
        kind = (_g(e, "kind") or "").lower()
        key = (kind, (_g(e, "id") or "").lower())
        r = merged.get(key)
        if r is None:
            glob = kind.startswith("global")
            pool = None if glob else index.get((_g(e, "id") or "").lower()) or index.get((_g(e, "name") or "").lower())
            r = merged[key] = {
                "id": _g(e, "id"), "kind": kind, "name": _g(e, "displayName") or _g(e, "name") or _g(e, "id"),
                "type": "Application" if "application" in kind else "Desktop",
                "scope": "Global" if glob else (pool or {}).get("pod") or "Local pod",
                "direct": False, "groups": [],
                "pool": (pool or {}).get("name"), "poolId": (pool or {}).get("id"), "poolKind": (pool or {}).get("kind"),
                "enabled": (pool or {}).get("enabled"),
            }
        if _g(e, "directMatch"):
            r["direct"] = True
        elif _g(e, "matchedVia") and _g(e, "matchedVia") not in r["groups"]:
            r["groups"].append(_g(e, "matchedVia"))
    out = list(merged.values())
    for r in out:
        r["granted"] = ", ".join((["Direct"] if r["direct"] else []) + [f"via {g}" for g in r["groups"]]) or "Direct"
    out.sort(key=lambda r: (r["type"] != "Desktop", (r["name"] or "").lower()))
    return out
