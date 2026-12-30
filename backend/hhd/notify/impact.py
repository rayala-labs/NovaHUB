"""Change-window impact: sessions/pools for Monitoring tiles from the last poll snapshot only (no Horizon calls)."""
from __future__ import annotations

from .monitoring import nodes_of, rule_of


def _items(sec):
    return (sec or {}).get("items") or []


def _same(a, b):
    return a is not None and b is not None and str(a).lower() == str(b).lower()


def pools_for_tile(tile: dict, pods: list) -> list:
    """Pool rows touched by this tile (mapped pools, or all pools in pods that host the tile's nodes)."""
    key = rule_of(tile)
    out, seen = [], set()
    want = {n.lower() for n in (tile.get("pools") or [])}

    def add(p, it):
        pid = it.get("id") or it.get("name")
        sk = f"{p.get('podId')}|{pid}".lower()
        if sk in seen:
            return
        seen.add(sk)
        out.append({
            "id": it.get("id"), "name": it.get("name") or it.get("id"),
            "podId": p.get("podId"), "podName": (p.get("infra") or {}).get("podName") or p.get("podName"),
            "sessions": it.get("sessions") or 0,
            "connected": it.get("connected") if it.get("connected") is not None else it.get("active"),
            "disconnected": it.get("disconnected"),
            "freePercent": it.get("freePercent"),
            "level": it.get("level"),
            "enabled": it.get("enabled"),
        })

    if key == "pool" and want:
        for p in pods:
            for it in _items((p.get("capacity") or {}).get("pools")):
                if (it.get("name") or "").lower() in want or (it.get("id") or "").lower() in want:
                    add(p, it)
        return out

    # Infra tiles: pools in the same pods as the scored nodes
    nodes = nodes_of(tile, pods)
    node_pods = {n.get("pod") for n in nodes if n.get("pod")}
    if not node_pods and not nodes:
        # No nodes yet — still show mapped pools if any; else empty
        return out
    for p in pods:
        pname = (p.get("infra") or {}).get("podName") or p.get("podName")
        if node_pods and pname not in node_pods and not any(_same(p.get("podId"), x) for x in node_pods):
            # also match by pod id string in node.pod
            if not any(_same(pname, x) for x in node_pods):
                continue
        for it in _items((p.get("capacity") or {}).get("pools")):
            if (it.get("sessions") or 0) > 0 or (it.get("level") or "") in ("warn", "down"):
                add(p, it)
    return out


def maintenance_impact(components: list, tiles_by_key: dict, pods: list, node: str | None = None,
                       open_windows: list | None = None) -> dict:
    """Aggregate impact for one or more Monitoring component keys."""
    pools, nodes, seen_p, seen_n = [], [], set(), set()
    for key in components:
        t = tiles_by_key.get(key)
        if t is None:
            continue
        for n in nodes_of(t, pods):
            if node and not _same(n.get("name"), node):
                continue
            nk = f"{n.get('name')}|{n.get('pod')}".lower()
            if nk in seen_n:
                continue
            seen_n.add(nk)
            nodes.append({"name": n.get("name"), "pod": n.get("pod"), "level": n.get("level"),
                          "status": n.get("status"), "component": key})
        for p in pools_for_tile(t, pods):
            pk = f"{p.get('podId')}|{p.get('id')}".lower()
            if pk in seen_p:
                continue
            seen_p.add(pk)
            pools.append(p)

    sessions = sum(int(p.get("sessions") or 0) for p in pools)
    connected = sum(int(p["connected"]) for p in pools if p.get("connected") is not None)
    disconnected = sum(int(p["disconnected"]) for p in pools if p.get("disconnected") is not None)
    overlap = []
    for w in open_windows or []:
        if w.get("component") in components or (w.get("state") in ("scheduled", "active")):
            if w.get("component") in components:
                overlap.append({"id": w.get("id"), "change": w.get("change"), "state": w.get("state"),
                                "component": w.get("component"), "startCt": w.get("startCt"), "endCt": w.get("endCt")})

    pools.sort(key=lambda p: (-(p.get("sessions") or 0), (p.get("name") or "").lower()))
    return {
        "sessions": sessions,
        "connected": connected if any(p.get("connected") is not None for p in pools) else None,
        "disconnected": disconnected if any(p.get("disconnected") is not None for p in pools) else None,
        "poolCount": len(pools),
        "nodeCount": len(nodes),
        "pools": pools[:25],
        "nodes": nodes[:40],
        "overlap": overlap,
        "pollerData": bool(pods),
    }
