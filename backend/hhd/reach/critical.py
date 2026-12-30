"""Critical Pools (Overview). One row per critical Global Entitlement: usage % = sessions / max VMs of its local pools on every
Pod, from the last poll and the stored history only (ge:<id>:sessions, else the sum of pool:<id>:sessions). Nothing is invented: a GE
with no history has no chart, a GE with no pools on the polled Pods shows as not found."""
from __future__ import annotations

from .core import DOWN, OK, UNKNOWN, WARN
from .ge_pools import local_pools

SETTING = "critical_pools"
DEFAULT_WARN, DEFAULT_CRIT = 70.0, 85.0
DEFAULT_ALARM = 95.0  # the wall view flashes a group at or above this usage


def level_of(pct, warn, crit):
    if pct is None:
        return UNKNOWN
    return DOWN if pct >= crit else WARN if pct >= warn else OK


def _pct(a, b):
    return round(100.0 * a / b, 1) if a is not None and b else None


def _series(history, gid, pool_ids, f, t):
    """[(t_ms, sessions)] for one GE: its own series, else its pools' series summed on the same timestamps."""
    if history is None:
        return [], "raw"
    q = history.query(history.key("ge", gid, "sessions"), f, t) if gid else {"points": []}
    if q["points"]:  # ge:<id>:sessions is already the per-poll sum over the GE's local pools on every Pod (ge_samples)
        return [(p["t"], p["v"]) for p in q["points"]], q["resolution"]
    acc, res = {}, "raw"
    for pid in pool_ids:
        qq = history.query(history.key("pool", pid, "sessions"), f, t)
        res = qq["resolution"]
        for p in qq["points"]:
            acc[p["t"]] = acc.get(p["t"], 0) + p["v"]
    return sorted(acc.items()), res


def forecast_hours(points, cap, now_ms, window_ms=2 * 3_600_000):
    """Hours until sessions reach max VMs at the slope of the last 2 hours (least squares); None when not rising."""
    pts = [(t, v) for t, v in points if t >= now_ms - window_ms]
    if len(pts) < 3 or not cap:
        return None
    n = len(pts)
    mx, my = sum(t for t, _ in pts) / n, sum(v for _, v in pts) / n
    den = sum((t - mx) ** 2 for t, _ in pts)
    if not den:
        return None
    slope = sum((t - mx) * (v - my) for t, v in pts) / den * 3_600_000  # sessions per hour
    cur = pts[-1][1]
    if slope <= 0.5 or cur >= cap:
        return 0.0 if cur >= cap else None
    return round((cap - cur) / slope, 1)


def total_series(rows):
    """All groups summed on every stored timestamp; each group's last point counts while it is not older than
    2.5 of its own poll steps (min 10 min). A timestamp where a group has no recent point is skipped, not summed short."""
    lines = []
    for r in rows:
        pts = [(p["t"], p["sessions"]) for p in r["series"] if p.get("sessions") is not None]
        if not r["found"] or not pts:
            continue
        steps = sorted(b[0] - a[0] for a, b in zip(pts, pts[1:]))
        tol = max(600_000, int(2.5 * steps[len(steps) // 2])) if steps else 600_000
        lines.append((pts, tol, r["maxVms"] or 0))
    if not lines:
        return []
    cap = sum(c for _, _, c in lines)
    idx = [0] * len(lines)
    out = []
    for t in sorted({t for pts, _, _ in lines for t, _ in pts}):
        tot = 0
        for n, (pts, tol, _) in enumerate(lines):
            while idx[n] + 1 < len(pts) and pts[idx[n] + 1][0] <= t:
                idx[n] += 1
            pt, v = pts[idx[n]]
            if pt > t or t - pt > tol:
                break
            tot += v
        else:
            out.append({"t": t, "sessions": tot, "pct": _pct(tot, cap)})
    return out


def build(pods, history, wanted, warn, crit, hours, now_ms, fmt, start_ms=None, end_ms=None):
    """wanted: [{"id", "name", "env", "type": "ge" (default) | "pool", "pod"?}]; pods: InfraTreeSnapshot.pods(); fmt(ms) -> display time.
    start_ms / end_ms set a custom chart range; the numbers 'now' stay from the last poll."""
    f = start_ms if start_ms is not None else now_ms - hours * 3_600_000
    e = end_ms if end_ms is not None else now_ms
    day0 = now_ms - 24 * 3_600_000
    rows = []
    for g in wanted:
        gid = g.get("id")
        typ = "pool" if g.get("type") == "pool" else "ge"  # GE is the default row type; a plain desktop pool is allowed too
        if not gid:
            pools = []
        elif typ == "pool":
            pools = [r for r in local_pools(pods, "\x00", "desktop", pool_ids=[gid])["rows"] if not g.get("pod") or (r.get("podId") or r.get("pod")) == g.get("pod")]
        else:
            pools = local_pools(pods, gid, "desktop")["rows"]
        sess = sum(r["inUse"] or 0 for r in pools) if pools else None
        cap = sum((r.get("maxMachines") or r.get("machines") or 0) for r in pools) if pools else None
        avail = sum(r["available"] for r in pools if r.get("available") is not None) if any(r.get("available") is not None for r in pools) else None
        # One bar per local pool (its share of the GE), labelled pool and pod
        split = []
        for r in pools:
            ss, mv = r["inUse"] or 0, r.get("maxMachines") or r.get("machines") or 0
            split.append({"pool": r.get("name") or r.get("id"), "poolId": r.get("id"), "pod": r["pod"], "env": r.get("env"), "sessions": ss, "maxVms": mv,
                          "usedPercent": _pct(ss, mv), "sharePercent": _pct(ss, sess), "label": f"{r.get('name') or r.get('id')} · {r['pod']}"})
        split.sort(key=lambda x: ((x["pod"] or "").lower(), (x["pool"] or "").lower()))
        if typ == "pool":
            pts, res = _series(history, None, [r["id"] for r in pools], min(f, day0), now_ms) if pools else ([], "raw")
        else:
            pts, res = _series(history, gid, [r["id"] for r in pools], min(f, day0), now_ms) if gid else ([], "raw")
        series = [{"t": t, "sessions": v, "pct": _pct(v, cap)} for t, v in pts if f <= t <= e]
        today = [(t, v) for t, v in pts if t >= day0]
        peak = max(today, key=lambda x: x[1]) if today else None
        pct = _pct(sess, cap)
        vals = [s["pct"] for s in series if s["pct"] is not None]
        rows.append({"id": gid, "type": typ, "name": g.get("name") or gid, "env": g.get("env"), "found": bool(pools), "localPools": len(pools), "sessions": sess, "maxVms": cap or None,
                     "available": avail, "usedPercent": pct, "level": level_of(pct, warn, crit) if pools else UNKNOWN,
                     "peak": {"pct": _pct(peak[1], cap), "sessions": peak[1], "at": peak[0], "atCt": fmt(peak[0])} if peak else None,
                     "min": min(vals) if vals else None, "max": max(vals) if vals else None,
                     "series": series, "resolution": res, "pods": split,
                     "hoursToFull": forecast_hours(pts, cap, now_ms)})
    found = [r for r in rows if r["found"]]
    ts = sum(r["sessions"] or 0 for r in found) if found else None
    tc = sum(r["maxVms"] or 0 for r in found) if found else None
    return {"warn": warn, "crit": crit, "hours": hours, "from": f, "to": e, "rows": rows, "totalSeries": total_series(rows),
            "totals": {"sessions": ts, "maxVms": tc, "usedPercent": _pct(ts, tc), "available": sum(r["available"] or 0 for r in found) if found else None,
                       "critical": sum(1 for r in rows if r["level"] == DOWN), "warning": sum(1 for r in rows if r["level"] == WARN)}}
