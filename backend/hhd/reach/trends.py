"""Logon duration trends from the Timing Profiler rows we already read (GET only): per-pool p50/p95 over time and the slowest users.
The span is the configured Reach:Insights:Logon:LookbackHours; nothing extra is collected."""
from __future__ import annotations

import math
from collections import defaultdict

SLOWEST = 25


def pct(vals, p):
    """Nearest-rank percentile of an unsorted list; None when empty."""
    v = sorted(x for x in vals if x is not None)
    if not v:
        return None
    return v[max(0, min(len(v) - 1, math.ceil(len(v) * p / 100.0) - 1))]


def _r(v):
    return None if v is None else round(v, 1)


def flatten(logon):
    """Rows from every pod in a /api/reach/logon payload, each tagged with its pod."""
    out = []
    for p in (logon or {}).get("pods") or []:
        for r in p.get("rows") or []:
            if r.get("totalSeconds") is None:
                continue
            out.append(dict(r, podId=p.get("podId"), podName=p.get("podName")))
    return out


def logon_trends(rows, clock, lookback_hours, pool=None, warn_seconds=60.0):
    """rows: flattened logon rows. pool: optional pool id or name filter (case-insensitive)."""
    want = (pool or "").strip().lower()

    def pool_key(r):
        return (r.get("poolId") or r.get("pool") or "").lower()
    sel = [r for r in rows if not want or want in (pool_key(r), (r.get("pool") or "").lower())]
    bucket_ms = 3_600_000 if lookback_hours <= 48 else 86_400_000
    by_pool = defaultdict(list)
    for r in sel:
        by_pool[pool_key(r) or "-"].append(r)
    pools = []
    for key, lst in by_pool.items():
        vals = [r["totalSeconds"] for r in lst]
        buckets = defaultdict(list)
        for r in lst:
            if r.get("timeMs") is not None:
                buckets[r["timeMs"] - r["timeMs"] % bucket_ms].append(r["totalSeconds"])
        pts = [{"t": t, "timeCt": clock.format_ms(t), "p50": _r(pct(v, 50)), "p95": _r(pct(v, 95)), "n": len(v)} for t, v in sorted(buckets.items())]
        first = lst[0]
        pools.append({"poolId": first.get("poolId"), "pool": first.get("pool") or ("Unknown pool" if key == "-" else key),
                      "count": len(lst), "p50": _r(pct(vals, 50)), "p95": _r(pct(vals, 95)), "max": _r(max(vals)),
                      "slow": sum(1 for v in vals if v >= warn_seconds), "points": pts})
    pools.sort(key=lambda p: (-(p["p95"] or 0), p["pool"].lower()))
    by_user = defaultdict(list)
    for r in sel:
        if (r.get("user") or "").strip():
            by_user[r["user"].strip().lower()].append(r)
    slowest = []
    for lst in by_user.values():
        worst_row = max(lst, key=lambda r: r["totalSeconds"])
        last = max(lst, key=lambda r: r.get("timeMs") or 0)
        slowest.append({"user": worst_row["user"], "count": len(lst), "worstSeconds": _r(worst_row["totalSeconds"]),
                        "medianSeconds": _r(pct([r["totalSeconds"] for r in lst], 50)), "worstCt": worst_row.get("timeCt"),
                        "lastCt": last.get("timeCt"), "pool": worst_row.get("pool"), "poolId": worst_row.get("poolId"),
                        "machine": worst_row.get("machine"), "sessionId": worst_row.get("sessionId"), "level": worst_row.get("level")})
    slowest.sort(key=lambda u: (-(u["medianSeconds"] or 0), -(u["worstSeconds"] or 0), u["user"].lower()))
    vals = [r["totalSeconds"] for r in sel]
    return {"lookbackHours": lookback_hours, "bucket": "hour" if bucket_ms == 3_600_000 else "day", "pool": pool or None,
            "overall": {"count": len(sel), "p50": _r(pct(vals, 50)), "p95": _r(pct(vals, 95)), "slow": sum(1 for v in vals if v >= warn_seconds)},
            "pools": pools, "slowest": slowest[:SLOWEST],
            "note": None if sel else ("No logons for this pool in the lookback window." if want else "No logons in the lookback window."),
            "limits": f"Trends cover the Timing Profiler lookback ({lookback_hours} h). Pool and machine come from the event when Horizon includes them."}
