"""Capacity forecast from stored history (no Horizon call): least-squares trend on hourly averages, or on daily peaks once
two weeks exist (so the weekday cycle doesn't hide the worst case). Days-to-full is where the trend line crosses the limit."""
from __future__ import annotations

from collections import defaultdict

from .infra import K_ESX, K_VC

DAY = 86_400_000
MIN_SPAN_DAYS = 3.0
MIN_POINTS = 24
HORIZON_DAYS = 90
LOOKBACKS = (7, 14, 30, 90)

# metric -> (label, unit, direction, limit, warn)   direction "down": the value falls toward the limit (free %); "up": rises toward it (used %)
POOL_METRICS = {"free": ("Free capacity", "%", "down", 0.0, None), "machines": ("Provisioned machines", "", "up", None, None)}
VC_METRICS = {"cpu": ("CPU used", "%", "up", 100.0, 90.0), "mem": ("Memory used", "%", "up", 100.0, 90.0), "storage": ("Storage used", "%", "up", 100.0, 90.0)}


def fit(points):
    """points: [(x_days, y)] -> (slope_per_day, intercept, r2) or None."""
    n = len(points)
    if n < 2:
        return None
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    sxx = sum((p[0] - mx) ** 2 for p in points)
    if sxx <= 0:
        return None
    sxy = sum((p[0] - mx) * (p[1] - my) for p in points)
    slope = sxy / sxx
    icpt = my - slope * mx
    syy = sum((p[1] - my) ** 2 for p in points)
    r2 = 1.0 if syy == 0 else max(0.0, 1 - sum((p[1] - (icpt + slope * p[0])) ** 2 for p in points) / syy)
    return slope, icpt, r2


def _daily(hourly, direction):
    by = defaultdict(list)
    for t, v in hourly:
        by[t - t % DAY].append(v)
    pick = min if direction == "down" else max
    return sorted((d, pick(v)) for d, v in by.items())


def forecast(hourly, now_ms, direction, limit, warn=None, horizon_days=HORIZON_DAYS):
    """hourly: [(ms, value)] sorted. Returns the forecast dict (status ok | short | none | flat)."""
    pts = sorted((t, v) for t, v in hourly if v is not None)
    if not pts:
        return {"status": "none", "note": "No history stored for this yet.", "points": 0, "spanDays": 0}
    span = (pts[-1][0] - pts[0][0]) / DAY
    current = pts[-1][1]
    base = {"points": len(pts), "spanDays": round(span, 1), "current": round(current, 1)}
    if span < MIN_SPAN_DAYS or len(pts) < MIN_POINTS:
        short = ([f"{span:.1f} of {MIN_SPAN_DAYS:.0f} days"] if span < MIN_SPAN_DAYS else []) + \
                ([f"{len(pts)} of {MIN_POINTS} hourly samples"] if len(pts) < MIN_POINTS else [])
        return dict(base, status="short", note="History too short: " + ", ".join(short))
    seasonal = span >= 14
    series = _daily(pts, direction) if seasonal else pts
    t0 = series[0][0]
    f = fit([((t - t0) / DAY, v) for t, v in series])
    if f is None:
        return dict(base, status="flat", note="No trend: the values did not change.")
    slope, icpt, r2 = f
    x_now = (now_ms - t0) / DAY
    at_now = icpt + slope * x_now

    def days_to(target):
        if target is None:
            return None
        if (direction == "down" and at_now <= target) or (direction == "up" and at_now >= target):
            return 0
        if (direction == "down" and slope >= 0) or (direction == "up" and slope <= 0):
            return None
        d = (target - at_now) / slope
        return None if d > 365 * 3 else round(d, 1)
    dfull = days_to(limit)
    dwarn = days_to(warn)
    end = min(horizon_days, dfull) if dfull else horizon_days
    steps = 12
    proj = [{"t": int(now_ms + DAY * end * i / steps), "v": round(icpt + slope * (x_now + end * i / steps), 2)} for i in range(steps + 1)]
    history = [{"t": t, "v": round(v, 2)} for t, v in (_daily(pts, direction) if span > 2 else pts)]
    trend = "stable" if abs(slope) < 0.05 else ("falling" if slope < 0 else "rising")
    return dict(base, status="ok", method="Linear trend on daily " + ("lows" if direction == "down" else "peaks") if seasonal else "Linear trend on hourly averages",
                slopePerDay=round(slope, 3), r2=round(r2, 2), trend=trend, daysToLimit=dfull, daysToWarn=dwarn, limit=limit, warn=warn,
                history=history, projected=proj, note=None if dfull is not None or limit is None else "Not heading toward the limit at the current trend.")


class ForecastService:
    def __init__(self, history, snapshot, clock):
        self.history, self.snapshot, self.clock = history, snapshot, clock

    def objects(self):
        pools, vcs = {}, {}
        for p in self.snapshot.pods():
            for r in ((p.get("capacity") or {}).get("pools") or {}).get("items") or []:
                pools[str(r["id"]).lower()] = {"kind": "pool", "id": r["id"], "name": r["name"], "pod": p["podName"]}
            for s in (p.get("infra") or {}).get("sections") or []:
                if s["kind"] == K_VC:
                    for r in s["rows"]:
                        vcs[r["name"].lower()] = {"kind": "vcenter", "id": r.get("id") or r["name"], "name": r["name"], "pod": p["podName"]}
                if s["kind"] == K_ESX:
                    for r in s["rows"]:
                        if r.get("vCenter") and r["vCenter"].lower() not in vcs:
                            vcs[r["vCenter"].lower()] = {"kind": "vcenter", "id": r["vCenter"], "name": r["vCenter"], "pod": p["podName"]}
        return list(pools.values()), list(vcs.values())

    def _find(self, kind, oid):
        pools, vcs = self.objects()
        k = (oid or "").lower()
        for o in (pools if kind == "pool" else vcs):
            if k in (str(o["id"]).lower(), o["name"].lower()):
                return o
        return None

    def _bulk(self, kind, f, now):
        """One history read for every object of a kind: {id (lower): {metric: [(hour, avg)]}}."""
        out = defaultdict(lambda: defaultdict(list))
        for series, hour, avg, _mn, _mx in self.history.hourly(kind + ":", f, now):
            parts = series.split(":")
            if len(parts) >= 3:
                out[parts[1].lower()][":".join(parts[2:])].append((hour, avg))
        return out

    def build(self, kind, oid, lookback_days=30, bulk=None):
        lookback_days = lookback_days if lookback_days in LOOKBACKS else 30
        o = self._find(kind, oid) or ({"kind": kind, "id": oid, "name": oid, "pod": None} if oid else None)
        if o is None:
            return None
        now = int(self.clock.utc_now().timestamp() * 1000)
        f = now - lookback_days * DAY
        metrics = POOL_METRICS if kind == "pool" else VC_METRICS
        key = o["id"] if kind == "pool" else o["name"]
        prefix = f"{kind}:{str(key).replace(':', '_')}:"
        rows = defaultdict(list)
        if bulk is not None:
            rows = bulk.get(str(key).replace(":", "_").lower(), rows)
        else:
            for series, hour, avg, _mn, _mx in self.history.hourly(prefix, f, now):
                rows[series[len(prefix):]].append((hour, avg))
        out = []
        for m, (label, unit, direction, limit, warn) in metrics.items():
            r = forecast(rows.get(m, []), now, direction, limit, warn)
            r.update(metric=m, label=label, unit=unit, direction=direction)
            if r.get("status") == "ok" and r.get("daysToLimit") is not None:
                r["fullCt"] = self.clock.format_ms(now + int(r["daysToLimit"] * DAY))
            out.append(r)
        return {"kind": kind, "id": o["id"], "name": o["name"], "pod": o["pod"], "lookbackDays": lookback_days, "generatedCt": self.clock.format_ms(now),
                "historyEnabled": bool(self.history.enabled), "metrics": out}

    def summary(self, lookback_days=30):
        pools, vcs = self.objects()
        rows = []
        days = lookback_days if lookback_days in LOOKBACKS else 30
        now = int(self.clock.utc_now().timestamp() * 1000)
        bulk = {k: self._bulk(k, now - days * DAY, now) for k in ({o["kind"] for o in pools + vcs})}  # one read per kind, not per object
        for o in pools + vcs:
            b = self.build(o["kind"], str(o["id"]), lookback_days, bulk=bulk[o["kind"]])
            for m in b["metrics"]:
                if m.get("limit") is None and m["metric"] != "machines":
                    continue
                if m["metric"] == "machines":
                    continue
                rows.append({"kind": o["kind"], "id": o["id"], "name": o["name"], "pod": o["pod"], "metric": m["metric"], "label": m["label"],
                             "status": m["status"], "current": m.get("current"), "slopePerDay": m.get("slopePerDay"), "daysToLimit": m.get("daysToLimit"),
                             "fullCt": m.get("fullCt"), "note": m.get("note")})
        rows.sort(key=lambda r: (r["daysToLimit"] is None, r["daysToLimit"] if r["daysToLimit"] is not None else 0, r["name"].lower()))
        ok = [r for r in rows if r["status"] == "ok"]
        return {"lookbackDays": lookback_days, "rows": rows, "forecastable": len(ok), "total": len(rows),
                "note": None if ok or not rows else "History is too short for any forecast yet. Forecasts start after 3 days of polling."}
