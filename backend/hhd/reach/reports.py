"""Reports built only from stored history (metric roll-ups, daily unique users, the alarm log and the last poll).
Opening a report never calls Horizon. All days are calendar days in the display zone (CT)."""
from __future__ import annotations

import datetime as dt
from collections import defaultdict

from .alarm_store import ALL
from .core import DOWN, OK, WARN

KINDS = ("sessions", "capacity", "availability", "alarms", "licence", "expiry")  # "licence" = old name of "expiry"
DAY_CHOICES = (1, 7, 14, 30, 90)
TOP = 25


def _r(v, n=1):
    return None if v is None else round(v, n)


class ReportService:
    def __init__(self, history, alarms, snapshot, clock):
        self.history, self.alarms, self.snapshot, self.clock = history, alarms, snapshot, clock

    def _window(self, days):
        days = days if days in DAY_CHOICES else 7
        now = self.clock.utc_now()
        local = now.astimezone(self.clock.zone)
        start_local = (local - dt.timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return days, int(start_local.timestamp() * 1000), int(now.timestamp() * 1000), start_local.date(), local.date()

    def _day(self, ms):
        return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).astimezone(self.clock.zone).strftime("%Y-%m-%d")

    def _days(self, d0, d1):
        out, d = [], d0
        while d <= d1:
            out.append(d.strftime("%Y-%m-%d"))
            d += dt.timedelta(days=1)
        return out

    def _pod_names(self):
        return {p["podId"]: p["podName"] for p in self.snapshot.pods()}

    def _rows(self, prefix, f, t):
        """{id: {metric: [(hour, avg, min, max)]}} for series 'prefix:<id>:<metric>'."""
        out = defaultdict(lambda: defaultdict(list))
        for series, hour, avg, mn, mx in self.history.hourly(prefix + ":", f, t):
            parts = series.split(":")
            if len(parts) >= 3:
                out[parts[1]][parts[2]].append((hour, avg, mn, mx))
        return out

    def build(self, kind, days=7):
        if kind not in KINDS:
            return None
        days, f, t, d0, d1 = self._window(days)
        base = {"kind": kind, "days": days, "fromCt": self.clock.format_ms(f), "toCt": self.clock.format_ms(t),
                "dayList": self._days(d0, d1), "historyEnabled": bool(self.history.enabled)}
        return dict(base, **getattr(self, "_" + kind)(f, t, base["dayList"]))

    # --- sessions: daily peak concurrent per pod, unique users, busiest pools/farms
    def _sessions(self, f, t, day_list):
        names = self._pod_names()
        pods = self._rows("pod", f, t)
        per_pod, total_by_hour = [], defaultdict(float)
        for pid, m in sorted(pods.items()):
            pts = m.get("sessions") or []
            if not pts:
                continue
            daily = defaultdict(float)
            for hour, avg, _mn, mx in pts:
                daily[self._day(hour)] = max(daily[self._day(hour)], mx)
                total_by_hour[hour] += mx
            peak = max(pts, key=lambda p: p[3])
            per_pod.append({"podId": pid, "pod": names.get(pid, pid), "peak": int(peak[3]), "peakCt": self.clock.format_ms(peak[0]),
                            "average": _r(sum(p[1] for p in pts) / len(pts)), "daily": [int(daily[d]) if d in daily else None for d in day_list]})
        total_daily = defaultdict(float)
        for hour, v in total_by_hour.items():
            total_daily[self._day(hour)] = max(total_daily[self._day(hour)], v)
        peak_hour = max(total_by_hour.items(), key=lambda kv: kv[1]) if total_by_hour else None
        users, span = self.history.unique_users(day_list[0], day_list[-1])
        busiest = []
        for kind, label in (("pool", "Desktop pool"), ("farm", "Farm")):
            for oid, m in self._rows(kind, f, t).items():
                pts = m.get("sessions") or []
                if pts:
                    pk = max(pts, key=lambda p: p[3])
                    busiest.append({"kind": kind, "type": label, "id": oid, "peak": int(pk[3]), "peakCt": self.clock.format_ms(pk[0]),
                                    "average": _r(sum(p[1] for p in pts) / len(pts))})
        busiest.sort(key=lambda r: -r["peak"])
        return {"summary": {"peakConcurrent": int(peak_hour[1]) if peak_hour else None, "peakCt": self.clock.format_ms(peak_hour[0]) if peak_hour else None,
                            "peakUniqueUsersDay": max((u["total"] for u in users.values()), default=None),
                            "uniqueUsersPeriod": span or None},
                "daily": [{"day": d, "peakConcurrent": int(total_daily[d]) if d in total_daily else None,
                           "uniqueUsers": users[d]["total"] if d in users else None} for d in day_list],
                "pods": per_pod, "busiest": busiest[:TOP], "uniqueUsersTracked": bool(users),
                "note": None if users else "Unique users are off. Set Reach:History:TrackUniqueUsers = true to count them (one extra read-only sessions GET per Pod per poll)."}

    # --- capacity: lowest free % per pool and datastore, highest RDS load
    def _capacity(self, f, t, _days):
        rows = []
        for kind, label, metric, worst_fn, unit in (("pool", "Desktop pool", "free", min, "% free"), ("datastore", "Datastore", "free", min, "% free"),
                                                     ("rds", "RDS host", "load", max, "% load")):
            for oid, m in self._rows(kind, f, t).items():
                pts = m.get(metric) or []
                if not pts:
                    continue
                w = worst_fn(pts, key=lambda p: p[2] if worst_fn is min else p[3])
                val = w[2] if worst_fn is min else w[3]
                last = pts[-1][1]
                lvl = OK
                if kind in ("pool", "datastore") and val < 10:
                    lvl = WARN
                if kind == "rds" and val >= 90:
                    lvl = WARN
                rows.append({"kind": kind, "type": label, "id": oid, "worst": _r(val), "worstCt": self.clock.format_ms(w[0]), "latest": _r(last),
                             "average": _r(sum(p[1] for p in pts) / len(pts)), "unit": unit, "level": lvl})
        rows.sort(key=lambda r: (r["level"] != WARN, r["type"], r["worst"] if r["kind"] != "rds" else -r["worst"]))
        return {"summary": {"items": len(rows), "warnings": sum(1 for r in rows if r["level"] == WARN)}, "rows": rows}

    # --- availability: % of polls each component was up
    def _availability(self, f, t, _days):
        rows = []
        for kind, label in (("cs", "Connection Server"), ("uag", "UAG"), ("vcenter", "vCenter")):
            for oid, m in self._rows(kind, f, t).items():
                pts = m.get("up") or []
                if not pts:
                    continue
                pct = 100.0 * sum(p[1] for p in pts) / len(pts)
                down_hours = sum(1 for p in pts if p[2] < 1)
                rows.append({"kind": kind, "type": label, "id": oid, "availability": _r(pct, 2), "hoursWithDowntime": down_hours, "hours": len(pts),
                             "level": OK if pct >= 99.9 else WARN if pct >= 99 else DOWN})
        names = self._pod_names()
        for pid, m in self._rows("pod", f, t).items():
            pts = m.get("score") or []
            if pts:
                rows.append({"kind": "pod", "type": "Pod health score", "id": pid, "name": names.get(pid, pid), "availability": None,
                             "averageScore": _r(sum(p[1] for p in pts) / len(pts)), "lowestScore": _r(min(p[2] for p in pts)), "hours": len(pts),
                             "level": OK if min(p[2] for p in pts) >= 80 else WARN})
        rows.sort(key=lambda r: (r["kind"] == "pod", r["availability"] if r["availability"] is not None else 101))
        av = [r["availability"] for r in rows if r["availability"] is not None]
        return {"summary": {"components": len(av), "below999": sum(1 for a in av if a < 99.9), "lowest": min(av) if av else None}, "rows": rows}

    # --- alarms: opened per day, by category, noisiest objects, time to clear
    def _alarms(self, f, t, day_list):
        since = dt.datetime.fromtimestamp(f / 1000, dt.timezone.utc)
        recs = [a for a in self.alarms.list(ALL, None, since, 100_000) if a["firstSeenUtc"] and a["firstSeenUtc"] >= since]
        per_day = defaultdict(lambda: {"down": 0, "warn": 0})
        cats, objs, clear_mins = defaultdict(int), defaultdict(lambda: {"count": 0, "down": 0}), []
        for a in recs:
            d = a["firstSeenUtc"].astimezone(self.clock.zone).strftime("%Y-%m-%d")
            per_day[d]["down" if a["peakLevel"] == DOWN else "warn"] += 1
            cats[a["category"] or "Other"] += 1
            k = (a["podName"] or "", a["objectName"] or a["objectId"] or "")
            objs[k]["count"] += 1
            objs[k]["down"] += a["peakLevel"] == DOWN
            objs[k]["category"] = a["category"]
            if a["clearedUtc"]:
                clear_mins.append((a["clearedUtc"] - a["firstSeenUtc"]).total_seconds() / 60)
        clear_mins.sort()
        noisy = sorted(({"pod": p, "object": o, **v} for (p, o), v in objs.items()), key=lambda r: (-r["count"], r["object"]))[:TOP]
        return {"summary": {"opened": len(recs), "down": sum(1 for a in recs if a["peakLevel"] == DOWN), "stillOpen": sum(1 for a in recs if not a["clearedUtc"]),
                            "medianMinutesToClear": _r(clear_mins[len(clear_mins) // 2]) if clear_mins else None},
                "daily": [{"day": d, **per_day.get(d, {"down": 0, "warn": 0})} for d in day_list],
                "categories": [{"category": c, "count": n} for c, n in sorted(cats.items(), key=lambda kv: -kv[1])], "noisiest": noisy}

    def _expiry(self, f, t, day_list):
        return self._licence(f, t, day_list)

    # --- licence: from the last poll, plus peak concurrent / unique users for the period
    def _licence(self, f, t, day_list):
        pods = []
        for p in self.snapshot.pods():
            lic = (p.get("infra") or {}).get("license") or {}
            pods.append({"podId": p["podId"], "pod": p["podName"], "edition": lic.get("edition"), "mode": lic.get("mode"), "usageModel": lic.get("usageModel"),
                         "expiresCt": lic.get("expiresCt"), "daysLeft": lic.get("daysLeft"), "supportExpiresCt": lic.get("supportExpiresCt"),
                         "level": lic.get("level"), "note": lic.get("note")})
        s = self._sessions(f, t, day_list)["summary"]
        return {"summary": {"peakConcurrent": s["peakConcurrent"], "peakCt": s["peakCt"], "peakUniqueUsersDay": s["peakUniqueUsersDay"],
                            "uniqueUsersPeriod": s["uniqueUsersPeriod"],
                            "soonestExpiryDays": min((p["daysLeft"] for p in pods if p["daysLeft"] is not None), default=None)},
                "pods": pods, "pollerData": self.snapshot.updated_utc is not None,
                "note": "Concurrent-user licences count peak concurrent sessions; named-user licences count unique users. "
                        "Horizon doesn't report the purchased quantity, so compare these with your entitlement."}
