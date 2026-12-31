"""Period reports (License, Peak, Unique users, Peak UAG, Capacity, Availability, Alarms) built only from stored history.

Every report has the same shape so one page renders them all: preset window + the previous equal window (for deltas), tiles,
charts and one table. Days are calendar days in the display zone (CT). Opening a report never calls Horizon.
Definitions: unique users are distinct per CT month per Pod and the all-Pods figure is distinct (not summed);
the all-Pods peak is the busiest hour of the summed hourly Pod peaks, so it is an upper bound."""
from __future__ import annotations

import calendar
import datetime as dt
import math
from collections import defaultdict
from urllib.parse import urlparse

from .alarm_store import ALL
from .core import DOWN, OK, WARN

DAY_PRESETS = {"30d": 30, "60d": 60, "90d": 90, "180d": 180, "365d": 365}
PRESETS = ("this-month", "last-month", *DAY_PRESETS, "12m", "ytd", "custom")
PERIOD_KINDS = ("license", "peak", "unique", "uag", "capacity", "availability", "alarms", "pool", "pod", "gapp")
ONE_TARGET = ("pool", "gapp")
TOP_USERS = 25
MAX_LEDGER_ROWS = 200_000
TOP_CAPACITY = 15
LOW_HEADROOM_PCT = 85
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

QUESTIONS = {
    "license": "Are we within our concurrent-user licence, and how much headroom is left?",
    "peak": "How many sessions ran at the same time, and when is the busiest hour?",
    "unique": "How many different people used Horizon in the period?",
    "uag": "How many sessions did each Unified Access Gateway carry at its peak?",
    "capacity": "Which desktop pools come closest to running out of machines?",
    "availability": "How often was each Connection Server, UAG and vCenter up when polled?",
    "alarms": "How many alarms opened, which components were noisiest, and how fast did they clear?",
    "pool": "How busy was one desktop pool or global desktop pool, when did it peak, and who used it?",
    "pod": "How much of each pod's desktop capacity was in use at its peak?",
    "gapp": "How busy was one global application, when did it peak, and who used it?",
}
SOURCES = {
    "license": "Hourly concurrent unique users (one per user across all pods), with sessions and Horizon's usage metrics alongside. Licensed CCU comes from Settings › General.",
    "peak": "Hourly roll-ups of Pod session counts polled from the Horizon monitor API (max per hour).",
    "unique": "Daily unique users recorded per Pod each poll (names kept only as one-way hashes).",
    "uag": "Hourly roll-ups of UAG session counts polled from each gateway's monitoring API.",
    "capacity": "Hourly roll-ups of desktop-pool sessions and machine counts polled from Horizon.",
    "availability": "Up/down result of every health poll, rolled up per hour.",
    "alarms": "This server's alarm log.",
    "pool": "Hourly roll-ups of the pool's (or the global desktop pool's local pools') sessions and machines, plus the user activity ledger.",
    "pod": "Hourly roll-ups of every desktop pool's sessions and machines, summed per pod.",
    "gapp": "Hourly roll-ups of the application pools' farm sessions, plus the user activity ledger.",
}


def _r(v, n=1):
    return None if v is None else round(v, n)


def _who(sid, name, sid_users):
    """User (sam, no domain) and display name from hub.db sid_users; the ledger name, then the SID, when unknown."""
    from ..sid_users import has_display
    info = (sid_users.get(sid) if sid_users is not None else None) or {}
    label = info.get("sam") or (name if name and name.lower() != sid else None) or sid
    if "\\" in label:
        label = label.split("\\", 1)[1]
    return {"user": label, "name": sid, "displayName": info.get("display_name") if has_display(info) else None}


def suggested_size(peak):
    """Suggested size: peak × 1.15 rounded up to the next 5."""
    if not peak:
        return None
    return int(math.ceil(peak * 1.15 / 5.0) * 5)


def delta(cur, prev):
    if cur is None or prev is None:
        return {"delta": None, "deltaPct": None}
    d = cur - prev
    return {"delta": _r(d, 2), "deltaPct": None if not prev else _r(100.0 * d / prev, 1)}


def tile(label, value, prev=None, unit="", sub=None, level=None, good="up", compare=True):
    t = {"label": label, "value": value, "unit": unit, "sub": sub, "level": level, "good": good}
    if compare:
        t.update(delta(value, prev))
        t["previous"] = prev
    return t


def session_sample_ok(value, limit=None, cs_reported=None):
    """A UAG session sample is rejected when it is at/above the gateway's session limit, or more than 10x (and 100+ over)
    the Connection Server's reported connections for that gateway in the same hour."""
    if value is None:
        return False
    if limit and value >= limit:
        return False
    if cs_reported is not None and value > 10 * max(cs_reported, 1) and value - cs_reported > 100:
        return False
    return True


class PeriodReports:
    def __init__(self, history, alarms, snapshot, clock, components=None):
        self.history, self.alarms, self.snapshot, self.clock = history, alarms, snapshot, clock
        self.components = components  # monitored components (site = their Pod) for the availability grouping

    def _host_pod(self):
        """Connection Server host -> onboarded pod id, from each pod's broker URL."""
        out = {}
        for p in self.snapshot.pods():
            b = str(p.get("broker") or "")
            h = (urlparse(b).hostname if "://" in b else b.split(":")[0]) or ""
            if h:
                out[h.lower()] = p["podId"]
        return out

    def _fold_pods(self, per, keep):
        """Only onboarded pods. Series written under the host-name fallback id ('server_<host>', when the poll could not
        read the pod id) are the same pod's count and fold into it; per hour the larger reading wins (never summed)."""
        onboard = {p["podId"].lower(): p["podId"] for p in self.snapshot.pods()}
        hp = self._host_pod()
        out = defaultdict(dict)
        for oid, pts in per.items():
            lo = oid.lower()
            tgt = onboard.get(lo) or (hp.get(lo[len("server_"):]) if lo.startswith("server_") else None)
            if tgt is None or (keep is not None and tgt.lower() not in keep):
                continue
            for h, a, mn, mx in pts:
                o = out[tgt].get(h)
                out[tgt][h] = (h, max(a, o[1]), min(mn, o[2]), max(mx, o[3])) if o else (h, a, mn, mx)
        return {k: [v[h] for h in sorted(v)] for k, v in out.items()}

    def _comp_index(self):
        """The shared pod resolver (poll, then onboarded pod, then host match; case-insensitive)."""
        from .podresolve import build
        return build(self.components, self.snapshot)

    # ---------------------------------------------------------------- windows
    def window(self, preset, start=None, end=None):
        """(preset, d0, d1, p0, p1) as CT dates; [p0, p1] is the equal-length window just before [d0, d1]."""
        today = self.clock.utc_now().astimezone(self.clock.zone).date()
        preset = preset if preset in PRESETS else "this-month"
        if preset == "custom":
            try:
                d0, d1 = dt.date.fromisoformat(start), dt.date.fromisoformat(end)
            except (TypeError, ValueError):
                preset = "this-month"
            else:
                d1 = min(d1, today)
                if d0 > d1:
                    d0, d1 = d1, d0
        if preset == "this-month":
            d0, d1 = today.replace(day=1), today
        elif preset == "last-month":
            d1 = today.replace(day=1) - dt.timedelta(days=1)
            d0 = d1.replace(day=1)
        elif preset in DAY_PRESETS:
            d0, d1 = today - dt.timedelta(days=DAY_PRESETS[preset] - 1), today
        elif preset == "12m":
            y, m = (today.year - 1, today.month + 1) if today.month < 12 else (today.year, 1)
            d0, d1 = dt.date(y, m, 1), today
        elif preset == "ytd":
            d0, d1 = today.replace(month=1, day=1), today
        n = (d1 - d0).days + 1
        if preset == "last-month":  # the month before, whole
            p1 = d0 - dt.timedelta(days=1)
            p0 = p1.replace(day=1)
        elif preset == "this-month":  # same days of last month
            p0 = (d0 - dt.timedelta(days=1)).replace(day=1)
            last = calendar.monthrange(p0.year, p0.month)[1]
            p1 = p0.replace(day=min(last, d1.day))
        else:
            p1 = d0 - dt.timedelta(days=1)
            p0 = p1 - dt.timedelta(days=n - 1)
        return preset, d0, d1, p0, p1

    def _ms(self, d, end=False):
        t = dt.datetime.combine(d + dt.timedelta(days=1) if end else d, dt.time(), self.clock.zone)
        return int(t.timestamp() * 1000) - (1 if end else 0)

    def _day(self, ms):
        return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).astimezone(self.clock.zone)

    @staticmethod
    def _days(d0, d1):
        return [(d0 + dt.timedelta(days=i)).isoformat() for i in range((d1 - d0).days + 1)]

    def _series(self, prefix, metric, d0, d1, keep=None):
        """{id: [(hour_ms, avg, min, max)]} for '<prefix>:<id>:<metric>'."""
        out = defaultdict(list)
        for series, hour, avg, mn, mx in self.history.hourly(prefix + ":", self._ms(d0), self._ms(d1, True)):
            parts = series.split(":")
            if len(parts) >= 3 and parts[-1] == metric:
                oid = ":".join(parts[1:-1])
                if keep is None or oid.lower() in keep:
                    out[oid].append((hour, avg, mn, mx))
        return out

    def _first_day(self):
        f = getattr(self.history, "first_sample_ms", None)
        ms = f() if callable(f) else None
        return None if ms is None else self._day(ms).date()

    def _pods(self, keep):
        return [p for p in self.snapshot.pods() if keep is None or p["podId"].lower() in keep]

    # ---------------------------------------------------------------- build
    def build(self, kind, preset="this-month", start=None, end=None, pods=None, uags=None, licensed_ccu=None, target=None, ledger=None,
              ge_names=None, show_users=False, sid_users=None):
        if kind not in PERIOD_KINDS:
            return None
        preset, d0, d1, p0, p1 = self.window(preset, start, end)
        keep_pods = {p.lower() for p in pods} if pods else None
        keep_uags = {u.lower() for u in uags} if uags else None
        first = self._first_day()
        if not self.history.enabled:
            hist_note = "History is turned off (Reach:History:Enabled), so this report is empty."
        elif first is None:
            hist_note = "No history stored yet; the report fills in after the first polls."
        elif first > d0:
            hist_note = f"History starts {first.isoformat()}, so days before that are blank and the comparison may be partial."
        else:
            hist_note = None
        base = {"kind": kind, "preset": preset, "from": d0.isoformat(), "to": d1.isoformat(), "previousFrom": p0.isoformat(), "previousTo": p1.isoformat(),
                "days": (d1 - d0).days + 1, "question": QUESTIONS[kind], "source": SOURCES[kind], "historyNote": hist_note,
                "zone": self.clock.label, "historyEnabled": bool(self.history.enabled)}
        body = (getattr(self, "_" + kind)(d0, d1, p0, p1, target, ledger, ge_names, show_users, sid_users) if kind in ONE_TARGET
                else getattr(self, "_" + kind)(d0, d1, p0, p1, keep_pods, keep_uags, licensed_ccu))
        # No stored history in the previous window -> no 'compared with' and no tile deltas (they would compare with nothing).
        has_prev = first is not None and first <= p1 and (kind != "unique" or bool(body.pop("_hasPrevious", True)))
        body.pop("_hasPrevious", None)
        if not has_prev:
            for t in body.get("tiles") or []:
                for k in ("delta", "deltaPct", "previous"):
                    t.pop(k, None)
            for r in (body.get("table") or {}).get("rows") or []:
                for k in ("delta", "deltaPct"):
                    r.pop(k, None)
        return dict(base, hasPrevious=has_prev, **body)

    # ---------------------------------------------------------------- peak concurrency (shared)
    def _peak_parts(self, d0, d1, keep):
        names = {p["podId"].lower(): p["podName"] for p in self.snapshot.pods()}
        per = self._fold_pods(self._series("pod", "sessions", d0, d1), keep)
        by_hour = defaultdict(float)
        avg_hour = defaultdict(float)
        pods = []
        for pid, pts in sorted(per.items()):
            for h, a, _mn, mx in pts:
                by_hour[h] += mx
                avg_hour[h] += a
            pk = max(pts, key=lambda p: p[3])
            pods.append({"podId": pid, "pod": names.get(pid.lower(), pid), "peak": int(pk[3]), "peakCt": self.clock.format_ms(pk[0]),
                         "average": _r(sum(p[1] for p in pts) / len(pts))})
        daily = defaultdict(lambda: [0.0, []])
        for h, v in by_hour.items():
            d = self._day(h).date().isoformat()
            daily[d][0] = max(daily[d][0], v)
            daily[d][1].append(avg_hour[h])
        peak = max(by_hour.items(), key=lambda kv: kv[1]) if by_hour else None
        return {"pods": pods, "byHour": by_hour, "daily": daily, "peak": peak, "podCount": len(per)}

    def _peak(self, d0, d1, p0, p1, keep, _u, _l):
        cur, prev = self._peak_parts(d0, d1, keep), self._peak_parts(p0, p1, keep)
        days = self._days(d0, d1)
        dp = [int(cur["daily"][d][0]) if d in cur["daily"] else None for d in days]
        da = [_r(sum(cur["daily"][d][1]) / len(cur["daily"][d][1])) if d in cur["daily"] else None for d in days]
        heat = [[None] * 24 for _ in range(7)]
        acc = defaultdict(list)
        for h, v in cur["byHour"].items():
            t = self._day(h)
            acc[(t.weekday(), t.hour)].append(v)
        for (w, hr), vs in acc.items():
            heat[w][hr] = _r(sum(vs) / len(vs))
        busiest = max(acc.items(), key=lambda kv: sum(kv[1]) / len(kv[1])) if acc else None
        upper = cur["podCount"] > 1
        pk = int(cur["peak"][1]) if cur["peak"] else None
        ppk = int(prev["peak"][1]) if prev["peak"] else None
        avg_daily = lambda x: _r(sum(v[0] for v in x["daily"].values()) / len(x["daily"])) if x["daily"] else None
        tiles = [tile("Peak concurrent sessions", pk, ppk, sub=(self.clock.format_ms(cur["peak"][0]) if cur["peak"] else None)),
                 tile("Average daily peak", avg_daily(cur), avg_daily(prev)),
                 tile("Busiest hour", f"{WEEKDAYS[busiest[0][0]]} {busiest[0][1]:02d}:00 {self.clock.label}" if busiest else None, compare=False),
                 tile("Pods", cur["podCount"], compare=False)]
        return {"tiles": tiles, "upperBound": upper,
                "charts": [{"type": "bars", "title": "Daily peak and average (all Pods)", "x": days,
                            "series": [{"key": "peak", "label": "Daily peak", "values": dp}, {"key": "avg", "label": "Daily average", "values": da, "line": True}]},
                           {"type": "heatmap", "title": "Average hourly peak by weekday and hour", "zone": self.clock.label, "rows": list(WEEKDAYS), "cols": [f"{h:02d}" for h in range(24)], "values": heat}],
                "table": {"title": "Pods", "columns": [{"key": "pod", "label": "Pod", "link": "pod"}, {"key": "peak", "label": "Peak", "num": True, "width": 110},
                                                       {"key": "peakCt", "label": "Peak at", "width": 190}, {"key": "average", "label": "Average", "num": True, "width": 110}],
                          "rows": [dict(r, linkId=r["podId"]) for r in cur["pods"]]},
                "tables": [self._cs_table(d0, d1, keep)]}

    def _cs_table(self, d0, d1, keep):
        """Per Connection Server session counts, by host name, separate from the Pods table."""
        names = {p["podId"].lower(): p["podName"] for p in self.snapshot.pods()}
        idx = self._comp_index()
        kept = None if keep is None else {names.get(k, k).lower() for k in keep}
        rows = []
        for cs, pts in sorted(self._series("cs", "sessions", d0, d1).items()):
            pod = idx.get("cs", cs)
            if kept is not None and (pod or "").lower() not in kept:
                continue
            pk = max(pts, key=lambda p: p[3])
            rows.append({"server": cs.lower(), "pod": pod, "peak": int(pk[3]), "peakCt": self.clock.format_ms(pk[0]),
                         "average": _r(sum(p[1] for p in pts) / len(pts)), "linkId": cs})
        return {"title": "Connection Servers", "columns": [{"key": "server", "label": "Connection Server", "link": "cs"}, {"key": "pod", "label": "Pod"},
                                                           {"key": "peak", "label": "Peak", "num": True, "width": 110},
                                                           {"key": "peakCt", "label": "Peak at", "width": 190},
                                                           {"key": "average", "label": "Average", "num": True, "width": 110}], "rows": rows}

    # ---------------------------------------------------------------- unique users
    def _unique(self, d0, d1, p0, p1, keep, _u, _l):
        f = getattr(self.history, "unique_by_month", None)
        tracked = getattr(getattr(self.history, "o", None), "TrackUniqueUsers", None)
        names = {p["podId"].lower(): p["podName"] for p in self.snapshot.pods()}
        months, total = f(d0.isoformat(), d1.isoformat(), keep) if callable(f) else ({}, None)
        _pm, ptotal = f(p0.isoformat(), p1.isoformat(), keep) if callable(f) else ({}, None)
        daily, _span = self.history.unique_users(d0.isoformat(), d1.isoformat())
        days = self._days(d0, d1)

        def day_total(d):
            x = daily.get(d)
            if not x:
                return None
            if keep is None:
                return x["total"]
            return sum(n for sc, n in x["scopes"].items() if sc.lower() in keep) or None
        dv = [day_total(d) for d in days]
        rows = []
        for m in sorted(months):
            for sc, n in sorted(months[m]["scopes"].items()):
                rows.append({"month": m, "pod": names.get(sc.lower(), sc), "linkId": sc, "users": n})
            rows.append({"month": m, "pod": "All Pods (distinct)", "users": months[m]["total"], "total": True})
        peak_day = max((v for v in dv if v is not None), default=None)
        tiles = [tile("Unique users", total or None, ptotal or None), tile("Busiest day", peak_day, compare=False),
                 tile("Months", len(months), compare=False)]
        note = None if daily or months else ("Unique users are counted only when Reach:History:TrackUniqueUsers = true "
                                             "(one extra read-only sessions GET per Pod per poll).") if tracked is not True else None
        return {"tiles": tiles, "note": note, "_hasPrevious": bool(_pm),
                "charts": [{"type": "bars", "title": "Unique users per day", "x": days, "series": [{"key": "users", "label": "Unique users", "values": dv}]}],
                "table": {"title": "Unique users per month per Pod", "columns": [{"key": "month", "label": "Month"}, {"key": "pod", "label": "Pod", "link": "pod"},
                                                                                   {"key": "users", "label": "Unique users", "num": True}], "rows": rows}}

    # ---------------------------------------------------------------- UAG
    def _uag_parts(self, d0, d1, keep):
        """One row per gateway. The UAG monitor (FQDN key) and the Connection Server's gateway list (short-name key) write the
        same gateway's sessions, so readings fold by short name and the larger wins per hour (never summed). Samples at or above the
        gateway's session limit (uag:<host>:session_limit), or more than 10x the CS-reported count, are rejected as not-a-session-count."""
        raw = self._series("uag", "sessions", d0, d1, None)
        limits = {}
        for oid, pts in self._series("uag", "session_limit", d0, d1, None).items():
            limits[oid.lower().split(".")[0]] = int(max(p[3] for p in pts))
        cs_hours = defaultdict(dict)  # short -> {hour: CS-reported max}
        for oid, pts in raw.items():
            if "." not in oid:
                for h, _a, _mn, mx in pts:
                    cs_hours[oid.lower()][h] = mx
        per, rejected = defaultdict(dict), 0
        for oid, pts in raw.items():
            short = oid.lower().split(".")[0]
            if keep is not None and oid.lower() not in keep and short not in keep:
                continue
            lim = limits.get(short)
            for h, a, mn, mx in pts:
                cs = cs_hours.get(short, {}).get(h)
                if not session_sample_ok(mx, lim, cs if "." in oid else None):
                    rejected += 1
                    continue
                o = per[short].get(h)
                per[short][h] = (h, max(a, o[1]), min(mn, o[2]), max(mx, o[3])) if o else (h, a, mn, mx)
        per = {k: [v[h] for h in sorted(v)] for k, v in per.items() if v}
        by_hour, rows = defaultdict(float), []
        for host, pts in sorted(per.items()):
            for h, _a, _mn, mx in pts:
                by_hour[h] += mx
            pk = max(pts, key=lambda p: p[3])
            lim = limits.get(host)
            rows.append({"gateway": host, "linkId": host, "peak": int(pk[3]), "peakCt": self.clock.format_ms(pk[0]), "average": _r(sum(p[1] for p in pts) / len(pts)),
                         "limit": lim, "pctOfLimit": _r(100.0 * pk[3] / lim) if lim else None})
        self._uag_rejected = rejected
        return per, by_hour, rows

    def _uag(self, d0, d1, p0, p1, _k, keep, _l):
        per, by_hour, rows = self._uag_parts(d0, d1, keep)
        _pp, pby, prow = self._uag_parts(p0, p1, keep)
        days = self._days(d0, d1)
        daily = defaultdict(float)
        for h, v in by_hour.items():
            d = self._day(h).date().isoformat()
            daily[d] = max(daily[d], v)
        prev_by = {r["gateway"].lower(): r["peak"] for r in prow}
        for r in rows:
            r.update(delta(r["peak"], prev_by.get(r["gateway"].lower())))
        pk = int(max(by_hour.values())) if by_hour else None
        ppk = int(max(pby.values())) if pby else None
        busiest = max(rows, key=lambda r: r["peak"]) if rows else None
        lim_rows = [r for r in rows if r["limit"]]
        bsub = (f"{busiest['peak']:,} at {busiest['peakCt']}" + (f" · {busiest['pctOfLimit']}% of limit" if busiest.get("pctOfLimit") is not None else "")) if busiest else None
        tiles = [tile("Peak sessions (all gateways)", pk, ppk if pby else None, compare=bool(pby)),
                 tile("Busiest gateway", busiest["gateway"] if busiest else None, compare=False, sub=bsub),
                 tile("Peak % of session limit", _r(100.0 * max(r["peak"] / r["limit"] for r in lim_rows)) if lim_rows else None, unit="%", compare=False,
                      sub=(f"{len(lim_rows)} of {len(rows)} report a limit" if lim_rows else "No limit reported")),
                 tile("Gateways", len(per), compare=False)]
        return {"tiles": tiles, "charts": [{"type": "bars", "title": "Daily peak sessions (all gateways)", "x": days,
                                            "series": [{"key": "peak", "label": "Daily peak", "values": [int(daily[d]) if d in daily else None for d in days]}]}],
                "table": {"title": "Gateways", "columns": [{"key": "gateway", "label": "Gateway", "link": "uag"}, {"key": "peak", "label": "Peak", "num": True},
                                                           {"key": "delta", "label": "Δ vs previous", "num": True, "delta": True},
                                                           {"key": "peakCt", "label": "Peak at"}, {"key": "average", "label": "Average", "num": True},
                                                           {"key": "limit", "label": "Session limit", "num": True}, {"key": "pctOfLimit", "label": "% of limit", "num": True, "unit": "%"}], "rows": rows},
                "note": (f"{self._uag_rejected} hourly reading(s) were ignored because they matched the gateway's session limit or were over 10x the "
                         "Connection Server's count (a limit read as sessions)." if getattr(self, "_uag_rejected", 0) else None)}

    # ---------------------------------------------------------------- capacity
    def _pool_info(self, keep):
        out = {}
        for p in self._pods(keep):
            for r in ((p.get("capacity") or {}).get("pools") or {}).get("items") or []:
                out[r["id"].lower()] = {"id": r["id"], "name": r.get("name") or r["id"], "pod": p["podName"], "podId": p["podId"], "machines": r.get("machines")}
        return out

    def _cap_rows(self, d0, d1, info, keep):
        ses, mac = self._series("pool", "sessions", d0, d1), self._series("pool", "machines", d0, d1)
        rows = {}
        for pid, pts in ses.items():
            i = info.get(pid.lower())
            if keep is not None and i is None:
                continue
            pk = max(pts, key=lambda p: p[3])
            seats = max((p[3] for p in mac.get(pid, [])), default=None) or (i or {}).get("machines")
            pct = _r(100.0 * pk[3] / seats) if seats else None
            rows[pid.lower()] = {"pool": (i or {}).get("name", pid), "linkId": pid, "pod": (i or {}).get("pod"), "seats": int(seats) if seats else None,
                                 "peak": int(pk[3]), "peakCt": self.clock.format_ms(pk[0]), "pctOfSeats": pct,
                                 "headroom": int(seats - pk[3]) if seats else None, "suggested": suggested_size(pk[3]),
                                 "level": WARN if pct is not None and pct >= LOW_HEADROOM_PCT else OK}
        return rows

    def _capacity(self, d0, d1, p0, p1, keep, _u, _l):
        info = self._pool_info(keep)
        cur, prev = self._cap_rows(d0, d1, info, keep), self._cap_rows(p0, p1, info, keep)
        for k, r in cur.items():
            r.update(delta(r["pctOfSeats"], (prev.get(k) or {}).get("pctOfSeats")))
        rows = sorted(cur.values(), key=lambda r: -(r["pctOfSeats"] if r["pctOfSeats"] is not None else -1))
        top = rows[:TOP_CAPACITY]
        low, plow = sum(1 for r in cur.values() if r["level"] == WARN), sum(1 for r in prev.values() if r["level"] == WARN)
        hi = top[0]["pctOfSeats"] if top else None
        phi = max((r["pctOfSeats"] for r in prev.values() if r["pctOfSeats"] is not None), default=None)
        tiles = [tile(f"Low headroom (≥ {LOW_HEADROOM_PCT}% of seats)", low, plow, good="down", level=WARN if low else OK),
                 tile("Highest % of seats", hi, phi, unit="%", good="down", sub=top[0]["pool"] if top else None),
                 tile("Pools", len(rows), compare=False), tile("Seats", sum(r["seats"] or 0 for r in rows) or None, compare=False)]
        util = [r for r in rows if r["seats"] and r["pctOfSeats"] is not None][:TOP_CAPACITY]
        nodata = [r for r in rows if not r["seats"] or r["pctOfSeats"] is None]
        lv = lambda p: DOWN if p >= 95 else WARN if p >= 80 else OK
        # Peak sessions / machines per pool; pools without a machine count show '–' at the bottom, never a fake 0%.
        return {"tiles": tiles,
                "charts": [{"type": "util", "title": "Pool utilisation (peak)",
                            "bars": [{"label": r["pool"], "peak": r["peak"], "seats": r["seats"], "pct": r["pctOfSeats"], "level": lv(r["pctOfSeats"]),
                                      "linkKind": "pool", "linkId": r["linkId"]} for r in util]
                            + [{"label": r["pool"], "peak": r["peak"], "seats": None, "pct": None, "level": None, "linkKind": "pool", "linkId": r["linkId"]}
                               for r in nodata[:max(0, TOP_CAPACITY - len(util))]]}],
                "table": {"title": "Desktop pools", "columns": [{"key": "pool", "label": "Pool", "link": "pool"}, {"key": "pod", "label": "Pod"},
                                                                {"key": "seats", "label": "Seats", "num": True}, {"key": "peak", "label": "Peak", "num": True},
                                                                {"key": "pctOfSeats", "label": "% of seats", "num": True, "unit": "%"},
                                                                {"key": "delta", "label": "Δ pts vs previous", "num": True, "delta": True},
                                                                {"key": "headroom", "label": "Headroom", "num": True}, {"key": "suggested", "label": "Recommended size", "num": True, "hint": "Peak × 1.15, rounded up to the next 5"},
                                                                {"key": "peakCt", "label": "Peak at"}], "rows": rows}}

    # ---------------------------------------------------------------- one desktop pool / global desktop pool
    def pool_targets(self, ge_names=None):
        """Pick lists from the last poll: every desktop pool and every desktop Global Entitlement that has a local pool."""
        pools, ges = [], {}
        for p in self.snapshot.pods():
            for r in ((p.get("capacity") or {}).get("pools") or {}).get("items") or []:
                nm = r.get("name") or r["id"]
                pools.append({"id": r["id"], "name": nm, "pod": p["podName"], "podId": p["podId"]})
                g = r.get("globalEntitlementId")
                if g:
                    ges.setdefault(g.lower(), {"id": g, "pools": set()})["pools"].add(nm)
        names = ge_names or {}
        gl = []
        for k, g in ges.items():
            ps = sorted(g["pools"], key=str.lower)
            gl.append({"id": g["id"], "name": names.get(k) or ps[0], "pools": len(ps)})
        return {"pools": sorted(pools, key=lambda x: (x["name"].lower(), x["pod"].lower())), "ges": sorted(gl, key=lambda x: x["name"].lower())}

    def _metrics(self, kind, oid, d0, d1):
        """{metric: [(hour_ms, avg, min, max)]} for '<kind>:<id>:<metric>'."""
        pre = self.history.key(kind, oid) + ":"
        out = defaultdict(list)
        for s, h, a, mn, mx in self.history.hourly(pre, self._ms(d0), self._ms(d1, True)):
            m = s[len(pre):]
            if s[:len(pre)].lower() == pre.lower() and ":" not in m:
                out[m.lower()].append((h, a, mn, mx))
        return out

    def _scope_metrics(self, kind, oid, pool_ids, d0, d1):
        """A GE with no ge:<id>:* history is the per-hour sum of its local pools."""
        m = self._metrics(kind, oid, d0, d1)
        if kind != "ge" or m.get("sessions"):
            return m
        acc = defaultdict(dict)
        for pid in pool_ids:
            for metric, pts in self._metrics("pool", pid, d0, d1).items():
                if metric not in ("sessions", "active", "disconnected", "machines"):
                    continue
                for h, a, mn, mx in pts:
                    o = acc[metric].get(h)
                    acc[metric][h] = (h, a + o[1], mn + o[2], mx + o[3]) if o else (h, a, mn, mx)
        return {k: [v[h] for h in sorted(v)] for k, v in acc.items()}

    def _daily(self, pts, fn=max, val=lambda p: p[3]):
        out = {}
        for p in pts:
            d = self._day(p[0]).date().isoformat()
            out[d] = val(p) if d not in out else fn(out[d], val(p))
        return out

    def _ledger(self, ledger, pool_ids, ge_id, d0, d1, pod_apps=None):
        """Distinct users (overall + per day), sessions, average length, clients and per-user totals from the activity ledger."""
        if ledger is None or not getattr(ledger, "enabled", False):
            return None
        t0, t1 = self._ms(d0), self._ms(d1, True)
        rows = (ledger.app_sessions(t0, t1, ge_id, pod_apps, MAX_LEDGER_ROWS) if pod_apps is not None
                else ledger.scope_sessions(t0, t1, pool_ids, ge_id, MAX_LEDGER_ROWS))
        users, per_day, per_user, clients = set(), defaultdict(set), {}, {}
        lengths = []
        for r in rows:
            u = (r.get("user_sid") or "").lower()
            a, b = max(r["from_ms"], t0), min(r["to_ms"], t1)
            if u:
                users.add(u)
                d, last = self._day(a).date(), self._day(max(a, b)).date()
                while d <= last:
                    per_day[d.isoformat()].add(u)
                    d += dt.timedelta(days=1)
                x = per_user.setdefault(u, {"user": r.get("user_name") or u, "sessions": 0, "ms": 0, "last": 0})
                x["sessions"] += 1
                x["ms"] += max(0, b - a)
                x["last"] = max(x["last"], r["to_ms"])
            if r["to_ms"] > r["from_ms"]:
                lengths.append(r["to_ms"] - r["from_ms"])
            ck = (r.get("client_os") or "Unknown", r.get("protocol") or "Unknown")
            c = clients.setdefault(ck, {"client": ck[0], "protocol": ck[1], "sessions": 0, "u": set()})
            c["sessions"] += 1
            if u:
                c["u"].add(u)
        return {"users": len(users), "perDay": {d: len(v) for d, v in per_day.items()}, "sessions": len(rows),
                "avgMin": round(sum(lengths) / len(lengths) / 60000) if lengths else None, "perUser": per_user,
                "clients": sorted(({"client": c["client"], "protocol": c["protocol"], "sessions": c["sessions"], "users": len(c["u"])} for c in clients.values()),
                                  key=lambda c: -c["sessions"]), "capped": len(rows) >= MAX_LEDGER_ROWS}

    def _pool(self, d0, d1, p0, p1, target, ledger, ge_names, show_users, sid_users=None):
        kind, _, oid = (target or "").partition(":")
        targets = self.pool_targets(ge_names)
        empty = {"tiles": [], "charts": [], "targets": targets, "target": None}
        if kind not in ("pool", "ge") or not oid:
            return empty
        from .ge_pools import local_pools
        pods = self.snapshot.pods()
        if kind == "pool":
            info = next((x for x in targets["pools"] if x["id"].lower() == oid.lower()), None)
            seats_now = next((r.get("machines") for p in pods for r in ((p.get("capacity") or {}).get("pools") or {}).get("items") or []
                              if str(r.get("id") or "").lower() == oid.lower()), None)
            pool_ids, ge_id, lp = [info["id"] if info else oid], None, None
            name, sub = (info or {}).get("name") or oid, (info or {}).get("pod")
        else:
            info = next((x for x in targets["ges"] if x["id"].lower() == oid.lower()), None)
            lp = local_pools(pods, oid, "desktop")
            pool_ids, ge_id = [r["id"] for r in lp["rows"]], (info or {}).get("id") or oid
            seats_now = lp["totals"]["machines"]
            name, sub = (info or {}).get("name") or oid, ", ".join(sorted({r["pod"] for r in lp["rows"]}, key=str.lower)) or None
        cur, prev = self._scope_metrics(kind, oid, pool_ids, d0, d1), self._scope_metrics(kind, oid, pool_ids, p0, p1)
        ses, pses = cur.get("sessions") or [], prev.get("sessions") or []
        days = self._days(d0, d1)
        pk = max(ses, key=lambda p: p[3]) if ses else None
        ppk = max(pses, key=lambda p: p[3]) if pses else None
        dpk, ppd = self._daily(ses), self._daily(pses)
        davg = defaultdict(list)
        for p in ses:
            davg[self._day(p[0]).date().isoformat()].append(p[1])
        seats = max((p[3] for p in cur.get("machines") or []), default=None) or seats_now
        pseats = max((p[3] for p in prev.get("machines") or []), default=None) or seats_now
        pct = _r(100.0 * pk[3] / seats) if pk and seats else None
        ppct = _r(100.0 * ppk[3] / pseats) if ppk and pseats else None
        heat, acc = [[None] * 24 for _ in range(7)], defaultdict(list)
        for p in ses:
            t = self._day(p[0])
            acc[(t.weekday(), t.hour)].append(p[3])
        for (w, hr), vs in acc.items():
            heat[w][hr] = _r(sum(vs) / len(vs))
        busiest = max(acc.items(), key=lambda kv: sum(kv[1]) / len(kv[1])) if acc else None
        adp = lambda d: _r(sum(d.values()) / len(d)) if d else None
        led, pled = self._ledger(ledger, pool_ids, ge_id, d0, d1), self._ledger(ledger, pool_ids, ge_id, p0, p1)
        tiles = [tile("Peak concurrent sessions", int(pk[3]) if pk else None, int(ppk[3]) if ppk else None, sub=self.clock.format_ms(pk[0]) if pk else None),
                 tile("Average daily peak", adp(dpk), adp(ppd)),
                 tile("Peak % of machines", pct, ppct, unit="%", good="down", level=(DOWN if pct >= 95 else WARN if pct >= LOW_HEADROOM_PCT else OK) if pct is not None else None,
                      sub=f"{int(pk[3]):,} of {int(seats):,}" if pk and seats else None),
                 tile("Machines", int(seats) if seats else None, compare=False, sub=f"Recommended {suggested_size(pk[3])}" if pk else None),
                 tile("Busiest hour", f"{WEEKDAYS[busiest[0][0]]} {busiest[0][1]:02d}:00 {self.clock.label}" if busiest else None, compare=False)]
        tiles += self._ledger_tiles(led, pled)
        act, disc = cur.get("active") or [], cur.get("disconnected") or []
        da, dd = self._daily(act), self._daily(disc)
        charts = [{"type": "bars", "title": "Daily peak and average sessions", "unit": "Sessions", "x": days,
                   "series": [{"key": "peak", "label": "Daily peak", "values": [int(dpk[d]) if d in dpk else None for d in days]},
                              {"key": "avg", "label": "Daily average", "values": [_r(sum(davg[d]) / len(davg[d])) if davg.get(d) else None for d in days], "line": True}],
                   "limit": None},
                  {"type": "heatmap", "title": "Average hourly peak by weekday and hour", "zone": self.clock.label, "rows": list(WEEKDAYS),
                   "cols": [f"{h:02d}" for h in range(24)], "values": heat}]
        if act or disc:
            charts.append({"type": "bars", "title": "Connected and disconnected (daily peak)", "unit": "Sessions", "x": days,
                           "series": [{"key": "connected", "label": "Connected", "values": [int(da[d]) if d in da else None for d in days]},
                                      {"key": "disconnected", "label": "Disconnected", "values": [int(dd[d]) if d in dd else None for d in days], "tone": "warn"}]})
        if kind == "pool" and cur.get("free"):
            fr = self._daily(cur["free"], fn=min, val=lambda p: p[2])
            charts.append({"type": "bars", "title": "Lowest free machines % per day", "unit": "%", "x": days,
                           "series": [{"key": "free", "label": "Lowest free %", "values": [_r(fr[d]) if d in fr else None for d in days]}]})
        elif kind == "ge" and cur.get("available"):
            fr = self._daily(cur["available"], fn=min, val=lambda p: p[2])
            charts.append({"type": "bars", "title": "Fewest available machines per day", "unit": "Machines", "x": days,
                           "series": [{"key": "available", "label": "Fewest available", "values": [int(fr[d]) if d in fr else None for d in days]}]})
        charts += self._ledger_charts(led, days)
        tables = []
        if kind == "ge":
            rows = []
            for r in lp["rows"]:
                pm = self._metrics("pool", r["id"], d0, d1)
                s = pm.get("sessions") or []
                x = max(s, key=lambda p: p[3]) if s else None
                st = max((p[3] for p in pm.get("machines") or []), default=None) or r.get("machines")
                rows.append({"pool": r["name"], "linkId": r["id"], "pod": r["pod"], "env": r.get("env"), "seats": int(st) if st else None,
                             "peak": int(x[3]) if x else None, "peakCt": self.clock.format_ms(x[0]) if x else None,
                             "pctOfSeats": _r(100.0 * x[3] / st) if x and st else None, "average": _r(sum(p[1] for p in s) / len(s)) if s else None})
            rows.sort(key=lambda r: -(r["peak"] or 0))
            tables.append({"title": "Local pools", "columns": [{"key": "pool", "label": "Pool", "link": "pool"}, {"key": "pod", "label": "Pod"},
                                                               {"key": "env", "label": "Env", "width": 90},
                                                               {"key": "seats", "label": "Machines", "num": True, "width": 100},
                                                               {"key": "peak", "label": "Peak", "num": True, "width": 90},
                                                               {"key": "pctOfSeats", "label": "% of machines", "num": True, "unit": "%", "width": 120},
                                                               {"key": "average", "label": "Average", "num": True, "width": 90},
                                                               {"key": "peakCt", "label": "Peak at", "width": 190}], "rows": rows, "sort": {"key": "peak", "desc": True}})
        tables += self._ledger_tables(led, show_users, sid_users)
        return {"tiles": tiles, "charts": charts, "tables": tables, "note": self._ledger_note(ledger, led), "targets": targets,
                "target": {"kind": kind, "id": (info or {}).get("id") or oid, "name": name, "sub": sub, "localPools": len(pool_ids) if kind == "ge" else None}}

    # ---------------------------------------------------------------- ledger parts shared by the one-target reports
    @staticmethod
    def _ledger_tiles(led, pled):
        if led is None:
            return []
        return [tile("Unique users", led["users"] or None, (pled or {}).get("users") or None),
                tile("Sessions", led["sessions"] or None, (pled or {}).get("sessions") or None),
                tile("Avg session length", f"{led['avgMin'] // 60}:{led['avgMin'] % 60:02d}" if led["avgMin"] is not None else None, compare=False, sub="h:mm")]

    @staticmethod
    def _ledger_charts(led, days):
        if led is None:
            return []
        return [{"type": "bars", "title": "Unique users per day", "unit": "Users", "x": days,
                 "series": [{"key": "users", "label": "Unique users", "values": [led["perDay"].get(d) for d in days]}]}]

    def _ledger_tables(self, led, show_users, sid_users):
        if led is None:
            return []
        tables = [{"title": "Clients", "columns": [{"key": "client", "label": "Client"}, {"key": "protocol", "label": "Protocol"},
                                                   {"key": "sessions", "label": "Sessions", "num": True, "width": 110},
                                                   {"key": "users", "label": "Users", "num": True, "width": 110}],
                   "rows": [dict(c, name=f"{c['client']}|{c['protocol']}") for c in led["clients"]], "sort": {"key": "sessions", "desc": True}}]
        if show_users:
            top = sorted(led["perUser"].items(), key=lambda kv: (-kv[1]["ms"], -kv[1]["sessions"]))[:TOP_USERS]
            tables.append({"title": f"Top users ({len(top)} of {led['users']:,})", "columns": [
                {"key": "user", "label": "User", "width": 170}, {"key": "displayName", "label": "Name"},
                {"key": "sessions", "label": "Sessions", "num": True, "width": 110},
                {"key": "hours", "label": "Hours", "num": True, "width": 110}, {"key": "lastCt", "label": "Last seen", "width": 190}],
                "rows": [dict(_who(sid, u["user"], sid_users), sessions=u["sessions"], hours=_r(u["ms"] / 3_600_000),
                              lastCt=self.clock.format_ms(u["last"]) if u["last"] else None) for sid, u in top], "sort": {"key": "hours", "desc": True}})
        return tables

    @staticmethod
    def _ledger_note(ledger, led):
        if ledger is None or not getattr(ledger, "enabled", False):
            return "User activity off (Settings › Data retention): no users, sessions or clients."
        if led and led["capped"]:
            return f"Users, sessions and clients: first {MAX_LEDGER_ROWS:,} sessions only."
        return None

    # ---------------------------------------------------------------- pod usage
    def _pod_hours(self, d0, d1, keep):
        """{podId: {hour_ms: [sessions, machines]}}: the pod's desktop pools summed per hour (pool -> pod from the last poll).
        Hours with no pool series fall back to pod:<id>:sessions and the pod's machines now."""
        pool_pod, live_mach = {}, {}
        for p in self._pods(keep):
            pid = p["podId"]
            for r in ((p.get("capacity") or {}).get("pools") or {}).get("items") or []:
                pool_pod[str(r.get("id") or "").lower()] = pid
                if r.get("machines") is not None:
                    live_mach[pid] = live_mach.get(pid, 0) + int(r["machines"])
        hours = defaultdict(dict)
        for series, h, _a, _mn, mx in self.history.hourly("pool:", self._ms(d0), self._ms(d1, True)):
            parts = series.split(":")
            pid = pool_pod.get(parts[1].lower()) if len(parts) == 3 else None
            if pid is None or mx is None or parts[2] not in ("sessions", "machines"):
                continue
            x = hours[pid].setdefault(h, [0.0, 0.0])
            x[0 if parts[2] == "sessions" else 1] += mx
        for pid, pts in self._fold_pods(self._series("pod", "sessions", d0, d1), {p["podId"].lower() for p in self._pods(keep)}).items():
            for h, _a, _mn, mx in pts:
                if h not in hours[pid]:
                    hours[pid][h] = [mx, 0.0]
        for pid, hs in hours.items():
            for x in hs.values():
                if not x[1]:
                    x[1] = float(live_mach.get(pid) or 0)
        return hours, live_mach

    def _pod_rows(self, d0, d1, keep):
        names = {p["podId"]: p for p in self._pods(keep)}
        from .core import env_of
        hours, live_mach = self._pod_hours(d0, d1, keep)
        rows, all_hours = {}, defaultdict(lambda: [0.0, 0.0])
        for pid, hs in hours.items():
            if not hs:
                continue
            for h, (s, m) in hs.items():
                all_hours[h][0] += s
                all_hours[h][1] += m
            pk_s = max(hs.items(), key=lambda kv: kv[1][0])
            pct_pts = [(h, 100.0 * s / m, s, m) for h, (s, m) in hs.items() if m]
            pk_p = max(pct_pts, key=lambda x: x[1]) if pct_pts else None
            p = names.get(pid) or {}
            mach = int(max((m for s, m in hs.values()), default=0)) or live_mach.get(pid)
            rows[pid.lower()] = {"pod": p.get("podName", pid), "linkId": pid, "env": env_of(p.get("podName"), p.get("broker")) if p else None,
                                 "machines": mach or None, "peak": int(pk_s[1][0]), "peakCt": self.clock.format_ms(pk_s[0]),
                                 "pctUsed": _r(pk_p[1]) if pk_p else None, "pctCt": self.clock.format_ms(pk_p[0]) if pk_p else None,
                                 "pctDetail": f"{int(pk_p[2]):,} / {int(pk_p[3]):,}" if pk_p else None,
                                 "average": _r(sum(s for s, _m in hs.values()) / len(hs)),
                                 "headroom": int(mach - pk_s[1][0]) if mach else None,
                                 "level": (DOWN if pk_p[1] >= 95 else WARN if pk_p[1] >= LOW_HEADROOM_PCT else OK) if pk_p else None,
                                 "_hours": hs}
        return rows, all_hours

    def _pod(self, d0, d1, p0, p1, keep, _u, _l):
        cur, cur_all = self._pod_rows(d0, d1, keep)
        prev, prev_all = self._pod_rows(p0, p1, keep)
        for k, r in cur.items():
            r.update(delta(r["pctUsed"], (prev.get(k) or {}).get("pctUsed")))

        def overall(a):
            pts = [(h, 100.0 * s / m, s, m) for h, (s, m) in a.items() if m]
            return max(pts, key=lambda x: x[1]) if pts else None
        o, po = overall(cur_all), overall(prev_all)
        pk = max(cur_all.items(), key=lambda kv: kv[1][0]) if cur_all else None
        ppk = max(prev_all.items(), key=lambda kv: kv[1][0]) if prev_all else None
        rows = sorted(cur.values(), key=lambda r: -(r["pctUsed"] if r["pctUsed"] is not None else -1))
        busiest = rows[0] if rows and rows[0]["pctUsed"] is not None else None
        days = self._days(d0, d1)
        series = []
        for r in sorted(cur.values(), key=lambda r: r["pod"].lower()):
            dp = {}
            for h, (s, m) in r["_hours"].items():
                if m:
                    d = self._day(h).date().isoformat()
                    dp[d] = max(dp.get(d, 0.0), 100.0 * s / m)
            series.append({"key": r["linkId"], "label": r["pod"], "values": [_r(dp[d]) if d in dp else None for d in days]})
        dsum = self._daily([(h, 0, 0, v[0]) for h, v in cur_all.items()])
        mach_now = sum(r["machines"] or 0 for r in rows) or None
        tiles = [tile("Peak % used (all pods)", _r(o[1]) if o else None, _r(po[1]) if po else None, unit="%", good="down",
                      level=(DOWN if o[1] >= 95 else WARN if o[1] >= LOW_HEADROOM_PCT else OK) if o else None,
                      sub=f"{int(o[2]):,} of {int(o[3]):,}" if o else None),
                 tile("Peak concurrent sessions", int(pk[1][0]) if pk else None, int(ppk[1][0]) if ppk else None, sub=self.clock.format_ms(pk[0]) if pk else None),
                 tile("Busiest pod", busiest["pod"] if busiest else None, compare=False, sub=f"{busiest['pctUsed']}% · {busiest['pctCt']}" if busiest else None),
                 tile("Machines", mach_now, compare=False, sub=f"Headroom {mach_now - int(pk[1][0]):,}" if mach_now and pk else None),
                 tile("Pods", len(rows), compare=False)]
        for r in rows:
            r.pop("_hours", None)
        return {"tiles": tiles,
                "charts": [{"type": "bars", "title": "Daily peak % used per pod", "unit": "%", "x": days, "series": series, "limit": 95, "limitLabel": "Target"},
                           {"type": "bars", "title": "Daily peak sessions (all pods)", "unit": "Sessions", "x": days,
                            "series": [{"key": "peak", "label": "Daily peak", "values": [int(dsum[d]) if d in dsum else None for d in days]}]}],
                "table": {"title": "Pods", "columns": [{"key": "pod", "label": "Pod", "link": "pod"}, {"key": "env", "label": "Env", "width": 90},
                                                       {"key": "machines", "label": "Machines", "num": True, "width": 100},
                                                       {"key": "pctUsed", "label": "Peak % used", "num": True, "unit": "%", "width": 110},
                                                       {"key": "pctDetail", "label": "Sessions / machines", "width": 150},
                                                       {"key": "pctCt", "label": "Peak at", "width": 180},
                                                       {"key": "delta", "label": "Δ pts vs previous", "num": True, "delta": True, "width": 130},
                                                       {"key": "headroom", "label": "Headroom", "num": True, "width": 100}],
                          "rows": rows, "sort": {"key": "pctUsed", "desc": True}}}

    # ---------------------------------------------------------------- one global application
    def app_targets(self, ge_names=None):
        """Pick list from the last poll: every Global Application Entitlement that has a local application pool."""
        gs = {}
        for p in self.snapshot.pods():
            for a in ((p.get("capacity") or {}).get("appPools") or {}).get("items") or []:
                g = a.get("globalEntitlementId")
                if g:
                    x = gs.setdefault(g.lower(), {"id": g, "pools": set(), "pods": set()})
                    x["pools"].add(a.get("displayName") or a.get("name") or a.get("id"))
                    x["pods"].add(p["podName"])
        names = ge_names or {}
        out = [{"id": g["id"], "name": names.get(k) or sorted(g["pools"], key=str.lower)[0], "pools": len(g["pools"]), "pods": len(g["pods"])}
               for k, g in gs.items()]
        return {"apps": sorted(out, key=lambda x: x["name"].lower())}

    def _app_metrics(self, oid, farm_ids, d0, d1):
        """ge:<id>:sessions, else the per-hour sum of the application pools' farms."""
        m = self._metrics("ge", oid, d0, d1)
        if m.get("sessions"):
            return m["sessions"]
        acc = {}
        for fid in farm_ids:
            for h, a, mn, mx in self._metrics("farm", fid, d0, d1).get("sessions") or []:
                o = acc.get(h)
                acc[h] = (h, a + o[1], mn + o[2], mx + o[3]) if o else (h, a, mn, mx)
        return [acc[h] for h in sorted(acc)]

    def _gapp(self, d0, d1, p0, p1, target, ledger, ge_names, show_users, sid_users=None):
        from .ge_pools import local_pools, session_apps
        kind, _, oid = (target or "").partition(":")
        targets = self.app_targets(ge_names)
        if kind != "gapp" or not oid:
            return {"tiles": [], "charts": [], "targets": targets, "target": None}
        pods = self.snapshot.pods()
        info = next((x for x in targets["apps"] if x["id"].lower() == oid.lower()), None)
        lp = local_pools(pods, oid, "application")
        farm_ids = sorted({r["id"] for r in lp["rows"] if r["kind"] == "farm"}, key=str.lower)
        farm_rows = {}
        for r in lp["rows"]:
            if r["kind"] == "farm":
                farm_rows.setdefault(r["id"].lower(), r)
        limit = sum(r["maxMachines"] for r in farm_rows.values() if r.get("maxMachines")) or None
        hosts = sum(r["machines"] for r in farm_rows.values() if r.get("machines")) or None
        shared = sorted({a.get("farm") or a.get("farmId") for p in pods for a in ((p.get("capacity") or {}).get("appPools") or {}).get("items") or []
                         if str(a.get("farmId") or "").lower() in farm_rows and str(a.get("globalEntitlementId") or "").lower() != oid.lower()}, key=str.lower)
        ses, pses = self._app_metrics(oid, farm_ids, d0, d1), self._app_metrics(oid, farm_ids, p0, p1)
        days = self._days(d0, d1)
        pk = max(ses, key=lambda p: p[3]) if ses else None
        ppk = max(pses, key=lambda p: p[3]) if pses else None
        dpk, ppd = self._daily(ses), self._daily(pses)
        davg = defaultdict(list)
        for p in ses:
            davg[self._day(p[0]).date().isoformat()].append(p[1])
        pct = _r(100.0 * pk[3] / limit) if pk and limit else None
        ppct = _r(100.0 * ppk[3] / limit) if ppk and limit else None
        heat, acc = [[None] * 24 for _ in range(7)], defaultdict(list)
        for p in ses:
            t = self._day(p[0])
            acc[(t.weekday(), t.hour)].append(p[3])
        for (w, hr), vs in acc.items():
            heat[w][hr] = _r(sum(vs) / len(vs))
        busiest = max(acc.items(), key=lambda kv: sum(kv[1]) / len(kv[1])) if acc else None
        adp = lambda d: _r(sum(d.values()) / len(d)) if d else None
        pod_apps = session_apps(pods, oid)
        led, pled = self._ledger(ledger, [], oid, d0, d1, pod_apps), self._ledger(ledger, [], oid, p0, p1, pod_apps)
        tiles = [tile("Peak concurrent sessions", int(pk[3]) if pk else None, int(ppk[3]) if ppk else None, sub=self.clock.format_ms(pk[0]) if pk else None),
                 tile("Average daily peak", adp(dpk), adp(ppd)),
                 tile("Peak % of session limit", pct, ppct, unit="%", good="down", level=(DOWN if pct >= 95 else WARN if pct >= LOW_HEADROOM_PCT else OK) if pct is not None else None,
                      sub=f"{int(pk[3]):,} of {int(limit):,}" if pk and limit else None if limit else "No limit set"),
                 tile("RDS hosts", hosts, compare=False, sub=f"Recommended {suggested_size(pk[3])} sessions" if pk else None),
                 tile("Busiest hour", f"{WEEKDAYS[busiest[0][0]]} {busiest[0][1]:02d}:00 {self.clock.label}" if busiest else None, compare=False)]
        tiles += self._ledger_tiles(led, pled)
        charts = [{"type": "bars", "title": "Daily peak and average sessions", "unit": "Sessions", "x": days, "limit": limit, "limitLabel": "Session limit",
                   "series": [{"key": "peak", "label": "Daily peak", "values": [int(dpk[d]) if d in dpk else None for d in days]},
                              {"key": "avg", "label": "Daily average", "values": [_r(sum(davg[d]) / len(davg[d])) if davg.get(d) else None for d in days], "line": True}]},
                  {"type": "heatmap", "title": "Average hourly peak by weekday and hour", "zone": self.clock.label, "rows": list(WEEKDAYS),
                   "cols": [f"{h:02d}" for h in range(24)], "values": heat}]
        charts += self._ledger_charts(led, days)
        rows = []
        for r in lp["rows"]:
            fs = self._metrics("farm", r["id"], d0, d1).get("sessions") or [] if r["kind"] == "farm" else []
            x = max(fs, key=lambda p: p[3]) if fs else None
            rows.append({"pool": r["name"], "linkKind": r["kind"], "linkId": r["id"], "pod": r["pod"], "env": r.get("env"),
                         "farm": (r.get("type") or "").partition(" · ")[2] or None, "hosts": r.get("machines"), "limit": r.get("maxMachines"),
                         "peak": int(x[3]) if x else None, "peakCt": self.clock.format_ms(x[0]) if x else None,
                         "pctOfLimit": _r(100.0 * x[3] / r["maxMachines"]) if x and r.get("maxMachines") else None})
        tables = [{"title": "Application pools", "columns": [{"key": "pool", "label": "Application pool", "link": "*"}, {"key": "pod", "label": "Pod"},
                                                             {"key": "env", "label": "Env", "width": 90}, {"key": "farm", "label": "Farm"},
                                                             {"key": "hosts", "label": "RDS hosts", "num": True, "width": 100},
                                                             {"key": "limit", "label": "Session limit", "num": True, "width": 120},
                                                             {"key": "peak", "label": "Farm peak", "num": True, "width": 100},
                                                             {"key": "pctOfLimit", "label": "% of limit", "num": True, "unit": "%", "width": 100},
                                                             {"key": "peakCt", "label": "Peak at", "width": 190}], "rows": rows, "sort": {"key": "peak", "desc": True}}]
        tables += self._ledger_tables(led, show_users, sid_users)
        notes = [n for n in (f"Sessions are farm totals; also on these farms: {', '.join(shared)}." if shared else None, self._ledger_note(ledger, led)) if n]
        return {"tiles": tiles, "charts": charts, "tables": tables, "note": " ".join(notes) or None, "targets": targets,
                "target": {"kind": "ge", "id": (info or {}).get("id") or oid, "name": (info or {}).get("name") or oid,
                           "sub": ", ".join(sorted({r["pod"] for r in lp["rows"]}, key=str.lower)) or None, "localPools": len(lp["rows"])}}

    # ---------------------------------------------------------------- license
    def _user_parts(self, d0, d1, keep):
        """Concurrent unique users per hour ('lic:<env>:users', one user = one licence however many sessions or pods).
        All pods -> the all-environment series; a pod filter -> the environments of those pods (summed per hour when several)."""
        from .core import env_of
        scope = {"all"} if keep is None else {env_of(p.get("podName"), p.get("broker")).lower() for p in self._pods(keep)}
        per = self._series("lic", "users", d0, d1)
        by_hour, avg_hour = defaultdict(float), defaultdict(float)
        for oid, pts in per.items():
            if oid.lower() not in scope:
                continue
            for h, a, _mn, mx in pts:
                by_hour[h] += mx
                avg_hour[h] += a
        daily = defaultdict(lambda: [0.0, []])
        for h, v in by_hour.items():
            d = self._day(h).date().isoformat()
            daily[d][0] = max(daily[d][0], v)
            daily[d][1].append(avg_hour[h])
        peak = max(by_hour.items(), key=lambda kv: kv[1]) if by_hour else None
        return {"daily": daily, "peak": peak}

    def _license(self, d0, d1, p0, p1, keep, _u, licensed):
        cur, prev = self._user_parts(d0, d1, keep), self._user_parts(p0, p1, keep)
        sess, psess = self._peak_parts(d0, d1, keep), self._peak_parts(p0, p1, keep)
        hz_conn = hz_named = None  # Horizon usage-metrics, a cross-check only
        for p in self._pods(keep):
            u = ((p.get("infra") or {}).get("license") or {}).get("usage") or {}
            if isinstance(u.get("connections"), (int, float)):
                hz_conn = (hz_conn or 0) + int(u["connections"])
            if isinstance(u.get("namedUsers"), (int, float)):
                hz_named = max(hz_named or 0, int(u["namedUsers"]))
        users_m, sess_m = defaultdict(float), defaultdict(float)
        for d, (pk, _a) in cur["daily"].items():
            users_m[d[:7]] = max(users_m[d[:7]], pk)
        for d, (pk, _a) in sess["daily"].items():
            sess_m[d[:7]] = max(sess_m[d[:7]], pk)
        this_month = self.clock.utc_now().astimezone(self.clock.zone).strftime("%Y-%m")
        months = sorted(set(users_m) | set(sess_m))
        # Months with no unique-user history fall back to sessions and are marked so.
        used = {m: (int(users_m[m]), "Users") if m in users_m else (int(sess_m[m]), "Sessions") for m in months}
        pk = int(cur["peak"][1]) if cur["peak"] else (max((v for v, _b in used.values()), default=None))
        ppk = int(prev["peak"][1]) if prev["peak"] else (int(psess["peak"][1]) if psess["peak"] else None)
        spk = int(sess["peak"][1]) if sess["peak"] else None
        sppk = int(psess["peak"][1]) if psess["peak"] else None
        basis_sessions = not cur["peak"] and pk is not None
        pct = _r(100.0 * pk / licensed) if licensed and pk is not None else None
        ppct = _r(100.0 * ppk / licensed) if licensed and ppk is not None else None
        rows = []
        for m in months:
            v, basis = used[m]
            rows.append({"month": m, "peak": v, "sessions": int(sess_m[m]) if m in sess_m else None, "basis": basis,
                         "hzConnections": hz_conn if m == this_month else None, "hzNamed": hz_named if m == this_month else None, "licensed": licensed,
                         "pct": _r(100.0 * v / licensed) if licensed else None, "headroom": licensed - v if licensed else None,
                         "level": (DOWN if v > licensed else WARN if v >= 0.9 * licensed else OK) if licensed else None})
        tiles = [tile("Peak concurrent users", pk, ppk, sub=("Sessions-based" if basis_sessions else
                                                            self.clock.format_ms(cur["peak"][0]) if cur["peak"] else None)),
                 tile("Peak concurrent sessions", spk, sppk, sub=self.clock.format_ms(sess["peak"][0]) if sess["peak"] else None),
                 tile("Licensed CCU", licensed, compare=False, sub=None if licensed else "Not set (Settings › General)"),
                 tile("% of licence used", pct, ppct, unit="%", good="down", level=None if pct is None else DOWN if pct > 100 else WARN if pct >= 90 else OK),
                 tile("Headroom", licensed - pk if licensed and pk is not None else None, licensed - ppk if licensed and ppk is not None else None)]
        return {"tiles": tiles, "licensedCcu": licensed, "reportedConcurrent": hz_conn, "reportedNamedUsers": hz_named,
                "note": None,  # the Licensed CCU card already says "Not set (Settings › General)"
                "charts": [{"type": "bars", "title": "Monthly peak concurrent users", "x": months, "limit": licensed,
                            "series": [{"key": "peak", "label": "Monthly peak users", "values": [used[m][0] for m in months]}]}],
                "table": {"title": "Monthly licence use", "columns": [{"key": "month", "label": "Month"},
                                                                      {"key": "peak", "label": "Peak concurrent users", "num": True},
                                                                      {"key": "sessions", "label": "Peak concurrent sessions", "num": True},
                                                                      {"key": "basis", "label": "Based on"},
                                                                      {"key": "hzConnections", "label": "Horizon-reported connections", "num": True},
                                                                      {"key": "hzNamed", "label": "Horizon-reported named users", "num": True},
                                                                      {"key": "licensed", "label": "Licensed CCU", "num": True},
                                                                      {"key": "pct", "label": "% used", "num": True, "unit": "%"},
                                                                      {"key": "headroom", "label": "Headroom", "num": True}], "rows": rows}}

    # ---------------------------------------------------------------- availability
    def _up_hours(self, kind, d0, d1):
        """{id: [(hour_ms, share_up, polls)]} for '<kind>:<id>:up'."""
        f = getattr(self.history, "hourly_counts", None)
        out = defaultdict(list)
        if callable(f):
            for series, hour, avg, n in f(kind + ":", self._ms(d0), self._ms(d1, True)):
                parts = series.split(":")
                if len(parts) >= 3 and parts[-1] == "up":
                    out[":".join(parts[1:-1])].append((hour, avg, n))
        else:
            for oid, pts in self._series(kind, "up", d0, d1).items():
                out[oid] = [(h, a, 1) for h, a, _mn, _mx in pts]
        return merge_host_series(out) if kind in ("cs", "uag") else out

    def _avail_rows(self, d0, d1, timeline=False):
        idx = self._comp_index()
        days = self._days(d0, d1)
        hourly_strip = len(days) <= 2
        rows = {}
        for kind, label in (("cs", "Connection Server"), ("uag", "UAG"), ("vcenter", "vCenter")):
            for oid, pts in self._up_hours(kind, d0, d1).items():
                polls = sum(n for _h, _a, n in pts) or len(pts)
                up = sum(a * n for _h, a, n in pts) / polls if polls else 0.0
                down_min = sum((1.0 - a) * 60.0 for _h, a, _n in pts)
                outages, cur = [], None
                for h, a, _n in pts:
                    if a < 1:
                        if cur and h - cur[1] <= 3_600_000:
                            cur[1], cur[2] = h, cur[2] + (1.0 - a) * 60.0
                        else:
                            cur = [h, h, (1.0 - a) * 60.0]
                            outages.append(cur)
                pct = 100.0 * up
                lo = oid.lower()
                site = idx.get(kind, oid) or "Other"
                r = {"name": oid, "linkKind": kind, "linkId": oid, "type": label, "site": site, "availability": _r(pct, 2),
                     "outages": len(outages), "downtimeMin": int(round(down_min)), "polls": polls,
                     "lastOutageCt": self.clock.format_ms(outages[-1][0]) if outages else None,
                     "outageList": [{"startCt": self.clock.format_ms(o[0]), "endCt": self.clock.format_ms(o[1] + 3_600_000), "minutes": int(round(o[2]))}
                                    for o in reversed(outages[-50:])],
                     "level": OK if pct >= 99.9 else WARN if pct >= 99 else DOWN}
                if timeline:
                    by = defaultdict(list)
                    for h, a, n in pts:
                        t = self._day(h)
                        by[t.strftime("%Y-%m-%d %H") if hourly_strip else t.date().isoformat()].append((a, n))
                    keys = [f"{d} {hr:02d}" for d in days for hr in range(24)] if hourly_strip else days
                    strip = []
                    for k in keys:
                        v = by.get(k)
                        if not v:
                            strip.append("none")
                            continue
                        u = sum(a * n for a, n in v) / (sum(n for _a, n in v) or 1)
                        strip.append("ok" if u >= 1 else "warn" if u >= 0.9 else "down")
                    r["timeline"] = strip
                rows[(kind, lo)] = r
        return rows

    def _availability(self, d0, d1, p0, p1, *_):
        cur, prev = self._avail_rows(d0, d1, timeline=True), self._avail_rows(p0, p1)
        for k, r in cur.items():
            r.update(delta(r["availability"], (prev.get(k) or {}).get("availability")))
        rows = sorted(cur.values(), key=lambda r: (r["site"] == "Other", r["site"], r["type"], r["availability"], r["name"]))

        def overall(rs):
            p = sum(r["polls"] for r in rs)
            return _r(sum(r["availability"] * r["polls"] for r in rs) / p, 2) if p else None
        pv = list(prev.values())
        has_prev = bool(pv)
        below = sum(1 for r in rows if r["availability"] < 99.9)
        dmin = sum(r["downtimeMin"] for r in rows)
        hm = lambda m: f"{m // 60}:{m % 60:02d}"
        tiles = [tile("Overall uptime", overall(rows), overall(pv), unit="%", compare=has_prev),
                 tile("Components below target", below, sum(1 for r in pv if r["availability"] < 99.9), good="down",
                      level=WARN if below else OK, compare=has_prev, sub=f"of {len(rows)} · target 99.9%"),
                 tile("Total downtime", hm(dmin), compare=False, level=WARN if dmin else OK),
                 tile("Outages", sum(r["outages"] for r in rows), sum(r["outages"] for r in pv), good="down", compare=has_prev)]
        days = self._days(d0, d1)
        return {"tiles": tiles, "charts": [],
                "availability": {"rows": rows, "strip": "hour" if len(days) <= 2 else "day", "stripFrom": days[0], "stripTo": days[-1]}}

    # ---------------------------------------------------------------- alarms
    def _alarm_recs(self, d0, d1, keep):
        f, t = self._ms(d0), self._ms(d1, True)
        since = dt.datetime.fromtimestamp(f / 1000, dt.timezone.utc)
        until = dt.datetime.fromtimestamp(t / 1000, dt.timezone.utc)
        names = {p["podName"].lower() for p in self._pods(keep)} if keep is not None else None
        return [a for a in self.alarms.list(ALL, None, since, 100_000)
                if a["firstSeenUtc"] and since <= a["firstSeenUtc"] <= until and (names is None or (a.get("podName") or "").lower() in names or not a.get("podName"))]

    def _alarms(self, d0, d1, p0, p1, keep, *_):
        recs, prev = self._alarm_recs(d0, d1, keep), self._alarm_recs(p0, p1, keep)
        days = self._days(d0, d1)
        per = defaultdict(lambda: {"down": 0, "warn": 0})
        objs = defaultdict(lambda: {"count": 0, "down": 0, "category": None})
        mins = []
        for a in recs:
            per[a["firstSeenUtc"].astimezone(self.clock.zone).date().isoformat()]["down" if a["peakLevel"] == DOWN else "warn"] += 1
            k = (a["podName"] or "", a["objectName"] or a["objectId"] or "")
            objs[k]["count"] += 1
            objs[k]["down"] += a["peakLevel"] == DOWN
            objs[k]["category"] = a["category"]
            if a["clearedUtc"]:
                mins.append((a["clearedUtc"] - a["firstSeenUtc"]).total_seconds() / 60)
        mins.sort()
        crit = lambda rs: sum(1 for a in rs if a["peakLevel"] == DOWN)
        still = sum(1 for a in recs if not a["clearedUtc"])
        tiles = [tile("Alarms opened", len(recs), len(prev), good="down"), tile("Critical", crit(recs), crit(prev), good="down", level=DOWN if crit(recs) else OK),
                 tile("Still open", still, compare=False, level=WARN if still else OK),
                 tile("Median time to clear", _r(mins[len(mins) // 2]) if mins else None, compare=False, unit=" min")]
        rows = sorted(({"object": o, "pod": p, **v} for (p, o), v in objs.items()), key=lambda r: (-r["count"], r["object"]))
        return {"tiles": tiles, "charts": [{"type": "bars", "title": "Alarms opened per day", "x": days, "stacked": True,
                                            "series": [{"key": "down", "label": "Critical", "values": [per[d]["down"] if d in per else 0 for d in days], "tone": "down"},
                                                       {"key": "warn", "label": "Warning", "values": [per[d]["warn"] if d in per else 0 for d in days], "tone": "warn"}]}],
                "table": {"title": "Noisiest components", "columns": [{"key": "object", "label": "Component"}, {"key": "pod", "label": "Pod"},
                                                                      {"key": "category", "label": "Category"}, {"key": "count", "label": "Alarms", "num": True},
                                                                      {"key": "down", "label": "Critical", "num": True}], "rows": rows}}


def merge_host_series(series):
    """'host.domain' and 'host' are the same server (older polls stored the FQDN). Merge them hour by hour (poll-weighted)
    under the name with the most polls, so a server is listed once."""
    groups = defaultdict(list)
    for oid, pts in series.items():
        groups[oid.lower().split(".")[0]].append((oid, pts))
    out = {}
    for _short, members in groups.items():
        if len(members) == 1:
            out[members[0][0]] = members[0][1]
            continue
        name = max(members, key=lambda m: sum(n for _h, _a, n in m[1]))[0]
        by = defaultdict(lambda: [0.0, 0])
        for _oid, pts in members:
            for h, a, n in pts:
                by[h][0] += a * (n or 1)
                by[h][1] += n or 1
        out[name] = [(h, v[0] / v[1], v[1]) for h, v in sorted(by.items())]
    return out
