"""Widget data. Reads only hub.db (metric history, alarms, critical-pools setting) and the poller snapshot
(InfraTreeSnapshot / InfraTreeService.build). Never calls Horizon, a Connection Server or a UAG: opening a dashboard adds no load."""
from __future__ import annotations

from ..reach import critical as CR
from ..reach.core import DOWN, OK, UNKNOWN, WARN
from ..reach.critical_watch import wanted_of
from ..reach.infra import K_CS, K_GW
from ..security import permissions as P

CAP, INFRA, ALARMS, INS = P.CAPACITY_READ, P.INFRASTRUCTURE_READ, P.ALARMS_READ, P.INSIGHTS_READ
# id, label, unit, aggregate across objects, permissions (any), object level
METRICS = [
    ("sessions", "Sessions", "", "sum", (CAP, INS), "use"),
    ("connected", "Connected sessions", "", "sum", (CAP, INS), "use"),
    ("disconnected", "Disconnected sessions", "", "sum", (CAP, INS), "use"),
    ("machines", "Machines", "", "sum", (CAP,), "use"),
    ("available", "Available machines", "", "sum", (CAP, INS), "ge"),
    ("poolFree", "Pool free %", "%", "avg", (CAP,), "pool"),
    ("problems", "Problem machines", "", "sum", (CAP,), "pod"),
    ("score", "Health score", "", "avg", (INFRA,), "pod"),
    ("alarms", "Open alarms", "", "sum", (ALARMS,), "pod"),
    ("csSessions", "Connection Server sessions", "", "sum", (INFRA,), "cs"),
    ("csCpu", "Connection Server CPU %", "%", "avg", (INFRA,), "cs"),
    ("csMem", "Connection Server memory %", "%", "avg", (INFRA,), "cs"),
    ("uagSessions", "UAG sessions", "", "sum", (INS,), "uag"),
]
BY_ID = {m[0]: m for m in METRICS}
SUFFIX = {"sessions": "sessions", "connected": "active", "disconnected": "disconnected", "machines": "machines", "available": "available",
          "poolFree": "free", "problems": "problems", "score": "score", "alarms": "alarms", "csSessions": "sessions", "csCpu": "cpu",
          "csMem": "mem", "uagSessions": "sessions"}
WIDGET_PERMS = {"kpi": (CAP, INFRA, ALARMS, INS), "trend": (CAP, INFRA, ALARMS, INS), "table": (CAP, INFRA, ALARMS, INS),
                "bar": (CAP, INFRA, ALARMS, INS), "donut": (CAP, INFRA, ALARMS, INS),
                "status": (INFRA,), "critical": (CAP, INS), "alarms": (ALARMS,), "insight": (CAP, INFRA, ALARMS, INS)}
HOURS = {1: "1H", 6: "6H", 24: "24H", 168: "7D", 720: "30D"}
STATUS_KINDS = {"pods": ("pod", "Pods"), "connection-servers": ("cs", "Connection Servers"), "uags": ("uag", "UAGs"), "vcenters": ("vcenter", "vCenters")}
MAX_SERIES = 8


def _items(sec):
    return (sec or {}).get("items") or []


def _same(a, b):
    return a is not None and b is not None and str(a).lower() == str(b).lower()


class Data:
    """One request's view of the Hub data (the snapshot is read once)."""

    def __init__(self, c):
        self.c = c
        self.pods = c.tree_snapshot.pods()
        manual = c.components_store.list() if getattr(c, "components_store", None) is not None else []
        self.env = {p["podId"]: c.tree.env_of(p["podName"], p["broker"], manual) for p in self.pods}
        self._ge_names = None

    # ------------------------------------------------------------------ filter options
    def ge_names(self):
        if self._ge_names is None:
            names = {}
            vc = getattr(self.c, "view_cache", None)
            try:
                g = vc.peek("/api/reach/global-sessions") if vc is not None else None
                for f in (g or {}).get("federations") or []:
                    for e in f.get("entitlements") or []:
                        if e.get("id") and e.get("name") and str(e["name"]).lower() != str(e["id"]).lower():
                            names.setdefault(str(e["id"]).lower(), e["name"])
            except Exception:  # noqa: BLE001
                pass
            try:
                from ..routes.reach import _critical_config
                cfg = _critical_config(self.c)
                for x in cfg.get("resolved") or []:
                    if x.get("id") and x.get("name") and x.get("name") != x.get("id"):
                        names[str(x["id"]).lower()] = x["name"]
            except Exception:  # noqa: BLE001
                pass
            self._ge_names = names
        return self._ge_names

    def pools(self):
        return [{"id": r["id"], "name": r.get("name") or r["id"], "pod": p["podName"], "podId": p["podId"], "env": self.env[p["podId"]],
                 "ge": r.get("globalEntitlementId")} for p in self.pods for r in _items((p.get("capacity") or {}).get("pools"))]

    def ges(self):
        acc = {}
        for r in self.pools():
            if r["ge"]:
                g = acc.setdefault(r["ge"].lower(), {"id": r["ge"], "pools": [], "envs": []})
                g["pools"].append(r["name"])
                if r["env"] not in g["envs"]:
                    g["envs"].append(r["env"])
        names = self.ge_names()
        out = []
        for k, g in acc.items():
            pools = sorted(set(g["pools"]), key=str.lower)
            nm = names.get(k) or pools[0]
            out.append({"id": g["id"], "name": nm, "envs": g["envs"]})
        return sorted(out, key=lambda x: x["name"].lower())

    def options(self):
        tree = self.c.tree.build()
        envs = [e["id"] for e in tree["envs"] if any(t["total"] for t in e["types"])]
        pods = sorted(({"id": p["podId"], "name": p["podName"], "env": self.env[p["podId"]]} for p in self.pods), key=lambda x: x["name"].lower())
        pools = sorted(self.pools(), key=lambda x: (x["name"].lower(), x["pod"].lower()))
        return {"envs": envs, "pods": pods, "pools": [{k: r[k] for k in ("id", "name", "pod", "podId", "env")} for r in pools], "ges": self.ges(),
                "ranges": [{"hours": h, "label": lbl} for h, lbl in HOURS.items()], "updatedCt": tree["updatedCt"]}

    # ------------------------------------------------------------------ scope
    def scope_pods(self, f):
        pods = self.pods
        if f.get("env"):
            pods = [p for p in pods if _same(self.env[p["podId"]], f["env"])]
        if f.get("pod"):
            pods = [p for p in pods if _same(p["podId"], f["pod"]) or _same(p["podName"], f["pod"])]
        if f.get("pool"):
            pods = [p for p in pods if any(_same(r["id"], f["pool"]) for r in _items((p.get("capacity") or {}).get("pools")))]
        if f.get("ge"):
            pods = [p for p in pods if any(_same(r.get("globalEntitlementId"), f["ge"]) for r in _items((p.get("capacity") or {}).get("pools")))]
        return pods

    def image_drift(self, f):
        """GE image variants from the last capacity snapshot under dashboard scope."""
        groups = {}
        for p in self.scope_pods(f):
            for r in _items((p.get("capacity") or {}).get("pools")):
                if f.get("pool") and not _same(r.get("id"), f["pool"]):
                    continue
                ge = r.get("globalEntitlementId")
                if not ge or (f.get("ge") and not _same(ge, f["ge"])):
                    continue
                image = r.get("image") or {}
                fp = (image.get("parentVmId"), image.get("snapshotId"))
                if any(fp):
                    groups.setdefault(str(ge).lower(), set()).add(fp)
        drift = {g: fps for g, fps in groups.items() if len(fps) > 1}
        return {"value": len(drift), "variants": sum(len(x) for x in drift.values()), "groups": len(groups)}

    def objects(self, metric, f, granular=False):
        """[(series key, label, pod, env)] the metric reads under the dashboard filters."""
        mid, _, _, _, _, level = BY_ID[metric]
        key, sfx = self.c.history.key, SUFFIX[metric]
        pods = self.scope_pods(f)
        names = {g["id"].lower(): g["name"] for g in self.ges()} if level in ("use", "ge") else {}

        def pools_in(only_ge=None):
            out = []
            for p in pods:
                for r in _items((p.get("capacity") or {}).get("pools")):
                    if f.get("pool") and not _same(r["id"], f["pool"]):
                        continue
                    if only_ge and not _same(r.get("globalEntitlementId"), only_ge):
                        continue
                    out.append((key("pool", r["id"], sfx), r.get("name") or r["id"], p["podName"], self.env[p["podId"]]))
            return out
        if level == "use":
            if f.get("ge") and not granular:
                return [(key("ge", f["ge"].lower(), sfx), names.get(f["ge"].lower(), f["ge"]), None, None)]
            if f.get("pool") or f.get("ge") or granular or mid != "sessions":
                return pools_in(f.get("ge"))
            return [(key("pod", p["podId"], "sessions"), p["podName"], p["podName"], self.env[p["podId"]]) for p in pods]
        if level == "ge":
            if f.get("pool"):
                return []
            ids = [f["ge"].lower()] if f.get("ge") else sorted({r.get("globalEntitlementId").lower() for p in pods
                                                                 for r in _items((p.get("capacity") or {}).get("pools")) if r.get("globalEntitlementId")})
            return [(key("ge", g, sfx), names.get(g, g), None, None) for g in ids]
        if level == "pool":
            return pools_in(f.get("ge"))
        if level == "pod":
            return [(key("pod", p["podId"], sfx), p["podName"], p["podName"], self.env[p["podId"]]) for p in pods]
        kind = K_CS if level == "cs" else K_GW
        out, seen = [], set()
        for p in pods:
            for s in p["infra"]["sections"]:
                if s["kind"] != kind:
                    continue
                for r in s["rows"]:
                    nm = (r.get("name") or "").strip()
                    if not nm or nm.lower() in seen:
                        continue
                    seen.add(nm.lower())
                    out.append((key(level, nm if level == "cs" else nm.lower(), sfx), nm.split(".")[0] if level == "cs" else nm, p["podName"], self.env[p["podId"]]))
        return out

    # ------------------------------------------------------------------ history
    def _many(self, keys, f_ms, t_ms):
        h = self.c.history
        if hasattr(h, "query_many"):
            return h.query_many(keys, f_ms, t_ms)
        return {k: h.query(k, f_ms, t_ms) for k in keys}

    def _bucketed(self, series_key, f_ms, t_ms, step, q=None):
        q = q if q is not None else self.c.history.query(series_key, f_ms, t_ms)
        b = {}
        for pt in q["points"]:
            i = (pt["t"] - f_ms) // step
            b.setdefault(i, []).append(pt["v"])
        return {i: sum(v) / len(v) for i, v in b.items()}, q["resolution"]

    def series(self, metric, f, hours, to_ms, split="total"):
        """{"points": [{t, v}], "series": [{key, label, points}]} on one bucket grid; sums carry an object's last value forward."""
        agg = BY_ID[metric][3]
        f_ms = to_ms - hours * 3_600_000
        step = max(300_000, hours * 3_600_000 // 120)
        nb = (to_ms - f_ms) // step + 1
        objs = self.objects(metric, f)
        got = self._many([o[0] for o in objs], f_ms, to_ms)
        per = []
        hourly = False
        for k, label, pod, env in objs:
            vals, res = self._bucketed(k, f_ms, to_ms, step, got[k])
            hourly = hourly or res == "hourly"
            if vals:
                per.append((k, label, pod, vals))
        hold = max(2, (3_600_000 // step) + 1) if hourly else 2

        def filled(vals):
            out, last, age = {}, None, 0
            for i in range(nb):
                if i in vals:
                    last, age = vals[i], 0
                elif last is not None:
                    age += 1
                    if age > hold:
                        last = None
                if last is not None:
                    out[i] = last
            return out
        filled_per = [(k, label, pod, filled(v), v) for k, label, pod, v in per]
        total = []
        for i in range(nb):
            got = [fv[i] for _, _, _, fv, _ in filled_per if i in fv]
            if not got or not any(i in raw for *_, raw in filled_per):
                continue
            v = sum(got) if agg == "sum" else sum(got) / len(got)
            total.append({"t": f_ms + i * step, "v": round(v, 2)})
        out = {"metric": metric, "label": BY_ID[metric][1], "unit": BY_ID[metric][2], "hours": hours, "points": total, "objects": len(objs)}
        if split == "object":
            ranked = sorted(filled_per, key=lambda x: -(x[4][max(x[4])] if x[4] else 0))[:MAX_SERIES]
            out["series"] = [{"key": k, "label": label + (f" · {pod}" if pod and pod != label else ""),
                              "points": [{"t": f_ms + i * step, "v": round(v, 2)} for i, v in sorted(raw.items())]} for k, label, pod, _, raw in ranked]
        return out

    def kpi(self, metric, f, hours, to_ms):
        s = self.series(metric, f, hours, to_ms)
        pts = s["points"]
        val = pts[-1]["v"] if pts else None
        first = pts[0]["v"] if pts else None
        return {"metric": metric, "label": s["label"], "unit": s["unit"], "hours": hours, "value": val, "at": pts[-1]["t"] if pts else None,
                "delta": round(val - first, 2) if val is not None and first is not None and len(pts) > 1 else None,
                "min": min(p["v"] for p in pts) if pts else None, "max": max(p["v"] for p in pts) if pts else None,
                "spark": [p["v"] for p in pts][-60:]}

    def top(self, metric, f, hours, to_ms, n=10, order="desc"):
        f_ms = to_ms - hours * 3_600_000
        rows = []
        objs = self.objects(metric, f, granular=True)
        got = self._many([o[0] for o in objs], f_ms, to_ms)
        for k, label, pod, env in objs:
            pts = got[k]["points"]
            if pts:
                rows.append({"name": label, "pod": pod, "env": env, "value": round(pts[-1]["v"], 2), "at": pts[-1]["t"],
                             "max": round(max(p["v"] for p in pts), 2)})
        rows.sort(key=lambda r: (r["value"] if order == "asc" else -r["value"], (r["name"] or "").lower()))
        return {"metric": metric, "label": BY_ID[metric][1], "unit": BY_ID[metric][2], "hours": hours, "order": order, "rows": rows[:n], "total": len(rows)}

    # ------------------------------------------------------------------ status grid (configured servers stay listed)
    def status(self, f, kinds):
        tree = self.c.tree.build()
        pod_name = None
        if f.get("pod"):
            pod_name = next((p["podName"] for p in self.pods if _same(p["podId"], f["pod"]) or _same(p["podName"], f["pod"])), f["pod"])
        groups = []
        for tid in kinds:
            kind, label = STATUS_KINDS[tid]
            items = []
            for e in tree["envs"]:
                if f.get("env") and not _same(e["id"], f["env"]):
                    continue
                for t in e["types"]:
                    if t["id"] != tid:
                        continue
                    for i in t["items"]:
                        if i["kind"] != kind or (pod_name and i.get("pod") and not _same(i["pod"], pod_name)):
                            continue
                        items.append({"kind": kind, "id": i["id"], "name": i["name"], "fqdn": i.get("fqdn"), "pod": i.get("pod"), "env": e["id"],
                                      "level": i["level"], "state": state_word(i["level"], i.get("detail")), "alarms": i["alarms"]})
            counts = {lv: sum(1 for i in items if i["level"] == lv) for lv in (OK, WARN, DOWN, UNKNOWN)}
            groups.append({"id": tid, "label": label, "items": items, "counts": counts})
        return {"groups": groups, "updatedCt": tree["updatedCt"], "pollerData": tree["pollerData"]}

    # ------------------------------------------------------------------ bar / donut (top-N shape) + alarm feed
    def bar(self, metric, f, hours, to_ms, n=10, order="desc"):
        t = self.top(metric, f, hours, to_ms, n, order)
        return {"metric": metric, "label": t["label"], "unit": t["unit"], "hours": hours, "order": order,
                "bars": [{"key": f"{r['name']}|{r.get('pod') or ''}", "label": r["name"] + (f" · {r['pod']}" if r.get("pod") and r["pod"] != r["name"] else ""),
                          "value": r["value"], "pod": r.get("pod"), "env": r.get("env")} for r in t["rows"]]}

    def donut(self, metric, f, hours, to_ms, n=8, order="desc"):
        t = self.top(metric, f, hours, to_ms, n, order)
        return {"metric": metric, "label": t["label"], "unit": t["unit"], "hours": hours,
                "slices": [{"key": f"{r['name']}|{r.get('pod') or ''}", "label": r["name"], "count": max(0, int(round(r["value"])))} for r in t["rows"] if r["value"] is not None]}

    def alarms_feed(self, f, n=15):
        """Open alarms under the dashboard filters (alarm_store only)."""
        from ..reach.alarm_store import OPEN
        pods = self.scope_pods(f)
        allow = {p["podId"].lower() for p in pods}
        rows = self.c.alarm_store.list(OPEN, limit=5000)
        if f.get("pod") or f.get("env") or f.get("pool") or f.get("ge"):
            rows = [a for a in rows if (a.get("podId") or "").lower() in allow]
        rank = {"down": 0, "warn": 1}
        rows.sort(key=lambda a: (rank.get(a.get("level"), 9), -(a.get("seenCount") or 0)))
        out = []
        for a in rows[: max(1, min(25, n))]:
            out.append({"id": a["id"], "level": a["level"], "code": a["code"], "message": a["message"],
                        "objectKind": a["objectKind"], "objectId": a["objectId"], "objectName": a["objectName"],
                        "podId": a["podId"], "podName": a["podName"], "category": a["category"],
                        "firstSeenUtc": int(a["firstSeenUtc"].timestamp() * 1000) if a.get("firstSeenUtc") else None})
        return {"rows": out, "total": len(rows)}

    # ------------------------------------------------------------------ critical pools
    def critical(self, f, hours, to_ms, fmt):
        from ..routes.reach import _critical_config
        cfg = _critical_config(self.c)
        wanted = wanted_of(cfg, cfg.get("resolved"))
        names = cfg.get("names") or []
        if cfg.get("ids") and len(names) == len(cfg["ids"]):
            for w, nm in zip(wanted, names):
                if nm and w["name"] == w["id"]:
                    w["name"] = nm
        gn = self.ge_names()
        for w in wanted:
            if w["name"] == w["id"] and w["id"].lower() in gn:
                w["name"] = gn[w["id"].lower()]
        out = CR.build(self.pods, self.c.history, wanted, float(cfg["warn"]), float(cfg["crit"]), hours, to_ms, fmt)
        rows = out["rows"]
        if f.get("env"):
            rows = [r for r in rows if not r["found"] or any(_same(x.get("env"), f["env"]) for x in r["pods"])]
        if f.get("ge"):
            rows = [r for r in rows if _same(r["id"], f["ge"])]
        return {"warn": out["warn"], "crit": out["crit"], "hours": hours, "configured": bool(wanted),
                "rows": [{k: r[k] for k in ("id", "type", "name", "found", "sessions", "maxVms", "available", "usedPercent", "level", "hoursToFull")}
                         | {"peak": r["peak"], "series": [{"t": s["t"], "v": s["pct"]} for s in r["series"] if s["pct"] is not None][-120:]} for r in rows]}


def state_word(level, detail):
    d = (detail or "").upper()
    if level == UNKNOWN:
        return "Not reported" if d == "NOT REPORTED" else "Unreachable"
    if d == "UNREACHABLE":
        return "Unreachable"
    return {OK: "OK", WARN: "Warning", DOWN: "Down"}.get(level, "Unknown")
