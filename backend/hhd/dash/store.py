"""Saved dashboards in hub.db (table dashboards). One row per dashboard: owner, name, widgets, dashboard filters, the roles it
is shared with (read-only) and whether it is a published template. Each user's default dashboard is kept in user_prefs."""
from __future__ import annotations

import json
import secrets
import time

from ..db import Db

KINDS = ("kpi", "trend", "table", "status", "critical", "bar", "donut", "alarms", "insight")
WIDTHS = tuple(range(2, 13))
HOURS = (1, 6, 24, 168, 720)
MAX_WIDGETS = 24
MAX_DASHBOARDS = 50  # per owner
# bar/donut reuse top-N; alarms is the open-alarm feed (no metric).
METRIC_TYPES = ("kpi", "trend", "table", "bar", "donut")
WIDE_TYPES = ("status", "critical", "alarms")
INSIGHTS = ("experience", "correlation", "maintenance", "idle", "imageDrift")


def _s(v, n):
    return v.strip()[:n] if isinstance(v, str) and v.strip() else None


def clean_filters(f):
    f = f if isinstance(f, dict) else {}
    h = f.get("hours")
    return {"env": _s(f.get("env"), 40), "pod": _s(f.get("pod"), 100), "pool": _s(f.get("pool"), 100), "ge": _s(f.get("ge"), 100),
            "hours": h if h in HOURS else 24}


def clean_widget(w, i):
    if not isinstance(w, dict) or w.get("type") not in KINDS:
        return None
    default_w = 12 if w["type"] in WIDE_TYPES else 3 if w["type"] == "kpi" else 4 if w["type"] in ("bar", "donut") else 6
    width = w.get("w") if w.get("w") in WIDTHS else default_w
    n = w.get("n")
    out = {"id": _s(w.get("id"), 24) or f"w{i + 1}", "type": w["type"], "title": _s(w.get("title"), 60), "w": width,
           "metric": _s(w.get("metric"), 40), "split": w.get("split") if w.get("split") in ("total", "object") else "total",
           "n": n if isinstance(n, int) and 1 <= n <= 25 else (15 if w["type"] == "alarms" else 10),
           "order": "asc" if w.get("order") == "asc" else "desc"}
    if w["type"] == "insight":
        out["metric"] = w.get("metric") if w.get("metric") in INSIGHTS else "experience"
    if w["type"] == "status":
        kinds = [k for k in (w.get("kinds") or []) if k in ("pods", "connection-servers", "uags", "vcenters")]
        out["kinds"] = kinds or ["pods", "connection-servers", "uags", "vcenters"]
    return out


def clean_widgets(ws):
    out, seen = [], set()
    for i, w in enumerate(ws if isinstance(ws, list) else []):
        c = clean_widget(w, i)
        if c is None:
            continue
        while c["id"] in seen:
            c["id"] = c["id"] + "x"
        seen.add(c["id"])
        out.append(c)
        if len(out) >= MAX_WIDGETS:
            break
    return out


class DashboardStore:
    def __init__(self, path):
        self.db = Db(path)
        self.db.script("""
            CREATE TABLE IF NOT EXISTS dashboards(
                id TEXT PRIMARY KEY, owner TEXT NOT NULL COLLATE NOCASE, name TEXT NOT NULL, widgets_json TEXT NOT NULL,
                filters_json TEXT NOT NULL, shared_roles TEXT NOT NULL DEFAULT '[]', is_template INTEGER NOT NULL DEFAULT 0,
                created_utc INTEGER NOT NULL, updated_utc INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_dashboards_owner ON dashboards(owner);""")

    @staticmethod
    def _row(r):
        return {"id": r["id"], "owner": r["owner"], "name": r["name"], "widgets": json.loads(r["widgets_json"]),
                "filters": clean_filters(json.loads(r["filters_json"])), "sharedRoles": json.loads(r["shared_roles"] or "[]"),
                "template": bool(r["is_template"]), "createdUtc": r["created_utc"], "updatedUtc": r["updated_utc"]}

    def all(self):
        with self.db.lock:
            c = self.db.connect()
            try:
                return [self._row(r) for r in c.execute("SELECT * FROM dashboards ORDER BY name COLLATE NOCASE")]
            finally:
                c.close()

    def get(self, did):
        with self.db.lock:
            c = self.db.connect()
            try:
                r = c.execute("SELECT * FROM dashboards WHERE id=?", (did,)).fetchone()
            finally:
                c.close()
        return self._row(r) if r else None

    def count(self, owner):
        with self.db.lock:
            c = self.db.connect()
            try:
                return c.execute("SELECT COUNT(*) FROM dashboards WHERE owner=?", (owner,)).fetchone()[0]
            finally:
                c.close()

    def create(self, owner, name, widgets, filters, shared_roles=(), template=False):
        did = "d" + secrets.token_hex(6)
        now = int(time.time())
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("INSERT INTO dashboards(id,owner,name,widgets_json,filters_json,shared_roles,is_template,created_utc,updated_utc) "
                          "VALUES(?,?,?,?,?,?,?,?,?)", (did, owner, name, json.dumps(clean_widgets(widgets)), json.dumps(clean_filters(filters)),
                                                        json.dumps(list(shared_roles)), 1 if template else 0, now, now))
            finally:
                c.close()
        return self.get(did)

    def update(self, did, **kw):
        cur = self.get(did)
        if cur is None:
            return None
        name = kw.get("name") or cur["name"]
        widgets = clean_widgets(kw["widgets"]) if "widgets" in kw else cur["widgets"]
        filters = clean_filters(kw["filters"]) if "filters" in kw else cur["filters"]
        roles = list(kw["shared_roles"]) if "shared_roles" in kw else cur["sharedRoles"]
        tpl = bool(kw["template"]) if "template" in kw else cur["template"]
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("UPDATE dashboards SET name=?, widgets_json=?, filters_json=?, shared_roles=?, is_template=?, updated_utc=? WHERE id=?",
                          (name, json.dumps(widgets), json.dumps(filters), json.dumps(roles), 1 if tpl else 0, int(time.time()), did))
            finally:
                c.close()
        return self.get(did)

    def delete(self, did):
        with self.db.lock:
            c = self.db.connect()
            try:
                return c.execute("DELETE FROM dashboards WHERE id=?", (did,)).rowcount > 0
            finally:
                c.close()
