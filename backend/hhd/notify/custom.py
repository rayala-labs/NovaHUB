"""Custom Monitoring tiles. A custom tile is fed by a LoginVSI test (the test's own Monitoring mapping: Hub sends after each scored
result, On fail picks the outage status) or by a manual status (sent when it is saved with Publish on, or on Send now).
Manual tiles live in hub.db (notify_custom_tiles); both go through Notifier.send_status_page, so every send gate and the group's
API key apply."""
from __future__ import annotations

import re
import time
import uuid

from ..db import Db
from . import monitoring as CC

SCHEMA = """
CREATE TABLE IF NOT EXISTS notify_custom_tiles (key TEXT PRIMARY KEY, name TEXT NOT NULL, component_id TEXT NOT NULL, group_id TEXT,
  status TEXT NOT NULL, message TEXT, publish INTEGER NOT NULL DEFAULT 0, sent_status TEXT, sent_result TEXT, sent_reason TEXT,
  sent_ms INTEGER, updated_by TEXT, updated_ms INTEGER);
"""
STATUSES = (CC.OPERATIONAL, CC.DEGRADED, CC.PARTIAL, CC.MAJOR)
MAX_TILES = 100
_ID = re.compile(r"^[A-Za-z0-9_-]{4,64}$")


class CustomTileStore:
    def __init__(self, db_path):
        self.db = Db(db_path)
        self.db.script(SCHEMA)

    @staticmethod
    def _row(r):
        return {"key": r["key"], "source": "manual", "name": r["name"], "componentId": r["component_id"], "groupId": r["group_id"] or None,
                "status": r["status"], "message": r["message"] or "", "publish": bool(r["publish"]), "sentStatus": r["sent_status"],
                "sentResult": r["sent_result"], "sentReason": r["sent_reason"], "sentMs": r["sent_ms"], "updatedBy": r["updated_by"]}

    def list(self):
        c = self.db.connect()
        try:
            return [self._row(r) for r in c.execute("SELECT * FROM notify_custom_tiles ORDER BY name, key")]
        finally:
            c.close()

    def get(self, key):
        return next((t for t in self.list() if t["key"] == key), None)

    @staticmethod
    def clean(d, cur=None):
        """(fields, error) for a manual tile body."""
        cur = cur or {}
        name = str(d.get("name", cur.get("name") or "")).strip()[:80]
        if not name:
            return None, "Name is required."
        cid = str(d.get("componentId", cur.get("componentId") or "") or "").strip()
        if not _ID.match(cid):
            return None, "Tile ID: 4-64 letters, digits, - or _."
        gid = str(d.get("groupId", cur.get("groupId") or "") or "").strip() or None
        if gid is not None and not _ID.match(gid):
            return None, "Component: 4-64 letters, digits, - or _."
        status = d.get("status", cur.get("status") or CC.OPERATIONAL)
        if status not in STATUSES:
            return None, "Status: operational, degraded, partial or major outage."
        msg = str(d.get("message", cur.get("message") or "") or "").strip()[:CC.SUMMARY_MAX]
        pub = d.get("publish", cur.get("publish", False))
        if not isinstance(pub, bool):
            return None, "Publish: true or false."
        return {"name": name, "component_id": cid, "group_id": gid, "status": status, "message": msg or None, "publish": 1 if pub else 0}, None

    def add(self, d, by):
        f, e = self.clean(d)
        if e:
            return None, e
        if len(self.list()) >= MAX_TILES:
            return None, f"Up to {MAX_TILES} custom tiles."
        key = "custom:" + uuid.uuid4().hex[:8]
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("INSERT INTO notify_custom_tiles(key, name, component_id, group_id, status, message, publish, updated_by, updated_ms)"
                          " VALUES(?,?,?,?,?,?,?,?,?)", (key, f["name"], f["component_id"], f["group_id"], f["status"], f["message"], f["publish"],
                                                         by, int(time.time() * 1000)))
            finally:
                c.close()
        return self.get(key), None

    def update(self, key, d, by):
        cur = self.get(key)
        if cur is None:
            return None, "Not found."
        f, e = self.clean(d, cur)
        if e:
            return None, e
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("UPDATE notify_custom_tiles SET name = ?, component_id = ?, group_id = ?, status = ?, message = ?, publish = ?,"
                          " updated_by = ?, updated_ms = ? WHERE key = ?",
                          (f["name"], f["component_id"], f["group_id"], f["status"], f["message"], f["publish"], by, int(time.time() * 1000), key))
            finally:
                c.close()
        return self.get(key), None

    def delete(self, key):
        with self.db.lock:
            c = self.db.connect()
            try:
                return c.execute("DELETE FROM notify_custom_tiles WHERE key = ?", (key,)).rowcount > 0
            finally:
                c.close()

    def sent(self, key, status, result, reason):
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("UPDATE notify_custom_tiles SET sent_status = ?, sent_result = ?, sent_reason = ?, sent_ms = ? WHERE key = ?",
                          (status, result, (str(reason)[:300] if reason else None), int(time.time() * 1000), key))
            finally:
                c.close()


def tile_of(t):
    return {"key": t["key"], "name": t["name"], "componentId": t["componentId"], "groupId": t.get("groupId"), "teamsOn": False, "webhooks": []}


def send(notifier, store, t):
    """One Monitoring post of the manual status (staged with the reason when a gate is closed)."""
    tile = tile_of(t)
    s = dict(notifier.cfg())
    s["components"] = dict(s.get("components") or {}, **{tile["key"]: bool(t["publish"])})
    body = CC.payload(tile, t["status"], t.get("message") or "", notifier.page_name(s))
    res = notifier.send_status_page(tile, body, CC.status_page_post_kind(t["status"]), s, note="Custom tile.")
    st = res.get("status") or "staged"
    store.sent(t["key"], t["status"], st, res.get("reason"))
    return res
