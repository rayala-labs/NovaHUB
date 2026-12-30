"""Help Desk action log (hub.db helpdesk_actions) and Send message templates (hub.db helpdesk_templates).

One row per action per target: who (the Hub admin, who also signed in to Horizon), when, pod, action, target, the affected user /
machine / pool, result, Horizon's error text, duration and the follow-up read. Never a password or token."""
from __future__ import annotations

import sqlite3
import threading
import time

SWITCH_SETTING = "helpdesk.actions.enabled"  # alarm_store settings row ("1" / "0"); wins over HelpDesk:Actions:Enabled
COLS = ("id", "at_utc", "actor", "pod_id", "pod_name", "verb", "target_kind", "target_id", "target_name", "user_name", "machine", "pool",
        "detail", "result", "error", "ms", "verified")
DEFAULT_TEMPLATES = (
    ("Logging off in 5 minutes", "Please save your work. Your session will be logged off in 5 minutes.", "WARNING"),
    ("Restart needed", "Your desktop needs a restart to fix a problem. Please save your work and sign out.", "WARNING"),
    ("Issue fixed", "The issue with your desktop is fixed. Thank you for your patience.", "INFO"),
)


class HelpdeskLog:
    def __init__(self, path, now=time.time):
        self.path, self._now, self._lock = path, now, threading.Lock()
        self._q(lambda c: c.executescript("""
            CREATE TABLE IF NOT EXISTS helpdesk_actions(
              id INTEGER PRIMARY KEY AUTOINCREMENT, at_utc INTEGER NOT NULL, actor TEXT NOT NULL, pod_id TEXT, pod_name TEXT,
              verb TEXT NOT NULL, target_kind TEXT, target_id TEXT, target_name TEXT, user_name TEXT, machine TEXT, pool TEXT,
              detail TEXT, result TEXT NOT NULL, error TEXT, ms INTEGER, verified TEXT);
            CREATE INDEX IF NOT EXISTS ix_hd_actions_at ON helpdesk_actions(at_utc);
            CREATE INDEX IF NOT EXISTS ix_hd_actions_user ON helpdesk_actions(user_name);
            CREATE INDEX IF NOT EXISTS ix_hd_actions_machine ON helpdesk_actions(machine);
            CREATE TABLE IF NOT EXISTS helpdesk_templates(
              id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, text TEXT NOT NULL, severity TEXT NOT NULL,
              updated_by TEXT, updated_utc INTEGER);
        """))
        if not self._q(lambda c: c.execute("SELECT COUNT(*) FROM helpdesk_templates").fetchone()[0]):
            for label, text, sev in DEFAULT_TEMPLATES:
                self.save_template(None, label, text, sev, "hub")

    def _q(self, fn):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=10)
            try:
                out = fn(c)
                c.commit()
                return out
            finally:
                c.close()

    # ------------------------------------------------------------ actions
    def add(self, actor, verb, result, *, pod_id=None, pod_name=None, target_kind=None, target_id=None, target_name=None, user_name=None,
            machine=None, pool=None, detail=None, error=None, ms=None, verified=None):
        row = (int(self._now()), actor, pod_id, pod_name, verb, target_kind, target_id, target_name, user_name, machine, pool,
               (detail or "")[:500] or None, result, (error or "")[:500] or None, ms, verified)
        return self._q(lambda c: c.execute(f"INSERT INTO helpdesk_actions({','.join(COLS[1:])}) VALUES ({','.join('?' * (len(COLS) - 1))})", row).lastrowid)

    def set_verified(self, rid, verified):
        self._q(lambda c: c.execute("UPDATE helpdesk_actions SET verified=? WHERE id=?", (verified, rid)))

    def list(self, *, hours=168, user=None, machine=None, actor=None, limit=2000):
        sql, args = f"SELECT {','.join(COLS)} FROM helpdesk_actions WHERE at_utc >= ?", [int(self._now()) - int(hours) * 3600]
        if user and "\\" not in user:
            sql += " AND (lower(user_name) = lower(?) OR substr(lower(user_name), -length(?) - 1) = '\\' || lower(?))"
            args += [user, user, user]
            user = None
        for col, v in (("user_name", user), ("machine", machine), ("actor", actor)):
            if v:
                sql += f" AND lower({col}) = lower(?)"
                args.append(v)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 10000)))
        rows = self._q(lambda c: c.execute(sql, args).fetchall())
        return [dict(zip(COLS, r)) for r in rows]

    # ------------------------------------------------------------ message templates
    def templates(self):
        rows = self._q(lambda c: c.execute("SELECT id,label,text,severity,updated_by,updated_utc FROM helpdesk_templates ORDER BY id").fetchall())
        return [{"id": r[0], "label": r[1], "text": r[2], "severity": r[3], "updatedBy": r[4], "updatedUtc": r[5]} for r in rows]

    def save_template(self, tid, label, text, severity, by):
        label, text = (label or "").strip()[:80], (text or "").strip()[:1000]
        sev = (severity or "INFO").upper()
        if not label or not text or sev not in ("INFO", "WARNING", "ERROR"):
            raise ValueError("Label, text and severity (INFO, WARNING, ERROR) are required.")
        now = int(self._now())
        if tid is None:
            return self._q(lambda c: c.execute("INSERT INTO helpdesk_templates(label,text,severity,updated_by,updated_utc) VALUES (?,?,?,?,?)",
                                               (label, text, sev, by, now)).lastrowid)
        n = self._q(lambda c: c.execute("UPDATE helpdesk_templates SET label=?,text=?,severity=?,updated_by=?,updated_utc=? WHERE id=?",
                                        (label, text, sev, by, now, int(tid))).rowcount)
        if not n:
            raise KeyError(tid)
        return int(tid)

    def delete_template(self, tid):
        return self._q(lambda c: c.execute("DELETE FROM helpdesk_templates WHERE id=?", (int(tid),)).rowcount) > 0
