"""The le_* tables in hub.db. Times are UTC epoch ms; the API renders them in the Hub zone. No secrets: the LVSI token is a
credential set reference (set:<id>) or env:<NAME>, resolved at call time."""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlsplit

TABLES = ("le_settings", "le_tests", "le_runs", "le_sessions", "le_events", "le_schedules", "le_actions", "le_log")
SCHEMA = """
CREATE TABLE IF NOT EXISTS le_settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS le_tests(le_test_id TEXT PRIMARY KEY, name TEXT, status_page_name TEXT, status_page_component_id TEXT, target_id TEXT, status_page_send INTEGER NOT NULL DEFAULT 0,
  is_enabled_cached INTEGER, interval_min INTEGER, schedule_type TEXT, number_of_sessions INTEGER, engine_start_timeout INTEGER,
  time_slots_mode TEXT, pending_disable INTEGER NOT NULL DEFAULT 0, pending_disable_by TEXT, pending_disable_ms INTEGER,
  watermark_ms INTEGER, last_sync_ms INTEGER, last_error TEXT, fail_count INTEGER NOT NULL DEFAULT 0,
  status TEXT, status_detail TEXT, status_page_status TEXT, status_page_sent_ms INTEGER, added_by TEXT, added_ms INTEGER);
CREATE TABLE IF NOT EXISTS le_runs(test_run_id TEXT PRIMARY KEY, le_test_id TEXT NOT NULL, created TEXT, started TEXT, finished TEXT,
  counter INTEGER, num_events INTEGER, comment TEXT, synced_ms INTEGER);
CREATE TABLE IF NOT EXISTS le_sessions(user_session_id TEXT PRIMARY KEY, test_run_id TEXT, le_test_id TEXT NOT NULL, created_ms INTEGER,
  login_state TEXT, session_state TEXT, login_start_ms INTEGER, login_end_ms INTEGER, session_end_ms INTEGER, state_modified_ms INTEGER,
  login_sec REAL, duration_sec REAL, account_id TEXT, launcher TEXT, error_event_type TEXT, error_title TEXT, outcome TEXT,
  source TEXT, terminal INTEGER NOT NULL DEFAULT 0, status_page_send_state TEXT NOT NULL DEFAULT 'none', status_page_sent_ms INTEGER);
CREATE INDEX IF NOT EXISTS le_sessions_test ON le_sessions(le_test_id, created_ms);
CREATE TABLE IF NOT EXISTS le_events(event_id TEXT PRIMARY KEY, test_run_id TEXT, user_session_id TEXT, event_type TEXT, ts_ms INTEGER, title TEXT);
CREATE INDEX IF NOT EXISTS le_events_session ON le_events(user_session_id);
CREATE TABLE IF NOT EXISTS le_schedules(id INTEGER PRIMARY KEY AUTOINCREMENT, le_test_id TEXT NOT NULL, run_at_ms INTEGER NOT NULL,
  recurrence TEXT, state TEXT NOT NULL, started_ms INTEGER, test_run_id TEXT, user_session_id TEXT, created_by TEXT, created_ms INTEGER, result TEXT);
CREATE TABLE IF NOT EXISTS le_actions(id INTEGER PRIMARY KEY AUTOINCREMENT, le_test_id TEXT, action TEXT NOT NULL, actor TEXT, at_ms INTEGER NOT NULL,
  request_summary TEXT, http_status INTEGER, failed_ids TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS le_log(id INTEGER PRIMARY KEY AUTOINCREMENT, le_test_id TEXT, at_ms INTEGER NOT NULL, kind TEXT NOT NULL, text TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS le_log_test ON le_log(le_test_id, id);
"""
LOG_KEEP = 500
# Columns added to existing tables on start (ALTER TABLE ADD COLUMN, nothing is rewritten).
MIGRATE = {
    "le_tests": {"test_type": "TEXT", "status_page_mode": "TEXT NOT NULL DEFAULT 'every'", "resources": "TEXT", "duration_min": "INTEGER", "target_id": "TEXT",
                 "status_page_group_id": "TEXT", "status_page_fail_status": "TEXT"},
    "le_runs": {"state": "TEXT", "result": "TEXT", "created_ms": "INTEGER", "finished_ms": "INTEGER", "login_ok": "INTEGER", "login_total": "INTEGER",
                "engine_ok": "INTEGER", "engine_total": "INTEGER", "app_ok": "INTEGER", "app_total": "INTEGER", "eux_score": "REAL",
                "vsimax": "INTEGER", "active_sessions": "INTEGER", "outcome": "TEXT", "source": "TEXT",
                "status_page_send_state": "TEXT NOT NULL DEFAULT 'none'", "status_page_sent_ms": "INTEGER"},
}
STATUS_PAGE_MODES = ("every", "pass_only")
FAIL_STATUSES = (None, "", "degraded_performance", "partial_outage", "major_outage")  # None / "" = auto (3 fails in a row)
SCHEDULE_STATES = ("pending", "running", "done", "skipped_already_enabled", "needs_attention", "cancelled")
ACTIONS = ("kick", "enable", "disable_now", "disable_after", "schedule_set", "timeslots_set", "test_add", "test_update", "test_delete",
           "settings", "infra_alert")
ACT_LABEL = {"kick": "Run now", "enable": "Enable", "disable_now": "Disable now", "disable_after": "Disable after session", "schedule_set": "One-off",
             "timeslots_set": "Time slots", "test_add": "Added", "test_update": "Changed", "test_delete": "Removed", "settings": "Settings"}
SOURCES = ("hub_kick", "hub_schedule", "le_schedule")
DEFAULTS = {"enabled": False, "baseUrl": "", "tokenRef": "", "certSha256": "", "caBundle": "", "pollSeconds": 60,
            "disableDefaultMode": "after_session", "targets": []}
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TID = re.compile(r"^[a-z0-9]{4,16}$")
TARGET_MAX = 8
_REF = re.compile(r"^(set:[0-9]{1,9}|env:[A-Za-z_][A-Za-z0-9_]{0,63})$")
_FP = re.compile(r"^[0-9a-f]{64}$")
_STATUS_PAGE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class LeConfigError(ValueError):
    pass


def ms():
    return int(time.time() * 1000)


def drop_tables(db_path, apply=False):
    """Rollback: row counts of the le_* tables; with apply, copy hub.db aside and drop only those tables."""
    con = sqlite3.connect(db_path, timeout=30)
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'le\\_%' ESCAPE '\\'")}
        counts = {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES if t in have}  # noqa: S608 - fixed names
        out = {"tables": counts, "applied": False}
        if apply and counts:
            copy = f"{db_path}.pre-le-drop-{time.strftime('%Y%m%d-%H%M%S')}"
            dst = sqlite3.connect(copy)
            try:
                con.backup(dst)
            finally:
                dst.close()
            with con:
                for t in reversed(TABLES):
                    if t in counts:
                        con.execute(f"DROP TABLE {t}")  # noqa: S608 - fixed names
            out.update(applied=True, copy=copy)
        return out
    finally:
        con.close()


def is_uuid(v):
    return bool(_UUID.match(str(v or "")))


def norm_fp(v):
    return "".join(ch for ch in str(v or "").lower() if ch in "0123456789abcdef")


def _url(url):
    url = str(url or "").strip().rstrip("/")
    if not url:
        return ""
    p = urlsplit(url)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment or p.path not in ("", "/"):
        raise LeConfigError("LVSI URL: https://host (no path, credentials or query).")
    return url


def _ref(ref):
    ref = str(ref or "").strip()
    if ref and not _REF.match(ref):
        raise LeConfigError("Token: pick a credential set.")
    return ref


def _fp(v):
    fp = norm_fp(v)
    if fp and not _FP.match(fp):
        raise LeConfigError("Certificate SHA-256: 64 hex characters.")
    return fp


def _one_target(raw, n, used):
    if not isinstance(raw, dict):
        raise LeConfigError("Each LVSI row needs a name and a URL.")
    url = _url(raw.get("baseUrl"))
    ref = _ref(raw.get("tokenRef"))
    fp = _fp(raw.get("certSha256"))
    if not url and not ref and not fp:
        return None
    if not url:
        raise LeConfigError("LVSI URL: https://host (no path, credentials or query).")
    name = str(raw.get("name") or "").strip()[:80]
    if not name:
        name = urlsplit(url).hostname or f"LVSI {n + 1}"
    tid = str(raw.get("id") or "").strip().lower()
    if not _TID.match(tid) or tid in used:
        tid = secrets.token_hex(4)
        while tid in used:
            tid = secrets.token_hex(4)
    used.add(tid)
    return {"id": tid, "name": name, "baseUrl": url, "tokenRef": ref, "certSha256": fp,
            "caBundle": str(raw.get("caBundle") or "").strip()[:260]}


def targets_of(s):
    """Saved rows, or the single-URL setting when there are none."""
    rows = [x for x in (s.get("targets") or []) if isinstance(x, dict) and x.get("baseUrl")]
    if rows:
        return rows
    if s.get("baseUrl") or s.get("tokenRef") or s.get("certSha256"):
        return [{"id": "primary", "name": "LVSI", "baseUrl": s.get("baseUrl") or "", "tokenRef": s.get("tokenRef") or "",
                 "certSha256": s.get("certSha256") or "", "caBundle": s.get("caBundle") or ""}]
    return []


def validate_settings(cur, patch):
    patch = patch or {}
    s = dict(cur, **{k: v for k, v in patch.items() if k in DEFAULTS})
    if not isinstance(s["enabled"], bool):
        raise LeConfigError("Enabled: true or false.")
    if "targets" in patch:
        raw = patch["targets"]
        if not isinstance(raw, list) or len(raw) > TARGET_MAX:
            raise LeConfigError(f"Up to {TARGET_MAX} LVSI URLs.")
        used, rows, seen = set(), [], set()
        for i, item in enumerate(raw):
            row = _one_target(item, i, used)
            if row is None:
                continue
            key = row["baseUrl"].lower()
            if key in seen:
                raise LeConfigError("That LVSI URL is already added.")
            seen.add(key)
            rows.append(row)
        s["targets"] = rows
        first = rows[0] if rows else {"baseUrl": "", "tokenRef": "", "certSha256": "", "caBundle": ""}
        s["baseUrl"], s["tokenRef"], s["certSha256"], s["caBundle"] = first["baseUrl"], first["tokenRef"], first["certSha256"], first["caBundle"]
    else:
        s["baseUrl"] = _url(s["baseUrl"])
        s["tokenRef"] = _ref(s["tokenRef"])
        s["certSha256"] = _fp(s["certSha256"])
        s["caBundle"] = str(s["caBundle"] or "").strip()[:260]
        if s.get("targets"):
            s["targets"] = [dict(s["targets"][0], baseUrl=s["baseUrl"], tokenRef=s["tokenRef"], certSha256=s["certSha256"], caBundle=s["caBundle"]),
                            *s["targets"][1:]]
            s["targets"] = [t for t in s["targets"] if t.get("baseUrl")]
    poll = s["pollSeconds"]
    if isinstance(poll, bool) or not isinstance(poll, int) or not 30 <= poll <= 3600:
        raise LeConfigError("Poll: 30 to 3600 seconds.")
    if s["disableDefaultMode"] not in ("after_session", "now"):
        raise LeConfigError("Disable mode: after_session or now.")
    if s["enabled"]:
        rows = targets_of(s)
        if not rows or any(not (t["baseUrl"] and t["tokenRef"] and (t["certSha256"] or t.get("caBundle"))) for t in rows):
            raise LeConfigError("Set the LVSI URL, the token and a trusted certificate before turning LVSI on.")
    return s


class LeStore:
    def __init__(self, path):
        self.path, self._lock = path, threading.Lock()
        with self._lock:
            c = sqlite3.connect(self.path, timeout=10)
            try:
                c.executescript(SCHEMA)
                for tbl, cols in MIGRATE.items():
                    have = {r[1] for r in c.execute(f"PRAGMA table_info({tbl})")}  # noqa: S608 - fixed names
                    for col, decl in cols.items():
                        if col not in have:
                            c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {decl}")  # noqa: S608 - fixed names
                # Alerts go to Teams only: clear the legacy publish fields once (the columns stay for schema compatibility).
                if "le_tests" in {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
                    meta = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='le_meta'")}
                    if not meta:
                        c.execute("CREATE TABLE IF NOT EXISTS le_meta(k TEXT PRIMARY KEY, v TEXT)")
                    if not c.execute("SELECT 1 FROM le_meta WHERE k = 'status_page_publish_cleared'").fetchone():
                        c.execute("UPDATE le_tests SET status_page_send = 0, status_page_component_id = NULL, status_page_status = NULL, status_page_sent_ms = NULL, status_page_group_id = NULL")
                        c.execute("INSERT INTO le_meta(k, v) VALUES('status_page_publish_cleared', '1')")
                c.commit()
            finally:
                c.close()

    def q(self, fn):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=10)
            c.row_factory = sqlite3.Row
            try:
                out = fn(c)
                c.commit()
                return out
            finally:
                c.close()

    def all(self, sql, args=()):
        return [dict(r) for r in self.q(lambda c: c.execute(sql, args).fetchall())]

    def one(self, sql, args=()):
        rows = self.all(sql, args)
        return rows[0] if rows else None

    # --------------------------------------------------------------- settings
    def settings(self):
        got = {r["k"]: json.loads(r["v"]) for r in self.all("SELECT k, v FROM le_settings")}
        return dict(DEFAULTS, **{k: v for k, v in got.items() if k in DEFAULTS})

    def save_settings(self, patch):
        s = validate_settings(self.settings(), patch)
        self.q(lambda c: c.executemany("INSERT OR REPLACE INTO le_settings(k, v) VALUES(?, ?)", [(k, json.dumps(v)) for k, v in s.items()]))
        return s

    # --------------------------------------------------------------- tests
    def tests(self):
        return self.all("SELECT * FROM le_tests ORDER BY name, le_test_id")

    def test(self, tid):
        return self.one("SELECT * FROM le_tests WHERE le_test_id = ?", (str(tid or "").lower(),))

    def add_test(self, tid, by, status_page_name=None, status_page_component_id=None, test_type=None, name=None, target_id=None):
        tid = str(tid or "").strip().lower()
        if not is_uuid(tid):
            raise LeConfigError("Test id: the LVSI test UUID.")
        if self.test(tid):
            raise LeConfigError("That test is already added.")
        if len(self.tests()) >= 20:
            raise LeConfigError("Up to 20 tests.")
        if test_type not in (None, "continuous", "load"):
            raise LeConfigError("Only continuous and load tests can be added.")
        cid = self._status_page_id(status_page_component_id)
        who = str(target_id or "").strip().lower()[:16] or None
        self.q(lambda c: c.execute("INSERT INTO le_tests(le_test_id, name, status_page_name, status_page_component_id, test_type, target_id, added_by, added_ms) VALUES(?,?,?,?,?,?,?,?)",
                                   (tid, (name or "").strip()[:200] or None, (status_page_name or "").strip()[:120] or None, cid, test_type, who, by, ms())))
        return self.test(tid)

    @staticmethod
    def _status_page_id(v):
        v = str(v or "").strip()
        if v and not _STATUS_PAGE_ID.match(v):
            raise LeConfigError("Monitoring component id: letters, digits, - and _.")
        return v or None

    def update_test(self, tid, patch):
        t = self.test(tid)
        if t is None:
            raise LeConfigError("That test is no longer in the Hub.")
        sets = {}
        if "statusPageName" in patch:
            sets["status_page_name"] = (str(patch["statusPageName"] or "").strip()[:120]) or None
        if "statusPageComponentId" in patch:
            sets["status_page_component_id"] = self._status_page_id(patch["statusPageComponentId"])
        if "statusPageSend" in patch:
            if not isinstance(patch["statusPageSend"], bool):
                raise LeConfigError("Monitoring send: true or false.")
            if patch["statusPageSend"] and not (sets.get("status_page_component_id", t["status_page_component_id"])):
                raise LeConfigError("Set the Monitoring component id before sending.")
            sets["status_page_send"] = 1 if patch["statusPageSend"] else 0
        if "statusPageMode" in patch:
            if patch["statusPageMode"] not in STATUS_PAGE_MODES:
                raise LeConfigError("Send on: every result or pass only.")
            sets["status_page_mode"] = patch["statusPageMode"]
        if "statusPageGroupId" in patch:
            sets["status_page_group_id"] = self._status_page_id(patch["statusPageGroupId"])
        if "statusPageFailStatus" in patch:
            if patch["statusPageFailStatus"] not in FAIL_STATUSES:
                raise LeConfigError("On fail: auto, degraded, partial or major outage.")
            sets["status_page_fail_status"] = patch["statusPageFailStatus"] or None
        if sets:
            self.set_test(tid, **sets)
        return self.test(tid)

    def fill_groups(self, items):
        """A mapped test with no stored Monitoring group gets it from Monitoring's component list (the group picks the API key)."""
        gid = {str(x.get("id")): x.get("groupId") for x in items or [] if x.get("groupId")}
        for t in self.tests():
            g = gid.get(str(t.get("status_page_component_id") or ""))
            if g and not t.get("status_page_group_id"):
                self.set_test(t["le_test_id"], status_page_group_id=g)

    def set_test(self, tid, **cols):
        if not cols:
            return
        keys = list(cols)
        self.q(lambda c: c.execute(f"UPDATE le_tests SET {', '.join(k + ' = ?' for k in keys)} WHERE le_test_id = ?",
                                   [cols[k] for k in keys] + [str(tid).lower()]))

    def delete_test(self, tid):
        t = self.test(tid)
        if t is None:
            return None
        tid = t["le_test_id"]

        def go(c):
            c.execute("DELETE FROM le_events WHERE test_run_id IN (SELECT test_run_id FROM le_runs WHERE le_test_id = ?)", (tid,))
            for tbl in ("le_tests", "le_runs", "le_sessions", "le_schedules", "le_log"):
                c.execute(f"DELETE FROM {tbl} WHERE le_test_id = ?", (tid,))
        self.q(go)
        return t

    # --------------------------------------------------------------- runs / sessions / events
    def upsert_run(self, tid, r):
        self.put_run({"test_run_id": r.get("id"), "le_test_id": tid, "created": r.get("created"), "started": r.get("started"),
                      "finished": r.get("finished"), "counter": r.get("counter"), "num_events": r.get("numberOfEvents"),
                      "comment": (r.get("comment") or None), "synced_ms": ms()})

    def put_run(self, row):
        cols = list(row)
        self.q(lambda c: c.execute(f"INSERT INTO le_runs({', '.join(cols)}) VALUES({', '.join('?' for _ in cols)}) "
                                   f"ON CONFLICT(test_run_id) DO UPDATE SET {', '.join(k + ' = excluded.' + k for k in cols if k != 'test_run_id')}",
                                   [row[k] for k in cols]))

    def run(self, rid):
        return self.one("SELECT * FROM le_runs WHERE test_run_id = ?", (rid,))

    def runs(self, tid, limit=20):
        return self.all("SELECT * FROM le_runs WHERE le_test_id = ? ORDER BY COALESCE(created_ms, 0) DESC, created DESC LIMIT ?", (tid, int(limit)))

    def open_runs(self, tid):
        return self.all("SELECT * FROM le_runs WHERE le_test_id = ? AND outcome = 'running' ORDER BY created_ms", (tid,))

    def session(self, sid):
        return self.one("SELECT * FROM le_sessions WHERE user_session_id = ?", (sid,))

    def sessions(self, tid, limit=20):
        return self.all("SELECT * FROM le_sessions WHERE le_test_id = ? ORDER BY created_ms DESC LIMIT ?", (tid, int(limit)))

    def scored_since(self, tid, since_ms):
        return self.all("SELECT created_ms, outcome, login_sec FROM le_sessions WHERE le_test_id = ? AND created_ms >= ? AND terminal = 1"
                        " AND outcome IN ('pass', 'slow', 'fail')", (tid, int(since_ms)))

    def open_sessions(self, tid):
        return self.all("SELECT * FROM le_sessions WHERE le_test_id = ? AND terminal = 0 ORDER BY created_ms", (tid,))

    def put_session(self, row):
        cols = list(row)
        self.q(lambda c: c.execute(f"INSERT INTO le_sessions({', '.join(cols)}) VALUES({', '.join('?' for _ in cols)}) "
                                   f"ON CONFLICT(user_session_id) DO UPDATE SET {', '.join(k + ' = excluded.' + k for k in cols if k != 'user_session_id')}",
                                   [row[k] for k in cols]))

    def put_events(self, rows):
        if rows:
            self.q(lambda c: c.executemany("INSERT OR IGNORE INTO le_events(event_id, test_run_id, user_session_id, event_type, ts_ms, title) "
                                           "VALUES(?,?,?,?,?,?)", rows))

    def events_for(self, sid):
        return self.all("SELECT * FROM le_events WHERE user_session_id = ? ORDER BY ts_ms", (sid,))

    def events_between(self, run_id, a_ms, b_ms):
        return self.all("SELECT * FROM le_events WHERE test_run_id = ? AND ts_ms BETWEEN ? AND ? ORDER BY ts_ms", (run_id, a_ms, b_ms))

    # --------------------------------------------------------------- schedules / actions
    def add_schedule(self, tid, run_at_ms, by):
        return self.q(lambda c: c.execute("INSERT INTO le_schedules(le_test_id, run_at_ms, state, created_by, created_ms) VALUES(?,?,?,?,?)",
                                          (tid, int(run_at_ms), "pending", by, ms())).lastrowid)

    def schedule(self, sid):
        return self.one("SELECT * FROM le_schedules WHERE id = ?", (int(sid),))

    def schedules(self, tid=None, limit=50):
        if tid:
            return self.all("SELECT * FROM le_schedules WHERE le_test_id = ? ORDER BY run_at_ms DESC LIMIT ?", (tid, int(limit)))
        return self.all("SELECT * FROM le_schedules ORDER BY run_at_ms DESC LIMIT ?", (int(limit),))

    def schedules_in(self, *states):
        return self.all(f"SELECT * FROM le_schedules WHERE state IN ({', '.join('?' for _ in states)}) ORDER BY run_at_ms", states)

    def set_schedule(self, sid, **cols):
        keys = list(cols)
        self.q(lambda c: c.execute(f"UPDATE le_schedules SET {', '.join(k + ' = ?' for k in keys)} WHERE id = ?", [cols[k] for k in keys] + [int(sid)]))

    def log(self, tid, kind, text, data=None, at_ms=None):
        """Per-test log (read errors, state changes, results, Monitoring payloads, actions). Keeps the last LOG_KEEP per test."""
        def go(c):
            c.execute("INSERT INTO le_log(le_test_id, at_ms, kind, text, data) VALUES(?,?,?,?,?)",
                      (tid, at_ms or ms(), kind, str(text or "")[:500], None if data is None else json.dumps(data)[:8000]))
            c.execute("DELETE FROM le_log WHERE le_test_id IS ? AND id <= (SELECT id FROM le_log WHERE le_test_id IS ? ORDER BY id DESC LIMIT 1 OFFSET ?)",
                      (tid, tid, LOG_KEEP))
        self.q(go)

    def logs(self, tid, limit=100, kind=None):
        sql, args = "SELECT * FROM le_log WHERE le_test_id = ?", [tid]
        if kind:
            sql, args = sql + " AND kind = ?", args + [kind]
        rows = self.all(sql + " ORDER BY id DESC LIMIT ?", args + [int(limit)])
        for r in rows:
            r["data"] = json.loads(r["data"]) if r.get("data") else None
        return rows

    def act(self, tid, action, actor, summary="", http_status=None, failed_ids=None, result=None, at_ms=None):
        if action != "infra_alert":
            what = ACT_LABEL.get(action, action.replace("_", " "))
            if action == "schedule_set" and summary:
                what = summary[:1].upper() + summary[1:]
            elif action in ("timeslots_set", "test_update") and summary:
                what += f" ({summary})"
            self.log(tid, "action", f"{what} by {actor or '-'}: {result if result is not None else ''}".strip(), None, at_ms)
        return self.q(lambda c: c.execute("INSERT INTO le_actions(le_test_id, action, actor, at_ms, request_summary, http_status, failed_ids, result) "
                                          "VALUES(?,?,?,?,?,?,?,?)",
                                          (tid, action, actor, at_ms or ms(), str(summary or "")[:500], http_status,
                                           json.dumps(failed_ids) if failed_ids else None, None if result is None else str(result)[:500])).lastrowid)

    def actions(self, tid=None, limit=20):
        if tid:
            return self.all("SELECT * FROM le_actions WHERE le_test_id = ? ORDER BY id DESC LIMIT ?", (tid, int(limit)))
        return self.all("SELECT * FROM le_actions ORDER BY id DESC LIMIT ?", (int(limit),))

    def starts_since(self, tid, since_ms):
        """Hub starts (kick or schedule) whose session may not have shown up yet."""
        return self.all("SELECT * FROM le_actions WHERE le_test_id = ? AND action = 'kick' AND result LIKE 'started%' AND at_ms >= ? ORDER BY at_ms",
                        (tid, since_ms))

    def users_of_set(self, set_id):
        s = self.settings()
        ref = f"set:{set_id}"
        refs = [s.get("tokenRef")] + [t.get("tokenRef") for t in (s.get("targets") or [])]
        return ["LVSI"] if ref in refs else []
