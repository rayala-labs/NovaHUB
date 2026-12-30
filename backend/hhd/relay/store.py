"""SQLite control-plane store for Nova Hub Relay.

Shared HMAC keys are DPAPI-protected at Hub because HMAC verification requires
the verifier to recover the key; a one-way hash alone cannot verify HMACs.
Only a SHA-256 fingerprint is exposed in views.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid

from .contracts import CONTRACT_VERSION, MODES, PROFILES


def _now_ms() -> int:
    return int(time.time() * 1000)


def _json(value) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


class RelayStore:
    def __init__(self, path: str, protector, clock=_now_ms):
        self.path, self.protector, self.clock = path, protector, clock
        self._lock = threading.RLock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._run(self._schema)

    @staticmethod
    def _schema(c):
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS relay_nodes(
              id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, mode TEXT NOT NULL,
              environment TEXT NULL, status TEXT NOT NULL, machine TEXT NULL, version TEXT NULL,
              capabilities_json TEXT NOT NULL DEFAULT '[]', key_secret BLOB NOT NULL,
              key_fingerprint TEXT NOT NULL, next_key_secret BLOB NULL, next_key_fingerprint TEXT NULL,
              rotate_pending INTEGER NOT NULL DEFAULT 0, last_sequence INTEGER NOT NULL DEFAULT 0,
              last_seen_utc INTEGER NULL, queue_depth INTEGER NOT NULL DEFAULT 0,
              created_utc INTEGER NOT NULL, created_by TEXT NOT NULL, approved_utc INTEGER NULL,
              approved_by TEXT NULL, revoked_utc INTEGER NULL, revoked_by TEXT NULL);
            CREATE TABLE IF NOT EXISTS relay_enrollments(
              id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
              mode TEXT NOT NULL, environment TEXT NULL, expires_utc INTEGER NOT NULL,
              used_utc INTEGER NULL, used_by_machine TEXT NULL, created_utc INTEGER NOT NULL,
              created_by TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS relay_assignments(
              id INTEGER PRIMARY KEY AUTOINCREMENT, relay_id TEXT NOT NULL, environment TEXT NULL,
              component_id INTEGER NULL, profile TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
              updated_utc INTEGER NOT NULL, updated_by TEXT NOT NULL,
              UNIQUE(environment, component_id, profile));
            CREATE UNIQUE INDEX IF NOT EXISTS ux_relay_assignment_env ON relay_assignments(environment,profile) WHERE component_id IS NULL;
            CREATE UNIQUE INDEX IF NOT EXISTS ux_relay_assignment_component ON relay_assignments(component_id,profile) WHERE component_id IS NOT NULL;
            CREATE TABLE IF NOT EXISTS relay_jobs(
              id TEXT PRIMARY KEY, relay_id TEXT NOT NULL, component_id INTEGER NOT NULL,
              profile TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL,
              lease_until_utc INTEGER NULL, created_utc INTEGER NOT NULL, completed_utc INTEGER NULL);
            CREATE INDEX IF NOT EXISTS ix_relay_jobs_lease ON relay_jobs(relay_id,status,created_utc);
            CREATE TABLE IF NOT EXISTS relay_results(
              sample_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, relay_id TEXT NOT NULL,
              component_id INTEGER NOT NULL, profile TEXT NOT NULL, schema_version TEXT NOT NULL,
              collected_utc INTEGER NOT NULL, received_utc INTEGER NOT NULL, ok INTEGER NOT NULL,
              payload_json TEXT NULL, error_code TEXT NULL, error_message TEXT NULL);
            CREATE INDEX IF NOT EXISTS ix_relay_results_component ON relay_results(component_id,profile,received_utc DESC);
            CREATE TABLE IF NOT EXISTS relay_last_good(
              component_id INTEGER NOT NULL, profile TEXT NOT NULL, relay_id TEXT NOT NULL,
              sample_id TEXT NOT NULL, collected_utc INTEGER NOT NULL, received_utc INTEGER NOT NULL,
              payload_json TEXT NOT NULL, PRIMARY KEY(component_id,profile));
            CREATE TABLE IF NOT EXISTS relay_nonces(
              relay_id TEXT NOT NULL, nonce TEXT NOT NULL, seen_utc INTEGER NOT NULL,
              PRIMARY KEY(relay_id,nonce));
            """
        )

    def _run(self, fn):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=15)
            c.row_factory = sqlite3.Row
            try:
                out = fn(c)
                c.commit()
                return out
            finally:
                c.close()

    def _protect(self, value: bytes) -> bytes:
        if not self.protector or not self.protector.available:
            raise RuntimeError("Relay key protection is unavailable.")
        return self.protector.protect(value.hex())

    def _unprotect(self, value: bytes) -> bytes:
        plain = self.protector.unprotect(value) if self.protector and self.protector.available else None
        if not plain:
            raise RuntimeError("Relay key cannot be decrypted on this Hub.")
        return bytes.fromhex(plain)

    @staticmethod
    def _fp(key: bytes) -> str:
        return hashlib.sha256(key).hexdigest()

    def create_enrollment(self, name: str, mode: str, environment: str | None, actor: str, ttl_seconds: int = 600) -> dict:
        name = (name or "").strip()
        mode = (mode or "").strip().lower()
        if not name or len(name) > 80:
            raise ValueError("Relay name is required and must be 80 characters or fewer.")
        if mode not in MODES:
            raise ValueError("Relay mode must be outbound or pull.")
        ttl_seconds = max(60, min(int(ttl_seconds), 900))
        code = secrets.token_urlsafe(24)
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        now, eid = self.clock(), uuid.uuid4().hex

        def q(c):
            exists = c.execute("SELECT 1 FROM relay_nodes WHERE name=? COLLATE NOCASE AND status!='revoked'", (name,)).fetchone()
            if exists:
                raise ValueError("A Relay with that name already exists.")
            c.execute("INSERT INTO relay_enrollments(id,code_hash,name,mode,environment,expires_utc,created_utc,created_by) VALUES(?,?,?,?,?,?,?,?)",
                      (eid, code_hash, name, mode, (environment or "").strip() or None, now + ttl_seconds * 1000, now, actor))
        self._run(q)
        return {"id": eid, "code": code, "expiresUtc": now + ttl_seconds * 1000, "name": name, "mode": mode,
                "environment": (environment or "").strip() or None}

    def enroll(self, code: str, machine: str, version: str, capabilities: list[str]) -> dict:
        now, digest = self.clock(), hashlib.sha256((code or "").encode("utf-8")).hexdigest()
        caps = sorted({str(x) for x in capabilities if str(x) in PROFILES})
        key, relay_id = secrets.token_bytes(32), uuid.uuid4().hex

        def q(c):
            row = c.execute("SELECT * FROM relay_enrollments WHERE code_hash=?", (digest,)).fetchone()
            if not row or row["used_utc"] is not None or row["expires_utc"] < now:
                raise ValueError("Enrollment code is invalid, expired, or already used.")
            c.execute("UPDATE relay_enrollments SET used_utc=?,used_by_machine=? WHERE id=?", (now, (machine or "")[:128], row["id"]))
            c.execute("""INSERT INTO relay_nodes(id,name,mode,environment,status,machine,version,capabilities_json,key_secret,key_fingerprint,
                         created_utc,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (relay_id, row["name"], row["mode"], row["environment"], "pending", (machine or "")[:128],
                       (version or "")[:32], _json(caps), self._protect(key), self._fp(key), now, row["created_by"]))
            return row
        row = self._run(q)
        return {"schemaVersion": CONTRACT_VERSION, "relayId": relay_id, "relayKey": key.hex(), "status": "pending",
                "name": row["name"], "mode": row["mode"]}

    def approve(self, relay_id: str, actor: str) -> dict | None:
        now = self.clock()
        return self._run(lambda c: (
            c.execute("UPDATE relay_nodes SET status='active',approved_utc=?,approved_by=? WHERE id=? AND status='pending'",
                      (now, actor, relay_id)),
            c.execute("SELECT * FROM relay_nodes WHERE id=?", (relay_id,)).fetchone(),
        )[1])

    def revoke(self, relay_id: str, actor: str) -> dict | None:
        now = self.clock()
        return self._run(lambda c: (
            c.execute("UPDATE relay_nodes SET status='revoked',revoked_utc=?,revoked_by=?,key_secret=x'',next_key_secret=NULL WHERE id=?",
                      (now, actor, relay_id)),
            c.execute("UPDATE relay_jobs SET status='revoked' WHERE relay_id=? AND status IN ('queued','leased')", (relay_id,)),
            c.execute("SELECT * FROM relay_nodes WHERE id=?", (relay_id,)).fetchone(),
        )[2])

    def delete(self, relay_id: str) -> bool:
        def q(c):
            row = c.execute("SELECT status FROM relay_nodes WHERE id=?", (relay_id,)).fetchone()
            if not row:
                return False
            if row["status"] != "revoked":
                raise ValueError("Revoke the Relay before deleting it.")
            c.execute("DELETE FROM relay_assignments WHERE relay_id=?", (relay_id,))
            c.execute("DELETE FROM relay_nonces WHERE relay_id=?", (relay_id,))
            c.execute("DELETE FROM relay_nodes WHERE id=?", (relay_id,))
            return True
        return self._run(q)

    def node(self, relay_id: str):
        return self._run(lambda c: c.execute("SELECT * FROM relay_nodes WHERE id=?", (relay_id,)).fetchone())

    def key(self, relay_id: str) -> bytes:
        row = self.node(relay_id)
        if not row or row["status"] not in ("pending", "active") or not row["key_secret"]:
            raise ValueError("Relay is unknown or revoked.")
        return self._unprotect(row["key_secret"])

    def accept_request(self, relay_id: str, nonce: str, sequence: int, queue_depth: int = 0, version: str | None = None) -> None:
        now = self.clock()

        def q(c):
            row = c.execute("SELECT status,last_sequence FROM relay_nodes WHERE id=?", (relay_id,)).fetchone()
            if not row or row["status"] != "active":
                raise ValueError("Relay is not active.")
            if sequence <= int(row["last_sequence"]):
                raise ValueError("Request sequence was already used.")
            try:
                c.execute("INSERT INTO relay_nonces(relay_id,nonce,seen_utc) VALUES(?,?,?)", (relay_id, nonce, now))
            except sqlite3.IntegrityError:
                raise ValueError("Request nonce was already used.") from None
            c.execute("DELETE FROM relay_nonces WHERE seen_utc<?", (now - 86_400_000,))
            c.execute("UPDATE relay_nodes SET last_sequence=?,last_seen_utc=?,queue_depth=?,version=COALESCE(?,version) WHERE id=?",
                      (sequence, now, max(0, min(int(queue_depth), 100_000)), (version or "")[:32] or None, relay_id))
        self._run(q)

    @staticmethod
    def _view(row) -> dict:
        return {"id": row["id"], "name": row["name"], "mode": row["mode"], "environment": row["environment"],
                "status": row["status"], "machine": row["machine"], "version": row["version"],
                "capabilities": json.loads(row["capabilities_json"] or "[]"), "keyFingerprint": row["key_fingerprint"],
                "lastSeenUtc": row["last_seen_utc"], "queueDepth": row["queue_depth"], "createdUtc": row["created_utc"],
                "createdBy": row["created_by"], "approvedUtc": row["approved_utc"], "approvedBy": row["approved_by"]}

    def list_nodes(self) -> list[dict]:
        rows = self._run(lambda c: c.execute("SELECT * FROM relay_nodes ORDER BY name COLLATE NOCASE").fetchall())
        return [self._view(r) for r in rows]

    def save_assignment(self, relay_id: str, profile: str, actor: str, component_id: int | None = None,
                        environment: str | None = None, enabled: bool = True) -> dict:
        if profile not in PROFILES:
            raise ValueError("Unsupported relay profile.")
        if (component_id is None) == (not (environment or "").strip()):
            raise ValueError("Choose exactly one component or environment.")
        node = self.node(relay_id)
        if not node or node["status"] != "active":
            raise ValueError("Choose an active Relay.")
        if profile not in json.loads(node["capabilities_json"] or "[]"):
            raise ValueError("That Relay does not support this profile.")
        now, env = self.clock(), (environment or "").strip() or None

        def q(c):
            if component_id is None:
                c.execute("DELETE FROM relay_assignments WHERE component_id IS NULL AND environment=? COLLATE NOCASE AND profile=?", (env, profile))
            else:
                c.execute("DELETE FROM relay_assignments WHERE component_id=? AND profile=?", (component_id, profile))
            c.execute("""INSERT INTO relay_assignments(relay_id,environment,component_id,profile,enabled,updated_utc,updated_by)
                         VALUES(?,?,?,?,?,?,?)""",
                      (relay_id, env, component_id, profile, 1 if enabled else 0, now, actor))
            if component_id is None:
                c.execute("""UPDATE relay_jobs SET status='cancelled',lease_until_utc=NULL
                             WHERE profile=? AND relay_id<>? AND status IN ('queued','leased')""", (profile, relay_id))
            else:
                c.execute("""UPDATE relay_jobs SET status='cancelled',lease_until_utc=NULL
                             WHERE component_id=? AND profile=? AND relay_id<>? AND status IN ('queued','leased')""",
                          (component_id, profile, relay_id))
            return c.execute("SELECT * FROM relay_assignments WHERE id=last_insert_rowid()").fetchone()
        return dict(self._run(q))

    def assignments(self, relay_id: str | None = None) -> list[dict]:
        def q(c):
            sql = "SELECT * FROM relay_assignments"
            args = ()
            if relay_id:
                sql, args = sql + " WHERE relay_id=?", (relay_id,)
            return c.execute(sql + " ORDER BY environment,component_id,profile", args).fetchall()
        return [dict(r) for r in self._run(q)]

    def clear_assignment(self, profile: str, component_id: int | None = None, environment: str | None = None) -> bool:
        if profile not in PROFILES:
            raise ValueError("Unsupported relay profile.")
        env = (environment or "").strip() or None
        if (component_id is None) == (env is None):
            raise ValueError("Choose exactly one component or environment.")

        def q(c):
            if component_id is None:
                cur = c.execute("DELETE FROM relay_assignments WHERE component_id IS NULL AND environment=? COLLATE NOCASE AND profile=?",
                                (env, profile))
                c.execute("UPDATE relay_jobs SET status='cancelled',lease_until_utc=NULL WHERE profile=? AND status IN ('queued','leased')",
                          (profile,))
            else:
                cur = c.execute("DELETE FROM relay_assignments WHERE component_id=? AND profile=?", (component_id, profile))
                c.execute("""UPDATE relay_jobs SET status='cancelled',lease_until_utc=NULL
                             WHERE component_id=? AND profile=? AND status IN ('queued','leased')""", (component_id, profile))
            return cur.rowcount > 0
        return self._run(q)

    def cancel_jobs(self, profile: str, component_id: int | str | None = None, except_relay: str | None = None) -> int:
        """Cancel credentials-bearing work as soon as its collection authorization changes."""
        if profile not in PROFILES:
            raise ValueError("Unsupported relay profile.")

        def q(c):
            sql = "UPDATE relay_jobs SET status='cancelled',lease_until_utc=NULL WHERE profile=? AND status IN ('queued','leased')"
            args: list = [profile]
            if component_id is not None:
                sql, args = sql + " AND component_id=?", args + [component_id]
            if except_relay:
                sql, args = sql + " AND relay_id<>?", args + [except_relay]
            return c.execute(sql, args).rowcount
        return int(self._run(q) or 0)

    def cancel_job(self, job_id: str, relay_id: str) -> None:
        self._run(lambda c: c.execute(
            "UPDATE relay_jobs SET status='cancelled',lease_until_utc=NULL WHERE id=? AND relay_id=? AND status IN ('queued','leased')",
            (job_id, relay_id)))

    def owner(self, component_id: int | str | None, profile: str, environment: str | None = None) -> dict | None:
        """Resolve component override -> environment default -> direct Hub.

        A disabled component override explicitly selects direct Hub collection and
        therefore prevents an environment default from taking ownership.
        Revoked/inactive or capability-mismatched Relays never own collection.
        """
        if profile not in PROFILES:
            raise ValueError("Unsupported relay profile.")
        env = (environment or "").strip()

        def q(c):
            row = None
            if component_id is not None:
                row = c.execute(
                    """SELECT a.*,n.status,n.capabilities_json,n.name relay_name,n.version relay_version
                       FROM relay_assignments a LEFT JOIN relay_nodes n ON n.id=a.relay_id
                       WHERE a.component_id=? AND a.profile=? LIMIT 1""",
                    (component_id, profile),
                ).fetchone()
            if row is None and env:
                row = c.execute(
                    """SELECT a.*,n.status,n.capabilities_json,n.name relay_name,n.version relay_version
                       FROM relay_assignments a LEFT JOIN relay_nodes n ON n.id=a.relay_id
                       WHERE a.component_id IS NULL AND a.environment=? COLLATE NOCASE AND a.profile=? LIMIT 1""",
                    (env, profile),
                ).fetchone()
            if row is None or not row["enabled"] or row["status"] != "active":
                return None
            if profile not in json.loads(row["capabilities_json"] or "[]"):
                return None
            return dict(row)
        return self._run(q)

    def queue_job(self, relay_id: str, component_id: int | str, profile: str, payload: dict) -> str:
        job_id, now = str(payload.get("jobId") or uuid.uuid4().hex), self.clock()
        self._run(lambda c: c.execute("INSERT INTO relay_jobs(id,relay_id,component_id,profile,payload_json,status,created_utc) VALUES(?,?,?,?,?,'queued',?)",
                                     (job_id, relay_id, component_id, profile, _json(payload), now)))
        return job_id

    def job_due(self, relay_id: str, component_id: int | str, profile: str, floor_seconds: int = 300) -> bool:
        since = self.clock() - max(300, int(floor_seconds)) * 1000
        row = self._run(lambda c: c.execute(
            """SELECT 1 FROM relay_jobs WHERE relay_id=? AND component_id=? AND profile=? AND
               (status IN ('queued','leased') OR created_utc>=?) LIMIT 1""",
            (relay_id, component_id, profile, since)).fetchone())
        return row is None

    def lease(self, relay_id: str, limit: int = 4, lease_seconds: int = 360) -> list[dict]:
        now, until = self.clock(), self.clock() + max(60, min(lease_seconds, 600)) * 1000

        def q(c):
            c.execute("UPDATE relay_jobs SET status='queued',lease_until_utc=NULL WHERE relay_id=? AND status='leased' AND lease_until_utc<?",
                      (relay_id, now))
            rows = c.execute("SELECT * FROM relay_jobs WHERE relay_id=? AND status='queued' ORDER BY created_utc LIMIT ?",
                             (relay_id, max(1, min(int(limit), 4)))).fetchall()
            for row in rows:
                c.execute("UPDATE relay_jobs SET status='leased',lease_until_utc=? WHERE id=?", (until, row["id"]))
            return rows
        return [json.loads(r["payload_json"]) for r in self._run(q)]

    def record_result(self, relay_id: str, result: dict) -> bool:
        now = self.clock()

        def q(c):
            job = c.execute("SELECT * FROM relay_jobs WHERE id=? AND relay_id=?", (result["jobId"], relay_id)).fetchone()
            if not job or str(job["component_id"]) != str(result["componentId"]) or job["profile"] != result["profile"]:
                raise ValueError("Result does not match a leased job.")
            duplicate = c.execute("SELECT 1 FROM relay_results WHERE sample_id=?", (result["sampleId"],)).fetchone()
            if duplicate:
                return False
            if job["status"] != "leased" or job["lease_until_utc"] is None or int(job["lease_until_utc"]) < now:
                raise ValueError("Result lease is no longer active.")
            try:
                # Events DB rows can contain user/session identifiers. Keep the
                # idempotency metadata here, but only the single bounded
                # last-good payload needed by the Hub state pipeline below.
                history_payload = None if result["profile"] == "events-db" else result["payload"]
                c.execute("""INSERT INTO relay_results(sample_id,job_id,relay_id,component_id,profile,schema_version,collected_utc,
                             received_utc,ok,payload_json,error_code,error_message) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                          (result["sampleId"], result["jobId"], relay_id, result["componentId"], result["profile"],
                           result["schemaVersion"], result["collectedUtc"], now, 1 if result["ok"] else 0,
                           _json(history_payload) if history_payload is not None else None, result["errorCode"], result["errorMessage"]))
            except sqlite3.IntegrityError:
                return False
            changed = c.execute("""UPDATE relay_jobs SET status='completed',completed_utc=?,lease_until_utc=NULL
                                   WHERE id=? AND relay_id=? AND status='leased' AND lease_until_utc>=?""",
                                (now, result["jobId"], relay_id, now)).rowcount
            if changed != 1:
                raise ValueError("Result lease is no longer active.")
            if result["ok"] and result["payload"] is not None:
                c.execute("""INSERT INTO relay_last_good(component_id,profile,relay_id,sample_id,collected_utc,received_utc,payload_json)
                             VALUES(?,?,?,?,?,?,?) ON CONFLICT(component_id,profile) DO UPDATE SET relay_id=excluded.relay_id,
                             sample_id=excluded.sample_id,collected_utc=excluded.collected_utc,received_utc=excluded.received_utc,
                             payload_json=excluded.payload_json""",
                          (result["componentId"], result["profile"], relay_id, result["sampleId"],
                           result["collectedUtc"], now, _json(result["payload"])))
            return True
        return self._run(q)

    def last_good(self, component_id: int | str, profile: str) -> dict | None:
        row = self._run(lambda c: c.execute("SELECT * FROM relay_last_good WHERE component_id=? AND profile=?",
                                           (component_id, profile)).fetchone())
        return None if row is None else dict(row, payload=json.loads(row["payload_json"]))
