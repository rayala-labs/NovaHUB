"""Local Relay state with DPAPI-protected key and offline results.

The installer grants the Relay service identity access to this directory.
Secrets and queued payloads are never stored as plaintext.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import uuid

from .contracts import MAX_QUEUE_ITEMS

MAX_QUEUE_BYTES = 50 * 1024 * 1024
REQUEST_MAX_AGE = 15 * 60  # seconds, same as the enrollment code


class RelayState:
    def __init__(self, folder: str, protector):
        self.folder, self.protector = os.path.abspath(folder), protector
        self.path = os.path.join(self.folder, "relay-state.json")
        self.secret_path = os.path.join(self.folder, "relay-secrets.bin")
        self.queue_path = os.path.join(self.folder, "relay-queue.bin")
        self.request_path = os.path.join(self.folder, "relay-request.json")
        self._lock = threading.RLock()
        os.makedirs(self.folder, exist_ok=True)

    @staticmethod
    def _write(path: str, data: bytes):
        fd, tmp = tempfile.mkstemp(prefix=".relay-", suffix=".tmp", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _read_json(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                value = json.load(f)
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_json(self, value: dict):
        self._write(self.path, json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))

    def configured(self) -> bool:
        value = self._read_json()
        return bool(value.get("hubUrl") and value.get("relayId") and os.path.isfile(self.secret_path))

    def view(self) -> dict:
        value = self._read_json()
        return {k: value.get(k) for k in ("hubUrl", "hubSha256", "relayId", "name", "mode", "status", "version", "sequence", "lastCycleUtc", "lastError")}

    def save_enrollment(self, hub_url: str, enrolled: dict, version: str, hub_sha256: str | None = None):
        key = str(enrolled.get("relayKey") or "")
        if len(key) != 64:
            raise ValueError("Hub did not return a valid Relay key.")
        if not self.protector or not self.protector.available:
            raise RuntimeError("Windows DPAPI is unavailable.")
        with self._lock:
            self._write(self.secret_path, self.protector.protect(key))
            self._save_json({"hubUrl": hub_url.rstrip("/"), "hubSha256": hub_sha256, "relayId": enrolled["relayId"], "name": enrolled.get("name"),
                             "mode": enrolled.get("mode") or "outbound", "status": enrolled.get("status") or "pending",
                             "version": version, "sequence": 0, "lastCycleUtc": None, "lastError": None})

    # An administrator asks, the service enrolls: the Relay key is then protected by, and readable for, the service account only.
    def put_request(self, value: dict) -> str:
        rid = uuid.uuid4().hex
        self._write(self.request_path, json.dumps({**value, "id": rid, "createdUtc": int(time.time())}).encode("utf-8"))
        return rid

    def take_request(self) -> dict | None:
        """The waiting request, removed from disk before it is used (it holds the one-time code). None when absent or too old."""
        try:
            with open(self.request_path, encoding="utf-8") as f:
                value = json.loads(f.read(8192))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            value = None
        try:
            os.unlink(self.request_path)
        except OSError:
            return None  # never run a request that would be picked up again
        if not isinstance(value, dict) or not value.get("id"):
            return None
        try:
            age = time.time() - int(value.get("createdUtc") or 0)
        except (TypeError, ValueError):
            return None
        return value if -60 <= age <= REQUEST_MAX_AGE else None

    def drop_request(self):
        try:
            os.unlink(self.request_path)
        except OSError:
            pass

    def save_answer(self, rid: str, error: str | None):
        with self._lock:
            value = self._read_json()
            value["request"] = {"id": rid, "error": str(error)[:500] if error else None}
            self._save_json(value)

    def answer(self, rid: str) -> dict | None:
        got = self._read_json().get("request")
        return got if isinstance(got, dict) and got.get("id") == rid else None

    def key(self) -> bytes:
        try:
            with open(self.secret_path, "rb") as f:
                plain = self.protector.unprotect(f.read())
        except OSError:
            plain = None
        if not plain or len(plain) != 64:
            raise RuntimeError("Relay key is unavailable for this service identity.")
        return bytes.fromhex(plain)

    def reserve_sequence(self) -> int:
        """Persist before sending so a crash can skip, but never reuse, a sequence."""
        with self._lock:
            value = self._read_json()
            seq = max(0, int(value.get("sequence") or 0)) + 1
            value["sequence"] = seq
            self._save_json(value)
            return seq

    def update_status(self, *, status=None, cycle_utc=None, error=None):
        with self._lock:
            value = self._read_json()
            if status is not None:
                value["status"] = str(status)[:32]
            if cycle_utc is not None:
                value["lastCycleUtc"] = int(cycle_utc)
            value["lastError"] = str(error)[:500] if error else None
            self._save_json(value)

    def _queue(self) -> list:
        try:
            with open(self.queue_path, "rb") as f:
                plain = self.protector.unprotect(f.read())
            value = json.loads(plain) if plain else []
            return value if isinstance(value, list) else []
        except (OSError, ValueError):
            return []

    def _save_queue(self, rows: list):
        raw = json.dumps(rows, separators=(",", ":"), sort_keys=True)
        if len(raw.encode("utf-8")) > MAX_QUEUE_BYTES:
            raise RuntimeError("Relay offline queue reached its 50 MiB safety limit.")
        self._write(self.queue_path, self.protector.protect(raw))

    def enqueue(self, result: dict):
        with self._lock:
            rows = self._queue()
            if len(rows) >= MAX_QUEUE_ITEMS:
                raise RuntimeError("Relay offline queue is full.")
            rows.append(result)
            self._save_queue(rows)

    def queued(self, limit=20) -> list:
        with self._lock:
            return self._queue()[:max(1, min(int(limit), 20))]

    def acknowledge(self, sample_ids):
        done = {str(x) for x in sample_ids}
        with self._lock:
            rows = [r for r in self._queue() if str(r.get("sampleId")) not in done]
            self._save_queue(rows)

    def queue_depth(self) -> int:
        with self._lock:
            return len(self._queue())
