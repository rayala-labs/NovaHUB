"""Strict, bounded contracts shared by Nova Hub and the Windows Relay.

The Relay accepts only these fixed read-only profiles. It has no command,
PowerShell, WMI, WinRM, action, or user-supplied URL job surface.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any

CONTRACT_VERSION = "1.0"
PROFILES = frozenset({"horizon", "uag", "vcenter", "dell-ome", "events-db"})
MODES = frozenset({"outbound", "pull"})
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_RESULT_ROWS = 10_000
MAX_CLOCK_SKEW_SECONDS = 300
MAX_JOB_SECONDS = 300
MAX_CONCURRENCY = 4
MAX_QUEUE_ITEMS = 500
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,96}$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
DATABASE_RE = re.compile(r"^[A-Za-z0-9_ -]{1,128}$")
INSTANCE_RE = re.compile(r"^[A-Za-z0-9_$]{1,64}$")
EVENTS_DB_RELAY_MAX_EVENTS = 500


class ContractError(ValueError):
    pass


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def body_sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def canonical(method: str, path: str, relay_id: str, timestamp: int, nonce: str, sequence: int, digest: str) -> bytes:
    return "\n".join((method.upper(), path, relay_id, str(timestamp), nonce, str(sequence), digest.lower())).encode("utf-8")


def signature(key: bytes, method: str, path: str, relay_id: str, timestamp: int, nonce: str, sequence: int, body: bytes) -> str:
    return hmac.new(key, canonical(method, path, relay_id, timestamp, nonce, sequence, body_sha256(body)), hashlib.sha256).hexdigest()


def check_timestamp(timestamp: int, now: int | None = None) -> None:
    if abs(int(now if now is not None else time.time()) - timestamp) > MAX_CLOCK_SKEW_SECONDS:
        raise ContractError("Request timestamp is outside the allowed window.")


def verify_signature(key: bytes, supplied: str, method: str, path: str, relay_id: str, timestamp: int, nonce: str,
                     sequence: int, body: bytes, now: int | None = None) -> None:
    if not ID_RE.fullmatch(relay_id or ""):
        raise ContractError("Invalid relay id.")
    if not NONCE_RE.fullmatch(nonce or ""):
        raise ContractError("Invalid request nonce.")
    if sequence < 1:
        raise ContractError("Invalid request sequence.")
    check_timestamp(timestamp, now)
    want = signature(key, method, path, relay_id, timestamp, nonce, sequence, body)
    if not hmac.compare_digest(want, (supplied or "").strip().lower()):
        raise ContractError("Invalid request signature.")


def _id(value: Any, label: str) -> str:
    out = str(value or "").strip()
    if not ID_RE.fullmatch(out):
        raise ContractError(f"Invalid {label}.")
    return out


def validate_job(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ContractError("Job must be an object.")
    allowed = {"schemaVersion", "jobId", "profile", "componentId", "target", "credentialVersion", "deadlineUtc", "limits", "events"}
    if set(value) - allowed:
        raise ContractError("Job contains unknown fields.")
    if value.get("schemaVersion") != CONTRACT_VERSION:
        raise ContractError("Unsupported job schema.")
    profile = str(value.get("profile") or "")
    if profile not in PROFILES:
        raise ContractError("Unsupported relay profile.")
    target = value.get("target")
    if not isinstance(target, dict) or set(target) - {"host", "port", "tlsName", "database", "tablePrefix", "instance"}:
        raise ContractError("Invalid target.")
    host = str(target.get("host") or "").strip()
    if not host or len(host) > 253 or any(x in host for x in ("/", "\\", "\0", "@")):
        raise ContractError("Invalid target host.")
    try:
        port = int(target.get("port"))
    except (TypeError, ValueError):
        raise ContractError("Invalid target port.") from None
    if not 1 <= port <= 65535:
        raise ContractError("Invalid target port.")
    if target.get("tlsName") is not None and not ID_RE.fullmatch(str(target.get("tlsName") or "")):
        raise ContractError("Invalid target TLS name.")
    if target.get("database") is not None and not DATABASE_RE.fullmatch(str(target.get("database") or "")):
        raise ContractError("Invalid target database.")
    if target.get("instance") is not None and not INSTANCE_RE.fullmatch(str(target.get("instance") or "")):
        raise ContractError("Invalid target instance.")
    prefix = str(target.get("tablePrefix") or "")
    if prefix and (not prefix.isalpha() or not 1 <= len(prefix) <= 8):
        raise ContractError("Invalid Events DB table prefix.")
    limits = value.get("limits") or {}
    if not isinstance(limits, dict) or set(limits) - {"timeoutSeconds", "maxRows", "maxBytes"}:
        raise ContractError("Invalid job limits.")
    timeout = int(limits.get("timeoutSeconds") or MAX_JOB_SECONDS)
    rows = int(limits.get("maxRows") or MAX_RESULT_ROWS)
    size = int(limits.get("maxBytes") or MAX_BODY_BYTES)
    if not 1 <= timeout <= MAX_JOB_SECONDS or not 1 <= rows <= MAX_RESULT_ROWS or not 1024 <= size <= MAX_BODY_BYTES:
        raise ContractError("Job limits exceed Relay policy.")
    events = value.get("events")
    if profile == "events-db":
        if events is None:
            pass  # Relay 1.0 connection/MAX(EventID) probe
        elif not isinstance(events, dict) or set(events) - {"cursorEventId", "maxEvents"}:
            raise ContractError("Events DB jobs require a bounded cursor.")
        else:
            cursor = events.get("cursorEventId")
            if cursor is not None and (isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0):
                raise ContractError("Invalid Events DB cursor.")
            max_events = events.get("maxEvents")
            if isinstance(max_events, bool) or not isinstance(max_events, int) or not 1 <= max_events <= EVENTS_DB_RELAY_MAX_EVENTS:
                raise ContractError("Invalid Events DB event limit.")
            events = {"cursorEventId": cursor, "maxEvents": max_events}
    elif events is not None:
        raise ContractError("Only Events DB jobs accept an events cursor.")
    return {
        "schemaVersion": CONTRACT_VERSION,
        "jobId": _id(value.get("jobId"), "job id"),
        "profile": profile,
        "componentId": _id(value.get("componentId"), "component id"),
        "target": dict(target, host=host, port=port),
        "credentialVersion": _id(value.get("credentialVersion"), "credential version"),
        "deadlineUtc": int(value.get("deadlineUtc") or 0),
        "limits": {"timeoutSeconds": timeout, "maxRows": rows, "maxBytes": size},
        "events": events,
    }


def validate_result(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ContractError("Result must be an object.")
    allowed = {"schemaVersion", "sampleId", "jobId", "profile", "componentId", "collectedUtc", "ok", "durationMs",
               "payload", "errorCode", "errorMessage"}
    if set(value) - allowed:
        raise ContractError("Result contains unknown fields.")
    if value.get("schemaVersion") != CONTRACT_VERSION:
        raise ContractError("Unsupported result schema.")
    profile = str(value.get("profile") or "")
    if profile not in PROFILES:
        raise ContractError("Unsupported relay profile.")
    payload = value.get("payload")
    if payload is not None and not isinstance(payload, (dict, list)):
        raise ContractError("Result payload must be an object or array.")
    encoded = json_bytes(payload)
    if len(encoded) > MAX_BODY_BYTES:
        raise ContractError("Result payload is too large.")
    if isinstance(payload, list) and len(payload) > MAX_RESULT_ROWS:
        raise ContractError("Result has too many rows.")
    if bool(value.get("ok")):
        valid = {
            "horizon": lambda p: isinstance(p, dict) and isinstance(p.get("infra"), dict) and isinstance(p.get("capacity"), dict),
            "uag": lambda p: isinstance(p, dict),
            "vcenter": lambda p: isinstance(p, dict) and isinstance(p.get("hosts"), list),
            "dell-ome": lambda p: isinstance(p, dict) and isinstance(p.get("devices"), list),
            "events-db": lambda p: (
                isinstance(p, dict)
                and (
                    (
                        not (set(p) - {"lastEventId", "database"})
                        and (p.get("lastEventId") is None or isinstance(p.get("lastEventId"), int))
                        and isinstance(p.get("database"), str)
                    )
                    or (
                        not (set(p) - {"lastEventId", "fromEventId", "toEventId", "database", "events", "data"})
                        and all(p.get(k) is None or (isinstance(p.get(k), int) and not isinstance(p.get(k), bool) and p.get(k) >= 0)
                                for k in ("lastEventId", "fromEventId", "toEventId"))
                        and isinstance(p.get("database"), str)
                        and bool(DATABASE_RE.fullmatch(p.get("database")))
                        and isinstance(p.get("events"), list)
                        and isinstance(p.get("data"), list)
                        and len(p.get("events")) + len(p.get("data")) <= MAX_RESULT_ROWS
                        and all(isinstance(row, dict) for row in p.get("events") + p.get("data"))
                    )
                )
            ),
        }[profile](payload)
        if not valid:
            raise ContractError(f"Result payload does not match the {profile} profile.")
    msg = str(value.get("errorMessage") or "")[:500] or None
    return {
        "schemaVersion": CONTRACT_VERSION,
        "sampleId": _id(value.get("sampleId"), "sample id"),
        "jobId": _id(value.get("jobId"), "job id"),
        "profile": profile,
        "componentId": _id(value.get("componentId"), "component id"),
        "collectedUtc": int(value.get("collectedUtc") or 0),
        "ok": bool(value.get("ok")),
        "durationMs": max(0, min(int(value.get("durationMs") or 0), MAX_JOB_SECONDS * 1000)),
        "payload": payload,
        "errorCode": str(value.get("errorCode") or "")[:64] or None,
        "errorMessage": msg,
    }
