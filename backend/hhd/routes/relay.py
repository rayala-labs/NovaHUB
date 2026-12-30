"""Nova Hub Relay control plane, agent protocol and installer download."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
import uuid

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse

from ..relay.contracts import (CONTRACT_VERSION, MAX_BODY_BYTES, ContractError, check_timestamp, json_bytes, validate_job, validate_result,
                               verify_signature)
from ..security import permissions as P
from ..security.authz import ACCESS_KEY, app_user
from ..security.identity_store import ADMIN_ROLE
from ..tlscert import self_signed_sha256
from ..web import body, err, ok, read_body

router = APIRouter()
PROFILE_KIND = {"horizon": "cs", "uag": "uag", "vcenter": "vcenter"}
EVENTS_DB_RELAY_MIN_VERSION = (1, 1, 0)


def ctx(request):
    return request.app.state.ctx


def _actor(request) -> str:
    user = app_user(request)
    return user.username if user else "unknown"


def is_relay_admin(access) -> bool:
    return bool(access and access.principal.is_local and any(r.get("id") == ADMIN_ROLE for r in access.roles))


def relay_admin_guard(request: Request, action: str):
    c = ctx(request)
    if (r := c.authz.require_any(request, P.USERS_MANAGE)):
        return r
    if not is_relay_admin(getattr(request.state, ACCESS_KEY, None)):
        actor = _actor(request)
        c.identity.audit(actor, "relay.denied", "Nova Hub Relay",
                         f"{action} refused: only a local Administrator can manage Relays.")
        return err("Only a local administrator can manage Relays.", 403, code="local_admin_only")
    return None


def relay_read_guard(request: Request):
    return ctx(request).authz.require_any(request, P.RELAY_READ, P.COMPONENTS_WRITE)


def _relay_version_ok(value) -> bool:
    parts = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(value or ""))
    return bool(parts and tuple(int(x) for x in parts.groups()) >= EVENTS_DB_RELAY_MIN_VERSION)


def _events_target(source: dict) -> dict:
    server, port, instance = str(source["server"]), 1433, None
    if "\\" in server:
        server, instance = server.split("\\", 1)
    elif "," in server:
        server, raw_port = server.rsplit(",", 1)
        port = int(raw_port)
    target = {"host": server, "port": port, "database": source["database"], "tablePrefix": source["prefix"]}
    if instance:
        target["instance"] = instance
    return target


def _view(request: Request) -> dict:
    access = getattr(request.state, ACCESS_KEY, None) or ctx(request).authz.resolve(request)
    return {"schemaVersion": CONTRACT_VERSION, "canManage": is_relay_admin(access),
            "relays": ctx(request).relays.list_nodes(), "assignments": ctx(request).relays.assignments()}


@router.get("/api/relay")
def list_relays(request: Request):
    if (r := relay_read_guard(request)):
        return r
    return ok(_view(request))


@router.post("/api/relay/enrollments")
async def create_enrollment(request: Request):
    if (r := relay_admin_guard(request, "create enrollment code")):
        return r
    b = await body(request)
    try:
        out = ctx(request).relays.create_enrollment(b.str("name") or "", b.str("mode") or "outbound",
                                                    b.str("environment"), _actor(request), b.int("ttlSeconds", 600))
    except (ValueError, RuntimeError) as ex:
        return err(str(ex), 400)
    ctx(request).identity.audit(_actor(request), "relay.enrollment.create", f"Relay {out['name']}",
                                f"mode={out['mode']}; environment={out['environment'] or '-'}; expires={out['expiresUtc']}")
    return ok({**out, "hubSha256": self_signed_sha256()})


@router.post("/api/relay/{relay_id}/approve")
def approve(relay_id: str, request: Request):
    if (r := relay_admin_guard(request, "approve")):
        return r
    row = ctx(request).relays.approve(relay_id, _actor(request))
    if not row:
        return err("Relay not found.", 404)
    ctx(request).identity.audit(_actor(request), "relay.approve", f"Relay {row['name']}", f"id={relay_id}")
    return ok(_view(request))


@router.post("/api/relay/{relay_id}/revoke")
def revoke(relay_id: str, request: Request):
    if (r := relay_admin_guard(request, "revoke")):
        return r
    row = ctx(request).relays.revoke(relay_id, _actor(request))
    if not row:
        return err("Relay not found.", 404)
    ctx(request).identity.audit(_actor(request), "relay.revoke", f"Relay {row['name']}", f"id={relay_id}; queued jobs revoked")
    return ok(_view(request))


@router.delete("/api/relay/{relay_id}")
def delete(relay_id: str, request: Request):
    if (r := relay_admin_guard(request, "delete")):
        return r
    try:
        deleted = ctx(request).relays.delete(relay_id)
    except ValueError as ex:
        return err(str(ex), 409)
    if not deleted:
        return err("Relay not found.", 404)
    ctx(request).identity.audit(_actor(request), "relay.delete", f"Relay {relay_id}", "Revoked Relay removed.")
    return ok(_view(request))


@router.put("/api/relay/assignments")
async def save_assignment(request: Request):
    if (r := relay_admin_guard(request, "change assignment")):
        return r
    b = await body(request)
    relay_id, profile = b.str("relayId") or "", b.str("profile") or ""
    component_id, environment = b.int("componentId"), b.str("environment")
    try:
        if relay_id and profile == "events-db":
            node = ctx(request).relays.node(relay_id)
            if node is None or not _relay_version_ok(node["version"]):
                raise ValueError("Events DB routing requires Nova Hub Relay 1.1.0 or later.")
            if component_id is not None:
                sources = [ctx(request).events_db_sources.get(component_id)] if ctx(request).events_db_sources else []
            else:
                sources = [s for s in (ctx(request).events_db_sources.list() if ctx(request).events_db_sources else [])
                           if s["enabled"] and s["environment"].lower() == (environment or "").lower()]
            if not sources or any(s is None for s in sources):
                raise ValueError("Choose an Events DB connection or environment with enabled connections.")
            if any(s.get("credentialSetId") is None for s in sources):
                raise ValueError("Relay-owned Events DB connections require an explicit SQL credential set.")
        if not relay_id:
            ctx(request).relays.clear_assignment(profile, component_id=component_id, environment=environment)
            row = {"relay_id": "direct", "component_id": component_id, "environment": environment, "profile": profile, "enabled": 0}
        else:
            row = ctx(request).relays.save_assignment(
                relay_id, profile, _actor(request), component_id=component_id, environment=environment, enabled=b.bool("enabled", True))
    except ValueError as ex:
        return err(str(ex), 400)
    _cancel_unowned(ctx(request), profile)
    target = f"component={row['component_id']}" if row["component_id"] is not None else f"environment={row['environment']}"
    ctx(request).identity.audit(_actor(request), "relay.assignment", f"Relay {row['relay_id']}",
                                f"{target}; profile={row['profile']}; enabled={bool(row['enabled'])}")
    return ok(_view(request))


def _pinned_package(c):
    """The unsigned Relay installer shipped inside this Hub release. Only the read-only application folder is read, and the file
    must match the SHA-256 fixed when the release was built. Packages published under the data folder always need a signature."""
    root, want = c.relay_builtin_package_dir, c.relay_pinned_sha256
    if not root or not want or not os.path.isdir(root):
        return []
    for name in sorted(os.listdir(root), reverse=True):
        m = re.fullmatch(r"NovaHub-Relay-Setup-(\d+\.\d+\.\d+)\.exe", name)
        path = os.path.join(root, name)
        if not m or not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest().upper()
        except OSError:
            continue
        if hmac.compare_digest(digest, want):
            return [{"name": name, "path": path, "bytes": os.path.getsize(path), "sha256": digest, "version": m.group(1),
                     "signer": None, "signed": False}]
    return []


def _packages(request: Request):
    out = []
    c = ctx(request)
    expected_signer = c.relay_signer_thumbprint
    out.extend(_pinned_package(c))
    if not expected_signer:
        return out
    roots = (c.relay_package_dir, c.relay_builtin_package_dir)
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for name in os.listdir(root):
            if not name.lower().endswith(".exe") or not name.lower().startswith("novahub-relay-setup-"):
                continue
            path = os.path.join(root, name)
            release_path = path + ".release.json"
            if not os.path.isfile(path) or not os.path.isfile(release_path):
                continue
            try:
                with open(release_path, encoding="utf-8") as f:
                    release = json.load(f)
                with open(path, "rb") as f:
                    digest = hashlib.sha256(f.read()).hexdigest().upper()
            except (OSError, ValueError):
                continue
            version = name[len("NovaHub-Relay-Setup-"):-4]
            if not isinstance(release, dict) or release.get("signed") is not True:
                continue
            if str(release.get("version") or "") != version or str(release.get("sha256") or "").upper() != digest:
                continue
            if "".join(str(release.get("thumbprint") or "").split()).upper() != expected_signer:
                continue
            if not c.relay_signature_verifier(path, expected_signer):
                continue
            out.append({"name": name, "path": path, "bytes": os.path.getsize(path), "sha256": digest,
                        "version": version, "signer": str(release.get("signer") or "")[:200] or None, "signed": True})
    return sorted(out, key=lambda x: (x["signed"], x["name"]), reverse=True)


@router.get("/api/relay/installer-info")
def installer_info(request: Request):
    if (r := relay_admin_guard(request, "view installer")):
        return r
    packages = _packages(request)
    return ok({"available": bool(packages), "package": ({k: v for k, v in packages[0].items() if k != "path"} if packages else None)})


@router.get("/api/relay/installer")
def installer(request: Request):
    if (r := relay_admin_guard(request, "download installer")):
        return r
    packages = _packages(request)
    if not packages:
        return err("Relay installer is not available on this Hub.", 404)
    p = packages[0]
    ctx(request).identity.audit(_actor(request), "relay.installer.download", "Nova Hub Relay installer",
                                f"{p['name']}; bytes={p['bytes']}; sha256={p['sha256']}; signed={p['signed']}")
    return FileResponse(p["path"], media_type="application/vnd.microsoft.portable-executable", filename=p["name"],
                        headers={"X-Content-SHA256": p["sha256"], "Cache-Control": "no-store"})


async def _agent_json(request: Request, require_active: bool = True):
    relay_id = request.headers.get("X-Relay-Id") or ""
    try:
        timestamp = int(request.headers.get("X-Relay-Timestamp") or "0")
        sequence = int(request.headers.get("X-Relay-Sequence") or "0")
        nonce = request.headers.get("X-Relay-Nonce") or ""
        key = ctx(request).relays.key(relay_id)
        check_timestamp(timestamp)
        raw = await read_body(request, MAX_BODY_BYTES)  # only for a known Relay with a current timestamp
        verify_signature(key, request.headers.get("X-Relay-Signature") or "", request.method, request.url.path,
                         relay_id, timestamp, nonce, sequence, raw, now=int(time.time()))
        if require_active:
            ctx(request).relays.accept_request(relay_id, nonce, sequence,
                                               int(request.headers.get("X-Relay-Queue") or "0"),
                                               request.headers.get("X-Relay-Version"))
        parsed = json.loads(raw or b"{}")
        if not isinstance(parsed, dict):
            raise ContractError("Relay request body must be an object.")
        return relay_id, parsed, None
    except (ValueError, RuntimeError, ContractError, json.JSONDecodeError):
        return None, None, err("Relay authentication failed.", 401)


@router.post("/api/relay/agent/enroll")
async def agent_enroll(request: Request):
    raw = await read_body(request, 16_384)
    try:
        b = json.loads(raw or b"{}")
        if not isinstance(b, dict) or set(b) - {"schemaVersion", "code", "machine", "version", "capabilities"}:
            raise ValueError
        if b.get("schemaVersion") != CONTRACT_VERSION:
            return err("Unsupported Relay contract version.", 400)
        out = ctx(request).relays.enroll(str(b.get("code") or ""), str(b.get("machine") or ""),
                                         str(b.get("version") or ""), list(b.get("capabilities") or []))
    except (ValueError, RuntimeError, json.JSONDecodeError):
        return err("Enrollment code is invalid, expired, or already used.", 400)
    ctx(request).identity.audit("relay-enrollment", "relay.enrollment.use", f"Relay {out['name']}",
                                f"id={out['relayId']}; machine={str(b.get('machine') or '')[:128]}; pending approval")
    return ok(out)


def _selected_components(c, relay_id: str):
    horizon = []
    for comp in c.components_store.list():
        if not comp.get("enabled"):
            continue
        if comp["kind"] == "cs":
            horizon.append(comp)
            continue
        for profile, kind in PROFILE_KIND.items():
            if comp["kind"] != kind:
                continue
            owner = c.relays.owner(int(comp["id"]), profile, comp.get("env"))
            if owner is not None and owner["relay_id"] == relay_id:
                yield comp, profile
    by_pod = {}
    for comp in horizon:
        host = str(comp["host"]).lower()
        known = c.collectors.host_pod.get(host)  # the last poll knows the pod first, so one collector reads it
        key = str((known[0] if known else None) or comp.get("podFoundId") or "server:" + host).lower()
        by_pod.setdefault(key, []).append(comp)
    for pod_id, members in by_pod.items():
        hosts = [str(x["host"]).lower() for x in members]
        primary = c.collectors.primary(pod_id, hosts)
        comp = next((x for x in members if str(x["host"]).lower() == primary), members[0])
        owner = c.relays.owner(int(comp["id"]), "horizon", comp.get("env"))
        if owner is not None and owner["relay_id"] == relay_id:
            yield comp, "horizon"
    for entry in c.infra.dell_ome.entries():
        if not entry.get("enabled"):
            continue
        key = "ome:" + entry["id"]
        owner = c.relays.owner(key, "dell-ome", entry.get("env"))
        if owner is None or owner["relay_id"] != relay_id:
            continue
        from urllib.parse import urlsplit
        parsed = urlsplit(entry["baseUrl"])
        yield {"id": key, "host": parsed.hostname, "port": parsed.port or 443,
               "updatedUtc": 0, "relaySource": entry}, "dell-ome"
    if c.events_db is not None and c.events_db.active():
        twice = c.events_db_sources.duplicates()
        for source in c.events_db_sources.list():
            if not source.get("enabled") or source.get("credentialSetId") is None or source["id"] in twice:
                continue
            owner = c.relays.owner(source["id"], "events-db", source.get("environment"))
            if owner is None or owner["relay_id"] != relay_id or not _relay_version_ok(owner.get("relay_version")):
                continue
            yield {"id": source["id"], "host": None, "port": None, "updatedUtc": source.get("updatedUtc") or 0,
                   "relaySource": source}, "events-db"


def _queue_due(c, relay_id: str):
    now = int(time.time())
    for comp, profile in _selected_components(c, relay_id):
        if not c.relays.job_due(relay_id, comp["id"], profile):
            continue
        job_id = uuid.uuid4().hex
        source = comp.get("relaySource") if profile == "events-db" else None
        payload = validate_job({
            "schemaVersion": CONTRACT_VERSION, "jobId": job_id, "profile": profile, "componentId": str(comp["id"]),
            "target": _events_target(source) if source else {"host": comp["host"], "port": comp["port"]},
            "credentialVersion": str(comp.get("updatedUtc") or 0), "deadlineUtc": now + 300,
            "limits": {"timeoutSeconds": 300, "maxRows": 10_000, "maxBytes": MAX_BODY_BYTES},
            **({"events": {"cursorEventId": c.events_db.relay_cursor(source), "maxEvents": 500}} if source else {}),
        })
        # queue_job owns the durable id; keep the same id in the signed contract.
        c.relays.queue_job(relay_id, comp["id"], profile, payload)


def _job_is_owned(c, relay_id: str, job: dict) -> bool:
    key, profile = str(job.get("componentId") or ""), str(job.get("profile") or "")
    if profile == "events-db":
        try:
            source = c.events_db_sources.get(int(key)) if c.events_db_sources else None
        except (TypeError, ValueError):
            source = None
        owner = None if source is None else c.relays.owner(source["id"], profile, source.get("environment"))
        if owner is not None and not _relay_version_ok(owner.get("relay_version")):
            owner = None
    elif profile == "dell-ome" and key.startswith("ome:"):
        entry = c.infra.dell_ome._entry(key[4:])  # noqa: SLF001 - bounded control-plane lookup
        owner = None if entry is None else c.relays.owner(key, profile, entry.get("env"))
    else:
        try:
            component = c.components_store.get(int(key))
        except (TypeError, ValueError):
            component = None
        owner = None if component is None else c.relays.owner(component["id"], profile, component.get("env"))
    return owner is not None and owner["relay_id"] == relay_id


def _cancel_unowned(c, profile: str) -> None:
    """After a route change: jobs (they carry credentials) stop at once for a Relay that lost the route. Every other job goes on."""
    for job in c.relays.pending_jobs(profile):
        if not _job_is_owned(c, job["relayId"], job):
            c.relays.cancel_job(job["jobId"], job["relayId"])


@router.post("/api/relay/agent/lease")
async def agent_lease(request: Request):
    relay_id, b, failure = await _agent_json(request)
    if failure:
        return failure
    c = ctx(request)
    c.relays.cleanup()
    _queue_due(c, relay_id)
    leased = c.relays.lease(relay_id, int(b.get("limit") or 4))
    jobs = []
    for job in leased:
        if _job_is_owned(c, relay_id, job):
            jobs.append(job)
        else:
            c.relays.cancel_job(job["jobId"], relay_id)
    credentials = []
    for job in jobs:
        if job["profile"] == "events-db":
            try:
                source = c.events_db_sources.get(int(job["componentId"])) if c.events_db_sources else None
            except (TypeError, ValueError):
                source = None
            if source and source.get("credentialSetId") is not None:
                pair, note = c.directory_components.credential_for({"credentialSetId": source["credentialSetId"]})
                cred = None if pair is None else (pair[0], pair[1], "Events DB SQL credential set")
            else:
                cred, note = None, "Relay-owned Events DB requires an explicit SQL credential set."
        elif job["profile"] == "dell-ome" and str(job["componentId"]).startswith("ome:"):
            entry = c.infra.dell_ome._entry(str(job["componentId"])[4:])  # noqa: SLF001 - same bounded control-plane service
            pair, note = c.infra.dell_ome._credential(entry.get("credentialSetId")) if entry else (None, "Dell OME was removed.")  # noqa: SLF001
            cred = None if pair is None else (pair[0], pair[1], "Dell OME credential set")
        else:
            try:
                comp = c.components_store.get(int(job["componentId"]))
            except (TypeError, ValueError):
                comp = None
            cred, note = c.directory_components.credential_for(comp) if comp else (None, "Component was removed.")
        if cred:
            credentials.append({"componentId": job["componentId"], "credentialVersion": job["credentialVersion"],
                                "username": cred[0], "password": cred[1]})
        elif note:
            job["credentialError"] = note[:300]
    return ok({"schemaVersion": CONTRACT_VERSION, "jobs": jobs, "credentials": credentials,
               "serverUtc": int(time.time())})


@router.post("/api/relay/agent/results")
async def agent_results(request: Request):
    relay_id, b, failure = await _agent_json(request)
    if failure:
        return failure
    raw_results = b.get("results")
    if not isinstance(raw_results, list) or len(raw_results) > 20:
        return err("Results must be an array of at most 20 items.", 400)
    accepted, duplicate, rejected = 0, 0, []
    for value in raw_results:
        # One refused result (its lease ran out during an outage, or its route moved) must not hold back the others: the Relay
        # drops everything this answer covers, and the job is collected again.
        try:
            result = validate_result(value)
            if not _job_is_owned(ctx(request), relay_id, result):
                raise ValueError("Relay no longer owns this collection route.")
            if ctx(request).relays.record_result(relay_id, result):
                accepted += 1
                ctx(request).identity.audit(f"relay:{relay_id}", "relay.result.accept", f"Relay result {result['sampleId']}",
                                            f"job={result['jobId']}; component={result['componentId']}; profile={result['profile']}; ok={result['ok']}")
            else:
                duplicate += 1
        except (ValueError, TypeError, OverflowError) as ex:
            sample = str(value.get("sampleId") or "")[:128] if isinstance(value, dict) else ""
            rejected.append({"sampleId": sample, "reason": str(ex)[:200]})
            ctx(request).identity.audit(f"relay:{relay_id}", "relay.result.reject", "Nova Hub Relay",
                                        f"metadata rejected: {str(ex)[:200]}")
    return ok({"accepted": accepted, "duplicate": duplicate, "rejected": rejected})
