"""Fixed read-only Relay adapters. No job can supply a path, URL, query or command."""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json
import time
from urllib.parse import quote

import httpx

from .contracts import MAX_BODY_BYTES, MAX_RESULT_ROWS, ContractError, validate_job

HORIZON_PATHS = (
    "/rest/monitor/v6/connection-servers",
    "/rest/monitor/v5/gateways",
    "/rest/monitor/v5/virtual-centers",
    "/rest/monitor/v2/desktop-pools",
)
UAG_PATH = "/rest/v1/monitor/stats"


def _origin(target):
    host, port = target["host"], int(target["port"])
    return f"https://{host}" + (f":{port}" if port != 443 else "")


def _credential(value):
    if not isinstance(value, dict):
        raise ContractError("The job has no credential.")
    user, password = str(value.get("username") or ""), str(value.get("password") or "")
    if not user or not password:
        raise ContractError("The job has no credential.")
    return user, password


async def _json(client, method, url, max_bytes, **kwargs):
    chunks, total = [], 0
    async with client.stream(method, url, **kwargs) as response:
        if response.status_code >= 400:
            raise RuntimeError(f"Target answered HTTP {response.status_code}.")
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError("Target response exceeded the job byte limit.")
            chunks.append(chunk)
    try:
        return json.loads(b"".join(chunks) or b"null")
    except ValueError as ex:
        raise RuntimeError("Target response was not valid JSON.") from ex


def _rows(value):
    if isinstance(value, list):
        return len(value)
    if isinstance(value, dict):
        for key in ("value", "items", "results"):
            if isinstance(value.get(key), list):
                return len(value[key])
    return 0


async def horizon(job, credential, transport=None):
    user, password = _credential(credential)
    domain = ""
    if "\\" in user:
        domain, user = user.split("\\", 1)
    origin, limits = _origin(job["target"]), job["limits"]
    from ..clock import DisplayClock
    from ..horizon.broker import HorizonBrokerClient
    from ..options import bind, reach_template
    from ..reach.capacity import ReachCapacityService
    from ..reach.collector import CYCLE_MEMO, wrap_source
    from ..reach.core import Target
    from ..reach.infra import ReachInfraService
    from ..reach.monitor_source import HorizonMonitorSource
    broker = HorizonBrokerClient(bypass_cert=False, timeout=limits["timeoutSeconds"], transport=transport)
    ok, token, error = await broker.login(origin, domain, user, password)
    if not ok or not token:
        raise RuntimeError(error or "Horizon did not return an access token.")
    memo = CYCLE_MEMO.set({})
    try:
        reach = bind(reach_template(), {})
        reach.RequestTimeoutSeconds = limits["timeoutSeconds"]
        clock = DisplayClock.from_options(reach)
        source = HorizonMonitorSource(reach, bypass_cert=False, transport=transport)
        infra, capacity = ReachInfraService(source, reach, clock), ReachCapacityService(source, reach, clock)
        wrap_source(infra)
        wrap_source(capacity)
        fed = await broker.get_cpa_federation(origin, token)
        local_id = fed.get("localPodId")
        local = next((p for p in fed.get("pods") or [] if p.get("localPod")), None)
        if local is None and local_id:
            local = next((p for p in fed.get("pods") or [] if p.get("id") == local_id), None)
        host = job["target"]["host"]
        target = Target((local or {}).get("id") or f"server:{host}", (local or {}).get("name") or host, True, origin, token)
        health, inventory = await asyncio.gather(infra.build_pod(target), capacity.build_pod(target))
        out = {"infra": health, "capacity": inventory}
        encoded = json.dumps(out, separators=(",", ":")).encode()
        if len(encoded) > limits["maxBytes"]:
            raise RuntimeError("Horizon result exceeded the job byte limit.")
        return out
    finally:
        CYCLE_MEMO.reset(memo)
        try:
            await broker.logout(origin, token)
        except Exception:  # noqa: BLE001 - logout never hides a completed bounded read
            pass


async def uag(job, credential, transport=None):
    user, password = _credential(credential)
    raw = base64.b64encode(f"{user}:{password}".encode()).decode()
    kw = {"transport": transport} if transport is not None else {"verify": True}
    async with httpx.AsyncClient(timeout=job["limits"]["timeoutSeconds"], follow_redirects=False, **kw) as client:
        return await _json(client, "GET", _origin(job["target"]) + UAG_PATH, job["limits"]["maxBytes"],
                           headers={"Accept": "application/json", "Authorization": "Basic " + raw})


async def vcenter(job, credential, transport=None):
    user, password = _credential(credential)
    from ..reach.vc_direct import read_vcenter
    return await read_vcenter(_origin(job["target"]) + "/sdk", user, password, host=job["target"]["host"],
                              transport=transport, timeout=job["limits"]["timeoutSeconds"])


async def dell_ome(job, credential, transport=None):
    user, password = _credential(credential)
    from ..reach.dell_ome import read_ome
    return await read_ome(_origin(job["target"]), user, password, names=[], serials=[], transport=transport,
                          timeout=job["limits"]["timeoutSeconds"])


async def events_db(job, credential, runner=None):
    user, password = _credential(credential)
    target = job["target"]
    database, prefix = str(target.get("database") or ""), str(target.get("tablePrefix") or "")
    if not database or not prefix:
        raise ContractError("Events DB jobs require database and tablePrefix.")
    from ..eventsdb.reader import MAX_SPAN_IDS, OVERLAP_IDS, Reader, q_data, q_events, q_max
    server = target["host"]
    if target.get("instance"):
        server += "\\" + target["instance"]
    elif int(target["port"]) != 1433:
        server += f",{target['port']}"
    source = {"server": server,
              "database": database, "prefix": prefix}
    reader = Reader(source, (user, password), runner)
    top_rows = await asyncio.to_thread(reader.select, q_max(prefix))
    top = int((top_rows or [{}])[0].get("EventID") or 0)
    if job["events"] is None:
        return {"lastEventId": top, "database": database}
    cursor = job["events"]["cursorEventId"]
    if cursor is None:
        return {"lastEventId": top, "fromEventId": top, "toEventId": top, "database": database, "events": [], "data": []}
    lo, hi = max(0, cursor - OVERLAP_IDS), min(top, cursor + MAX_SPAN_IDS)
    events, data = [], []
    if hi > lo:
        cap = int(job["events"]["maxEvents"])
        events = await asyncio.to_thread(reader.select, q_events(prefix, lo, hi, cap))
        if len(events) >= cap:
            hi = int(events[-1]["EventID"])
        data = await asyncio.to_thread(reader.select, q_data(prefix, lo, hi))
    if len(events) + len(data) > min(MAX_RESULT_ROWS, job["limits"]["maxRows"]):
        raise RuntimeError("Events DB result exceeded the job row limit.")
    payload = {"lastEventId": top, "fromEventId": lo, "toEventId": max(hi, cursor),
               "database": database, "events": events, "data": data}
    if len(json.dumps(payload, separators=(",", ":")).encode()) > job["limits"]["maxBytes"]:
        raise RuntimeError("Events DB result exceeded the job byte limit.")
    return payload


class AdapterRegistry:
    def __init__(self, *, http_transport=None, events_runner=None, now=time.time):
        self.http_transport, self.events_runner, self.now = http_transport, events_runner, now

    async def run(self, raw_job, credential):
        job = validate_job(raw_job)
        if int(job["deadlineUtc"]) < int(self.now()):
            raise ContractError("Job deadline has passed.")
        fn = {"horizon": horizon, "uag": uag, "vcenter": vcenter, "dell-ome": dell_ome, "events-db": events_db}[job["profile"]]
        if job["profile"] == "events-db":
            work = fn(job, credential, self.events_runner)
        else:
            work = fn(job, credential, self.http_transport)
        return await asyncio.wait_for(work, timeout=job["limits"]["timeoutSeconds"])


def result_for(job, ok, started, payload=None, error=None):
    message = str(error or "").replace("\r", " ").replace("\n", " ")[:500] or None
    return {"schemaVersion": "1.0", "sampleId": f"{job['jobId']}:{int(started * 1000)}", "jobId": job["jobId"],
            "profile": job["profile"], "componentId": job["componentId"],
            "collectedUtc": int(time.time() * 1000), "ok": bool(ok),
            "durationMs": min(300_000, max(0, int((time.monotonic() - started) * 1000))),
            "payload": payload if ok else None, "errorCode": None if ok else type(error).__name__[:64],
            "errorMessage": None if ok else message}
