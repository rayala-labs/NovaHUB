"""Nova Hub Relay worker and local command-line entry point."""
from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import socket
import sys
import time

from ..security.secrets import DpapiSecretProtector
from .adapters import AdapterRegistry, result_for
from .client import HubRefused, RelayClient
from .contracts import MAX_BODY_BYTES, MAX_CONCURRENCY, MAX_QUEUE_ITEMS, ContractError, json_bytes, validate_job, validate_result
from .state import RelayState

log = logging.getLogger("hhd.relay")
VERSION = "1.1.1"
DEFAULT_DATA = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "NovaHubRelay")


def upload_size(rows) -> int:
    return len(json_bytes({"results": rows}))


class RelayRunner:
    def __init__(self, state, client=None, adapters=None, *, now=time.time):
        self.state = state
        self.client = client or RelayClient(state)
        self.adapters = adapters or AdapterRegistry(now=now)
        self.now = now
        self.dropped = 0

    @staticmethod
    def _credentials(response):
        out = {}
        for value in response.get("credentials") or []:
            if not isinstance(value, dict):
                continue
            key = (str(value.get("componentId") or ""), str(value.get("credentialVersion") or ""))
            out[key] = {"username": str(value.get("username") or ""), "password": str(value.get("password") or "")}
        return out

    async def _job(self, raw, credentials):
        started = time.monotonic()
        try:
            job = validate_job(raw)
            cred = credentials.get((job["componentId"], job["credentialVersion"]))
            payload = await self.adapters.run(job, cred)
            result = validate_result(result_for(job, True, started, payload=payload))
            if upload_size([result]) > MAX_BODY_BYTES:
                raise ContractError("The collected data is too large to send to the Hub.")
            return result
        except Exception as ex:  # noqa: BLE001 - converted to bounded result, no traceback or body logging
            job = raw if isinstance(raw, dict) else {}
            safe = str(ex)
            for cred in credentials.values():
                for secret in (cred.get("username"), cred.get("password")):
                    if secret:
                        safe = safe.replace(secret, "***")
            fallback = {"jobId": str(job.get("jobId") or "invalid"), "profile": str(job.get("profile") or "horizon"),
                        "componentId": str(job.get("componentId") or "invalid")}
            try:
                return validate_result(result_for(fallback, False, started, error=RuntimeError(safe[:500])))
            except ValueError:
                log.warning("A job from the Hub was not valid and was skipped.")
                return None

    def _drop(self, row, why):
        """A result the Hub will never take must not block the queue. The Hub hands the job out again."""
        self.dropped += 1
        log.warning("Relay result %s was dropped: %s", str(row.get("sampleId"))[:128], str(why)[:200])
        self.state.acknowledge([row.get("sampleId")])

    async def flush(self):
        rows = self.state.queued(20)
        while len(rows) > 1 and upload_size(rows) > MAX_BODY_BYTES:
            rows = rows[:len(rows) // 2]
        if not rows:
            return 0
        if upload_size(rows) > MAX_BODY_BYTES:
            self._drop(rows[0], "too large to send")
            return 0
        try:
            await self._send(rows)
        except HubRefused as ex:
            if len(rows) == 1:
                self._drop(rows[0], ex)
                return 0
            for row in rows:  # a Hub that refuses the whole batch: find the ones it does not take
                try:
                    await self._send([row])
                except HubRefused as one:
                    self._drop(row, one)
        return len(rows)

    async def _send(self, rows):
        answer = await self.client.upload(rows)
        rejected = answer.get("rejected") if isinstance(answer, dict) else None
        for item in rejected if isinstance(rejected, list) else []:
            self.dropped += 1
            log.warning("The Hub refused Relay result: %s", str(item)[:300])
        self.state.acknowledge([r.get("sampleId") for r in rows])

    async def cycle(self):
        if not self.state.configured():
            raise RuntimeError("Relay is not enrolled.")
        self.dropped = 0
        await self.flush()
        if self.state.queue_depth() >= MAX_QUEUE_ITEMS:
            raise RuntimeError("Relay offline queue is full.")
        leased = await self.client.lease()
        jobs = leased.get("jobs") or []
        if not isinstance(jobs, list) or len(jobs) > MAX_CONCURRENCY:
            raise RuntimeError("Hub returned an invalid job lease.")
        credentials = self._credentials(leased)
        try:
            results = [r for r in await asyncio.gather(*[self._job(job, credentials) for job in jobs]) if r is not None]
        finally:
            for value in credentials.values():
                value["username"] = value["password"] = ""
        for result in results:
            self.state.enqueue(result)
        if results:
            await self.flush()
        self.state.update_status(status="active", cycle_utc=int(self.now() * 1000),
                                 error=f"{self.dropped} result(s) not taken by the Hub; collected again." if self.dropped else None)
        return {"jobs": len(jobs), "results": len(results), "queueDepth": self.state.queue_depth()}

    async def local_request(self):
        """Enrollment asked for by a local administrator (NovaHubRelay enroll). True when one was handled."""
        req = self.state.take_request()
        if req is None:
            return False
        error, code = None, str(req.get("code") or "")
        try:
            await self.client.enroll(req.get("hub"), code, socket.getfqdn(), VERSION, req.get("hubSha256"))
        except Exception as ex:  # noqa: BLE001 - reported to the waiting administrator
            error = str(ex) or type(ex).__name__
            if code:
                error = error.replace(code, "***")
        self.state.save_answer(req["id"], error)
        return True

    async def _wait(self, stop, seconds):
        """Sleeps, but wakes within 2 seconds for a stop or a local enrollment request."""
        end = time.monotonic() + seconds
        while not stop.is_set() and time.monotonic() < end and not os.path.isfile(self.state.request_path):
            try:
                await asyncio.wait_for(stop.wait(), timeout=2)
            except asyncio.TimeoutError:
                pass

    async def run(self, stop=None):
        stop = stop or asyncio.Event()
        delay = 15
        while not stop.is_set():
            try:
                await self.local_request()
                await self.cycle()
                delay = 30
            except PermissionError as ex:
                self.state.update_status(status="auth-failed", cycle_utc=int(self.now() * 1000), error=str(ex))
                delay = min(300, max(30, delay * 2))
            except Exception as ex:  # noqa: BLE001 - service keeps its bounded queue and retries
                self.state.update_status(status="offline", cycle_utc=int(self.now() * 1000), error=str(ex)[:500])
                delay = min(300, max(15, delay * 2))
            await self._wait(stop, delay)


def ask_service(state, hub, code, hub_sha256=None, wait=90, sleep=time.sleep):
    """Hands the enrollment to the running service and waits for its answer. Returns None, or the error text."""
    hub, pin = RelayClient.hub_url(hub), RelayClient.hub_pin(hub_sha256)
    rid = state.put_request({"hub": hub, "code": str(code).strip(), "hubSha256": pin})
    try:
        for _ in range(wait):
            got = state.answer(rid)
            if got is not None:
                return got.get("error")
            sleep(1)
        return "The NovaHubRelay service did not answer. Check that it is running."
    finally:
        state.drop_request()


def build(folder=DEFAULT_DATA):
    state = RelayState(folder, DpapiSecretProtector())
    return state, RelayRunner(state)


def main(argv=None):  # pragma: no cover - thin Windows entry point
    p = argparse.ArgumentParser(prog="NovaHubRelay")
    p.add_argument("--data-dir", default=DEFAULT_DATA)
    sub = p.add_subparsers(dest="command", required=True)
    en = sub.add_parser("enroll")
    en.add_argument("--hub", required=True)
    en.add_argument("--hub-sha256", help="SHA-256 of the Hub certificate, when Windows does not trust it")
    sub.add_parser("once")
    sub.add_parser("run")
    sub.add_parser("status")
    args = p.parse_args(argv)
    state = RelayState(args.data_dir, DpapiSecretProtector())
    if args.command == "status":
        print(state.view())
        return 0
    if args.command == "enroll":
        try:
            error = ask_service(state, args.hub, getpass.getpass("Enrollment code: "), args.hub_sha256)
        except (OSError, ValueError) as ex:
            error = str(ex)
        print(f"Not enrolled: {error}" if error else "Relay enrolled; approval is pending in Nova Hub.")
        return 1 if error else 0
    runner = RelayRunner(state)
    if args.command == "once":
        print(asyncio.run(runner.cycle()))
        return 0
    asyncio.run(runner.run())
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
