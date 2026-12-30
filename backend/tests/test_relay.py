"""Nova Hub Relay: signed requests, the offline queue, what the Hub keeps, and routes per environment."""
from __future__ import annotations

import asyncio
import os
import sqlite3
import time
import unittest
import uuid

import httpx

from hhd.relay.client import RelayClient
from hhd.relay.contracts import CONTRACT_VERSION, ContractError, json_bytes, signature, validate_job
from hhd.relay.runner import RelayRunner
from hhd.relay.state import RelayState
from hhd.routes import relay as routes

from .support import HubCase, PlainProtector

DAY = 86_400


class RelayCase(HubCase):
    def setUp(self):
        super().setUp()
        self.skew = 0
        self.ctx.relays.clock = lambda: int((time.time() + self.skew) * 1000)

    def sql(self, text, *args):
        c = sqlite3.connect(self.ctx.relays.path)
        try:
            out = c.execute(text, args).fetchall()
            c.commit()
            return out
        finally:
            c.close()

    def count(self, table):
        return self.sql(f"SELECT COUNT(*) FROM {table}")[0][0]

    def lease(self, rid):
        routes._queue_due(self.ctx, rid)
        return self.ctx.relays.lease(rid)

    def result(self, job, payload=None, ok=True):
        return {"schemaVersion": CONTRACT_VERSION, "sampleId": uuid.uuid4().hex, "jobId": job["jobId"], "profile": job["profile"],
                "componentId": job["componentId"], "collectedUtc": self.ctx.relays.clock(), "ok": ok, "durationMs": 5,
                "payload": payload if ok else None, "errorCode": None if ok else "error", "errorMessage": None if ok else "No answer."}


class Protocol(RelayCase):
    def setUp(self):
        super().setUp()
        self.rid = self.relay("edge")
        self.key, self.http, self.seq = self.ctx.relays.key(self.rid), self.client(), 0

    def call(self, path="/api/relay/agent/lease", body=None, *, key=None, at=None, nonce=None, seq=None):
        self.seq += 1
        raw, at = json_bytes(body or {}), int(at or time.time())
        nonce, seq = nonce or uuid.uuid4().hex, seq or self.seq
        return self.http.post(path, content=raw, headers={
            "X-Relay-Id": self.rid, "X-Relay-Timestamp": str(at), "X-Relay-Nonce": nonce, "X-Relay-Sequence": str(seq),
            "X-Relay-Signature": signature(key or self.key, "POST", path, self.rid, at, nonce, seq, raw)}).status_code

    def test_signed_request_is_accepted(self):
        self.assertEqual(self.call(), 200)

    def test_bad_requests_are_refused(self):
        self.assertEqual(self.call(key=b"z" * 32), 401)
        self.assertEqual(self.call(at=time.time() - 3600), 401)

    def test_replays_are_refused(self):
        self.assertEqual(self.call(nonce="n" * 20, seq=5), 200)
        self.assertEqual(self.call(nonce="n" * 20, seq=6), 401)
        self.assertEqual(self.call(seq=5), 401)

    def test_revoked_relay_is_refused(self):
        self.ctx.relays.revoke(self.rid, "test")
        self.assertEqual(self.call(), 401)

    def test_enrollment_code_works_once(self):
        code = self.ctx.relays.create_enrollment("second", "outbound", None, "test")["code"]
        self.ctx.relays.enroll(code, "server", "1.1.1", [])
        with self.assertRaises(ValueError):
            self.ctx.relays.enroll(code, "server", "1.1.1", [])

    def test_job_with_an_unknown_field_is_refused(self):
        self.component("gw1")
        self.ctx.relays.save_assignment(self.rid, "uag", "test", environment="Prod")
        job = self.lease(self.rid)[0]
        validate_job(job)
        with self.assertRaises(ContractError):
            validate_job(dict(job, command="whoami"))


class OfflineQueue(RelayCase):
    """The real Relay client, queue and runner against the real Hub; only the collection is simulated."""

    def setUp(self):
        super().setUp()
        case = self

        class Net(httpx.AsyncBaseTransport):
            hub, down = httpx.ASGITransport(app=self.app), False

            async def handle_async_request(self, request):
                if self.down and request.url.path.endswith("/results"):
                    raise httpx.ConnectError("hub down")
                return await self.hub.handle_async_request(request)

        class Collect:
            async def run(self, job, credential):
                case.collected += 1
                return {"blob": "x" * case.size}
        self.net, self.size, self.collected = Net(), 10, 0
        self.state = RelayState(os.path.join(self.tmp, "relay"), PlainProtector())
        client = RelayClient(self.state, transport=self.net)
        self.runner = RelayRunner(self.state, client=client, adapters=Collect())
        code = self.ctx.relays.create_enrollment("edge", "outbound", None, "test")["code"]
        asyncio.run(client.enroll("https://hub.example.com", code, "server", "1.1.1"))
        self.rid = self.state.view()["relayId"]
        self.ctx.relays.approve(self.rid, "test")
        self.ids = [self.component(f"gw{i}") for i in range(3)]
        self.ctx.relays.save_assignment(self.rid, "uag", "test", environment="Prod")

    def cycle(self):
        return asyncio.run(self.runner.cycle())

    def outage(self):
        self.net.down = True
        with self.assertRaises(httpx.ConnectError):
            self.cycle()
        self.net.down = False

    def test_collecting_goes_on_after_a_long_outage(self):
        self.cycle()
        self.skew += 400
        self.outage()
        self.assertEqual(self.state.queue_depth(), 3)    # nothing is lost while the Hub is away
        self.skew += 420                                 # the leases run out
        before = self.collected
        self.assertEqual(self.cycle(), {"jobs": 3, "results": 3, "queueDepth": 0})
        self.assertEqual(self.collected - before, 3)

    def test_a_short_outage_loses_nothing(self):
        self.outage()
        self.skew += 60
        self.cycle()
        self.assertEqual(self.state.queue_depth(), 0)
        self.assertEqual(self.collected, 3)
        self.assertTrue(all(self.ctx.relays.last_good(i, "uag") for i in self.ids))

    def test_waiting_results_over_2_mb_are_sent_in_parts(self):
        self.size = 900_000
        self.outage()
        for _ in range(3):
            self.cycle()
        self.assertEqual(self.state.queue_depth(), 0)
        self.assertEqual(len(self.ctx.relays.last_good(self.ids[2], "uag")["payload"]["blob"]), 900_000)

    def test_one_result_that_is_too_large_does_not_block_the_queue(self):
        self.size = 3_000_000
        self.cycle()
        self.assertEqual(self.state.queue_depth(), 0)
        self.size = 10
        self.skew += 400
        self.cycle()
        self.assertTrue(all(self.ctx.relays.last_good(i, "uag") for i in self.ids))


class Storage(RelayCase):
    def setUp(self):
        super().setUp()
        self.rid, self.cid = self.relay("edge"), self.component("gw1")
        self.ctx.relays.save_assignment(self.rid, "uag", "test", environment="Prod")

    def collect(self, **kw):
        job = self.lease(self.rid)[0]
        self.assertTrue(self.ctx.relays.record_result(self.rid, self.result(job, {"n": 1}, **kw)))

    def test_collected_data_is_stored_once(self):
        self.collect()
        self.assertEqual(self.sql("SELECT payload_json FROM relay_results"), [(None,)])
        self.assertEqual(self.ctx.relays.last_good(self.cid, "uag")["payload"], {"n": 1})

    def test_old_records_go_and_last_good_data_stays(self):
        self.collect()
        self.skew += 8 * DAY
        self.collect(ok=False)
        self.ctx.relays.cleanup()
        self.assertEqual((self.count("relay_results"), self.count("relay_jobs")), (1, 1))
        self.assertEqual(self.ctx.relays.last_good(self.cid, "uag")["payload"], {"n": 1})

    def test_cleanup_keeps_waiting_jobs(self):
        self.lease(self.rid)
        self.skew += 30 * DAY
        self.ctx.relays.cleanup()
        self.assertEqual(self.count("relay_jobs"), 1)

    def test_backlog_of_an_older_version_is_cleared(self):
        now = self.ctx.relays.clock()
        for i in range(120):
            self.sql("INSERT INTO relay_results VALUES(?,?,?,?,?,?,?,?,1,?,NULL,NULL)", f"s{i}", f"j{i}", self.rid, self.cid, "uag", "1.0",
                     now, now - (30 * DAY * 1000 if i < 60 else 0), '{"old":1}')
        for _ in range(5):
            self.ctx.relays.cleanup()
        self.assertEqual(self.count("relay_results"), 60)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM relay_results WHERE payload_json IS NOT NULL"), [(0,)])

    def test_the_hub_cleans_up_when_a_relay_asks_for_work(self):
        self.collect()
        self.skew += 8 * DAY
        http, body, at, nonce = self.client(), b"{}", int(time.time()), uuid.uuid4().hex
        path = "/api/relay/agent/lease"
        r = http.post(path, content=body, headers={
            "X-Relay-Id": self.rid, "X-Relay-Timestamp": str(at), "X-Relay-Nonce": nonce, "X-Relay-Sequence": "1",
            "X-Relay-Signature": signature(self.ctx.relays.key(self.rid), "POST", path, self.rid, at, nonce, 1, body)})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.count("relay_results"), 0)

    def test_deleted_component_leaves_nothing(self):
        self.collect()
        self.assertEqual(self.admin().delete(f"/api/monitoring/components/{self.cid}").status_code, 200)
        self.assertEqual([self.count(t) for t in ("relay_results", "relay_jobs", "relay_last_good")], [0, 0, 0])

    def test_removed_dell_ome_leaves_nothing(self):
        http = self.admin()
        rows = [{"name": n, "enabled": False} for n in ("ome1", "ome2")]
        self.assertEqual(http.put("/api/app/dell-ome", json={"omes": rows}).status_code, 200)
        saved = self.ctx.infra.dell_ome.entries()
        for e in saved:
            self.sql("INSERT INTO relay_last_good VALUES(?,?,?,?,1,1,'{}')", "ome:" + e["id"], "dell-ome", self.rid, "s" + e["id"])
        keep = {"id": saved[1]["id"], "name": "ome2", "enabled": False}
        self.assertEqual(http.put("/api/app/dell-ome", json={"omes": [keep]}).status_code, 200)
        self.assertEqual(self.sql("SELECT component_id FROM relay_last_good"), [("ome:" + saved[1]["id"],)])

    def test_deleted_relay_keeps_last_good_data(self):
        self.collect()
        self.ctx.relays.revoke(self.rid, "test")
        self.ctx.relays.delete(self.rid)
        self.assertEqual([self.count(t) for t in ("relay_results", "relay_jobs", "relay_last_good")], [0, 0, 1])


class Environments(RelayCase):
    def setUp(self):
        super().setUp()
        self.http = self.admin()
        self.a, self.b = self.relay("a"), self.relay("b")
        self.prod, self.test = self.component("gw1", "Prod"), self.component("gw2", "Test")

    def route(self, relay_id, **target):
        r = self.http.put("/api/relay/assignments", json={"relayId": relay_id, "profile": "uag", **target})
        self.assertEqual(r.status_code, 200, r.text)

    def jobs(self):
        return {(r, c): s for r, c, s in self.sql("SELECT relay_id,component_id,status FROM relay_jobs")}

    def test_removing_a_relay_from_one_environment_leaves_the_others(self):
        self.route(self.a, environment="Prod")
        self.route(self.a, environment="Test")
        self.lease(self.a)
        self.route("", environment="Prod")
        self.assertEqual(self.jobs(), {(self.a, self.prod): "cancelled", (self.a, self.test): "leased"})

    def test_moving_one_environment_to_another_relay_leaves_the_others(self):
        self.route(self.a, environment="Prod")
        self.route(self.a, environment="Test")
        self.lease(self.a)
        self.route(self.b, environment="Prod")
        self.assertEqual(self.jobs(), {(self.a, self.prod): "cancelled", (self.a, self.test): "leased"})

    def test_a_component_with_its_own_relay_is_not_affected(self):
        self.route(self.b, componentId=self.prod)
        self.route(self.a, environment="Prod")
        self.lease(self.b)
        self.route("", environment="Prod")
        self.assertEqual(self.jobs(), {(self.b, self.prod): "leased"})

    def test_turning_a_route_off_cancels_its_jobs(self):
        self.route(self.a, environment="Prod")
        self.lease(self.a)
        self.route(self.a, environment="Prod", enabled=False)
        self.assertEqual(self.jobs(), {(self.a, self.prod): "cancelled"})


if __name__ == "__main__":
    unittest.main()
