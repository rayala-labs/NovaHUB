"""Every pod, event and host counts once, whoever collects it: one Relay, several Relays, the Hub itself, or a mix."""
from __future__ import annotations

import asyncio
import copy
import time
import unittest
from unittest.mock import patch

from hhd.eventsdb.reader import EventsDbService
from hhd.reach.alarms import AlarmCredential, new_obs
from hhd.reach.capacity_model import build as capacity_model
from hhd.routes import reach

from .test_relay import RelayCase

POD = "11111111-aaaa-4bbb-8ccc-222222222222"


class Broker:
    """Stands in for the Hub's own Horizon sign-in and counts how often it is used."""

    def __init__(self, pods, up=True):
        self.pods, self.up, self.logins = pods, up, []

    async def login(self, server, _cred):
        self.logins.append(server)
        return (True, "token", None) if self.up else (False, None, "not reachable")

    async def logout(self, _server, _token):
        pass

    async def local_pod(self, server, _token):
        return self.pods.get(server.split("//")[1].split(".")[0])


class Direct:
    """The Hub's own pod read."""

    def __init__(self, case, part):
        self.case, self.part = case, part

    async def build_pod(self, t):
        self.case.direct_reads += self.part == "infra"
        return copy.deepcopy(self.case.payload(t.pod_id, t.pod_name)[self.part])


class Pages(Direct):
    """The pod reads behind a page, for the pods the Hub reads itself."""

    def __init__(self, case, part, real):
        super().__init__(case, part)
        self.real = real

    def __getattr__(self, name):
        return getattr(self.real, name)

    async def build(self, targets):
        return {"generatedAtCt": "", "timeZoneLabel": "", "level": "ok", "pods": [await self.build_pod(t) for t in targets], "healthScore": None}


class Pods(RelayCase):
    def setUp(self):
        super().setUp()
        self.direct_reads = 0
        self.cs = {n: self.connection_server(n) for n in ("cs1", "cs2")}

    def connection_server(self, name, env="Prod"):
        row = self.ctx.components_store.create({"kind": "cs", "name": name, "url": f"https://{name}.example.com", "env": env}, None, "test")
        row = row[0] if isinstance(row, tuple) else row
        return int(row["id"] if isinstance(row, dict) else row)

    def payload(self, pod_id, name, sessions=100):
        rows = [{"id": n, "name": n.upper(), "level": "ok", "status": "OK", "sessions": sessions // 2, "addresses": [], "detail": None, "subs": []}
                for n in ("cs1", "cs2")]
        return {"infra": {"podId": pod_id, "podName": name, "level": "ok", "healthScore": 100, "sessions": sessions, "local": True, "note": None,
                          "sections": [{"kind": "connection-server", "label": "Connection Servers", "availability": "ok", "note": None, "rows": rows}]},
                "capacity": {"podId": pod_id, "podName": name, "level": "ok", "availability": "ok", **{k: {"availability": "ok", "level": "ok", "truncated": False, "items": []} for k in (
                    "farms", "rdsHosts", "datastores", "problemMachines", "appPools")}, "pools": {"availability": "ok", "level": "ok", "truncated": False, "items": [
                    {"id": "pool1", "name": "Pool 1", "level": "ok", "sessions": sessions, "machines": 200, "freePercent": 50.0, "flags": []}]}}}

    def engine(self, broker):
        e = self.ctx.alarm_engine()
        e.auth, e.infra, e.capacity = broker, Direct(self, "infra"), Direct(self, "capacity")
        e.o.Enabled, e.notifier, e.expiry = True, None, None

        class Cred:
            account = "reader"
            source = "test"
            domain = username = password = "x"

        class Creds:
            @staticmethod
            def servers():
                return ["https://cs1.example.com", "https://cs2.example.com"]

            @staticmethod
            def resolve():
                return Cred(), None

            @staticmethod
            def for_server(_server):
                return Cred()
        e.credentials = Creds()
        self.samples = []
        real = e.history.record
        e.history.record = lambda rows, ms: (self.samples.extend(rows), real(rows, ms))[1]
        self.addCleanup(setattr, e.history, "record", real)
        return e

    def deliver(self, rid, pod=lambda host: POD, sessions=100):
        """The Relay takes its jobs and answers them. Returns how many jobs it got."""
        jobs = self.lease(rid)
        for job in jobs:
            host = job["target"]["host"]
            self.assertTrue(self.ctx.relays.record_result(rid, self.result(job, self.payload(pod(host), "POD-A" if pod(host) == POD else host, sessions))))
        return len(jobs)

    def poll(self, engine):
        run = asyncio.run(engine.run_once())
        self.assertIsNotNone(run, "the poll did not run")
        return run

    def total(self):
        return sum(p["infra"]["sessions"] for p in self.ctx.tree_snapshot.pods())

    def assert_one_pod(self, pod_id=POD):
        self.assertEqual([p["podId"] for p in self.ctx.tree_snapshot.pods()], [pod_id])
        self.assertEqual(self.total(), 100)

    def test_pod_only_the_relay_can_reach_counts_once(self):
        rid, broker = self.relay("a"), Broker({}, up=False)
        self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
        self.deliver(rid)
        run = self.poll(self.engine(broker))
        self.assert_one_pod()
        self.assertIsNone(run["error"])
        self.assertEqual(broker.logins, [])          # the Relay replaces the Hub's own read

    def test_two_relays_on_the_same_pod_count_once(self):
        a, b = self.relay("a"), self.relay("b")
        self.ctx.relays.save_assignment(a, "horizon", "test", component_id=self.cs["cs1"])
        self.ctx.relays.save_assignment(b, "horizon", "test", component_id=self.cs["cs2"])
        self.assertEqual((self.deliver(a), self.deliver(b)), (1, 1))
        self.poll(self.engine(Broker({}, up=False)))
        self.assert_one_pod()
        self.skew += 400
        self.assertEqual((self.deliver(a), self.deliver(b)), (1, 0))   # from now on one Relay reads the pod

    def test_relay_and_hub_on_the_same_pod_count_once(self):
        rid = self.relay("a")
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        self.deliver(rid)
        self.poll(self.engine(Broker({"cs2": (POD, "POD-A")})))
        self.assert_one_pod()
        self.assertEqual(len([k for k, _v in self.samples if k == f"pod:{POD}:sessions"]), 1)

    def test_pod_without_cloud_pod_counts_once(self):
        for relayed in (True, False):
            with self.subTest(relay=relayed):
                if relayed:
                    rid = self.relay("a")
                    self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
                    self.assertEqual(self.deliver(rid, pod=lambda host: "server:" + host), 2)
                else:
                    self.ctx.relays.clear_assignment("horizon", environment="Prod")
                    self.ctx.collectors.host_pod.clear()
                    self.ctx.collectors.last.clear()
                    self.ctx.tree_snapshot._pods.clear()
                self.poll(self.engine(Broker({})))
                self.assertEqual((len(self.ctx.tree_snapshot.pods()), self.total()), (1, 100))

    def test_moving_a_pod_between_relay_and_hub_counts_once(self):
        rid, broker = self.relay("a"), Broker({"cs1": (POD, "POD-A"), "cs2": (POD, "POD-A")})
        engine = self.engine(broker)
        self.poll(engine)
        self.assert_one_pod()
        self.assertEqual(self.direct_reads, 1)
        self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
        self.deliver(rid)
        self.ctx.collectors.last.clear()
        self.poll(engine)
        self.assert_one_pod()
        self.assertEqual(self.direct_reads, 1)
        self.ctx.relays.clear_assignment("horizon", environment="Prod")
        self.ctx.collectors.last.clear()
        self.poll(engine)
        self.assert_one_pod()
        self.assertEqual(self.direct_reads, 2)

    def test_one_relay_sample_is_recorded_once(self):
        rid = self.relay("a")
        self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
        self.deliver(rid)
        engine = self.engine(Broker({}, up=False))
        for _ in range(3):
            self.ctx.collectors.last.clear()
            self.poll(engine)
        key = f"pod:{POD}:sessions"
        self.assertEqual(len([k for k, _v in self.samples if k == key]), 1)
        self.skew += 400
        self.deliver(rid)
        self.ctx.collectors.last.clear()
        self.poll(engine)
        self.assertEqual(len([k for k, _v in self.samples if k == key]), 2)


    def test_a_relay_cannot_take_over_or_hide_another_pod(self):
        rid = self.relay("a")
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        for claimed in (POD, POD.upper(), "server:cs1.example.com", "server:cs2.example.com"):       # cs2 is another pod, read by the Hub
            with self.subTest(claimed=claimed):
                col = self.ctx.collectors
                for d in (col.host_pod, col.last, col.cache, col.joined, self.ctx.tree_snapshot._pods):
                    d.clear()
                self.ctx.tree_snapshot._cs.clear()
                self.sql("DELETE FROM pod_collectors")
                self.skew += 400
                self.deliver(rid, pod=lambda _host: claimed, sessions=900)
                broker = Broker({"cs2": (POD, "POD-A")} if not claimed.startswith("server:") else {})
                engine = self.engine(broker)
                for _ in range(2):
                    col.last.clear()
                    self.poll(engine)
                pods = {p["podId"].lower(): p["infra"]["sessions"] for p in self.ctx.tree_snapshot.pods()}
                self.assertEqual(pods.get(POD if claimed.lower() == POD else "server:cs2.example.com"), 100)
                polled, _failed, _note = asyncio.run(engine.poll_status_page())
                own = [p["infra"]["sessions"] for p in polled if p["infra"]["podId"].lower() in (POD, "server:cs2.example.com")]
                self.assertEqual(own, [100])

    def test_a_relay_does_not_stand_in_for_an_unreadable_primary(self):
        rid = self.relay("a")
        self.ctx.collectors.store.put(POD, "migration", primary_host="cs2.example.com")
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        self.deliver(rid, sessions=900)
        engine = self.engine(Broker({}, up=False))           # after a restart the Hub can't sign in to cs2
        self.poll(engine)
        self.assertNotIn(POD, [p["podId"] for p in self.ctx.tree_snapshot.pods()])
        self.assertEqual(asyncio.run(engine.poll_status_page())[0], [])
        engine.auth = Broker({"cs2": (POD, "POD-A")})
        self.ctx.collectors.last.clear()
        self.poll(engine)
        self.assert_one_pod()

    def test_a_removed_primary_does_not_hand_the_pod_to_a_relay(self):
        rid, col = self.relay("a"), self.ctx.collectors
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        for page_poll in (False, True):
            with self.subTest(page_poll=page_poll):
                col.store.put(POD, "migration", primary_host="cs3.example.com")     # no longer onboarded
                col.host_pod.update({"cs2.example.com": (POD, "POD-A")})
                col.last.clear()
                self.deliver(rid, sessions=900)
                engine = self.engine(Broker({"cs2": (POD, "POD-A")}))
                if page_poll:
                    polled = asyncio.run(engine.poll_status_page())[0]
                    self.assertEqual([p["infra"]["sessions"] for p in polled], [100])
                else:
                    self.poll(engine)
                    self.assert_one_pod()
                self.assertEqual(col.store.get(POD)["primary_host"], "cs2.example.com")
                self.skew += 400

    def test_a_settings_change_does_not_confirm_a_relay_primary(self):
        col = self.ctx.collectors
        col.store.put(POD, "relay", primary_host="cs1.example.com")
        col.save(POD, "admin", {"failoverAfter": 3})
        self.assertEqual(col.store.get(POD)["updated_by"], "relay")
        col.save(POD, "admin", {"primary": "cs1.example.com"})
        self.assertEqual(col.store.get(POD)["updated_by"], "admin")

    def test_both_parts_of_a_sample_belong_to_the_pod(self):
        rid = self.relay("a")
        self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
        job = self.lease(rid)[0]
        data = self.payload(POD, "POD-A")
        data["capacity"]["podId"] = "99999999-aaaa-4bbb-8ccc-222222222222"
        self.ctx.relays.record_result(rid, self.result(job, data))
        self.poll(self.engine(Broker({}, up=False)))
        self.assertEqual([p["capacity"]["podId"] for p in self.ctx.tree_snapshot.pods() if p["podId"] == POD], [POD])

    def test_a_join_ends_with_the_relay_that_made_it(self):
        rid = self.relay("a")
        self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
        self.deliver(rid, pod=lambda host: "server:" + host)
        engine = self.engine(Broker({"cs2": (POD, "POD-A")}))
        self.poll(engine)
        self.assertEqual(self.ctx.collectors.host_pod["cs2.example.com"][0], "server:cs1.example.com")
        self.ctx.relays.clear_assignment("horizon", environment="Prod")
        self.ctx.collectors.last.clear()
        self.poll(engine)
        self.assertEqual(self.ctx.collectors.host_pod["cs2.example.com"][0], POD)

    def test_a_relay_that_loses_a_server_does_not_take_the_pod_with_it(self):
        a, b = self.relay("a"), self.relay("b")
        self.ctx.relays.save_assignment(b, "horizon", "test", component_id=self.cs["cs2"])
        self.deliver(b)
        engine, col = self.engine(Broker({}, up=False)), self.ctx.collectors
        self.poll(engine)
        self.assertEqual(col.store.get(POD)["primary_host"], "cs2.example.com")
        self.ctx.relays.save_assignment(a, "horizon", "test", component_id=self.cs["cs1"])
        self.deliver(a, sessions=900)
        col.last.clear()
        self.poll(engine)
        self.ctx.relays.clear_assignment("horizon", component_id=self.cs["cs1"])      # the Hub can't reach cs1 itself
        self.skew += 400
        self.assertEqual(self.deliver(b, sessions=300), 1)
        col.last.clear()
        self.poll(engine)
        self.assertEqual(col.store.get(POD)["primary_host"], "cs2.example.com")
        self.assertEqual({p["podId"]: p["infra"]["sessions"] for p in self.ctx.tree_snapshot.pods()}.get(POD), 300)

    def test_a_relay_cannot_hide_a_pod_by_copying_its_name(self):
        a, b, other = self.relay("a"), self.relay("b"), "99999999-aaaa-4bbb-8ccc-222222222222"
        for rid, cs, pod in ((a, "cs1", other), (b, "cs2", POD)):
            self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs[cs])
            for job in self.lease(rid):
                self.assertTrue(self.ctx.relays.record_result(rid, self.result(job, self.payload(pod, "POD-A"))))
        self.poll(self.engine(Broker({}, up=False)))
        self.session()
        for fn in (reach._infra, reach._capacity):
            self.assertEqual({p["podId"] for p in self.page(fn)["pods"]}, {POD, other})
        tree = self.ctx.tree_snapshot
        for pod, level in ((other, "ok"), (POD, "down")):
            tree._pods[pod].update(level=level, health=None)
        self.assertEqual([tree.health_of(pod, "POD-A")[1] for pod in (other, POD)], ["ok", "down"])

    def test_a_relay_cannot_drop_another_servers_pod_from_the_tree(self):
        rid, claimed = self.relay("a"), "99999999-aaaa-4bbb-8ccc-222222222222"
        engine = self.engine(Broker({}))
        engine.credentials.servers = lambda: ["https://cs2.example.com", "https://cs1.example.com"]
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        self.deliver(rid, pod=lambda _host: claimed)                                   # its rows also list cs2
        self.poll(engine)
        self.assertEqual({p["podId"] for p in self.ctx.tree_snapshot.pods()}, {claimed, "server:cs2.example.com"})

    def test_one_malformed_sample_does_not_stop_the_other_pods(self):
        rid = self.relay("a")
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        good = self.payload(POD, "POD-B")
        for bad in ({"infra": {}, "capacity": {}},
                    {"infra": dict(good["infra"], sections=[{"kind": "connection-server", "rows": 5}]), "capacity": good["capacity"]},
                    {"infra": dict(good["infra"], sections=[{"kind": "connection-server", "availability": "ok", "label": "x", "rows": [{"name": "x", "addresses": 5}]}]),
                     "capacity": good["capacity"]},
                    {"infra": good["infra"], "capacity": dict(good["capacity"], pools={"availability": "ok", "items": [{"id": "p"}]})},
                    {"infra": good["infra"], "capacity": dict(good["capacity"], pools={"availability": "ok", "items": [{"id": "p", "flags": []}]})},
                    {"infra": good["infra"], "capacity": dict(good["capacity"], datastores={"availability": "ok", "truncated": False, "items": [
                        {"id": "d", "name": ["x"], "level": "down", "status": "DOWN"}]})},
                    {"infra": dict(good["infra"], sessions="many"), "capacity": good["capacity"]},
                    {"infra": good["infra"], "capacity": dict(good["capacity"], rdsHosts={"availability": "ok", "truncated": False, "items": [
                        {"id": "r", "name": None, "flags": [{"level": "down", "code": "x", "label": "x"}]}]})},
                    {"infra": dict(good["infra"], sections=[dict(good["infra"]["sections"][0], label=None)]), "capacity": good["capacity"]},
                    {"infra": dict(good["infra"], healthScore=float("nan")), "capacity": good["capacity"]}):
            with self.subTest(bad=str(bad)[:60]):
                bad = copy.deepcopy(bad)
                bad["infra"].pop("podId", None)
                self.skew += 400
                for job in self.lease(rid):
                    self.assertTrue(self.ctx.relays.record_result(rid, self.result(job, bad)))
                self.ctx.collectors.last.clear()
                self.ctx.tree_snapshot._pods.clear()
                engine = self.engine(Broker({"cs2": (POD, "POD-A")}))
                run = self.poll(engine)
                self.assertEqual((run["pods"], [p["podId"] for p in self.ctx.tree_snapshot.pods()]), (1, [POD]))
                self.assertIn((f"pod:{POD}:sessions", 100), self.samples)
                self.ctx.tree.build()
                polled, failed, _note = asyncio.run(engine.poll_status_page())
                self.assertEqual((len(polled), len(failed)), (1, 1))

    def test_a_pod_handed_back_by_a_relay_counts_once(self):
        wrong = "99999999-aaaa-4bbb-8ccc-222222222222"
        for said, read in ((POD, {}), (wrong, {"cs1": (POD, "POD-A"), "cs2": (POD, "POD-A")})):   # pod id lookup fails / the Relay was wrong
            with self.subTest(said=said):
                rid, col = self.relay("r" + said[0]), self.ctx.collectors
                for d in (col.host_pod, col.last, col.cache, col.joined, self.ctx.tree_snapshot._pods):
                    d.clear()
                self.sql("DELETE FROM pod_collectors")
                self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
                self.skew += 400
                self.deliver(rid, pod=lambda _host: said)
                down = self.engine(Broker({}, up=False))
                self.poll(down)
                self.assert_one_pod(said)
                self.ctx.relays.clear_assignment("horizon", environment="Prod")
                col.last.clear()
                self.poll(down)
                self.assertIn(said, [p["podId"] for p in self.ctx.tree_snapshot.pods()])      # unreachable: the last data stays
                col.last.clear()
                self.poll(self.engine(Broker(read)))
                self.assertEqual((len(self.ctx.tree_snapshot.pods()), self.total()), (1, 100))

    def test_a_relay_cannot_clear_another_pods_alarms(self):
        rid, other = self.relay("a"), "99999999-aaaa-4bbb-8ccc-222222222222"
        self.ctx.collectors.store.put(POD, "migration", primary_host="cs2.example.com")
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        engine = self.engine(Broker({}, up=False))              # after a restart the Hub can't sign in to cs2
        now = engine._now()
        engine.store.apply([new_obs(POD, "POD-A", "Pod", "pod", POD, "POD-A", "unreachable", "down", "x")], {POD + "|pod"}, now)
        for said in (POD, other):
            self.deliver(rid, pod=lambda _host: said)
            self.ctx.collectors.last.clear()
            self.poll(engine)
            self.skew += 400
        self.assertIn(other, [p["podId"] for p in self.ctx.tree_snapshot.pods()])
        self.assertEqual(len([a for a in engine.store.list("open") if a["podId"] == POD and a["code"] == "unreachable"]), 1)

    def test_a_previous_relays_sample_is_not_used_for_the_new_one(self):
        a, b = self.relay("a"), self.relay("b")
        engine, col = self.engine(Broker({"cs1": (POD, "POD-A"), "cs2": (POD, "POD-A")})), self.ctx.collectors
        self.poll(engine)
        self.ctx.relays.save_assignment(a, "horizon", "test", environment="Prod")
        self.deliver(a, sessions=900)
        self.ctx.relays.save_assignment(b, "horizon", "test", environment="Prod")
        col.last.clear()
        self.poll(engine)
        self.assert_one_pod()                                  # the last good data stays until the new Relay answers
        self.skew += 400
        self.deliver(b, sessions=300)
        col.last.clear()
        self.poll(engine)
        self.assertEqual(self.total(), 300)

    def session(self, *hosts, pods=None):
        """The Hub's own page session, signed in to the given Connection Servers."""
        async def login(server, *_a):
            up = server.split("//")[1].split(".")[0] in hosts
            return (True, "token", None) if up else (False, None, "not reachable")

        async def local_pod(server, _token):
            return (pods or {}).get(server.split("//")[1].split(".")[0])

        async def federation(*_a):
            return {"pods": []}
        h, sa = self.ctx.horizon, self.ctx.service_account
        sa._cache.clear(), sa._pods.clear()
        for obj, name, value in ((h, "login", login), (h, "resolve_local_pod", local_pod), (h, "get_cpa_federation", federation),
                                 (sa, "credential", lambda _server: (AlarmCredential("x", "x", "x", "test"), None)),
                                 (self.ctx, "infra", Pages(self, "infra", self.ctx.infra)),
                                 (self.ctx, "capacity", Pages(self, "capacity", self.ctx.capacity))):
            p = patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def page(self, fn):
        return asyncio.run(reach.fresh(self.ctx, fn))

    def test_pages_show_a_relay_pod_without_reading_it(self):
        rid = self.relay("a")
        self.ctx.relays.save_assignment(rid, "horizon", "test", environment="Prod")
        self.deliver(rid)
        self.poll(self.engine(Broker({}, up=False)))
        for hosts in ((), ("cs1", "cs2")):           # the Hub can't / can reach the pod itself
            with self.subTest(hub_reaches=hosts):
                self.session(*hosts, pods={"cs1": (POD, "POD-A"), "cs2": (POD, "POD-A")})
                for fn in (reach._infra, reach._capacity, reach._status):
                    self.assertEqual([p["podId"] for p in self.page(fn)["pods"]], [POD])
                self.assertEqual(self.direct_reads, 0)
                self.assert_one_pod()

    def test_pages_list_a_pod_without_cloud_pod_once(self):
        self.poll(self.engine(Broker({})))
        self.session("cs1", "cs2")
        for fn in (reach._infra, reach._capacity):
            self.assertEqual(len(self.page(fn)["pods"]), 1)
        self.assertEqual((len(self.ctx.tree_snapshot.pods()), self.total()), (1, 100))

    def test_an_old_page_read_never_replaces_a_relay_sample(self):
        rid, other = self.relay("a"), "99999999-aaaa-4bbb-8ccc-222222222222"
        self.session("cs1", "cs2", pods={"cs1": (POD, "POD-A"), "cs2": (other, "POD-B")})
        self.page(reach._infra), self.page(reach._capacity)      # both pods read by the Hub
        self.ctx.relays.save_assignment(rid, "horizon", "test", component_id=self.cs["cs1"])
        self.deliver(rid, sessions=300)
        self.poll(self.engine(Broker({"cs2": (other, "POD-B")})))
        self.page(reach._infra), self.page(reach._capacity)
        self.assertEqual({p["podId"]: p["infra"]["sessions"] for p in self.ctx.tree_snapshot.pods()}, {POD: 300, other: 100})


class LastGood(RelayCase):
    def test_an_older_sample_never_replaces_a_newer_one(self):
        rid, cid = self.relay("a"), self.component("gw1")
        self.ctx.relays.save_assignment(rid, "uag", "test", environment="Prod")
        first = self.lease(rid)[0]
        self.ctx.relays.record_result(rid, self.result(first, {"n": "new"}))
        self.skew += 400
        late = self.result(self.lease(rid)[0], {"n": "old"})
        late["collectedUtc"] -= 3_600_000
        self.ctx.relays.record_result(rid, late)
        self.assertEqual(self.ctx.relays.last_good(cid, "uag")["payload"], {"n": "new"})


    def test_a_future_time_does_not_block_later_samples(self):
        rid, cid = self.relay("a"), self.component("gw1")
        self.ctx.relays.save_assignment(rid, "uag", "test", environment="Prod")
        ahead = self.result(self.lease(rid)[0], {"n": "ahead"})
        ahead["collectedUtc"] += 86_400_000
        self.ctx.relays.record_result(rid, ahead)
        self.skew += 400
        self.ctx.relays.record_result(rid, self.result(self.lease(rid)[0], {"n": "next"}))
        self.assertEqual(self.ctx.relays.last_good(cid, "uag")["payload"], {"n": "next"})
        self.sql("UPDATE relay_last_good SET collected_utc=collected_utc+86400000")   # stored by an older version
        self.skew += 400
        self.ctx.relays.record_result(rid, self.result(self.lease(rid)[0], {"n": "later"}))
        self.assertEqual(self.ctx.relays.last_good(cid, "uag")["payload"], {"n": "later"})


class Events(RelayCase):
    def source(self, n, **kw):
        return {"pod": f"POD-{n}", "environment": "Prod", "site": self.site, "server": "sql1.example.com", "database": "Events", "prefix": "BT",
                "keyPrefix": f"prod:P{n}", "defaultZone": "America/New_York", "enabled": True, **kw}

    def setUp(self):
        super().setUp()
        self.db = self.ctx.events_db_sources
        self.db.sites = self.db.sites or ("main",)
        self.site = self.db.sites[0]

    def test_the_same_database_cannot_be_collected_twice(self):
        self.assertIsNone(self.db.save(None, self.source(1), "test")[1])
        for server in ("sql1.example.com", "SQL1", "sql1.example.com,1433"):
            row, error = self.db.save(None, self.source(2, server=server), "test")
            self.assertIsNone(row, server)
            self.assertIn("POD-1", error)
        self.assertIsNone(self.db.save(None, self.source(2, prefix="CT"), "test")[1])
        self.assertIsNone(self.db.save(None, self.source(3, server="sql2.example.com"), "test")[1])
        self.assertIsNone(self.db.save(None, self.source(4, enabled=False), "test")[1])

    def test_a_duplicate_saved_by_an_older_version_is_not_read(self):
        self.db.save(None, self.source(1), "test")
        two = self.db.save(None, self.source(2, enabled=False), "test")[0]["id"]
        self.sql("UPDATE events_db_sources SET enabled=1 WHERE id=?", two)
        reads = []

        def runner(_script, request, _timeout):
            reads.append(request["query"])
            return {"rows": [{"EventID": 5}]}, None
        service = EventsDbService(self.db, self.tmp, lambda _src: (None, None), runner=runner)
        out = service.run_once()
        self.assertEqual(len(reads), 1)
        self.assertEqual([v["ok"] for _k, v in sorted(out.items())], [True, False])
        self.assertIn("POD-1", out[two]["error"])


class Hosts(unittest.TestCase):
    @staticmethod
    def pod(n, *hosts):
        m = {"cpuCores": 10, "cpuMhz": 2000, "cpuPercent": 10, "memoryGb": 100, "memoryPercent": 10, "vmCount": 5}
        return {"podId": f"p{n}", "podName": f"POD-{n}", "infra": {"sections": [{"kind": "esxi-host", "rows": [
            {"id": i, "name": name, "vCenter": vc, "metrics": m} for i, name, vc in hosts]}]}}

    def hosts(self, *pods):
        return sum(c["hosts"] for c in capacity_model(list(pods), None, int(time.time() * 1000))["clusters"])

    def test_a_host_shared_by_two_pods_counts_once(self):
        self.assertEqual(self.hosts(self.pod(1, ("host-1", "esx1", "vc1")), self.pod(2, ("host-1", "esx1", "vc1"))), 1)

    def test_hosts_of_two_vcenters_with_the_same_id_both_count(self):
        self.assertEqual(self.hosts(self.pod(1, ("host-1", "esx1", "vc1")), self.pod(2, ("host-1", "esx9", "vc2"))), 2)


if __name__ == "__main__":
    unittest.main()
