"""Background alarm poller: signs in with the service account, reads each Pod (GET only), opens / clears alarms, signs out."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
import threading
import time

from ..monitoring.history import HistoryStore
from .alarms import KIND_POLLER, evaluate, new_obs, scope_of
from .core import env_of, AV_OK, DOWN, WARN, Target
from .infra import K_CS, K_ESX, K_GW, K_VC, host_of
from .vc_direct import hardware_history_value

from .checks import disabled_checks, drop_disabled
from .sustain import SustainTracker
from .collector import CPA_REFRESH_S, CYCLE_MEMO, FEDERATION_REFRESH_S, PodCollectors, wrap_source

log = logging.getLogger("hhd.alarms")
SLOW_STEP_S = 5.0


def _plain(s):
    if s is None or not str(s).strip():
        return None
    s = str(s).replace("\r", " ").replace("\n", " ").strip()
    return s[:300]


class AlarmPollerStatus:
    def __init__(self):
        self._lock = threading.Lock()
        self.state, self.reason, self.account, self.credential_source, self.next_run_utc, self.running = "starting", None, None, None, None, False

    def set(self, state, reason=None, credential=None, next_=None):
        with self._lock:
            self.state, self.reason = state, reason
            if credential is not None:
                self.account, self.credential_source = credential.account, credential.source
            elif state == "disabled":
                self.account = self.credential_source = None
            self.next_run_utc = next_


class HorizonAlarmBrokerAuth:
    def __init__(self, horizon):
        self.h = horizon

    async def login(self, server, c):
        return await self.h.login(server, c.domain, c.username, c.password)

    async def logout(self, server, token):
        await self.h.logout(server, token)

    async def local_pod(self, server, token):
        # The Horizon models are plain dicts: use key access, not attributes.
        fed = await self.h.get_cpa_federation(server, token)
        pods = fed.get("pods") or []
        lid = fed.get("localPodId")
        local = next((p for p in pods if p.get("localPod")), None) or (None if lid is None else next((p for p in pods if p.get("id") == lid), None))
        return None if local is None else (local["id"], local.get("name") or local["id"])


    async def federation(self, server, token):
        """Every pod and site of this CS's CPA federation, each with its Connection Servers."""
        fed = await self.h.get_cpa_federation(server, token)
        pods = []
        for p in fed.get("pods") or []:
            ep = await self.h.get_pod_endpoints(server, token, p["id"]) if hasattr(self.h, "get_pod_endpoints") else None
            pods.append({"id": p["id"], "name": p.get("name") or p["id"], "siteId": p.get("siteId"), "siteName": p.get("siteName"),
                         "local": bool(p.get("localPod")), "connectionServers": ep})
        return pods

def capacity_samples(cap):
    """Per-object history for the component pages: Pool, Farm, RDS host and Datastore."""
    def items(k):
        return ((cap or {}).get(k) or {}).get("items") or []
    pm = (cap or {}).get("problemMachines") or {}
    if cap and cap.get("podId") and pm.get("availability", "ok") == "ok" and isinstance(pm.get("items"), list):
        yield HistoryStore.key("pod", cap["podId"], "problems"), len(pm["items"])
    for r in items("pools"):
        if r.get("sessions") is not None:
            yield HistoryStore.key("pool", r["id"], "sessions"), r["sessions"]
        if r.get("freePercent") is not None:
            yield HistoryStore.key("pool", r["id"], "free"), r["freePercent"]
        if r.get("machines") is not None:
            yield HistoryStore.key("pool", r["id"], "machines"), r["machines"]
        if r.get("connected") is not None:  # active / disconnected split per pool
            yield HistoryStore.key("pool", r["id"], "active"), r["connected"]
        if r.get("disconnected") is not None:
            yield HistoryStore.key("pool", r["id"], "disconnected"), r["disconnected"]
    for r in items("farms"):
        if r.get("sessions") is not None:
            yield HistoryStore.key("farm", r["id"], "sessions"), r["sessions"]
    for r in items("rdsHosts"):
        if r.get("sessions") is not None:
            yield HistoryStore.key("rds", r["id"], "sessions"), r["sessions"]
        if r.get("loadPercent") is not None:
            yield HistoryStore.key("rds", r["id"], "load"), r["loadPercent"]
    for r in items("datastores"):
        if r.get("freePercent") is not None:
            yield HistoryStore.key("datastore", r["id"], "free"), r["freePercent"]


def pool_image_rows(cap):
    """Compact image fingerprints from the capacity payload already read this poll."""
    pod_id, pod_name = (cap or {}).get("podId"), (cap or {}).get("podName")
    for r in (((cap or {}).get("pools") or {}).get("items") or []):
        image = r.get("image") or {}
        if pod_id and r.get("id") and (image.get("parentVmId") or image.get("snapshotId")):
            yield {"podId": pod_id, "podName": pod_name, "poolId": r["id"], "poolName": r.get("name"),
                   "parentVmId": image.get("parentVmId"), "snapshotId": image.get("snapshotId")}


def _label(name):
    return (name or "").strip().lower().split(".")[0]


def vcenter_samples(infra, cap):
    """vcenter:<name>:cpu|mem|storage (used %) for the capacity forecast: mean ESXi CPU/memory and datastore space used, per vCenter."""
    vcs = {}
    for s in (infra or {}).get("sections") or []:
        if s.get("kind") == K_VC and s.get("availability") == AV_OK:
            for r in s["rows"]:
                vcs.setdefault(_label(r["name"]), r["name"])
    cpu, mem = {}, {}
    for s in (infra or {}).get("sections") or []:
        if s.get("kind") != K_ESX or s.get("availability") != AV_OK:
            continue
        for r in s["rows"]:
            vc = r.get("vCenter")
            m = r.get("metrics") or {}
            if not vc:
                continue
            name = vcs.setdefault(_label(vc), vc)
            if m.get("cpuPercent") is not None:
                cpu.setdefault(name, []).append(m["cpuPercent"])
            if m.get("memoryPercent") is not None:
                mem.setdefault(name, []).append(m["memoryPercent"])
    store = {}
    for d in ((cap or {}).get("datastores") or {}).get("items") or []:
        if not d.get("vCenter") or d.get("capacityGb") in (None, 0) or d.get("freeGb") is None:
            continue
        name = vcs.setdefault(_label(d["vCenter"]), d["vCenter"])
        t = store.setdefault(name, [0.0, 0.0])
        t[0] += d["capacityGb"]
        t[1] += d["freeGb"]
    # Per-poll vCenter activity (machines provisioning / in a power operation / in image maintenance / in error), from Horizon.
    for n, c in ((cap or {}).get("vcActivity") or {}).items():
        name = vcs.setdefault(_label(n), n)
        for k in ("prov", "power", "image", "error"):
            yield HistoryStore.key("vcenter", name, "act_" + k), int((c or {}).get(k) or 0)
    for name, v in cpu.items():
        yield HistoryStore.key("vcenter", name, "cpu"), round(sum(v) / len(v), 2)
    for name, v in mem.items():
        yield HistoryStore.key("vcenter", name, "mem"), round(sum(v) / len(v), 2)
    for name, (capgb, free) in store.items():
        if capgb > 0:
            yield HistoryStore.key("vcenter", name, "storage"), round(100.0 * (capgb - free) / capgb, 2)


def pod_samples(pod_id, pod, observations):
    # A pod read under the host-name fallback id ('server:<host>') has no pod identity, so it writes no pod-scoped
    # history. The Connection Server / gateway series below still record.
    if not str(pod_id).startswith("server:"):
        if pod is not None and pod.get("healthScore") is not None:
            yield HistoryStore.key("pod", pod_id, "score"), pod["healthScore"]
        if pod is not None and pod.get("sessions") is not None:
            yield HistoryStore.key("pod", pod_id, "sessions"), pod["sessions"]
        yield HistoryStore.key("pod", pod_id, "alarms"), sum(1 for o in observations if o["podId"] == pod_id)
    cs = None if pod is None else next((s for s in pod["sections"] if s["kind"] == K_CS and s["availability"] == AV_OK), None)
    for r in (cs or {}).get("rows", []):
        if not (r.get("name") or "").strip():
            continue
        yield HistoryStore.key("cs", r["name"], "up"), 0 if r["level"] == DOWN else 1
        if r.get("sessions") is not None:
            yield HistoryStore.key("cs", r["name"], "sessions"), r["sessions"]
        for k, f in (("cpu", "cpuPercent"), ("mem", "memoryPercent")):
            if (r.get("metrics") or {}).get(f) is not None:
                yield HistoryStore.key("cs", r["name"], k), r["metrics"][f]
        for k, f in (("peak", "connectionsPeak"), ("tunnel", "tunnelSessions")):
            if r.get(f) is not None:
                yield HistoryStore.key("cs", r["name"], k), r[f]
    # ESXi host CPU / memory / VM count from monitor virtual-centers hosts_v4 (no extra call).
    esx = None if pod is None else next((s for s in pod["sections"] if s["kind"] == K_ESX and s["availability"] == AV_OK), None)
    for r in (esx or {}).get("rows", []):
        nm = (r.get("name") or "").strip()
        m = r.get("metrics") or {}
        if not nm:
            continue
        for k, f in (("cpu", "cpuPercent"), ("mem", "memoryPercent"), ("vms", "vmCount")):
            if m.get(f) is not None:
                yield HistoryStore.key("esxi", nm, k), m[f]
        hw_value = hardware_history_value((r.get("hardware") or {}).get("level"))  # 0 OK, 1 warning, 2 critical (vCenter read)
        if hw_value is not None:
            yield HistoryStore.key("esxi", nm, "hw"), hw_value
        ome = r.get("ome") or {}  # Dell OME status, same scale
        if ome.get("state") == "ok":
            ome_value = hardware_history_value(ome.get("level"))
            if ome_value is not None:
                yield HistoryStore.key("esxi", nm, "ome"), ome_value
    # Pod-wide system-metrics (event errors / warnings, problem VMs / RDS hosts).
    sm = None if pod is None or str(pod_id).startswith("server:") else pod.get("system")
    for k, f in (("ev_err", "eventErrors"), ("ev_warn", "eventWarnings"), ("prob_vms", "problemVcVms"), ("prob_rds", "problemRdsHosts")):
        if sm and sm.get(f) is not None:
            yield HistoryStore.key("pod", pod_id, k), sm[f]
    # Gateway (UAG) session trend from the Connection Server's monitor/gateways, keyed by the gateway name.
    gw = None if pod is None else next((s for s in pod["sections"] if s["kind"] == K_GW and s["availability"] == AV_OK), None)
    for r in (gw or {}).get("rows", []):
        nm = (r.get("name") or "").strip().lower()
        if not nm:
            continue
        yield HistoryStore.key("uag", nm, "up"), 0 if r["level"] == DOWN else 1
        if r.get("sessions") is not None:
            yield HistoryStore.key("uag", nm, "sessions"), r["sessions"]
        for k in ("blast", "pcoip", "tunnel"):
            if r.get(k) is not None:
                yield HistoryStore.key("uag", nm, k), r[k]
    # vCenter appliance health / storage / CPU / memory from the read-only VCSA REST API.
    vc_sec = None if pod is None else next((s for s in pod["sections"] if s["kind"] == K_VC), None)
    for r in (vc_sec or {}).get("rows", []):
        nm = (r.get("name") or "").strip()
        app = r.get("appliance") if isinstance(r.get("appliance"), dict) else None
        if not nm or not app or app.get("state") != "ok":
            continue
        hv = hardware_history_value(app.get("level"))
        if hv is not None:
            yield HistoryStore.key("vcenter", nm, "app_health"), hv
        for k, f in (("app_storage", "storageMaxPercent"), ("app_cpu", "cpuPercent"), ("app_mem", "memoryPercent")):
            if app.get(f) is not None:
                yield HistoryStore.key("vcenter", nm, k), app[f]


_BACKFILL_TASKS: set = set()
_USERS_BACKFILLED: set[str] = set()  # pods whose unique users were backfilled this process


async def _done(v):
    return v


async def _timed(took, name, aw):
    t0 = time.perf_counter()
    try:
        return await aw
    finally:
        took[name] = time.perf_counter() - t0


class _Cycle:
    """What one alarm-poll cycle collects."""

    def __init__(self, observations, covered, errors, samples, polled, failed, disabled):
        self.observations, self.covered, self.errors, self.samples, self.polled, self.failed = observations, covered, errors, samples, polled, failed
        self.disabled, self.done, self.touched, self.pods, self.image_rows, self.flow_pods = disabled, {}, set(), 0, [], []


class ReachAlarmEngine:
    alarm_sink = None  # callable(now) -> Teams alerts for Hub alarms (scheduled polls only)
    critical_sink = None  # callable(polled) -> (observations, covered scopes) for the Critical Pools capacity alert
    federation_sink = None  # callable(host, pods, local) storing the federation pods read from each polled CS
    push_sink = None  # callable() queueing the cached snapshot for the push targets (scheduled polls only)
    relay_pod = None  # callable(pod id, members) -> Relay owner/last-good, or None for direct Hub collection
    def __init__(self, options, credentials, auth, infra, capacity, store, status, history=None, tree=None, now=None, users=None, clock=None, notifier=None, expiry=None, session_states=None, collector=None):
        self.users, self.clock, self.notifier, self.expiry = users, clock, notifier, expiry
        self.session_states = session_states
        from .license_users import ConcurrentUsers
        self.lic_users = ConcurrentUsers()
        self.o, self.credentials, self.auth, self.infra, self.capacity, self.store, self.status = options, credentials, auth, infra, capacity, store, status
        self.sustain = SustainTracker()
        self.history, self.tree = history, tree
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))
        self._lock = asyncio.Lock()
        self.collector = collector
        for svc in (infra, capacity, getattr(users, "__self__", None), getattr(session_states, "__self__", None)):
            wrap_source(svc)  # identical GETs inside one read of one Connection Server are sent once

    @property
    def col(self):
        """Per-pod primary collector state; the app context owns it (fresh engines share it), tests get a private one."""
        if self.collector is None:
            self.collector = PodCollectors()
        return self.collector

    @property
    def servers(self):
        seen, out = set(), []
        extra = self.credentials.servers() if hasattr(self.credentials, "servers") else []
        for s in list(self.o.Poller.Servers or []) + list(extra or []):
            if s and s.strip():
                v = s.strip().rstrip("/")
                if v.lower() not in seen:
                    seen.add(v.lower())
                    out.append(v)
        return out

    @property
    def interval_seconds(self):
        """Wake at the smallest per-pod interval in use; each part (inventory, health, secondary check) runs when it is due."""
        base = max(60, self.o.PollIntervalSeconds)
        try:
            return self.col.tick_seconds(base)
        except Exception:  # noqa: BLE001
            return base

    def disabled_reason(self):
        if not self.o.Enabled:
            return "The alarms engine is turned off in config (Reach:Alarms:Enabled = false).", None
        if not self.servers:
            return "No Connection Server is configured yet (Settings > Monitored components).", None
        cred, reason = self.credentials.resolve()
        return (None, cred) if cred is not None else (reason or "No service credential is configured, so the alarm poller is off.", None)

    def _cs_state(self, host):
        try:
            return ((self.tree.cs_state(host) if self.tree is not None and hasattr(self.tree, "cs_state") else None) or {}).get("state")
        except Exception:  # noqa: BLE001
            return None

    def _mark(self, host, state, reason=None, pod=None, active=None):
        if self.tree is not None and hasattr(self.tree, "mark_cs"):
            try:
                self.tree.mark_cs(host, state, self._now(), reason, pod[1] if pod else None, active)
            except Exception:  # noqa: BLE001
                pass

    def _ordered_servers(self):
        """Per pod, the Connection Server read last time goes first; one that failed goes last (failover)."""
        servers = self.servers
        rank = {"polling": 0, "standby": 1, None: 1, "failed": 2}
        return sorted(servers, key=lambda srv: (rank.get(self._cs_state(host_of(srv) or srv), 1), servers.index(srv)))

    def _remember_pod(self, host, local):
        """Keep the last pod id read from each Connection Server, so a poll whose pod lookup fails still records under the
        real pod; the first time a host's pod id is known, fold any old 'server_<host>' history into it (one-time repair)."""
        cache = self.col.host_pod
        h = (host or "").lower()
        if local:
            cache[h] = local
            done = self.__dict__.setdefault("_folded", set())
            if self.history is not None and h not in done:
                done.add(h)
                try:
                    for oid in self.history.fallback_scopes("pod"):
                        if oid.lower() == "server_" + h:
                            n = self.history.fold_scope("pod", oid, local[0])
                            log.info("History repair: folded %s rows of %s into pod %s", n, oid, local[1])
                except Exception as ex:  # noqa: BLE001
                    log.warning("History repair for %s failed: %s", h, ex)
            return local
        return cache.get(h)

    async def _state_samples(self, t, cycle=None):
        """<kind>:<id>:active|disconnected (+ ge :sessions) per pod, pool, farm and global entitlement, for the detail pages' session trend."""
        if self.session_states is None or self.history is None:
            return []
        try:
            st = await self.session_states(t)
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            log.debug("Session states not recorded for %s: %s", t.pod_id, ex)
            return []
        out = []
        us = (st or {}).pop(("_users", t.pod_id), None)
        flow = (st or {}).pop(("_flow", t.pod_id), None)
        if flow is not None and cycle is not None:
            cycle.flow_pods.append({"podId": t.pod_id, "podName": t.pod_name, "local": bool(t.local),
                                    "availability": "ok", "level": "ok", "truncated": False, "mix": flow})
        if us is not None:
            from .core import env_of
            n_all = ((st or {}).get(("pod", t.pod_id)) or [0, 0, 0])[2]
            self.lic_users.update(t.pod_id, env_of(t.pod_name, t.server), us, n_all, self._now().timestamp())
        for (kind, oid), (a, d, n) in (st or {}).items():
            if kind == "pod" and str(oid).startswith("server:"):  # no pod-scoped history without a pod id
                continue
            out += [(HistoryStore.key(kind, oid, "active"), a), (HistoryStore.key(kind, oid, "disconnected"), d)]
            if kind == "ge":  # pod/pool/farm totals are already recorded as :sessions from the capacity read
                out.append((HistoryStore.key(kind, oid, "sessions"), n))
        return out

    async def _backfill_users(self, t):
        """Unique users for the past days, filled once per process per pod from the pod's logon audit events (read-only).
        INSERT OR IGNORE keeps repeats harmless."""
        f = getattr(self.users, "__self__", None)
        fn = getattr(f, "logon_users_by_day", None)
        key = str(t.pod_id).lower()
        if fn is None or key in _USERS_BACKFILLED:
            return
        _USERS_BACKFILLED.add(key)
        try:
            days = await fn(t, getattr(getattr(self.history, "o", None), "RetentionDays", 30) or 30)
            n = sum(self.history.record_users(d, t.pod_id, sorted(us)) for d, us in sorted((days or {}).items()))
            log.info("Unique users backfilled for %s: %d day(s), %d user-day(s) from logon audit events", t.pod_id, len(days or {}), n)
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            _USERS_BACKFILLED.discard(key)
            log.warning("Unique users backfill failed for %s: %s", t.pod_id, ex)

    async def _record_users(self, t):
        if str(t.pod_id).startswith("server:"):
            return
        if str(t.pod_id).lower() not in _USERS_BACKFILLED and getattr(getattr(self.users, "__self__", None), "logon_users_by_day", None):
            task = asyncio.create_task(self._backfill_users(t))  # in the background: up to a few hundred paged GETs, never blocks the poll
            _BACKFILL_TASKS.add(task)
            task.add_done_callback(_BACKFILL_TASKS.discard)
        try:
            names = await self.users(t)
            if names is not None:
                now = self._now()
                day = (now.astimezone(self.clock.zone) if self.clock is not None else now).strftime("%Y-%m-%d")
                self.history.record_users(day, t.pod_id, names)
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            log.debug("Unique users not recorded for %s: %s", t.pod_id, ex)

    async def _signin(self, server, host, cred, cyc, known=None, light=False):
        """Sign in to one Connection Server; on failure record the Poller alarm / error / tree state. Returns a token or None."""
        pid = "server:" + host
        cyc.covered.add(scope_of(pid, KIND_POLLER))
        cyc.touched.add(host)
        sc = self.credentials.for_server(server) if hasattr(self.credentials, "for_server") else cred
        if sc is None:
            cyc.errors.append(f"{host}: no credential set assigned")
            self._mark(host, "failed", "No credential set assigned", known)
            log.warning("Poll %s: failed: no credential set assigned", host)
            cyc.observations.append(new_obs(pid, host, "Poller", KIND_POLLER, host, host, "sign-in", WARN,
                                            f"No credential set is assigned to {host} (Settings > Monitored components). Alarms for this Pod are not updating."))
            cyc.failed.append({"server": host, "why": "no credential set assigned"})
            return None
        try:
            ok, token, err = await self.auth.login(server, sc)
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            ok, token, err = False, None, str(ex)
        if not ok or not (token or "").strip():
            why = _plain(err) or "sign-in refused"
            cyc.errors.append(f"{host}: sign-in failed ({why})")
            msg = (f"Secondary check: can't sign in to {host} as {sc.account}: {why}." if light else
                   f"Alarm poller can't sign in to {host} as {sc.account}: {why}. Alarms for this Pod are not updating.")
            cyc.observations.append(new_obs(pid, host, "Poller", KIND_POLLER, host, host, "sign-in", WARN, msg))
            cyc.failed.append({"server": host, "why": "sign-in failed: " + why})
            self._mark(host, "failed", "Sign-in failed: " + why, known)
            log.warning("Poll %s: failed: sign-in failed (%s)", host, why)
            return None
        return token

    async def _logout(self, server, host, token):
        try:
            await self.auth.logout(server, token)
        except Exception as ex:  # noqa: BLE001
            log.debug("Alarm poller: sign-out of %s failed: %s", host, ex)

    async def _local(self, server, host, token, now_s):
        try:
            local = await self.auth.local_pod(server, token)
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            log.debug("Alarm poller: no CPA on %s: %s", host, ex)
            local = None
        if local:
            self.col.cpa_at[host] = now_s
        return self._remember_pod(host, local)

    async def _light(self, server, host, cred, cyc, now_s, discover=False, active=None):
        """The secondary check: sign in and out (plus, the first time, the local pod id). No pod data is read."""
        known = self.col.host_pod.get(host)
        token = await self._signin(server, host, cred, cyc, known, light=True)
        if token is None:
            self.col.fail(host)
            self.col.checked[host] = {"utc": now_s, "ok": False, "why": (cyc.failed[-1]["why"] if cyc.failed else None)}
            return False
        try:
            if discover or now_s - self.col.cpa_at.get(host, 0) >= CPA_REFRESH_S:
                known = await self._local(server, host, token, now_s) or known
        finally:
            await self._logout(server, host, token)
        self.col.ok(host)
        self.col.checked[host] = {"utc": now_s, "ok": True, "why": None}
        if not discover:
            self._mark(host, "standby", None, known, active)
            log.info("Poll %s: secondary check OK (pod %s is collected by %s)", host, known[1] if known else host, active)
        return True

    async def _discover(self, server, host, cred, cyc, now_s, all_hosts):
        """First sight of a Connection Server (start-up, newly onboarded): sign in and read its local pod id. When it is the pod's
        primary (stored, or the first onboarded server seen for the pod: migration), the pod is read with the same sign-in."""
        token = await self._signin(server, host, cred, cyc, None, light=True)
        if token is None:
            self.col.fail(host)
            return
        handed = False
        try:
            local = await self._local(server, host, token, now_s)
            if not local:
                return
            key = local[0].lower()
            stored = ((self.col.store.get(local[0]) or {}).get("primary_host") or "").lower()
            primary = stored if stored and stored in all_hosts else self.col.designated(local[0], [host])
            if key in cyc.done or primary != host:
                self.col.ok(host)
                self.col.checked[host] = {"utc": now_s, "ok": True, "why": None}
                active = cyc.done.get(key) or primary
                self._mark(host, "standby", None, local, active)
                log.info("Poll %s: standby (pod %s is read from %s)", host, local[1], active)
                return
            handed = True
            if await self._full(server, host, cred, cyc, now_s, local[0], True, True, host, token=token):
                self.col.set_acting(local[0], local[1], host, host)
        finally:
            if not handed:
                await self._logout(server, host, token)

    async def _collect_pod(self, pod_id, pod_name, members, cred, cyc, now_s):
        """One primary per pod reads all pod-wide data; failover after N consecutive failures; back to the primary when it reads."""
        col = self.col
        key = pod_id.lower()
        hosts = [(host_of(m) or m).lower() for m in members]
        st = col.settings(pod_id)
        desig = col.designated(pod_id, hosts)
        n = st["failover_n"]
        need_inv = col.due(pod_id, "inventory", now_s, st["inventory_s"])
        need_mon = col.due(pod_id, "monitor", now_s, st["monitor_s"])
        relay = self.relay_pod(pod_id, members) if self.relay_pod is not None else None
        if relay is not None:
            if need_inv or need_mon:
                self._accept_relay(pod_id, pod_name, members[hosts.index(desig)], desig, relay, cyc, now_s, need_inv, need_mon)
            for h, member in zip(hosts, members):
                check = col.checked.get(h)
                if check is None or now_s - check["utc"] >= st["secondary_s"] - 5:
                    await self._light(member, h, cred, cyc, now_s, active=f"Relay {relay.get('relayName') or ''}".strip())
            cyc.covered.add(scope_of(pod_id, KIND_POLLER))
            return
        acting = cyc.done.get(key)
        if acting is not None:
            pass  # read during discovery this cycle
        elif need_inv or need_mon:
            order = [desig] if st["pinned"] else [desig] + sorted((h for h in hosts if h != desig), key=lambda h: (col.fails.get(h, 0), hosts.index(h)))
            for h in order:
                if h != desig and not col.failing(desig, n):
                    log.warning("Poll pod %s: primary %s failed %s of %s time(s) before failover; pod data not updated this cycle",
                                pod_name, desig, col.fails.get(desig, 0), n)
                    break
                if await self._full(members[hosts.index(h)], h, cred, cyc, now_s, pod_id, need_inv, need_mon, desig):
                    acting = h
                    break
            if acting is not None:
                ev = col.set_acting(pod_id, pod_name, acting, desig)
                if ev == "failover":
                    log.warning("Collector failover: pod %s is now collected by %s (%s failed %s time(s) in a row)", pod_name, acting, desig, col.fails.get(desig, 0))
                elif ev == "revert":
                    log.info("Collector revert: pod %s is collected by its primary %s again", pod_name, acting)
        else:
            acting = col.acting.get(key) or desig
            self._mark(acting, "polling", None, col.host_pod.get(acting))
        cyc.covered.add(scope_of(pod_id, KIND_POLLER))
        fo = col.failed_over.get(key)
        if fo:
            cyc.observations.append(new_obs(pod_id, pod_name, "Poller", KIND_POLLER, "collector", "Collector", "failover", WARN,
                                            f"Primary collector {fo[0]} failed; {fo[1]} is collecting for pod {pod_name} until {fo[0]} reads again."))
        for h, m in zip(hosts, members):
            if h == acting or h in cyc.touched:
                continue
            c = col.checked.get(h)
            if c is None or now_s - c["utc"] >= st["secondary_s"] - 5:
                await self._light(m, h, cred, cyc, now_s, active=acting)
            else:
                self._mark(h, "standby", None, col.host_pod.get(h), acting)

    def _accept_relay(self, pod_id, pod_name, server, primary, relay, cyc, now_s, need_inv, need_mon):
        """Record one normalized Relay snapshot through the existing alarm/history/tree path without a Connection Server data read."""
        payload = relay.get("payload")
        if relay.get("stale") or not isinstance(payload, dict) or not isinstance(payload.get("infra"), dict) or not isinstance(payload.get("capacity"), dict):
            why = relay.get("error") or "No Relay sample has been received."
            cyc.errors.append(f"{pod_name}: Relay unavailable ({_plain(why)})")
            cyc.failed.append({"server": primary, "why": "Relay unavailable: " + _plain(why)})
            cyc.observations.append(new_obs(pod_id, pod_name, "Poller", KIND_POLLER, "relay", relay.get("relayName") or "Relay",
                                                "relay", WARN, f"Relay data for {pod_name} is not updating: {_plain(why)}"))
            return False
        infra, cap = payload["infra"], payload["capacity"]
        if infra.get("podId") and str(infra["podId"]).lower() != str(pod_id).lower():
            cyc.errors.append(f"{pod_name}: Relay returned a different pod")
            cyc.failed.append({"server": primary, "why": "Relay returned a different pod"})
            return False
        infra.setdefault("podId", pod_id)
        infra.setdefault("podName", pod_name)
        cap.setdefault("podId", pod_id)
        cap.setdefault("podName", pod_name)
        infra["collectedBy"] = relay.get("relayName") or "Relay"
        infra["collectedUtc"] = relay.get("collectedUtc")
        cap["collectedBy"] = relay.get("relayName") or "Relay"
        cap["collectedUtc"] = relay.get("collectedUtc")
        if need_mon and getattr(self.infra, "reach", None) is not None:
            self.sustain.apply(infra, self.infra.reach.Thresholds)
        try:
            from ..monitoring import ignores as IG
            if IG.apply_infra(infra) and not infra.get("note") and hasattr(self.infra, "health_score"):
                infra["healthScore"] = self.infra.health_score(infra["sections"], infra.get("license"))
                infra["level"] = self.infra.score_level(infra["healthScore"])
        except Exception as ex:  # noqa: BLE001
            log.debug("Ignored items not applied to Relay snapshot: %s", ex)
        obs, cov = evaluate(infra, cap, self.o)
        cyc.polled.append({"infra": infra, "capacity": cap, "server": primary})
        cyc.observations.extend(drop_disabled(obs, cyc.disabled))
        if need_mon:
            cyc.samples.extend(pod_samples(pod_id, infra, obs))
        if need_inv:
            cyc.samples.extend(capacity_samples(cap))
            cyc.image_rows.extend(pool_image_rows(cap))
        cyc.samples.extend((k, v) for k, v in vcenter_samples(infra, cap) if (need_inv if ":act_" in k else need_mon))
        if self.tree is not None:
            self.tree.record(server, infra, cap, self._now())
        cyc.covered |= set(cov)
        self.col.cache[str(pod_id).lower()] = {"infra": infra, "capacity": cap}
        if need_mon:
            self.col.done(pod_id, "monitor", now_s)
        if need_inv:
            self.col.done(pod_id, "inventory", now_s)
        self.col.ok(primary)
        cyc.done[str(pod_id).lower()] = f"relay:{relay.get('relayName') or relay.get('relayId') or 'relay'}"
        cyc.pods += 1
        return True

    async def _full(self, server, host, cred, cyc, now_s, pod_id, need_inv, need_mon, desig, token=None):
        """Read the pod from this Connection Server: health (infra) and / or inventory + sessions (capacity), whichever is due."""
        col = self.col
        pid = "server:" + host
        known = col.host_pod.get(host)
        if token is None:
            token = await self._signin(server, host, cred, cyc, known)
        if token is None:
            col.fail(host)
            return False
        memo = CYCLE_MEMO.set({})
        try:
            local = known
            if not local or now_s - col.cpa_at.get(host, 0) >= CPA_REFRESH_S:
                local = await self._local(server, host, token, now_s) or known
            key = (local[0] if local else pid).lower()
            if key in cyc.done:
                self._mark(host, "standby", None, local, cyc.done[key])
                col.ok(host)
                return True
            if self.federation_sink is not None and hasattr(self.auth, "federation") and now_s - col.fed_at.get(key, 0) >= FEDERATION_REFRESH_S:
                try:
                    fed = await self.auth.federation(server, token)
                    await asyncio.to_thread(self.federation_sink, host, fed, local)
                    col.fed_at[key] = now_s
                except asyncio.CancelledError:
                    raise
                except Exception as ex:  # noqa: BLE001
                    log.debug("Federation pods not read from %s: %s", host, ex)
            cyc.done[key] = host
            t = Target(local[0] if local else pid, local[1] if local else host, True, server, token)
            cached = col.cache.get(key) or {}
            mon = need_mon or "infra" not in cached
            inv = need_inv or "capacity" not in cached
            took: dict[str, float] = {}
            infra, cap = await asyncio.gather(_timed(took, "health", self.infra.build_pod(t)) if mon else _done(cached["infra"]),
                                              _timed(took, "capacity", self.capacity.build_pod(t)) if inv else _done(cached["capacity"]))
            self._mark(host, "polling", None, local)
            log.info("Poll %s: pod %s (%s), %s session(s), %s pool(s)%s (%s)", host, t.pod_name, env_of(t.pod_name, server),
                     infra.get("sessions") if infra.get("sessions") is not None else "?", len(((cap or {}).get("pools") or {}).get("items") or []),
                     "" if host == desig else " [failover collector]",
                     ", ".join(f"{k} {v:.1f} s" for k, v in took.items()) or "cached")
            if mon and getattr(self.infra, "reach", None) is not None:
                self.sustain.apply(infra, self.infra.reach.Thresholds)  # fresh reads only; a cached re-read keeps the last level
            try:  # ignored items score OK (rows stay listed, flagged); idempotent on a cached re-read
                from ..monitoring import ignores as IG
                if IG.apply_infra(infra) and not infra.get("note") and hasattr(self.infra, "health_score"):
                    infra["healthScore"] = self.infra.health_score(infra["sections"], infra.get("license"))
                    infra["level"] = self.infra.score_level(infra["healthScore"])
            except Exception as ex:  # noqa: BLE001
                log.debug("Ignored items not applied: %s", ex)
            obs, cov = evaluate(infra, cap, self.o)
            cyc.polled.append({"infra": infra, "capacity": cap, "server": host})
            cyc.observations.extend(drop_disabled(obs, cyc.disabled))
            if mon:
                cyc.samples.extend(pod_samples(t.pod_id, infra, obs))
            if inv:
                cyc.samples.extend(capacity_samples(cap))
                cyc.image_rows.extend(pool_image_rows(cap))
            cyc.samples.extend((k, v) for k, v in vcenter_samples(infra, cap) if (inv if ":act_" in k else mon))
            if self.tree is not None:
                self.tree.record(server, infra, cap, self._now())
            if inv:
                after: dict[str, float] = {}
                if self.users is not None and self.history is not None:
                    await _timed(after, "users", self._record_users(t))
                cyc.samples.extend(await _timed(after, "machine states", self._state_samples(t, cyc)))
                if sum(after.values()) >= SLOW_STEP_S:
                    log.info("Poll %s: pod %s after the read: %s", host, t.pod_name, ", ".join(f"{k} {v:.1f} s" for k, v in after.items()))
            cyc.covered |= set(cov)
            if t.pod_id != pid:  # the same Pod read under its host-name fallback earlier: clear those stale copies
                cyc.covered |= {pid + x[len(t.pod_id):] for x in cov if x.startswith(t.pod_id + "|")}
            col.cache[key] = {"infra": infra, "capacity": cap}
            if mon:
                col.done(key, "monitor", now_s)
            if inv:
                col.done(key, "inventory", now_s)
            col.ok(host)
            cyc.pods += 1
            return True
        except asyncio.CancelledError:
            raise
        except Exception as ex:  # noqa: BLE001
            cyc.errors.append(f"{host}: read failed ({_plain(str(ex))})")
            cyc.failed.append({"server": host, "why": "read failed: " + _plain(str(ex))})
            self._mark(host, "failed", "Read failed: " + _plain(str(ex)))
            for k in [k for k, v in cyc.done.items() if v == host]:
                cyc.done.pop(k)
            col.fail(host)
            log.warning("Poll %s: failed: read failed (%s)", host, _plain(str(ex)))
            return False
        finally:
            CYCLE_MEMO.reset(memo)
            await self._logout(server, host, token)

    async def poll_status_page(self):
        """A read-only health poll for Monitoring scoring and the dry run: sign in, read each pod's infrastructure and capacity,
        sign out. Nothing is recorded (no alarms, history or tree) and nothing is scored here. Returns (polled, failed, note)."""
        reason, cred = self.disabled_reason()
        if reason is not None or cred is None:
            return [], [], reason or "The alarm poller is off."
        polled, failed, done = [], [], set()
        col = self.col
        # Only each pod's acting primary is read (the designated primary unless it failed over); servers of a pod already read are skipped.
        def rank(srv):
            h = (host_of(srv) or srv).lower()
            k = (col.host_pod.get(h) or (None,))[0]
            return 0 if k and col.acting.get(k.lower()) == h else 1 if k is None else 2
        for server in sorted(self.servers, key=rank):
            host = (host_of(server) or server).lower()
            known = col.host_pod.get(host)
            if known and known[0].lower() in done:
                continue
            if known and self.relay_pod is not None:
                pod_members = [candidate for candidate in self.servers
                               if (col.host_pod.get((host_of(candidate) or candidate).lower()) or (None,))[0] == known[0]]
                relay = self.relay_pod(known[0], pod_members or [server])
                if relay is not None:
                    payload = relay.get("payload")
                    if not relay.get("stale") and isinstance(payload, dict) and isinstance(payload.get("infra"), dict) and isinstance(payload.get("capacity"), dict):
                        polled.append({"infra": payload["infra"], "capacity": payload["capacity"], "server": host})
                        done.add(known[0].lower())
                    else:
                        failed.append({"server": host, "why": "Relay unavailable: " + _plain(relay.get("error") or "no sample")})
                    continue
            sc = self.credentials.for_server(server) if hasattr(self.credentials, "for_server") else cred
            if sc is None:
                failed.append({"server": host, "why": "no credential set assigned"})
                continue
            try:
                ok, token, err = await self.auth.login(server, sc)
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                ok, token, err = False, None, str(ex)
            if not ok or not (token or "").strip():
                failed.append({"server": host, "why": "sign-in failed: " + (_plain(err) or "sign-in refused")})
                continue
            memo = CYCLE_MEMO.set({})
            try:
                local = known
                if not local:
                    local = await self._local(server, host, token, self._now().timestamp())
                key = (local[0] if local else "server:" + host).lower()
                if key in done:
                    continue
                t = Target(local[0] if local else "server:" + host, local[1] if local else host, True, server, token)
                infra, cap = await asyncio.gather(self.infra.build_pod(t), self.capacity.build_pod(t))
                polled.append({"infra": infra, "capacity": cap, "server": host})
                done.add(key)
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                failed.append({"server": host, "why": "read failed: " + _plain(str(ex))})
            finally:
                CYCLE_MEMO.reset(memo)
                try:
                    await self.auth.logout(server, token)
                except Exception:  # noqa: BLE001
                    pass
        return polled, failed, None

    def _status_page_poll_on(self):
        try:
            return int((self.notifier.cfg() or {}).get("statusPagePollSeconds") or 0) > 0
        except Exception:  # noqa: BLE001
            return False

    async def run_once(self):
        reason, cred = self.disabled_reason()
        if reason is not None or cred is None:
            self.status.set("disabled", reason)
            return None
        if self._lock.locked():
            return None
        async with self._lock:
            self.status.running = True
            started = self._now()
            try:
                observations, covered, errors, pods, samples, polled = [], set(), [], 0, [], []
                failed = []  # servers we could not read this poll -> Monitoring marks their data Unknown instead of reusing it
                disabled = disabled_checks(self.store, getattr(self.o, "DisabledChecks", None))
                cyc = _Cycle(observations, covered, errors, samples, polled, failed, disabled)
                now_s = self._now().timestamp()
                servers = self.servers
                hp = self.col.host_pod
                # 1) discovery: a Connection Server whose pod isn't known yet signs in once to read its local pod id (light).
                all_hosts = [(host_of(x) or x).lower() for x in servers]
                for server in servers:
                    host = (host_of(server) or server).lower()
                    if host not in hp:
                        await self._discover(server, host, cred, cyc, now_s, all_hosts)
                # 2) per pod: the primary reads everything that is due; the others get a light check when theirs is due.
                groups = {}
                for server in servers:
                    host = (host_of(server) or server).lower()
                    local = hp.get(host)
                    key = (local[0] if local else "server:" + host)
                    g = groups.setdefault(key.lower(), [key, local[1] if local else host, []])
                    g[2].append(server)
                for key, (pod_id, pod_name, members) in groups.items():
                    self.col.pod_names[key] = pod_name
                    await self._collect_pod(pod_id, pod_name, members, cred, cyc, now_s)
                pods = cyc.pods
                try:  # per-GE session history (sum of its local pools across the federation's Pods)
                    from .ge_pools import ge_samples
                    samples.extend(ge_samples([x["capacity"] for x in polled]))
                except Exception as ex:  # noqa: BLE001
                    log.debug("GE samples skipped: %s", ex)
                if self.notifier is not None and (polled or failed) and not self._status_page_poll_on():  # the Monitoring poll scores instead when it is on
                    try:
                        await asyncio.to_thread(self.notifier.observe, polled, failed)
                    except Exception as ex:  # noqa: BLE001
                        log.warning("Monitoring scoring failed (nothing sent): %s", ex)
                if self.critical_sink is not None and polled:
                    try:
                        c_obs, c_cov = await asyncio.to_thread(self.critical_sink, polled)
                        observations.extend(c_obs)
                        covered |= c_cov
                    except Exception as ex:  # noqa: BLE001
                        log.warning("Critical Pools capacity check failed: %s", ex)
                if self.expiry is not None and pods:
                    try:
                        await asyncio.wait_for(self.expiry.refresh(), timeout=120)
                        observations.extend(self.expiry.observations())
                        covered |= self.expiry.covered()
                    except asyncio.CancelledError:
                        raise
                    except Exception as ex:  # noqa: BLE001
                        log.warning("Certificate TLS reads failed: %s", ex)
                now = self._now()
                from ..monitoring.ignores import drop_ignored
                applied = self.store.apply(drop_ignored(drop_disabled(observations, disabled)), covered, now)
                if self.alarm_sink is not None:
                    try:
                        await asyncio.to_thread(self.alarm_sink, now)
                    except Exception as ex:  # noqa: BLE001
                        log.warning("Teams alarm alerts failed: %s", ex)
                self.store.purge(now, self.o.RetentionDays)
                run = {"startedUtc": started, "finishedUtc": now, "ok": not errors, "pods": pods, "opened": applied["opened"], "updated": applied["updated"],
                       "cleared": applied["cleared"], "error": None if not errors else "; ".join(errors)}
                self.store.record_run(run)
                if self.history is not None:
                    try:
                        samples.extend(self.lic_users.samples(now.timestamp(), HistoryStore.key))
                        self.history.record(samples, int(now.timestamp() * 1000))
                        self.history.record_pool_images(cyc.image_rows, int(now.timestamp() * 1000))
                        if cyc.flow_pods:
                            svc = getattr(self.session_states, "__self__", None)
                            total = svc.merge([p["mix"] for p in cyc.flow_pods])
                            self.history.record_session_flow({"total": total, "pods": cyc.flow_pods}, int(now.timestamp() * 1000))
                    except Exception as ex:  # noqa: BLE001
                        log.warning("Alarm poll: history samples were not saved: %s", ex)
                if self.push_sink is not None:
                    try:
                        await asyncio.to_thread(self.push_sink)
                    except Exception as ex:  # noqa: BLE001
                        log.warning("Push targets: snapshot not queued: %s", ex)
                log.info("Alarm poll: %s pod(s), %s opened, %s cleared, %s error(s)", pods, applied["opened"], applied["cleared"], len(errors))
                self.status.set("ok" if not errors else "error", run["error"], cred, now + dt.timedelta(seconds=self.interval_seconds))
                return run
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                now = self._now()
                run = {"startedUtc": started, "finishedUtc": now, "ok": False, "pods": 0, "opened": 0, "updated": 0, "cleared": 0, "error": _plain(str(ex))}
                try:
                    self.store.record_run(run)
                except Exception:  # noqa: BLE001
                    pass
                self.status.set("error", run["error"], cred, now + dt.timedelta(seconds=self.interval_seconds))
                log.warning("Alarm poll failed: %s", ex)
                return run
            finally:
                self.status.running = False


class ReachAlarmPoller:
    def __init__(self, engine_factory, options, status, now=None):
        self.factory, self.o, self.status = engine_factory, options, status
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))

    async def run(self):
        try:
            engine = self.factory()
        except Exception as ex:  # noqa: BLE001
            self.status.set("disabled", "The alarm store could not be opened: " + str(ex))
            log.error("Alarm poller disabled: the alarm store could not be opened: %s", ex)
            return
        reason, cred = engine.disabled_reason()
        if reason is not None and not self.o.Enabled:
            self.status.set("disabled", reason)
            log.info("Alarm poller disabled: %s", reason)
            return
        while reason is not None:  # no Connection Server or credential yet -> start as soon as one is added in the app
            self.status.set("disabled", reason)
            log.info("Alarm poller waiting: %s", reason)
            await asyncio.sleep(max(30, min(300, getattr(self.o, "PollIntervalSeconds", 300) or 300)))
            reason, cred = engine.disabled_reason()
        delay = max(0, min(3600, self.o.InitialDelaySeconds))
        self.status.set("waiting", None, cred, self._now() + dt.timedelta(seconds=delay))
        log.info("Alarm poller on: %s server(s) every %ss as %s", len(engine.servers), engine.interval_seconds, cred.account)
        await asyncio.sleep(delay)
        from ..perf import JOBS
        while True:
            with JOBS.track("Alarm poll"):
                await engine.run_once()
            await asyncio.sleep(engine.interval_seconds)
