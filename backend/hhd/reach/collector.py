"""One primary collector per pod.

The primary Connection Server of a pod reads everything pod-wide (inventory, sessions, health). Every other Connection Server
of the pod is a secondary: it only gets a light check (sign in / sign out) so its reachability and credential are known.
After N consecutive failed reads of the primary, the next healthy Connection Server of the pod takes over (log line, audit
event, Poller alarm); when the designated primary reads again, collection goes back to it. A pinned primary never fails over.

Settings per pod (a '*' row holds the global values): primary, pinned, inventory / health / secondary-check intervals and the
failover threshold. Runtime state (who is acting, failure counts, when each part last ran) lives here, owned by the app context,
because the Monitoring poll and the dry run build a fresh engine every time.
"""
from __future__ import annotations

import asyncio
import contextvars
import os
import sqlite3
import threading
import time

GLOBAL = "*"
MIN_S, MAX_S = 60, 3600
DEFAULTS = {"inventory_s": 300, "monitor_s": 300, "secondary_s": 300, "failover_n": 2}
INTERVALS = ("inventory_s", "monitor_s", "secondary_s")
CPA_REFRESH_S = 3600        # local pod id per Connection Server: re-read hourly (it doesn't change)
FEDERATION_REFRESH_S = 3600  # federation pods / endpoints: re-read hourly from the primary only

# Per-cycle GET de-duplication: infra, capacity and insights each read sessions / machines / pools for the same pod; within one
# read of one Connection Server, the same GET is sent once. Outside a cycle the wrapper is inert.
CYCLE_MEMO: contextvars.ContextVar = contextvars.ContextVar("hhd_cycle_memo", default=None)


class MemoSource:
    """Wraps a monitor source; while CYCLE_MEMO holds a dict, identical (server, token, path) GETs share one request."""

    def __init__(self, inner):
        self.inner = inner

    def __getattr__(self, name):
        return getattr(self.inner, name)

    async def get(self, server, token, path):
        memo = CYCLE_MEMO.get()
        if memo is None:
            return await self.inner.get(server, token, path)
        key = (server, token, path)
        fut = memo.get(key)
        if fut is None:
            fut = memo[key] = asyncio.ensure_future(self.inner.get(server, token, path))
        return await asyncio.shield(fut)


def wrap_source(svc):
    """Install MemoSource on a reach service (idempotent; harmless outside a cycle)."""
    if svc is not None and hasattr(svc, "source") and not isinstance(svc.source, MemoSource):
        svc.source = MemoSource(svc.source)


def _clamp(name, v):
    if v is None or v == "":
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a whole number")
    if name == "failover_n":
        if not 1 <= n <= 10:
            raise ValueError("Failover after must be 1 to 10 failed reads")
    elif not MIN_S <= n <= MAX_S:
        raise ValueError(f"Intervals must be {MIN_S} to {MAX_S} seconds")
    return n


class CollectorStore:
    """pod_collectors table (in the app database). In-memory when path is None (tests, tools)."""

    COLS = ("primary_host", "pinned", "inventory_s", "monitor_s", "secondary_s", "failover_n", "updated_utc", "updated_by")

    def __init__(self, path=None):
        self.path, self._lock, self._mem = path, threading.Lock(), {}
        if path:
            d = os.path.dirname(path)
            if d:
                os.makedirs(d, exist_ok=True)
            self._q(lambda c: c.execute(
                "CREATE TABLE IF NOT EXISTS pod_collectors(pod TEXT PRIMARY KEY COLLATE NOCASE, primary_host TEXT NULL, pinned INTEGER NOT NULL DEFAULT 0, "
                "inventory_s INTEGER NULL, monitor_s INTEGER NULL, secondary_s INTEGER NULL, failover_n INTEGER NULL, updated_utc INTEGER NULL, updated_by TEXT NULL)"))

    def _q(self, fn):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=10)
            try:
                out = fn(c)
                c.commit()
                return out
            finally:
                c.close()

    def rows(self):
        if not self.path:
            return {k.lower(): dict(v, pod=k) for k, v in self._mem.items()}
        out = {}
        for r in self._q(lambda c: c.execute("SELECT pod," + ",".join(self.COLS) + " FROM pod_collectors").fetchall()):
            out[r[0].lower()] = dict(zip(("pod",) + self.COLS, r))
        return out

    def get(self, pod):
        return self.rows().get((pod or "").lower())

    def put(self, pod, by, **fields):
        cur = self.get(pod) or {k: None for k in self.COLS}
        cur.pop("pod", None)
        for k, v in fields.items():
            if k in self.COLS:
                cur[k] = v
        cur["pinned"] = 1 if cur.get("pinned") else 0
        cur["updated_utc"], cur["updated_by"] = int(time.time() * 1000), by
        if not self.path:
            key = next((k for k in self._mem if k.lower() == pod.lower()), pod)
            self._mem[key] = cur
            return
        self._q(lambda c: c.execute(
            "INSERT INTO pod_collectors(pod," + ",".join(self.COLS) + ") VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(pod) DO UPDATE SET "
            + ",".join(f"{k}=excluded.{k}" for k in self.COLS), (pod,) + tuple(cur[k] for k in self.COLS)))


class PodCollectors:
    """Settings + runtime state of the per-pod primary collector."""

    def __init__(self, store=None, now=None, on_event=None):
        self.store = store or CollectorStore(None)
        self._now = now or time.time
        self.on_event = on_event          # callable(action, pod_name, detail) -> audit log
        self.host_pod = {}                # host (lower) -> (pod id, pod name), last read
        self.fails = {}                   # host (lower) -> consecutive failed reads / checks
        self.acting = {}                  # pod id (lower) -> host acting as primary
        self.failed_over = {}             # pod id (lower) -> (from host, to host, since epoch s)
        self.last = {}                    # (pod id lower, part) -> epoch s of the last successful read
        self.cache = {}                   # pod id (lower) -> {"infra": .., "capacity": ..} last good reads (a part not due reuses it)
        self.cpa_at = {}                  # host (lower) -> epoch s the local pod id was read
        self.fed_at = {}                  # pod id (lower) -> epoch s the federation was read
        self.checked = {}                 # host (lower) -> {"utc": epoch s, "ok": bool, "why": str|None} light check of a secondary
        self.pod_names = {}
        self.joined = {}                  # host (lower) -> Relay id, when its pod is known only from that Relay
        self.replaced = {}                # host (lower) -> pod ids it was listed under before, dropped at its next good read

    # ---------------- settings
    def global_settings(self):
        g = self.store.get(GLOBAL) or {}
        return {k: (g.get(k) if g.get(k) is not None else DEFAULTS[k]) for k in DEFAULTS}

    def settings(self, pod_id):
        g, r = self.global_settings(), self.store.get(pod_id) or {}
        out = {k: (r.get(k) if r.get(k) is not None else g[k]) for k in DEFAULTS}
        out.update(primary=r.get("primary_host"), pinned=bool(r.get("pinned")), custom={k: r.get(k) for k in DEFAULTS if r.get(k) is not None})
        return out

    def save(self, pod_id, by, body):
        """body: primary (host), pinned, inventorySeconds, monitorSeconds, secondarySeconds, failoverAfter. pod '*' = global."""
        f = {}
        for api, col in (("inventorySeconds", "inventory_s"), ("monitorSeconds", "monitor_s"), ("secondarySeconds", "secondary_s"), ("failoverAfter", "failover_n")):
            if api in body:
                f[col] = _clamp(col, body[api])
        if pod_id != GLOBAL:
            if "primary" in body:
                p = (body.get("primary") or "").strip().lower() or None
                if p is not None and self.host_pod.get(p) and self.host_pod[p][0].lower() != pod_id.lower():
                    raise ValueError("That Connection Server isn't in this pod")
                f["primary_host"] = p
            if "pinned" in body:
                f["pinned"] = bool(body["pinned"])
        # A primary taken from a Relay's word stays marked so until someone picks one (the audit log has who changed what).
        relayed = "primary_host" not in f and (self.store.get(pod_id) or {}).get("updated_by") == "relay"
        self.store.put(pod_id, "relay" if relayed else by, **f)
        if pod_id != GLOBAL and "primary_host" in f:
            k = pod_id.lower()
            self.failed_over.pop(k, None)
            self.acting.pop(k, None)
            self.last = {kk: v for kk, v in self.last.items() if kk[0] != k}  # read from the new primary on the next cycle
        if self.on_event:
            self.on_event("collector.settings", self.pod_names.get(pod_id.lower(), pod_id), _describe(f), by)
        return self.settings(pod_id)

    def tick_seconds(self, poll_seconds):
        """How often the engine should wake: the smallest interval in use (never below 60 s, never above the poll interval)."""
        vals = [poll_seconds]
        for r in list(self.store.rows().values()) + [self.global_settings()]:
            vals += [r.get(k) for k in INTERVALS if r.get(k)]
        return max(MIN_S, min(int(v) for v in vals))

    # ---------------- runtime
    def primary(self, pod_id, hosts):
        """The primary as it stands now, without storing anything."""
        hosts = [h.lower() for h in hosts]
        p = ((self.store.get(pod_id) or {}).get("primary_host") or "").lower()
        return p if p in hosts else hosts[0] if hosts else None

    def designated(self, pod_id, hosts):
        """The configured primary; first sight of a pod (migration) stores the onboarded Connection Server that comes first."""
        hosts = [h.lower() for h in hosts]
        r = self.store.get(pod_id) or {}
        p = (r.get("primary_host") or "").lower()
        if p and p in hosts:
            return p
        if not hosts:
            return None
        if not p:
            self.store.put(pod_id, "migration", primary_host=hosts[0])
        return hosts[0]

    def due(self, pod_id, part, now, seconds):
        t = self.last.get((pod_id.lower(), part))
        return t is None or now - t >= seconds - 5  # 5 s slack so a 300 s part runs on a 300 s tick

    def done(self, pod_id, part, now):
        self.last[(pod_id.lower(), part)] = now

    def ok(self, host):
        self.fails[host.lower()] = 0

    def fail(self, host):
        h = host.lower()
        self.fails[h] = self.fails.get(h, 0) + 1
        return self.fails[h]

    def failing(self, host, n):
        return self.fails.get(host.lower(), 0) >= n

    def set_acting(self, pod_id, pod_name, host, designated):
        """Returns 'failover', 'revert' or None, and records the event (log/audit by the caller and on_event)."""
        k = pod_id.lower()
        prev = self.acting.get(k)
        self.acting[k] = host
        if host != designated:
            if k not in self.failed_over or self.failed_over[k][1] != host:
                self.failed_over[k] = (designated, host, self._now())
                if self.on_event:
                    self.on_event("collector.failover", pod_name, f"{designated} failed; {host} collects for the pod", "system")
                return "failover"
            return None
        if k in self.failed_over:
            self.failed_over.pop(k, None)
            if self.on_event:
                self.on_event("collector.revert", pod_name, f"{host} reads again; collection is back on the primary", "system")
            return "revert"
        return None if prev in (None, host) else None

    def role(self, host):
        h = host.lower()
        pod = self.host_pod.get(h)
        if not pod:
            return None
        k = pod[0].lower()
        if self.acting.get(k) == h:
            return "acting" if k in self.failed_over else "primary"
        return "secondary"

    def snapshot(self, servers_by_pod):
        """For Settings › Monitored components: per pod, the settings, the acting server and each server's role and last check."""
        out = []
        for pid, (pname, hosts) in servers_by_pod.items():
            s = self.settings(pid)
            k = pid.lower()
            fo = self.failed_over.get(k)
            parts = [t for (pk, _part), t in self.last.items() if pk == k]  # last successful read of any part
            cur = self.acting.get(k) or (s["primary"] or (hosts[0].lower() if hosts else None))
            last_poll = {"ms": int(max(parts) * 1000), "ok": not (cur and self.fails.get(cur.lower(), 0))} if parts else None
            out.append({"podId": pid, "podName": pname, "env": _env(pname), "lastPoll": last_poll,
                        "primary": s["primary"] or (hosts[0].lower() if hosts else None), "pinned": s["pinned"],
                        "acting": self.acting.get(k), "failedOver": {"from": fo[0], "to": fo[1], "sinceMs": int(fo[2] * 1000)} if fo else None,
                        "inventorySeconds": s["inventory_s"], "monitorSeconds": s["monitor_s"], "secondarySeconds": s["secondary_s"],
                        "failoverAfter": s["failover_n"], "custom": sorted(s["custom"]),
                        "servers": [{"host": h.lower(), "role": self.role(h) or "secondary", "failures": self.fails.get(h.lower(), 0),
                                     "lastCheck": ({"ms": int(c["utc"] * 1000), "ok": c["ok"], "why": c.get("why")}
                                                   if (c := self.checked.get(h.lower())) else None)} for h in hosts]})
        return out


def _env(pod_name):
    """The pod's Environment chip (stored Env, else the pod-name default)."""
    try:
        from .core import env_of
        return env_of(pod_name)
    except Exception:  # noqa: BLE001
        return None


def _describe(f):
    names = {"primary_host": "primary", "pinned": "pinned", "inventory_s": "inventory/sessions s", "monitor_s": "health s",
             "secondary_s": "secondary check s", "failover_n": "failover after"}
    return ", ".join(f"{names[k]}={'default' if v is None else v}" for k, v in f.items())
