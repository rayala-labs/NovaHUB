"""Which Environment a pod is in — only from what the user stored (never guessed from the pod name)."""
from __future__ import annotations

import threading
import time

from ..monitoring.directory import same_host
from ..monitoring.store import CS, pod_key
from .infra import host_of


class EnvResolver:
    TTL = 3.0

    def __init__(self, store, servers=None):
        self.store, self.servers = store, servers or []
        self._lock = threading.Lock()
        self._at, self._rows, self._pods = 0.0, [], []

    def invalidate(self):
        with self._lock:
            self._at = 0.0

    def _load(self):
        with self._lock:
            if time.monotonic() - self._at < self.TTL:
                return self._rows, self._pods
        try:
            rows = [m for m in self.store.list() if m["kind"] == CS]
            pods = self.store.known_pods()
        except Exception:  # noqa: BLE001
            rows, pods = [], []
        with self._lock:
            self._at, self._rows, self._pods = time.monotonic(), rows, pods
        return rows, pods

    @staticmethod
    def _host(broker):
        b = str(broker or "")
        return host_of(b) or b or None

    def stored(self, pod_name, broker=None):
        """The stored Env, or None when nothing is stored for this pod / broker."""
        rows, pods = self._load()
        pk, host = pod_key(pod_name), self._host(broker)

        def on_pod(m):
            p = m.get("pod") or m.get("podFound")
            return bool(pk) and bool(p) and pod_key(p) == pk

        def at(m):
            return bool(host) and same_host(m["host"], host)
        for pred in (lambda m: m.get("envSource") == "user" and on_pod(m), lambda m: m.get("envSource") == "user" and at(m)):
            hit = next((m for m in rows if pred(m)), None)
            if hit is not None and hit.get("env"):
                return hit["env"]
        k = next((p for p in pods if pk and pod_key(p["name"]) == pk), None)
        if k is not None and k.get("env"):
            return k["env"]
        for pred in (on_pod, at):
            hit = next((m for m in rows if pred(m)), None)
            if hit is not None and hit.get("env") and (hit.get("pod") or hit.get("podFound")):
                return hit["env"]
        cfg = next((s for s in self.servers if host and same_host(host_of(s.get("url") or "") or "", host)), None)
        if cfg is not None and cfg.get("env"):
            return str(cfg.get("env")).strip() or None
        return None

    def first_sight(self, pod_name, broker=None):
        """Env for a pod the first time it is polled: the CS Env the user picked, else any stored Env."""
        rows, _ = self._load()
        host = self._host(broker)
        hit = next((m for m in rows if host and same_host(m["host"], host) and m.get("envSource") == "user"), None)
        return hit["env"] if hit is not None and hit.get("env") else (self.stored(pod_name, broker) or "")

    def __call__(self, pod_name, broker=None):
        return self.stored(pod_name, broker) or ""
