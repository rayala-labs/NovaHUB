"""Sustained CPU / memory levels for Connection Servers and ESXi hosts.

A level is raised only when every one of the last N fresh monitor samples is at or above the threshold (N >= 2, so one
sample is never enough for amber or red). Cached re-reads keep the level decided at the last fresh read.
"""
from collections import deque

from .core import AV_OK, DOWN, WARN
from .infra import K_CS, K_ESX

KINDS = (K_CS, K_ESX)
METRICS = (("cpu", "cpuPercent", "ServerCpuWarnPercent", "ServerCpuCriticalPercent", 80.0, 90.0),
           ("memory", "memoryPercent", "ServerMemoryWarnPercent", "ServerMemoryCriticalPercent", 80.0, 90.0))
KEEP = 20


def sustain_samples(t):
    try:
        return max(2, min(KEEP, int(getattr(t, "SustainSamples", 3))))
    except (TypeError, ValueError):
        return 3


class SustainTracker:
    def __init__(self):
        self._s = {}

    def apply(self, pod, thresholds):
        """Call once per fresh monitor read of a pod; annotates each CS / ESXi row with row['load'] = {metric: {...}}."""
        if not pod:
            return
        n = sustain_samples(thresholds)
        pid = str(pod.get("podId") or "").lower()
        seen = set()
        for s in pod.get("sections") or []:
            if s.get("kind") not in KINDS or s.get("availability") != AV_OK:
                continue
            for r in s.get("rows") or []:
                oid = str(r.get("id") or r.get("name") or "").lower()
                m = r.get("metrics") or {}
                load = {}
                for metric, field, wk, ck, wd, cd in METRICS:
                    key = (pid, s["kind"], oid, metric)
                    seen.add(key)
                    v = m.get(field)
                    dq = self._s.setdefault(key, deque(maxlen=KEEP))
                    if v is None:
                        dq.clear()
                        continue
                    dq.append(float(v))
                    warn, crit = float(getattr(thresholds, wk, wd)), float(getattr(thresholds, ck, cd))
                    last = list(dq)[-n:]
                    level = limit = None
                    if len(last) >= n and all(x >= crit for x in last):
                        level, limit = DOWN, crit
                    elif len(last) >= n and all(x >= warn for x in last):
                        level, limit = WARN, warn
                    load[metric] = {"level": level, "value": v, "limit": limit, "samples": n, "warn": warn, "critical": crit}
                r["load"] = load or None
        for k in [k for k in self._s if k[0] == pid and k not in seen]:
            del self._s[k]
