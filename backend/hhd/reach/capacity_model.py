"""Conservative N+1 and pool headroom model from the last poll plus stored history only."""
from __future__ import annotations

import math
from collections import defaultdict


def _num(value):
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _pct(values, percentile):
    rows = sorted(v for v in values if v is not None)
    if not rows:
        return None
    return round(rows[max(0, min(len(rows) - 1, math.ceil(len(rows) * percentile / 100) - 1))], 1)


def _matches(pod, env, pod_id):
    return (not env or str(pod.get("env") or "").lower() == env.lower()) and (
        not pod_id or pod_id.lower() in {str(pod.get("podId") or "").lower(), str(pod.get("podName") or "").lower()}
    )


def _total_cpu(metrics):
    cores, mhz = _num(metrics.get("cpuCores")), _num(metrics.get("cpuMhz"))
    return mhz if mhz is not None and mhz >= 100_000 else cores * mhz if cores and mhz else None


def _used(total, direct, percent):
    value = _num(direct)
    ratio = _num(percent)
    return value if value is not None else total * ratio / 100 if total is not None and ratio is not None else None


def _host_rows(pods):
    seen = set()
    for pod in pods:
        for section in ((pod.get("infra") or {}).get("sections") or []):
            if str(section.get("kind") or "").lower() not in ("esxi-host", "esxi", "esxi-hosts", "hosts"):
                continue
            for host in section.get("rows") or []:
                own = str(host.get("id") or host.get("name") or "").lower()
                key = (str(host.get("vCenter") or "").lower(), own)  # ids repeat across vCenters
                if not own or key in seen:
                    continue
                seen.add(key)
                yield pod, host


def build(snapshot_pods, history, now_ms, hours=24 * 30, env=None, pod_id=None, cpu_target=80, memory_target=85):
    """Return estimates, never guarantees. Missing capacity evidence produces explicit unavailable rows."""
    pods = [p for p in snapshot_pods or [] if _matches(p, env, pod_id)]
    clusters = defaultdict(list)
    for pod, host in _host_rows(pods):
        hardware, metrics = host.get("hardware") or {}, host.get("metrics") or {}
        cluster = hardware.get("cluster") or host.get("cluster") or host.get("vCenter") or pod.get("podName") or "Unassigned"
        clusters[(str(pod.get("podId") or ""), str(pod.get("podName") or ""), str(cluster))].append((host, metrics))
    cluster_rows = []
    for (pid, pod_name, cluster), hosts in sorted(clusters.items(), key=lambda item: item[0][2].lower()):
        measured = []
        maintenance = sum(1 for _host, metrics in hosts if metrics.get("maintenance") is True)
        for host, metrics in hosts:
            if metrics.get("maintenance") is True:
                continue
            cpu_total = _total_cpu(metrics)
            mem_total = _num(metrics.get("memoryGb"))
            cpu_used = _used(cpu_total, metrics.get("cpuUsedMhz"), metrics.get("cpuPercent"))
            mem_used = _used(mem_total, metrics.get("memoryUsedGb"), metrics.get("memoryPercent"))
            vm_count = _num(metrics.get("vmCount"))
            if None not in (cpu_total, mem_total, cpu_used, mem_used, vm_count):
                measured.append({"name": host.get("name"), "cpuTotal": cpu_total, "cpuUsed": cpu_used,
                                 "memoryTotal": mem_total, "memoryUsed": mem_used, "vms": vm_count})
        missing = []
        active_hosts = len(hosts) - maintenance
        if len(measured) != active_hosts:
            missing.append(f"{active_hosts - len(measured)} active host(s) lack capacity metrics")
        if len(measured) < 2:
            missing.append("At least two measured hosts are required for N+1")
        row = {"podId": pid, "pod": pod_name, "cluster": cluster, "hosts": len(hosts), "activeHosts": active_hosts,
               "maintenanceHosts": maintenance, "measuredHosts": len(measured),
               "cpuTarget": cpu_target, "memoryTarget": memory_target, "missing": missing}
        if missing:
            cluster_rows.append({**row, "status": "Insufficient data", "confidence": "low",
                                 "reserveCpuHost": None, "reserveMemoryHost": None, "cpuAfterFailure": None,
                                 "memoryAfterFailure": None, "additionalVmEquivalent": None})
            continue
        cpu_total, mem_total = sum(h["cpuTotal"] for h in measured), sum(h["memoryTotal"] for h in measured)
        cpu_used, mem_used = sum(h["cpuUsed"] for h in measured), sum(h["memoryUsed"] for h in measured)
        reserve_cpu = max(measured, key=lambda h: h["cpuTotal"])
        reserve_mem = max(measured, key=lambda h: h["memoryTotal"])
        usable_cpu, usable_mem = cpu_total - reserve_cpu["cpuTotal"], mem_total - reserve_mem["memoryTotal"]
        cpu_after = None if usable_cpu <= 0 else round(100 * cpu_used / usable_cpu, 1)
        mem_after = None if usable_mem <= 0 else round(100 * mem_used / usable_mem, 1)
        vms = sum(h["vms"] for h in measured)
        cpu_per_vm = cpu_used / vms if vms > 0 else None
        mem_per_vm = mem_used / vms if vms > 0 else None
        cpu_room = max(0, usable_cpu * cpu_target / 100 - cpu_used)
        mem_room = max(0, usable_mem * memory_target / 100 - mem_used)
        vm_cpu = math.floor(cpu_room / cpu_per_vm) if cpu_per_vm else None
        vm_mem = math.floor(mem_room / mem_per_vm) if mem_per_vm else None
        extra = min(vm_cpu, vm_mem) if vm_cpu is not None and vm_mem is not None else None
        fits = cpu_after is not None and mem_after is not None and cpu_after <= cpu_target and mem_after <= memory_target
        cluster_rows.append({**row, "status": "Fits N+1" if fits else "Over target", "confidence": "high",
                             "reserveCpuHost": reserve_cpu["name"], "reserveMemoryHost": reserve_mem["name"],
                             "cpuAfterFailure": cpu_after, "memoryAfterFailure": mem_after, "additionalVmEquivalent": extra})

    pool_hist = defaultdict(list)
    if history is not None and getattr(history, "enabled", True):
        for series, _hour, avg, _mn, _mx in history.hourly("pool:", now_ms - hours * 3_600_000, now_ms):
            parts = str(series).split(":")
            if len(parts) >= 3 and parts[-1] == "sessions":
                pool_hist[parts[1].lower()].append(_num(avg))
    pool_rows = []
    for pod in pods:
        for pool in (((pod.get("capacity") or {}).get("pools") or {}).get("items") or []):
            pool_key = str(pool.get("id") or "").replace(":", "_").lower()
            peak = _pct(pool_hist.get(pool_key, []), 95)
            max_machines = _num(pool.get("maxMachines"))
            pool_rows.append({
                "podId": pod.get("podId"), "pod": pod.get("podName"), "poolId": pool.get("id"), "pool": pool.get("name"),
                "currentSessions": _num(pool.get("sessions")), "p95Sessions": peak, "currentMachines": _num(pool.get("machines")),
                "maxMachines": max_machines, "additionalSessionsAtP95": max(0, math.floor(max_machines - peak)) if max_machines is not None and peak is not None else None,
                "confidence": "high" if max_machines is not None and peak is not None else "low",
                "missing": [] if max_machines is not None and peak is not None else
                [x for x, absent in (("Configured maximum machines", max_machines is None), ("Stored session history", peak is None)) if absent],
            })
    return {"generatedAtMs": now_ms, "hours": hours, "cpuTarget": cpu_target, "memoryTarget": memory_target,
            "clusters": cluster_rows, "pools": pool_rows,
            "assumptions": ["N+1 reserves the largest CPU and memory host", "Targets are 80% CPU and 85% memory",
                            "VM-equivalent headroom uses current aggregate resource per VM",
                            "Pool session headroom uses configured maximum machines minus stored p95 sessions"]}
