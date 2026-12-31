"""Canonical, read-only session observation assembled from operator-opened Horizon data and the last poll snapshot."""
from __future__ import annotations

import datetime as dt


VERSION = "1.0"


def _norm(v):
    return str(v or "").strip().lower()


def _aliases(v):
    value = _norm(v)
    return {value, value.split(".", 1)[0]} if value else set()


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _at_ms(v):
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return int(v * 1000 if v < 100_000_000_000 else v)
    if isinstance(v, dt.datetime):
        return int(v.timestamp() * 1000)
    if isinstance(v, str) and v.strip():
        try:
            return int(dt.datetime.fromisoformat(v.strip().replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            return None
    return None


def _find(rows, *names):
    exact = {_norm(x) for x in names if x}
    aliases = set().union(*(_aliases(x) for x in names if x)) if exact else set()
    return next((r for r in rows or [] if _norm(r.get("id")) in exact
                 or any(_aliases(r.get(k)) & aliases for k in ("name", "host", "address"))), None)


def _sections(pod):
    return [s for s in ((pod or {}).get("infra") or {}).get("sections") or [] if isinstance(s, dict)]


def _rows(pod, *kinds):
    wanted = {k.lower() for k in kinds}
    return [r for s in _sections(pod) if str(s.get("kind") or "").lower() in wanted for r in s.get("rows") or [] if isinstance(r, dict)]


def _hop(kind, label, name, source, at_ms, now_ms, status="known", confidence="high", metrics=None, missing=None):
    return {"kind": kind, "label": label, "name": name, "status": status if name else "unknown", "source": source,
            "atMs": at_ms, "ageSeconds": max(0, int((now_ms - at_ms) / 1000)) if at_ms is not None else None,
            "confidence": confidence if name else "none", "metrics": metrics or {}, "missing": missing}


def _component_score(name, weight, value, reason, available=True):
    return {"name": name, "weight": weight, "value": round(value) if value is not None else None, "reason": reason, "available": available}


def experience_score(session, metrics, host, completeness, logon_seconds=None):
    """Versioned, explainable score. Missing evidence reduces confidence and never becomes a healthy value."""
    v = (metrics or {}).get("values") or {}
    parts = []
    lat, loss, jitter, fps = (_num(v.get(k)) for k in ("latencyMs", "packetLossPct", "jitterMs", "fps"))
    protocol_values = [x for x in (lat, loss, jitter, fps) if x is not None]
    if protocol_values:
        p = 100.0
        reasons = []
        if lat is not None:
            p -= 45 if lat >= 250 else 25 if lat >= 120 else 0
            reasons.append(f"RTT {lat:g} ms")
        if loss is not None:
            p -= 50 if loss >= 5 else 25 if loss >= 1 else 0
            reasons.append(f"loss {loss:g}%")
        if jitter is not None:
            p -= 30 if jitter >= 40 else 15 if jitter >= 20 else 0
            reasons.append(f"jitter {jitter:g} ms")
        if fps is not None:
            p -= 35 if fps < 10 else 20 if fps < 15 else 0
            reasons.append(f"FPS {fps:g}")
        parts.append(_component_score("Protocol", 35, max(0, p), ", ".join(reasons)))
    else:
        parts.append(_component_score("Protocol", 35, None, "Unavailable", False))

    hm = (host or {}).get("metrics") or {}
    cpu = _num(hm.get("cpuReadyPercent"))
    costop = _num(hm.get("coStopPercent"))
    host_cpu = _num(hm.get("cpuPercent"))
    guest_cpu = _num(v.get("cpuPct"))
    pressure = [x for x in (cpu, costop, host_cpu, guest_cpu) if x is not None]
    if pressure:
        vm = 100.0
        if cpu is not None:
            vm -= 50 if cpu >= 10 else 25 if cpu >= 5 else 0
        if costop is not None:
            vm -= 45 if costop >= 5 else 20 if costop >= 3 else 0
        if host_cpu is not None:
            vm -= 35 if host_cpu >= 90 else 15 if host_cpu >= 80 else 0
        if guest_cpu is not None:
            vm -= 35 if guest_cpu >= 90 else 15 if guest_cpu >= 80 else 0
        parts.append(_component_score("VM pressure", 25, max(0, vm),
                                      ", ".join(f"{n} {x:g}%" for n, x in (("CPU Ready", cpu), ("co-stop", costop),
                                                                          ("host CPU", host_cpu), ("guest CPU", guest_cpu)) if x is not None)))
    else:
        parts.append(_component_score("VM pressure", 25, None, "Unavailable", False))

    if logon_seconds is not None:
        logon = 100 if logon_seconds < 30 else 75 if logon_seconds < 60 else 45 if logon_seconds < 120 else 15
        parts.append(_component_score("Logon", 20, logon, f"{logon_seconds:g} seconds"))
    else:
        parts.append(_component_score("Logon", 20, None, "Unavailable", False))

    disconnected = str((session or {}).get("sessionState") or "").upper() == "DISCONNECTED"
    parts.append(_component_score("Stability", 15, 45 if disconnected else 100,
                                  "Currently disconnected" if disconnected else "Currently connected"))
    parts.append(_component_score("Evidence", 5, completeness, f"{completeness}% complete"))
    available = [p for p in parts if p["available"] and p["value"] is not None]
    core = [p for p in available if p["name"] in ("Protocol", "VM pressure", "Logon")]
    if len(core) < 2:
        return {"version": VERSION, "value": None, "band": "Insufficient data", "confidence": "low", "components": parts}
    weight = sum(p["weight"] for p in available)
    score = round(sum(p["value"] * p["weight"] for p in available) / weight)
    band = "Good" if score >= 80 else "Fair" if score >= 60 else "Poor"
    confidence = "high" if completeness >= 80 else "medium" if completeness >= 55 else "low"
    return {"version": VERSION, "value": score, "band": band, "confidence": confidence, "components": parts}


def troubleshooting(session, metrics, host, fslogix):
    v, hm = (metrics or {}).get("values") or {}, (host or {}).get("metrics") or {}
    lat, loss, cpu = _num(v.get("latencyMs")), _num(v.get("packetLossPct")), _num(v.get("cpuPct"))
    ready, costop = _num(hm.get("cpuReadyPercent")), _num(hm.get("coStopPercent"))
    out = []
    if loss is not None and loss >= 5:
        out.append({"severity": "critical", "evidence": f"Packet loss {loss:g}%", "cause": "Client or network path packet loss",
                    "nextCheck": "Client network, Zscaler/VPN path, UAG route", "action": None})
    if lat is not None and lat >= 250 and (cpu is None or cpu < 80) and (ready is None or ready < 5):
        out.append({"severity": "critical", "evidence": f"RTT {lat:g} ms with normal VM pressure", "cause": "Client network or gateway path",
                    "nextCheck": "Client network and UAG path", "action": None})
    if (ready is not None and ready >= 5) or (costop is not None and costop >= 3):
        out.append({"severity": "critical" if (ready or 0) >= 10 or (costop or 0) >= 5 else "warning",
                    "evidence": ", ".join(f"{n} {x:g}%" for n, x in (("CPU Ready", ready), ("co-stop", costop)) if x is not None),
                    "cause": "ESXi host contention", "nextCheck": "Host and cluster capacity", "action": None})
    fs_status = str((fslogix or {}).get("status") or "").lower()
    fs_message = str((fslogix or {}).get("message") or "")
    if any(x in (fs_status + " " + fs_message).lower() for x in ("lock", "open file", "in use")):
        out.append({"severity": "warning", "evidence": fs_message or fs_status, "cause": "FSLogix profile lock",
                    "nextCheck": "Profile holder and open handles", "action": "fslogix.check"})
    if not out:
        out.append({"severity": "info", "evidence": "No deterministic rule matched", "cause": "No dominant cause in current evidence",
                    "nextCheck": "Refresh during the reported slowdown", "action": None})
    return out


def last_mile(session, connectivity, metrics, sample_ms, now_ms):
    """Existing Horizon/UAG evidence only; never infer Wi-Fi, ISP or Zscaler health."""
    values = (metrics or {}).get("values") or {}
    client = {
        "name": session.get("clientName"), "address": session.get("clientAddress"),
        "os": session.get("clientOs"), "version": session.get("clientVersion"),
    }
    path = {
        "gateway": connectivity.get("gatewayDomain") or connectivity.get("gatewayHost") or connectivity.get("gatewayAddress")
                   or session.get("gatewayDomain") or session.get("gatewayHost") or session.get("gatewayAddress"),
        "location": session.get("gatewayLocation"), "connectionServer": connectivity.get("connectionServer"),
        "protocol": values.get("protocol") or session.get("protocol"),
    }
    quality = {k: values.get(k) for k in (
        "latencyMs", "jitterMs", "jitterTxMs", "jitterRxMs", "packetLossPct", "packetLossUplinkPct",
        "packetLossDownlinkPct", "bandwidthKbps", "bandwidthUplinkKbps", "bandwidthDownlinkKbps", "fps", "encoder"
    )}
    missing = []
    if not any(client.values()):
        missing.append("Client identity unavailable")
    if not path["gateway"]:
        missing.append("Gateway unavailable")
    if not any(v is not None for v in quality.values()):
        missing.append("Protocol quality unavailable")
    if not session.get("disconnectReason"):
        missing.append("Disconnect reason unavailable")
    available = sum((any(client.values()), bool(path["gateway"]), bool(path["protocol"]),
                     any(v is not None for v in quality.values())))
    return {
        "source": "Horizon session and Help Desk protocol metrics", "atMs": sample_ms,
        "ageSeconds": max(0, int((now_ms - sample_ms) / 1000)) if sample_ms is not None else None,
        "confidence": "high" if available == 4 else "medium" if available >= 2 else "low",
        "client": client, "path": path, "quality": quality,
        "disconnect": {"state": session.get("sessionState"), "at": session.get("disconnectTime"),
                       "reason": session.get("disconnectReason")},
        "missing": missing,
    }


def logon_evidence(logon_row=None, logon_seconds=None):
    """Stage timings already present in the cached Timing Profiler view; never starts another read."""
    row = logon_row if isinstance(logon_row, dict) else {}
    total = _num(row.get("totalSeconds")) if row else _num(logon_seconds)
    segments = []
    for item in row.get("segments") or []:
        if not isinstance(item, dict):
            continue
        seconds = _num(item.get("seconds"))
        label = str(item.get("label") or item.get("key") or "").strip()
        if label:
            segments.append({"key": str(item.get("key") or "").strip(), "label": label, "seconds": seconds})
    available = total is not None or any(x["seconds"] is not None for x in segments)
    return {
        "available": available,
        "source": "Horizon Timing Profiler cache",
        "totalSeconds": total,
        "level": row.get("level") if row else None,
        "segments": segments,
        "missing": None if available else "Timing Profiler data unavailable for this session",
    }


def build(session, detail, machine_detail, pods, now_ms, logon_seconds=None, logon_row=None):
    session, detail, machine_detail = session or {}, detail or {}, machine_detail or {}
    machine = machine_detail.get("machine") or {}
    connectivity, metrics, fslogix = detail.get("connectivity") or {}, detail.get("metrics") or {}, detail.get("fsLogix") or {}
    pod = next((p for p in pods or [] if _norm(p.get("podId")) == _norm(session.get("podId"))
                or _norm(p.get("podName")) == _norm(session.get("podName"))), None)
    poll_ms = _at_ms((pod or {}).get("at"))
    sample_ms = _at_ms(metrics.get("collectedAtMs")) or now_ms
    host_name = machine.get("hostName")
    host = _find(_rows(pod, "esxi", "esxi-hosts", "hosts"), host_name)
    host_metrics = dict((host or {}).get("metrics") or {})
    if (host or {}).get("hardware"):
        host_metrics["hardware"] = (host or {}).get("hardware")
    if (host or {}).get("ome"):
        host_metrics["ome"] = (host or {}).get("ome")
    gateway = connectivity.get("gatewayDomain") or connectivity.get("gatewayHost") or connectivity.get("gatewayAddress")
    uag = _find(_rows(pod, "uag", "uags", "gateways"), gateway)
    cs_name = connectivity.get("connectionServer")
    cs = _find(_rows(pod, "cs", "connection-servers"), cs_name)
    datastore = None  # Horizon/vCenter snapshots do not currently expose VM -> datastore placement.
    hops = [
        _hop("user", "User", session.get("userName"), "Horizon session", sample_ms, now_ms),
        _hop("session", "Session", str(session.get("sessionState") or "Active").replace("_", " ").title(),
             metrics.get("source") or "Horizon Help Desk", sample_ms, now_ms,
             metrics={"sessionId": session.get("id"), "protocol": (metrics.get("values") or {}).get("protocol"),
                      "state": session.get("sessionState")}),
        _hop("vm", "VM", machine.get("name") or session.get("machineName"), "Horizon inventory", sample_ms, now_ms,
             status="known" if machine or session.get("machineName") else "unknown",
             metrics={"state": machine.get("state"), "cpuPercent": (metrics.get("values") or {}).get("cpuPct"),
                      "memoryPercent": (metrics.get("values") or {}).get("memPct"), "diskIops": (metrics.get("values") or {}).get("diskIops")}),
        _hop("esxi", "ESXi host", (host or {}).get("name") or host_name, "Last poll", poll_ms, now_ms,
             status=(host or {}).get("level") or ("known" if host_name else "unknown"), confidence="high" if host else "medium",
             metrics=host_metrics, missing=None if host else "Host metrics unavailable"),
        _hop("datastore", "Datastore", (datastore or {}).get("name"), "Last poll", poll_ms, now_ms, confidence="none",
             missing="VM datastore relationship unavailable"),
        _hop("uag", "UAG", (uag or {}).get("name") or gateway, "Last poll" if uag else "Horizon session", poll_ms if uag else sample_ms, now_ms,
             status=(uag or {}).get("level") or ("known" if gateway else "unknown"), confidence="high" if uag else "medium"),
        _hop("cs", "Connection Server", (cs or {}).get("name") or cs_name, "Last poll" if cs else "Horizon broker", poll_ms if cs else sample_ms, now_ms,
             status=(cs or {}).get("level") or ("known" if cs_name else "unknown"), confidence="high" if cs else "medium"),
        _hop("fslogix", "FSLogix", fslogix.get("path"), "On-demand profile check", sample_ms, now_ms,
             status=str(fslogix.get("status") or "unknown").lower(), confidence="high" if fslogix.get("status") else "none",
             missing=None if fslogix.get("status") else "Profile evidence unavailable"),
    ]
    available = sum(1 for h in hops if h["status"] not in ("unknown", "error") and h["name"])
    completeness = round(available * 100 / len(hops))
    missing = [h["label"] for h in hops if h["status"] in ("unknown", "error") or not h["name"]]
    logon = logon_evidence(logon_row, logon_seconds)
    score = experience_score(session, metrics, host, completeness, logon["totalSeconds"])
    return {"version": VERSION, "collectedAtMs": now_ms, "completeness": completeness, "missing": missing, "hops": hops,
            "score": score, "hints": troubleshooting(session, metrics, host, fslogix),
            "lastMile": last_mile(session, connectivity, metrics, sample_ms, now_ms), "logon": logon}
