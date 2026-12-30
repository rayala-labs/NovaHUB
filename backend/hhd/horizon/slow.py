"""Slow-session diagnostic built from the help desk performance endpoints."""
from __future__ import annotations

import time

from . import models as M
from .helpers import fmt_num
from .util import blank


def _pick_d(el, *names):
    if not isinstance(el, dict):
        return None
    for n in names:
        if n not in el:
            continue
        v = el[n]
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
        if isinstance(v, str):
            try:
                return float(v)
            except ValueError:
                pass
    return None


def _pick_s(el, *names):
    if not isinstance(el, dict):
        return None
    for n in names:
        v = el.get(n)
        if isinstance(v, str) and v.strip():
            return v
    return None


def _ge(v, t):
    return v is not None and v >= t


def _lt(v, t):
    return v is not None and v < t


_FPS = ("fps", "frame_rate", "frames_per_second")
_LAT = ("latency", "latency_ms", "round_trip_latency", "round_trip_time", "rtt")
_JITTER = ("session_jitter", "network_jitter", "jitter", "jitter_ms")
_LOSS = ("packet_loss", "packet_loss_pct", "packetLoss", "packet_loss_percentage")
_BW = ("bandwidth", "bandwidth_kbps", "blast_bandwidth", "estimated_bandwidth")
_CPU = ("cpu", "cpu_percent", "cpuPercentage", "cpu_usage", "cpu_usage_percent")
_MEM = ("memory", "memory_percent", "mem_percent", "memory_usage", "memory_usage_percent")
_DISK = ("disk", "disk_kbps", "diskIops", "disk_iops", "disk_io")
_TIME = ("timestamp", "time", "sample_time", "collected_time", "collection_time")
_SERIES = {"latencyMs": _LAT, "jitterMs": _JITTER, "packetLossPct": _LOSS, "bandwidthKbps": _BW, "fps": _FPS,
           "cpuPct": _CPU, "memPct": _MEM, "diskIops": _DISK}


def _series(samples):
    """Per-metric [epoch-ms, value] lists. Samples without a real timestamp are not presented as history."""
    out = {}
    for key, names in _SERIES.items():
        pts = []
        for smp in samples[-60:]:
            v = _pick_d(smp, *names)
            t = _pick_d(smp, *_TIME)
            if v is not None and t is not None:
                pts.append([int(t * 1000 if t < 100_000_000_000 else t), v])
        if len(pts) >= 2:
            out[key] = pts
    return out


def _level(v, warn, bad, low=False):
    """Short status word against thresholds (no advice text)."""
    if v is None:
        return ""
    if low:
        return "Low" if v < bad else "Below target" if v < warn else "Normal"
    return "High" if v >= bad else "Elevated" if v >= warn else "Normal"


def build_slow_session_report(display, historical, collected_at_ms=None):
    collected_at_ms = int(collected_at_ms if collected_at_ms is not None else time.time() * 1000)
    fps = lat = jitter = loss = bw = None
    loss_up = loss_down = bw_up = bw_down = jitter_tx = jitter_rx = None
    proto = enc = None
    if display is not None:
        root = display
        # Horizon wraps the live values in blast_performance_data / pcoip_performance_data.
        perf = next(((k, v) for k, v in display.items() if k.endswith("_performance_data") and isinstance(v, dict)), None) if isinstance(display, dict) else None
        pcoip = bool(perf and perf[0].startswith("pcoip"))
        if perf:
            root = perf[1]
            proto = "PCoIP" if pcoip else perf[0].split("_")[0].capitalize()
        else:
            for k in ("display_protocol_data", "data", "metrics", "performance"):
                if isinstance(display, dict) and isinstance(display.get(k), dict):
                    root = display[k]
                    break
        fps = _pick_d(root, "imaging_frames_per_second", "fps", "frame_rate", "frames_per_second")
        lat = _pick_d(root, "session_round_trip_time", "network_round_trip_latency", "latency", "latency_ms", "round_trip_latency")
        jitter_tx = _pick_d(root, "network_tx_jitter", "session_jitter_uplink")
        jitter_rx = _pick_d(root, "network_rx_jitter", "session_jitter_downlink")
        jitter = _pick_d(root, *_JITTER)
        if jitter is None and (jitter_tx is not None or jitter_rx is not None):
            jitter = max(x for x in (jitter_tx, jitter_rx) if x is not None)
        loss_up = _pick_d(root, "session_packet_loss_uplink", "network_tx_packet_loss")
        loss_down = _pick_d(root, "session_packet_loss_downlink", "network_rx_packet_loss")
        loss = _pick_d(root, "packet_loss", "packet_loss_pct", "packetLoss")
        if loss is None and (loss_up is not None or loss_down is not None):
            loss = max(x for x in (loss_up, loss_down) if x is not None) if pcoip else loss_up if loss_up is not None else loss_down
        bw_up = _pick_d(root, "session_bandwidth_uplink", "network_tx_bandwidth")
        bw_down = _pick_d(root, "session_bandwidth_downlink", "network_rx_bandwidth")
        bw = _pick_d(root, "bandwidth", "bandwidth_kbps", "blast_bandwidth")
        if bw is None and (bw_up is not None or bw_down is not None):
            bw = bw_up if bw_up is not None else bw_down
        proto = _pick_s(root, "protocol", "protocol_name") or proto
        enc = _pick_s(root, "imaging_encoder_type", "encoder", "encoder_name")
    cpu = mem = disk = None
    last_sample = None
    series = {}
    if historical is not None:
        if isinstance(historical, list):
            samples = historical
        elif isinstance(historical, dict) and isinstance(historical.get("samples"), list):
            samples = historical["samples"]
        else:
            samples = []
        samples = [x for x in samples if isinstance(x, dict)]
        if samples:
            last = samples[-1]
            last_sample = last
            cpu = _pick_d(last, *_CPU)
            mem = _pick_d(last, *_MEM)
            disk = _pick_d(last, *_DISK)
            series = _series(samples)
            if lat is None:
                lat = _pick_d(last, *_LAT)
            if jitter is None:
                jitter = _pick_d(last, *_JITTER)
            if fps is None:
                fps = _pick_d(last, *_FPS)
            if bw is None:
                bw = _pick_d(last, *_BW)
            if loss is None:
                loss = _pick_d(last, *_LOSS)
    F = M.SlowDiagFinding
    findings = [
        F("Protocol", proto or "-", "" if blank(enc) else f"Encoder: {enc}"),
        F("Latency", "-" if lat is None else f"{fmt_num(lat, '0')} ms", _level(lat, 120, 250)),
        F("Jitter", "-" if jitter is None else f"{fmt_num(jitter, '0.##')} ms", _level(jitter, 20, 40)),
        F("Packet loss", "-" if loss is None else f"{fmt_num(loss, '0.##')} %", _level(loss, 0.0001, 5)),
        F("FPS", "-" if fps is None else f"{fmt_num(fps, '0')} fps", _level(fps, 15, 10, low=True)),
        F("CPU", "-" if cpu is None else f"{fmt_num(cpu, '0.0')} %", _level(cpu, 70, 85)),
        F("Memory", "-" if mem is None else f"{fmt_num(mem, '0.0')} %", _level(mem, 80, 90)),
        F("Network", "-" if bw is None else f"{fmt_num(bw / 1000.0, '0.##')} Mbps", ""),
        F("Disk", "-" if disk is None else f"{fmt_num(disk, '0.0')} iops", ""),
    ]
    values = {"latencyMs": lat, "jitterMs": jitter, "jitterTxMs": jitter_tx, "jitterRxMs": jitter_rx,
              "packetLossPct": loss, "packetLossUplinkPct": loss_up, "packetLossDownlinkPct": loss_down,
              "bandwidthKbps": bw, "bandwidthUplinkKbps": bw_up, "bandwidthDownlinkKbps": bw_down,
              "fps": fps, "cpuPct": cpu, "memPct": mem, "diskIops": disk, "protocol": proto, "encoder": enc}
    parts = []
    if fps is not None:
        parts.append(100 if fps >= 30 else 80 if fps >= 20 else 60 if fps >= 15 else 35 if fps >= 10 else 15)
    if lat is not None:
        parts.append(100 if lat <= 50 else 80 if lat <= 100 else 60 if lat <= 150 else 35 if lat <= 250 else 10)
    if loss is not None:
        parts.append(100 if loss <= 0 else 80 if loss < 1 else 55 if loss < 3 else 30 if loss < 5 else 5)
    if cpu is not None:
        parts.append(100 if cpu < 50 else 80 if cpu < 70 else 55 if cpu < 85 else 25 if cpu < 95 else 5)
    if mem is not None:
        parts.append(100 if mem < 60 else 80 if mem < 75 else 55 if mem < 90 else 25 if mem < 97 else 5)
    ux = int(round(sum(parts) / len(parts))) if parts else None
    label = None if ux is None else "Excellent" if ux >= 80 else "Good" if ux >= 65 else "Fair" if ux >= 45 else "Poor" if ux >= 25 else "Critical"
    head = "Insufficient live metrics to classify the session."
    if _ge(loss, 5):
        head = "Network quality: packet loss is high."
    elif _ge(lat, 250):
        head = "Network or gateway path: latency is high."
    elif _ge(cpu, 85):
        head = "Desktop resources: CPU is high."
    elif _ge(mem, 90):
        head = "Desktop resources: memory is high."
    elif _lt(fps, 15):
        head = "Protocol or graphics path: frame rate is low."
    elif ux is not None:
        head = f"UX score {ux}/100 ({label}). No single severe metric stood out."
    meaning, nxt = explain(head)
    unavailable = [k for k in ("latencyMs", "jitterMs", "packetLossPct", "bandwidthKbps", "fps") if values.get(k) is None]
    return M.SlowSessionDiagnostic(head, ux, label, meaning, nxt, findings, display, last_sample, values=values, series=series,
                                   collectedAtMs=collected_at_ms, source="Horizon Help Desk", unavailable=unavailable)


_EXPLAIN = [
    ("packet loss",
     "The session is dropping packets. Even small packet loss can feel worse than latency because display updates and input acknowledgements have to be resent.",
     "Start with the network path: client Wi-Fi or VPN, UAG or gateway route, and any recent packet-loss alerts for the user location."),
    ("latency",
     "Round-trip time is high. The desktop may be healthy, but keyboard, mouse, and screen updates are taking too long to travel between client and desktop.",
     "Check client network quality, VPN or gateway path, and whether the session is hairpinning through an unexpected pod or site."),
    ("cpu",
     "The desktop CPU sample is high. The protocol can look slow when the guest OS is busy and cannot encode frames or respond to input quickly.",
     "Open the Processes tab and sort by CPU. If no single process explains it, check host contention and pool capacity."),
    ("memory",
     "The desktop memory sample is high. Once the guest starts paging, apps and display updates can stall even when network metrics look fine.",
     "Open the Processes tab and sort by memory. Check for paging, large browser sessions, or apps that should be restarted."),
    ("frame rate",
     "Frame rate is low while latency, packet loss, CPU, and memory do not look saturated. That usually points at protocol encoding, graphics workload, client capability, or display-path constraints.",
     "Check protocol and encoder, monitor count or resolution, graphics-heavy apps, client version, and whether Blast is falling back to a slower encode path."),
    ("ux score",
     "The combined UX score is usable, and no single metric crossed the severe threshold. The complaint may be intermittent or tied to an app-specific workload.",
     "Refresh during the reported slowdown, then compare the metric detail against app timing, login events, and user-side network conditions."),
]


def explain(h):
    hl = h.lower()
    for key, meaning, nxt in _EXPLAIN:
        if key in hl:
            return meaning, nxt
    return ("The current metrics do not point to one dominant cause. Use the detail table to decide whether this is network, desktop resource, display protocol, or storage related.",
            "Compare this with the user symptom and refresh after a minute. If the same metric stays bad, investigate that area first.")
