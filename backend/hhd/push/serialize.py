"""The snapshot envelope (schema_version 1) from data the Hub already holds.

Inputs are the poller snapshot (InfraTreeSnapshot), open alarms (hub.db), the activity ledger (user_activity.db), the AD
groups store and the Events DB rows not yet pushed. Nothing here calls Horizon, a Connection Server, a UAG or vCenter.

Pods go out with a site + environment label ("<Site> <Env>", or appsettings Push:PodLabels). Every
section is optional; a section the Hub can't fill is left out, and empty values are left out (the receiver fills its defaults).
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ..reach.core import DOWN, OK, UNKNOWN, WARN
from ..reach.infra import K_AD, K_CS, K_ESX, K_EVDB, K_GW, K_SAML, K_TSSO, K_VC
from .config import norm

SCHEMA_VERSION = 1
SOURCE = "nova-hub"
MAX_PODS = 50
MAX_EVENTS = 20000
CHECK_NOW = ("alarms", "infrastructure", "capacity", "sessions", "uag_stats", "logon_clients")


@dataclass
class Inputs:
    pods: list                      # InfraTreeSnapshot.pods()
    env_of: object                  # callable(pod) -> user environment name
    alarms: list = field(default_factory=list)            # AlarmStore.list(OPEN)
    activity: object = None         # ActivityLedger or None
    ad_groups: object = None        # EntitledGroupStore or None
    events: dict = field(default_factory=dict)            # EventsDbService.take()
    site_hints: dict = field(default_factory=dict)        # appsettings Push:SiteHints
    site_labels: dict = field(default_factory=dict)       # appsettings Push:SiteLabels
    pod_labels: dict = field(default_factory=dict)        # appsettings Push:PodLabels (normalised pod name -> label)
    critical: list = field(default_factory=list)          # critical rows (reach.critical.build) or []
    now: datetime | None = None


def iso(t):
    if t is None:
        return None
    if isinstance(t, (int, float)):
        t = datetime.fromtimestamp(t / 1000 if t > 1e12 else t, UTC)
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC)
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def env_code(env):
    """Wire code for the environment (slug)."""
    raw = " ".join(str(env or "").split())
    if not raw:
        return "unassigned"
    return re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-") or "unassigned"


def site_of(name, broker, hints=None):
    """appsettings Push:SiteHints: text in the pod / broker name -> site (keys of 2 letters or fewer must lead the name)."""
    for text in (str(name or "").upper(), str(broker or "").upper()):
        t = text.replace(" ", "").replace("_", "-")
        for k, site in (hints or {}).items():
            if (t.startswith(k) if len(k) <= 2 else k in t):
                return site
    return None


def _env_display(env):
    raw = " ".join(str(env or "").split())
    return raw or "Unassigned"


def pod_label(name, site, env, site_labels=None, pod_labels=None):
    """Pod label: Push:PodLabels first, else '<Site> <Env>' from the user environment name."""
    hit = (pod_labels or {}).get(norm(name))
    if hit:
        return hit
    return f"{(site_labels or {}).get(site) or str(site).title()} {_env_display(env)}"


def pod_status(level):
    return {OK: "ok", WARN: "degraded", DOWN: "error", UNKNOWN: "degraded"}.get(level, "degraded")


def strip(v):
    """None (and empty containers left by it) out, recursively."""
    if isinstance(v, dict):
        out = {k: strip(x) for k, x in v.items() if x is not None}
        return {k: x for k, x in out.items() if x is not None}
    if isinstance(v, list):
        return [strip(x) for x in v if x is not None]
    return v


def _int(v):
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _sections(infra):
    return {s["kind"]: s for s in (infra or {}).get("sections") or []}


def _unreach(r):
    return str(r.get("status") or "").upper() in ("UNREACHABLE", "NOT REPORTED")


def _items(cap, key):
    return ((cap or {}).get(key) or {}).get("items") or []


def infrastructure(infra, cap):
    s = _sections(infra)

    def rows(k):
        sec = s.get(k)
        return (sec or {}).get("rows") or [] if sec and sec.get("availability") == "ok" else None

    def st(x):
        return str(x.get("status") or x.get("level") or "unknown")
    out = {}
    if (r := rows(K_CS)) is not None:
        out["connection_servers"] = [{"name": x.get("name"), "status": st(x), "version": x.get("version"), "connection_count": _int(x.get("sessions")),
                                      "cpu_pct": (x.get("metrics") or {}).get("cpuPercent"), "memory_pct": (x.get("metrics") or {}).get("memoryPercent"),
                                      "unreachable": _unreach(x)} for x in r if x.get("name")]
    if (r := rows(K_GW)) is not None:
        out["gateways"] = [{"name": x.get("name"), "status": st(x), "version": x.get("version"), "active_connections": _int(x.get("sessions")),
                            "blast_connections": _int(x.get("blast")), "pcoip_connections": _int(x.get("pcoip")), "unreachable": _unreach(x)}
                           for x in r if x.get("name")]
    for k, key in ((K_VC, "vcenter"), (K_ESX, "esxi_hosts"), (K_AD, "ad_domains"), (K_SAML, "saml"), (K_TSSO, "true_sso"), (K_EVDB, "events_db")):
        if (r := rows(k)) is not None:
            out[key] = [{"name": x.get("name"), "status": st(x), "ok": x.get("level") == OK, "detail": x.get("detail") or None,
                         "unreachable": _unreach(x)} for x in r if x.get("name")]
    ds = [d for d in _items(cap, "datastores") if d.get("name")]
    if ds:
        out["datastores"] = [{"name": d.get("name"), "status": d.get("status") or str(d.get("level") or "unknown"), "ok": d.get("level") == OK,
                              "used_pct": None if d.get("freePercent") is None else round(100.0 - d["freePercent"], 1)} for d in ds]
    return out or None


def _pool_row(p):
    return {"pool_id": p.get("id"), "pool_name": p.get("name"), "pool_type": p.get("type"), "enabled": p.get("enabled"),
            "available": _int(p.get("availableMachines")), "in_use": _int(p.get("sessions")), "error": _int(p.get("problemMachines")),
            "total": _int(p.get("machines")), "max_size": _int(p.get("maxMachines")), "free_pct": p.get("freePercent"),
            "global_entitlement_id": p.get("globalEntitlementId")}


def capacity(cap, critical_ids):
    pools = [p for p in _items(cap, "pools") if p.get("id")]
    farms = [f for f in _items(cap, "farms") if f.get("id")]
    if not pools and not farms:
        return None
    return {"pools": [_pool_row(p) for p in pools],
            "farms": [{"farm_id": f.get("id"), "farm_name": f.get("name"), "farm_type": f.get("type"), "enabled": f.get("enabled"),
                       "hosts": _int(f.get("hosts")), "sessions": _int(f.get("sessions"))} for f in farms],
            "critical_pools": [c for c in critical_ids if c]}


def sessions(cap):
    pools = [p for p in _items(cap, "pools") if p.get("id")]
    if not pools:
        return None
    by_pool = [{"pool_id": p.get("id"), "connected": _int(p.get("connected")), "disconnected": _int(p.get("disconnected"))} for p in pools]
    con = sum(p.get("connected") or 0 for p in pools)
    dis = sum(p.get("disconnected") or 0 for p in pools)
    total = sum(p.get("sessions") or 0 for p in pools) + sum(f.get("sessions") or 0 for f in _items(cap, "farms"))
    return {"total_sessions": total, "connected": con, "disconnected": dis, "by_pool": by_pool}


def uag_stats(infra):
    sec = _sections(infra).get(K_GW)
    if not sec or sec.get("availability") != "ok":
        return None
    return {"uags": [{"name": x.get("name"), "active_connections": _int(x.get("sessions")), "blast_connections": _int(x.get("blast")),
                      "pcoip_connections": _int(x.get("pcoip"))} for x in sec.get("rows") or [] if x.get("name")]}


SEVERITY = {DOWN: "error", WARN: "warn"}


def alarms_for(alarms, pod_id):
    mine = [a for a in alarms if str(a.get("podId") or "").lower() == str(pod_id or "").lower() and a.get("id") is not None]
    return {"alarms": [{"id": str(a.get("id")), "type": a.get("code"), "severity": SEVERITY.get(a.get("level"), "info"), "message": a.get("message"),
                        "object": a.get("objectName"), "category": a.get("category"), "acknowledged": bool(a.get("ackBy")),
                        "created_at": iso(a.get("firstSeenUtc"))} for a in mine]}


def logon_clients(activity, pod_id, now_ms, user_sessions_rows):
    out = {}
    if activity is not None and getattr(activity, "enabled", False):
        try:
            rows = activity._all("SELECT client_os, client, protocol, started_ms, ended_ms FROM act_sessions WHERE pod=? AND last_seen_ms>=?",
                                 (str(pod_id).lower(), now_ms - 3_600_000))
        except Exception:  # noqa: BLE001
            rows = []
        counts, protos = {}, {}
        for r in rows:
            if r["ended_ms"] is None:
                k = r["client_os"] or r["client"] or "Unknown"
                counts[k] = counts.get(k, 0) + 1
                p = str(r["protocol"] or "Unknown").upper()
                protos[p] = protos.get(p, 0) + 1
        out["logons_last_hour"] = sum(1 for r in rows if r["started_ms"] and r["started_ms"] >= now_ms - 3_600_000)
        out["client_counts"] = counts
        out["by_protocol"] = protos
    secs = [s["logon_seconds"] for s in user_sessions_rows or [] if s.get("logon_seconds") is not None]
    if secs:
        out["avg_logon_seconds"] = round(sum(secs) / len(secs), 1)
        out["peak_logon_seconds"] = max(secs)
    return out or None


def licenses(infra):
    lic = (infra or {}).get("license")
    if not isinstance(lic, dict) or (lic.get("edition") is None and lic.get("currentSessions") is None):
        return None
    return {"components": [{"name": lic.get("edition") or "Horizon", "used": lic.get("currentSessions"), "unit": "sessions",
                            "usage_model": lic.get("usageModel"), "days_left": lic.get("daysLeft"), "level": lic.get("level")}]}


def inventory(cap):
    pools = [p for p in _items(cap, "pools") if p.get("id")]
    farms = [f for f in _items(cap, "farms") if f.get("id")]
    if not pools and not farms:
        return None
    return {"desktop_pools": [dict(_pool_row(p), source=p.get("source"), assignment=p.get("assignment"), min_size=_int(p.get("minMachines")),
                                   spare=_int(p.get("spareMachines")), golden_image=p.get("image"), provisioning_enabled=p.get("provisioningEnabled"))
                              for p in pools],
            "farms": [{"farm_id": f.get("id"), "farm_name": f.get("name"), "farm_type": f.get("type"), "source": f.get("source"),
                       "enabled": f.get("enabled"), "rds_server_count": _int(f.get("hosts")), "golden_image": f.get("image")} for f in farms]}


def ad_groups(store, pod_name):
    """No ad_members: the Hub keeps member account names but not member SIDs (the receiver needs member_sid)."""
    if store is None:
        return None
    try:
        rows = [r for r in store.rows(pod=pod_name) or [] if r.get("sid")]
    except Exception:  # noqa: BLE001
        return None
    if not rows:
        return None
    doms = {}
    for r in rows:
        if r.get("domain"):
            doms[r["domain"]] = doms.get(r["domain"], 0) + 1
    main = max(doms, key=doms.get) if doms else ""
    return {"domain": main, "groups": [{"sid": r["sid"], "domain": r.get("domain") or main, "name": r.get("name"),
                                        "direct_count": _int(r.get("direct")), "transitive_user_count": _int(r.get("members"))} for r in rows]}


def build(inp, want, snapshot_id=None, hub_instance="nova-hub", sites_of_pods=None):
    """The envelope with the sections in want (a set; the caller trims it per target). sites_of_pods: appsettings Push:PodSites."""
    now = inp.now or datetime.now(UTC)
    now_ms = int(now.timestamp() * 1000)
    want = set(want)
    pods, skipped, seen = [], [], set()
    ev_by_label = {}
    for _sid, (src, ev, ss, read) in (inp.events or {}).items():
        lab = pod_label(src["pod"], src["site"], src.get("environment") or src.get("env") or "", inp.site_labels, inp.pod_labels)
        e = ev_by_label.setdefault(lab, {"src": src, "events": [], "sessions": [], "read": None})
        e["events"].extend(ev)
        e["sessions"].extend(ss)
        e["read"] = read
    crit = {}
    for r in inp.critical or []:
        for p in r.get("pods") or []:
            crit.setdefault(norm(p.get("pod")), []).append(r.get("id"))
    for p in inp.pods:
        pid = str(p.get("podId") or "")
        if not pid or pid.startswith("server:"):
            continue
        infra, cap = p.get("infra") or {}, p.get("capacity") or {}
        env_name = str(inp.env_of(p) or "").strip()
        env = env_code(env_name)
        site = (sites_of_pods or {}).get(norm(p.get("podName"))) or site_of(p.get("podName"), p.get("broker"), inp.site_hints)
        if site is None:
            hit = next((v for v in ev_by_label.values() if norm(v["src"]["pod"]) == norm(p.get("podName"))), None)
            site = hit["src"]["site"] if hit else None
        if site is None:
            skipped.append(p.get("podName"))
            continue
        label = pod_label(p.get("podName"), site, env_name or env, inp.site_labels, inp.pod_labels)
        if label in seen:
            skipped.append(p.get("podName"))
            continue
        seen.add(label)
        evs = ev_by_label.pop(label, None)
        sec = {}
        if "alarms" in want:
            sec["alarms"] = alarms_for(inp.alarms, pid)
        if "infrastructure" in want and (v := infrastructure(infra, cap)) is not None:
            sec["infrastructure"] = v
        if "capacity" in want and (v := capacity(cap, crit.get(norm(p.get("podName")), []))) is not None:
            sec["capacity"] = v
        if "sessions" in want and (v := sessions(cap)) is not None:
            sec["sessions"] = v
        if "uag_stats" in want and (v := uag_stats(infra)) is not None:
            sec["uag_stats"] = v
        _events_sections(sec, evs, want)
        if "logon_clients" in want and (v := logon_clients(inp.activity, pid, now_ms, (evs or {}).get("sessions"))) is not None:
            sec["logon_clients"] = v
        if "licenses" in want and (v := licenses(infra)) is not None:
            sec["licenses"] = v
        if "inventory" in want and (v := inventory(cap)) is not None:
            sec["inventory"] = v
        if "ad_groups" in want and (v := ad_groups(inp.ad_groups, p.get("podName"))) is not None:
            sec["ad_groups"] = v
        pods.append({"pod": label, "environment": env, "site": site, "pod_id": pid[:128], "status": pod_status(p.get("level")),
                     "sections": {k: strip(v) for k, v in sec.items()}})
    for label, evs in ev_by_label.items():  # an Events DB pod the poller doesn't read: its events still go out
        src, sec = evs["src"], {}
        _events_sections(sec, evs, want)
        if sec:
            pods.append({"pod": label, "environment": src["environment"], "site": src["site"], "status": "unknown",
                         "sections": {k: strip(v) for k, v in sec.items()}})
    env = {"schema_version": SCHEMA_VERSION, "source": SOURCE, "hub_instance": hub_instance, "snapshot_id": snapshot_id or str(uuid.uuid4()),
           "captured_at": iso(now), "pods": pods[:MAX_PODS]}
    return env, skipped + [p["pod"] for p in pods[MAX_PODS:]]


def _events_sections(sec, evs, want):
    if not evs:
        return
    ev = [e for e in evs["events"] if e.get("event_time") and e.get("event_type") and e.get("writer_zone") and e.get("zone_method")]
    if "events" in want and ev:
        sec["events"] = {"source": "events_db", "events": ev[:MAX_EVENTS]}
        if evs.get("read") and len(ev) <= MAX_EVENTS:
            sec["events"]["read"] = evs["read"]
    ss = [s for s in evs["sessions"] if s.get("session_key") and s.get("started_at")]
    if "user_sessions" in want and ss:
        sec["user_sessions"] = {"source": "events_db", "sessions": ss}


def trim(envelope, keep):
    """A copy with only the section keys in keep; pods left with no section are dropped."""
    pods = []
    for p in envelope["pods"]:
        s = {k: v for k, v in p["sections"].items() if k in keep}
        if s:
            pods.append(dict(p, sections=s))
    return dict(envelope, pods=pods)


def bearer(envelope):
    """Bearer-token target: the envelope as built (separate so a contract change touches one place)."""
    return envelope


def entra(envelope):
    """Certificate-authenticated target: the same envelope."""
    return envelope


SERIALIZERS = {"bearer": bearer, "entra": entra}
