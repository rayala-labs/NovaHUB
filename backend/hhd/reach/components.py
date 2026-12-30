"""Component pages: one read-only view per monitored thing (Pod, Connection Server, vCenter, ESXi host, UAG, Pool, Farm,
RDS host, Datastore). Built only from the last poll and Settings > Monitored components, so opening a page never calls Horizon."""
from __future__ import annotations

from ..monitoring.directory import same_host
from ..monitoring.store import UAG, VCENTER
from ..monitoring.history import HistoryStore
from .alarm_store import OPEN
from .capacity import ACT_SOURCE
from .core import DOWN, OK, UNKNOWN, WARN, cert_health, level_from_status, worst
from .infra import K_AD, K_CS, K_ESX, K_EVDB, K_GW, K_SAML, K_TSSO, K_VC
from .vc_direct import sensor_status

KINDS = ("pod", "cs", "vcenter", "esxi", "uag", "pool", "farm", "rds", "datastore")
SECTION_OF = {"cs": K_CS, "vcenter": K_VC, "esxi": K_ESX}
HH_RULE = {"CONNECTION_SERVER": "cs", "GATEWAY": "uag", "VIRTUAL_CENTER": "vcenter", "ESX_HOST": "esxi", "RDS_SERVER": "rds", "AD_DOMAIN": "ad",
           "SAML_AUTHENTICATOR": "truesso", "TRUE_SSO": "truesso", "EVENT_DATABASE": "eventdb"}  # Horizon health row -> Health rule
# Which session field matches the component (the UI filters the Sessions list by it). None = sessions aren't tied to it.
SESSION_FIELD = {"pod": "podId", "uag": "gatewayHost", "pool": "desktopPoolId", "farm": "farmId", "rds": "rdsServerId"}
MAX_MEMBERS = 500


def _same(a, b):
    return (a or "").strip().lower() == (b or "").strip().lower() and (a or "").strip() != ""


def _yn(v):
    return None if v is None else ("Yes" if v else "No")


def _pct(v):
    return None if v is None else f"{v:g}%"


def _f(label, value):
    return {"label": label, "value": _fv(value)}


def _fv(value):
    """Dicts/lists (e.g. an image {parentVm, snapshot}) read as names, never a raw Python repr."""
    if value is None or value == "":
        return None
    if isinstance(value, dict):
        named = [value.get(k) for k in ("parentVm", "snapshot", "name", "displayName") if value.get(k)]
        parts = named or [f"{k}: {v}" for k, v in value.items() if v not in (None, "")]
        return " · ".join(str(x) for x in parts) or None
    if isinstance(value, (list, tuple)):
        return ", ".join(x for x in (_fv(v) for v in value) if x) or None
    return str(value)



def _svc_word(status, level):
    """Up / Down / Disabled / the raw state, from a Horizon monitor status."""
    st = (status or "").strip().upper()
    if st in ("DISABLED", "NOT_ENABLED", "STOPPED_DISABLED"):
        return "Disabled"
    if level == OK:
        return "Up"
    if level == DOWN:
        return "Down"
    return st.replace("_", " ").title() if st else "Unknown"


def _hrow(key, label, status, level, group=None, secondary=None, reason=None, code=None):
    return {"key": key, "label": label, "status": status, "level": level, "group": group, "secondary": secondary, "reason": reason, "code": code}


_SENSOR_TYPE = {
    "fan": "Fan", "power": "Power", "temperature": "Temperature", "voltage": "Voltage", "processor": "Processor",
    "memory": "Memory", "storage": "Storage", "systemboard": "System board", "battery": "Battery", "watchdog": "Watchdog",
    "cable": "Cable", "other": "Other", "bios": "BIOS", "chassis": "Chassis", "software": "Software",
}


def _sensor_type(t):
    raw = (t or "").strip()
    key = raw.lower().replace(" ", "").replace("-", "")
    if not raw or "discrete" in key:
        return None
    return _SENSOR_TYPE.get(key, raw)


# Friendly names for the Connection Server service codes Horizon returns (raw code stays in the tooltip).
CS_SERVICE_NAMES = {
    "wsbroker": "Connection Server", "web": "Web component", "framework": "Framework", "message_bus": "Message bus", "wstomcat": "Web component", "wsmsgbus": "Message bus", "wsnm": "Framework",
    "wsdct": "Blast Secure Gateway", "blast_secure_gateway": "Blast Secure Gateway", "pcoip_secure_gateway": "PCoIP Secure Gateway",
    "security_gateway": "Secure Gateway (tunnel)", "secure_gateway": "Secure Gateway (tunnel)", "web_component": "Web component",
    "vmware_horizon_view_framework_component": "Framework", "vmware_horizon_view_message_bus_component": "Message bus",
    "vmware_horizon_view_web_component": "Web component", "vmware_horizon_view_security_gateway_component": "Secure Gateway (tunnel)",
    "vmware_horizon_view_blast_secure_gateway": "Blast Secure Gateway", "vmware_horizon_view_pcoip_secure_gateway": "PCoIP Secure Gateway",
    "vmware_horizon_view_connection_server": "Connection Server", "vmware_horizon_view_script_host": "Script host",
    "vmware_horizon_view_log_collector": "Log collector", "vmware_horizon_view_ldap": "AD LDS (ADAM)", "vmwarevdmds": "AD LDS (ADAM)",
}


def friendly_service(name):
    k = (name or "").strip().lower().replace(" ", "_").replace("-", "_")
    return CS_SERVICE_NAMES.get(k) or (name or "").replace("_", " ").strip().title() or "Service"


NEEDS_VC = "Needs vCenter read-only account"


def cert_hrow(r):
    days, lvl = r.get("certDaysLeft"), r.get("certLevel")
    if days is None and not r.get("certExpiresCt"):
        return _hrow("cert", "Certificate", "Unknown", UNKNOWN, "Certificate", None, "Not returned")
    bad = "not valid" in (r.get("certNote") or "").lower()
    word = ("Expired" if days is not None and days < 0 else "Valid" if lvl == OK else "Invalid" if bad else "Expiring" if lvl in (WARN, DOWN) else "Unknown")
    sec = " · ".join(x for x in ((f"{days} days left" if days is not None and days >= 0 else None), (f"expires {r['certExpiresCt']}" if r.get("certExpiresCt") else None), r.get("certNote")) if x)
    return _hrow("cert", "Certificate", word, lvl or UNKNOWN, "Certificate", sec or None, None if lvl == OK else (sec or None))


def cs_service_health(r, sections):
    """One row per Connection Server service (the exact Horizon names), replication per peer, and the pod items the
    monitor API exposes (Events DB, SAML, TrueSSO, AD domains) plus the certificate. Unknown when Horizon didn't return it."""
    out = []
    svc = r.get("services") or []
    for s in svc:
        out.append(_hrow("svc:" + s["name"], friendly_service(s["name"]), _svc_word(s.get("status"), s["level"]), s["level"], "Services", None, None, s["name"]))
    if not svc:
        out.append(_hrow("svc", "Connection Server services", "Unknown", UNKNOWN, "Services", None, "Not returned by Horizon"))
    for x in r.get("subs") or []:
        out.append(_hrow("repl:" + x["name"], x["name"].split(".")[0].lower(), _svc_word(x.get("status"), x["level"]), x["level"], "Replication", None,
                         None if x["level"] == OK else x.get("status"), x["name"]))
    if not r.get("subs"):
        out.append(_hrow("repl", "Replication partners", "Unknown", UNKNOWN, "Replication", None, "Not returned by Horizon"))
    for kind, label, grp in ((K_EVDB, "Events DB", "Events DB"), (K_AD, "AD domain", "Domain · SAML · TrueSSO"), (K_SAML, "SAML", "Domain · SAML · TrueSSO"),
                             (K_TSSO, "TrueSSO", "Domain · SAML · TrueSSO")):
        sec = sections.get(kind)
        if sec is None or sec.get("availability") != "ok":
            out.append(_hrow(kind, label, "Unknown", UNKNOWN, grp, None, (sec or {}).get("note") or "Not returned by Horizon"))
        elif not sec["rows"]:
            out.append(_hrow(kind, label, "Disabled", UNKNOWN, grp, None, None))
        else:
            for x in sec["rows"]:
                out.append(_hrow(f"{kind}:{x['name']}", f"{label} · {x['name']}", _svc_word(x.get("status"), x["level"]), x["level"], grp, None,
                                 None if x["level"] == OK else (x.get("detail") or x.get("status")), x["name"]))
    out.append(cert_hrow(r))
    return out


def _stat(label, value, level=None, sub=None, hint=None):
    out = {"label": label, "value": "–" if value is None else (f"{value:,}" if isinstance(value, int) else str(value)), "level": level, "sub": sub}
    if hint:
        out["hint"] = hint
    return out


def _overall(r):
    """The row's own status, or one derived from the per-Connection-Server checks; never a bare 'unknown'."""
    st = (r.get("status") or "").strip()
    if st:
        return "Status " + st.replace("_", " ").lower(), r["level"]
    subs = r.get("subs") or []
    if not subs:
        why = r.get("detail") or r.get("note") or "no Connection Server reported it in the last poll"
        return f"Unknown: {why}", UNKNOWN
    ok_ = sum(1 for s in subs if s.get("level") == OK)
    if ok_ == len(subs):
        return f"Healthy ({ok_}/{len(subs)} Connection Servers OK)", OK
    if ok_ == 0:
        return f"Down (0/{len(subs)} Connection Servers OK)", DOWN
    return f"Degraded ({ok_}/{len(subs)} Connection Servers OK)", WARN


def _pv(v):
    return None if v is None else f"{v:g}%"


def _load_lv(r, metric, v):
    """The sustained level (amber / red after N samples in a row); a value under the thresholds is OK."""
    ld = (r.get("load") or {}).get(metric) or {}
    return None if v is None else (ld.get("level") or OK)


def _metrics(r, m, thresholds=None):
    ld = r.get("load") or {}
    c, mm = ld.get("cpu") or {}, ld.get("memory") or {}
    return {"cpuPercent": m.get("cpuPercent"), "memoryPercent": m.get("memoryPercent"), "note": r.get("metricsNote"),
            "cpuLevel": _load_lv(r, "cpu", m.get("cpuPercent")), "memoryLevel": _load_lv(r, "memory", m.get("memoryPercent")),
            "warnPercent": c.get("warn", 80.0), "criticalPercent": c.get("critical", 90.0),
            "memoryWarnPercent": mm.get("warn", 80.0), "memoryCriticalPercent": mm.get("critical", 90.0), "sustainSamples": c.get("samples") or mm.get("samples") or 3}


def _gwd(g):
    g = g or {}
    parts = [f"{k} {g[f]:,}" for k, f in (("Blast", "blast"), ("PCoIP", "pcoip"), ("RDP", "rdp")) if g.get(f) is not None]
    return ", ".join(parts) or None


def _bmem(b):
    b = b or {}
    if b.get("freeMb") is None or not b.get("totalMb"):
        return None
    return f"{b['freeMb']:,} MB free of {b['totalMb']:,} MB"


def _cfg(title, fields):
    rows = [f for f in fields if f["value"] is not None]
    return {"title": title, "rows": rows} if rows else None


def _members(title, columns, rows, note=None):
    return {"title": title, "columns": columns, "rows": rows[:MAX_MEMBERS], "truncated": len(rows) > MAX_MEMBERS, "note": note}


def _mrow(cells, level=None, kind=None, id_=None):
    return {"cells": ["" if c is None else str(c) for c in cells], "level": level, "kind": kind, "id": id_}


def _flags_health(flags):
    return [{"label": f["label"], "level": f["level"], "code": f["code"]} for f in flags or []]


def _items(section_or_list):
    return (section_or_list or {}).get("items") or []


def fqdn(name, broker):
    """A server's FQDN: the name when it has a dot, else the name plus the polled Connection Server's domain."""
    n = (name or "").strip()
    if not n or "." in n:
        return n
    host = (broker or "").replace("https://", "").split("/")[0].split(":")[0]
    return f"{n}.{host.split('.', 1)[1]}".lower() if "." in host else n


def _add_links(kind, hit, broker):
    """Actions menu links (open in a new tab; we only link to the consoles, never call them)."""
    links = hit.setdefault("links", [])
    if kind == "esxi" and not links:
        links.append({"label": "Open ESXi Host Client", "url": f"https://{fqdn(hit['name'], broker)}/ui/"})
    if kind in ("pool", "farm", "rds", "datastore") and broker:
        where = {"pool": "Inventory > Desktops", "farm": "Inventory > Farms", "rds": "Inventory > Farms", "datastore": "Settings > Servers"}[kind]
        links.append({"label": "Open in Horizon Console", "title": where, "url": f"https://{broker}/admin/"})
    if kind in ("cs", "vcenter", "esxi"):
        hit["fqdn"] = fqdn(hit["name"], broker)
        for link in links:
            link["url"] = link["url"].replace(f"https://{hit['name']}/", f"https://{hit['fqdn']}/")



def _num(v):
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return v
    try:
        f = float(str(v).strip().rstrip("%"))
    except (TypeError, ValueError):
        return None
    return int(f) if f.is_integer() else f


def _null_safe_cs(r):
    """A CS row with only part of the monitor stats: every field the page reads gets a safe value ('–' on screen)."""
    r = dict(r)
    r["name"] = str(r.get("name") or r.get("id") or "Connection Server")
    r["level"] = r.get("level") or UNKNOWN
    def sub_(x):
        x = dict(x) if isinstance(x, dict) else {}
        x["name"] = str(x.get("name") or "peer")
        x["level"] = x.get("level") or (level_from_status(x.get("status")) if x.get("status") else UNKNOWN)
        return x
    r["subs"] = [sub_(x) for x in r.get("subs") or [] if isinstance(x, dict)]
    r["services"] = [dict(sub_(x), name=str((x or {}).get("name") or "service")) for x in r.get("services") or [] if isinstance(x, dict)]
    m = r.get("metrics") if isinstance(r.get("metrics"), dict) else {}
    r["metrics"] = dict(m, cpuPercent=_num(m.get("cpuPercent")), memoryPercent=_num(m.get("memoryPercent")))
    for k in ("sessions", "connectionsPeak", "tunnelSessions", "replOk", "replTotal", "certDaysLeft", "sessionThreshold"):
        r[k] = _num(r.get(k))
    if r.get("replTotal") and r.get("replOk") is None:
        r["replTotal"] = None
    r["load"] = r.get("load") if isinstance(r.get("load"), dict) else {}
    g = r.get("gatewayed") if isinstance(r.get("gatewayed"), dict) else {}
    r["gatewayed"] = {k: _num(v) for k, v in g.items()}
    b = r.get("brokerMemory") if isinstance(r.get("brokerMemory"), dict) else {}
    r["brokerMemory"] = {k: _num(v) for k, v in b.items()}
    r["protocols"] = [x for x in r.get("protocols") or [] if isinstance(x, dict) and x.get("protocol")]
    r["disk"] = r.get("disk") if isinstance(r.get("disk"), dict) else {}
    return r


def _partial_page(kind, id_, p, ex):
    """The page still opens (name, pod, the read error inline) when a field can't be shown."""
    import logging
    logging.getLogger(__name__).warning("Component page %s/%s partly built: %s: %s", kind, id_, type(ex).__name__, ex)
    found = False
    for s in (p.get("infra") or {}).get("sections") or []:
        for r in s.get("rows") or []:
            if _same(r.get("id"), id_) or _same(r.get("name"), id_) or same_host(str(r.get("name") or ""), id_):
                found = True
    if not found and not (_same(p.get("podId"), id_) or _same(p.get("podName"), id_)):
        return None
    return {"id": id_, "name": id_, "level": UNKNOWN, "overview": [_stat("Status", None)], "detailError": "Some details could not be read for this component.",
            "health": [{"label": "Some details could not be read for this component", "level": UNKNOWN, "code": "partial"}], "config": []}


class ComponentService:
    """GET /api/reach/components/{kind}/{id}."""

    def __init__(self, snapshot, alarms, components, tree, clock, directory=None, history=None):
        self.snapshot, self.alarms, self.components, self.tree, self.clock = snapshot, alarms, components, tree, clock
        self.directory, self.history = directory, history

    def _latest(self, name):
        """Last recorded value of a history series (last 2 hours), or None."""
        if self.history is None or not self.history.enabled:
            return None
        now = int(self.clock.utc_now().timestamp() * 1000)
        pts = self.history.query(name, now - 2 * 3_600_000, now)["points"]
        return pts[-1]["v"] if pts else None

    # ------------------------------------------------------------------ lookup
    def _open_alarms(self, id_, name):
        return [a for a in self.alarms.list(OPEN, None, None, 2000)
                if _same(a["objectId"], id_) or _same(a["objectName"], id_) or (name and _same(a["objectName"], name))]

    def _env(self, p):
        manual = self.components.list() if self.components is not None else []
        return self.tree.env_of(p["podName"], p["broker"], manual) if self.tree is not None else None

    def farm_hosts(self, id_):
        """Every RDS host of a Farm from the last capacity poll."""
        for p in self.snapshot.pods():
            f = next((x for x in _items(p["capacity"].get("farms")) if _same(x["id"], id_) or _same(x["name"], id_)), None)
            if f is not None:
                return [h for h in _items(p["capacity"].get("rdsHosts")) if _same(h.get("farmId"), f["id"])]
        return None

    def detail(self, kind, id_):
        if kind not in KINDS:
            return None
        u = self.snapshot.updated_utc
        base = {"kind": kind, "id": id_, "updatedCt": self.clock.format(u) if u else None, "pollerData": u is not None,
                "sessionField": SESSION_FIELD.get(kind), "historyPrefix": None, "links": []}
        hit = None
        for p in self.snapshot.pods():
            try:
                hit = getattr(self, "_" + kind)(p, id_) if kind != "uag" else None
            except Exception as ex:  # noqa: BLE001 - one odd field never turns the page into a 500
                hit = _partial_page(kind, id_, p, ex)
            if hit is not None:
                hit.setdefault("pod", p["podName"])
                hit.setdefault("podId", p["podId"])
                hit["env"] = self._env(p)
                _add_links(kind, hit, p.get("broker"))
                break
        if kind == "uag":
            hit = self._uag(id_)
        elif kind in ("vcenter", "cs") and hit is None:
            hit = self._manual(kind, id_)
        if hit is None:
            return None
        out = dict(base, **hit)
        open_ = self._open_alarms(out["id"], out.get("name"))
        if out.get("monitoringPathFailed"):
            # A stale 'unreachable' alarm from the admin API check does not make a serving gateway Down.
            open_ = [a for a in open_ if (a.get("code") or "") != "unreachable"]
        out["openAlarms"] = len(open_)
        if kind == "pod":
            # A pod's Open alarms counts every open alarm raised in that pod (matches the Pods list), not only pod-object ones.
            out["openAlarms"] = len([a for a in self.alarms.list(OPEN, None, None, 2000)
                                     if _same(a.get("podId"), out["id"]) or (out.get("name") and _same(a.get("podName"), out.get("name")))]) or len(open_)
        if open_ and not (kind == "pod" and out.get("healthWhy") is not None):  # rule-based pod Health ignores open alarms
            out["level"] = worst(out.get("level") or UNKNOWN, DOWN if any(a["level"] == DOWN for a in open_) else WARN)
        out["config"] = [c for c in out.get("config") or [] if c]
        out.setdefault("health", [])
        out.setdefault("members", None)
        out.setdefault("sessionValues", [out["id"]] if out.get("sessionField") else [])
        return out

    # ------------------------------------------------------------------ per type
    def _pod(self, p, id_):
        if not (_same(p["podId"], id_) or _same(p["podName"], id_)):
            return None
        infra, cap = p["infra"], p["capacity"]
        cs = next((s for s in infra["sections"] if s["kind"] == K_CS), None)
        rows = (cs or {}).get("rows") or []
        cs_ok = sum(1 for r in rows if r["level"] == OK)
        pools, farms = _items(cap.get("pools")), _items(cap.get("farms"))
        health = [{"label": s["label"] + (f": {s['note']}" if s.get("note") else ""), "level": s["level"], "code": s["kind"]} for s in infra["sections"]]
        members = [_mrow([r["name"], (r.get("status") or "").replace("_", " ").title() or None, r.get("sessions"), r.get("connectionsPeak"), r.get("tunnelSessions"),
                          _pv((r.get("metrics") or {}).get("cpuPercent")), _pv((r.get("metrics") or {}).get("memoryPercent")), r.get("version")],
                         r["level"], "cs", r.get("id") or r["name"]) for r in rows]
        sm = infra.get("system") or {}
        hh = infra.get("horizonHealth") or []
        lic = infra.get("license") or {}
        use = lic.get("usage") or {}
        ph = p.get("health")
        by_rule = {r["key"]: r for r in (ph or {}).get("rules") or []}

        def hrow(h):
            r = by_rule.get(HH_RULE.get(str(h.get("component") or "").upper()))
            lvl = "na" if r and r["level"] == OK and h["level"] in (WARN, DOWN) else h["level"]
            rule = (f"{r['statusLabel']}: {r['summary']}" if r["summary"] else r["statusLabel"]) if r else None
            return _mrow([h["label"], h.get("healthy"), h["warning"], h["error"], h["unknown"], h.get("total")] + ([rule] if ph else []), lvl, "health",
                         h.get("component"))
        extra = {} if ph is None else {"healthWhy": ph.get("text") or "",
                                       "healthReasons": [{k: r.get(k) for k in ("label", "statusLabel", "summary", "level", "code")} for r in ph.get("reasons") or []]}
        return {"id": p["podId"], "name": p["podName"], "level": p["level"], "historyPrefix": f"pod:{p['podId']}:", **extra,
                "overview": [_stat("Sessions", infra.get("sessions")), _stat("Connection Servers", f"{cs_ok} of {len(rows)} OK" if rows else None,
                                                                              OK if rows and cs_ok == len(rows) else WARN if rows else None),
                             _stat("Health score", infra.get("healthScore")), _stat("Pools", len(pools)), _stat("Farms", len(farms))]
                            + ([_stat("Event errors", sm.get("eventErrors"), WARN if sm.get("eventErrors") else OK),
                                _stat("Event warnings", sm.get("eventWarnings")),
                                _stat("Problem VMs", sm.get("problemVcVms"), WARN if sm.get("problemVcVms") else OK),
                                _stat("Problem RDS hosts", sm.get("problemRdsHosts"), WARN if sm.get("problemRdsHosts") else OK)] if sm else [])
                            + ([_stat("License sessions", use.get("sessions"), sub=None if use.get("sessionsPeak") is None else f"peak {use['sessionsPeak']:,}")]
                               if use.get("sessions") is not None else []),
                "tables": [t for t in (_members("Horizon health", ["Component", "Healthy", "Warning", "Error", "Unknown", "Total"] + (["Hub rule"] if ph else []),
                                                [hrow(h) for h in hh])
                                       if hh else None,) if t],
                "health": health,
                "config": [_cfg("Pod", [_f("Pod name", p["podName"]), _f("Pod ID", p["podId"]), _f("Connection Server polled", p["broker"]),
                                        _f("Site", cap.get("siteName") or cap.get("siteKey"))])],
                "members": _members("Connection Servers", ["Name", "Status", "Connections", "Peak", "Tunnel", "CPU %", "Mem %", "Version"], members),
                "links": [{"label": "Open in Horizon Console", "url": f"https://{p['broker']}/admin/"}] if p.get("broker") else []}

    def _section_row(self, p, kind, id_):
        for s in p["infra"]["sections"]:
            if s["kind"] != SECTION_OF[kind]:
                continue
            for r in s["rows"]:
                if _same(r.get("id"), id_) or _same(r["name"], id_) or same_host(r["name"], id_):
                    return s, r
        return None, None

    def _tls_cert(self, r):
        """Fill a missing certificate from Certificates & Licenses (TLS handshake data already collected)."""
        if r.get("certDaysLeft") is not None or getattr(self, "expiry", None) is None:
            return r
        try:
            items = self.expiry.items()
        except Exception:  # noqa: BLE001 - expiry is best-effort here
            return r
        name = (r.get("name") or "").lower()
        rid = (r.get("id") or "").lower()
        hit = next((i for i in items if i.get("daysLeft") is not None and i.get("kind") in ("vcenter", "esxi")
                    and ((i.get("host") or "").lower() in (name, name.split(".")[0]) or (rid and (i.get("id") or "").lower() == rid)
                         or (i.get("name") or "").lower() == name or same_host(i.get("host") or "", name))), None)
        if hit is None:
            return r
        r = dict(r)
        r["certDaysLeft"], r["certExpiresCt"], r["certLevel"] = hit["daysLeft"], hit.get("expiresCt"), hit.get("level")
        return r

    def _infra_common(self, r):
        cfg = _cfg("Details", [_f("Name", r["name"]), _f("Status", r.get("status")),
                               _f("Certificate expires", r.get("certExpiresCt")),
                               _f("Certificate days left", r.get("certDaysLeft")), _f("Certificate note", r.get("certNote"))])
        label, lvl = _overall(r)
        health = [{"label": label, "level": lvl, "code": "status"}]
        if r.get("certLevel") and r.get("certLevel") != OK:  # a soon-expiring cert is a warning for the component; only expired is critical
            health.append({"label": r.get("certNote") or "Certificate", "level": cert_health(r["certLevel"], r.get("certDaysLeft"), r.get("certNote")), "code": "certificate"})
        for s in r.get("subs") or []:
            health.append({"label": f"{s['name']}: {s.get('status') or 'unknown'}", "level": s["level"], "code": "sub"})
        return cfg, health

    def _cs(self, p, id_):
        _, r = self._section_row(p, "cs", id_)
        if r is None:
            return None
        r = _null_safe_cs(r)  # a secondary / failed-over / never-polled CS may lack the monitor fields
        cfg, health = self._infra_common(r)
        cert = r.get("certDaysLeft")
        m = r.get("metrics") or {}
        sections = {s["kind"]: s for s in p["infra"]["sections"]}
        pod_svc = []
        for kind, label in ((K_EVDB, "Event database"), (K_SAML, "SAML"), (K_TSSO, "TrueSSO"), (K_GW, "Gateway")):
            s = sections.get(kind)
            if s is None:
                continue
            if s.get("availability") != "ok":
                pod_svc.append(_mrow([label, "–", s.get("note") or "Not available"], UNKNOWN))
            elif not s["rows"]:
                pod_svc.append(_mrow([label, "Not configured", ""], UNKNOWN))
            for x in s["rows"]:
                xn = str(x.get("name") or "–")
                pod_svc.append(_mrow([label, str(x.get("status") or "–").replace("_", " ").title(), xn + (f" · {x['detail']}" if x.get("detail") else "")], x.get("level") or UNKNOWN,
                                     "uag" if kind == K_GW else None, xn if kind == K_GW else None))
        host = fqdn(r["name"], p.get("broker"))
        return {"id": r.get("id") or r["name"], "name": r["name"], "level": r["level"], "historyPrefix": f"cs:{r['name']}:",
                "overview": [_stat("Status", (r.get("status") or "–").replace("_", " ").title(), level_from_status(r.get("status")) if r.get("status") else r["level"]),  # icon matches the value
                             _stat("CPU %", _pv(m.get("cpuPercent")) or "Not reported", _load_lv(r, "cpu", m.get("cpuPercent"))),
                             _stat("Memory %", _pv(m.get("memoryPercent")) or "Not reported", _load_lv(r, "memory", m.get("memoryPercent"))),
                             _stat("Connections", r.get("sessions"), sub=None if r.get("connectionsPeak") is None else f"peak {r['connectionsPeak']:,}"),
                             _stat("Tunnel", r.get("tunnelSessions")),
                             _stat("Replication", f"{r['replOk']} of {r['replTotal']} OK" if r.get("replTotal") else None,
                                   (OK if r["replOk"] == r["replTotal"] else DOWN) if r.get("replTotal") else None),
                             _stat("Version", r.get("version")),
                             _stat("Certificate", None if cert is None else f"{cert} days" + (" · Not valid" if r.get("certLevel") != OK
                                   and "not valid" in (r.get("certNote") or "").lower() else ""), r.get("certLevel"))],
                "serviceHealth": cs_service_health(r, sections),
                "metrics": _metrics(r, m),
                "health": health,
                "config": [c for c in (cfg, _cfg("Connection Server", [_f("FQDN", host), _f("Pod", p["podName"]), _f("Version", r.get("version")), _f("Build", r.get("build")),
                                                                        _f("Tunnelled sessions", r.get("tunnelSessions")), _f("Session limit", r.get("sessionThreshold")),
                                                                        _f("Sessions by protocol", ", ".join(f"{x['protocol']} {x['sessions']}" for x in r.get("protocols") or [] if x.get("protocol")) or None),
                                                                        _f("OS", r.get("osVersion")),
                                                                        _f("Gatewayed sessions", _gwd(r.get("gatewayed"))),
                                                                        _f("Broker memory", _bmem(r.get("brokerMemory"))),
                                                                        _f("Disk IOPS", (r.get("disk") or {}).get("iops")),
                                                                        _f("Disk queue length", (r.get("disk") or {}).get("queue")),
                                                                        _f("Certificate valid", _yn(r.get("certValid")) if r.get("certValid") is not None else None),
                                                                        _f("Certificate valid to", r.get("certValidTo")),
                                                                        _f("Reported by Horizon", r.get("lastUpdatedCt"))])) if c],
                "tables": [t for t in (
                    _members("Gateways", ["Service", "Status", "Detail"], [x for x in pod_svc if x.get("kind") == "uag"]) if any(x.get("kind") == "uag" for x in pod_svc) else None,) if t],
                "links": [{"label": "Open in Horizon Console", "url": f"https://{host}/admin/"}]}

    def _vc_service_rows(self, r):
        """Horizon often returns no vCenter status. A successful direct read is Up."""
        d = r.get("direct") or {}
        if d.get("state") == "ok":
            parts = [d.get("version"), (str(d["ageMin"]) + " min") if d.get("ageMin") is not None else None]
            return [_hrow("vc", "vCenter Server", "Up", OK, "vCenter", " ".join(x for x in parts if x) or None, d.get("error"))]
        if d.get("state") == "unread" and d.get("error"):
            return [_hrow("vc", "vCenter Server", "Down", DOWN, "vCenter", None, d["error"])]
        if r.get("status"):
            return [_hrow("vc", "vCenter Server (via Horizon)", _svc_word(r.get("status"), r["level"]), r["level"], "vCenter", None, None)]
        return [_hrow("vc", "vCenter Server (via Horizon)", "Unknown", UNKNOWN, "vCenter", None, "Not returned by Horizon")]

    def _vc_appliance_rows(self, r):
        rows = self._vapi_rows(r)
        if rows:
            return rows
        if (r.get("direct") or {}).get("state") == "ok":
            return []
        return [_hrow("appliance", "Appliance services", "Unknown", UNKNOWN, "Appliance services", None, NEEDS_VC)]

    def _vapi_rows(self, r):
        """vCenter appliance health and services from the read-only VCSA REST API (/api/appliance/*)."""
        app = r.get("appliance")
        if not isinstance(app, dict):
            return None
        if app.get("state") != "ok":
            if app.get("error"):
                return [_hrow("appliance", "Appliance API", "Unknown", UNKNOWN, "Appliance services", None, app["error"])]
            return None
        from .vc_appliance import HEALTH_ITEMS, health_level
        h = app.get("health") or {}
        rows = []
        for k, label in HEALTH_ITEMS:
            val = h.get(k)
            if not val:
                continue
            lv = health_level(val)
            word = {"green": "Green", "yellow": "Yellow", "orange": "Orange", "red": "Red", "gray": "Gray"}.get(val, val.title())
            rows.append(_hrow("vapi:" + k, label, word, lv, "Appliance health"))
        tot = app.get("servicesTotal") or 0
        if tot:
            ok_n = app.get("servicesOk") or 0
            down = app.get("servicesDown") or []
            lv = OK if ok_n == tot else DOWN
            detail = ("Not healthy: " + ", ".join(down[:6]) + (f" (+{len(down) - 6})" if len(down) > 6 else "")) if down else None
            rows.append(_hrow("vapi:services", "Automatic services", f"{ok_n}/{tot} OK", lv, "Appliance services", None, detail))
        return rows or None

    def _vcenter(self, p, id_):
        _, r = self._section_row(p, "vcenter", id_)
        if r is None:
            return None
        r = self._tls_cert(r)
        cfg, health = self._infra_common(r)
        esx = next((s for s in p["infra"]["sections"] if s["kind"] == K_ESX), None)
        vcs = [x for x in p["infra"]["sections"] if x["kind"] == K_VC for _ in x["rows"]]
        all_hosts = (esx or {}).get("rows") or []
        # ESXi rows carry the cluster (or the vCenter name when there's no cluster). With one vCenter in the Pod, they're all its hosts.
        # Match a host on the vCenter Horizon nests it under (an ESXi row's group is the cluster).
        hosts = all_hosts if len(vcs) <= 1 else [h for h in all_hosts if same_host(h.get("vCenter") or h.get("group") or "", r["name"])]
        ok_ = sum(1 for h in hosts if h["level"] == OK)
        dss = [d for d in _items(p["capacity"].get("datastores")) if same_host(d.get("vCenter") or "", r["name"])]
        low = sum(1 for d in dss if d["level"] != OK)
        act = next((v for k, v in ((p["capacity"] or {}).get("vcActivity") or {}).items() if same_host(k, r["name"])), None)
        host_val = f"{ok_} of {len(hosts)} OK" if hosts else (str(r["hostCount"]) if r.get("hostCount") else None)
        app = r.get("appliance") if isinstance(r.get("appliance"), dict) and r["appliance"].get("state") == "ok" else None
        app_ov = []
        if app:
            if app.get("overall"):
                app_ov.append(_stat("Appliance", app["overall"].title(), app.get("level")))
            if app.get("uptimeDays") is not None:
                app_ov.append(_stat("Uptime", f"{app['uptimeDays']:g} d"))
            if app.get("cpuPercent") is not None:
                app_ov.append(_stat("Appliance CPU", f"{app['cpuPercent']:g}%"))
            if app.get("memoryPercent") is not None:
                app_ov.append(_stat("Appliance mem", f"{app['memoryPercent']:g}%"))
            if app.get("storageMaxPercent") is not None:
                sp = app["storageMaxPercent"]
                app_ov.append(_stat("Storage max", f"{sp:g}%", DOWN if sp >= 90 else WARN if sp >= 80 else OK, hint=app.get("storageMaxPartition")))
            if app.get("servicesTotal"):
                sok, stot = app.get("servicesOk") or 0, app["servicesTotal"]
                app_ov.append(_stat("Services", f"{sok}/{stot}", OK if sok == stot else DOWN))
        tables = []
        if app and app.get("storage"):
            tables.append(_members("Appliance storage", ["Partition", "Used GB", "Capacity GB", "Used %"],
                                   [_mrow([x["partition"], x.get("usedGb"), x.get("capacityGb"), _pv(x.get("usedPercent"))],
                                          DOWN if (x.get("usedPercent") or 0) >= 90 else WARN if (x.get("usedPercent") or 0) >= 80 else OK)
                                    for x in app["storage"]]))
        if app and app.get("services"):
            tables.append(_members("Appliance services", ["Service", "State", "Health", "Startup"],
                                   [_mrow([x["name"], x.get("state"), x.get("health"), x.get("startup")],
                                          OK if (x.get("state") == "STARTED" and x.get("health") in (None, "", "HEALTHY"))
                                          else (DOWN if x.get("startup") == "AUTOMATIC" else UNKNOWN))
                                    for x in app["services"]]))
        return {"id": r.get("id") or r["name"], "name": r["name"], "level": r["level"] if r.get("status") else health[0]["level"], "historyPrefix": f"vcenter:{r['name']}:",
                "activitySource": ACT_SOURCE if act is not None else None,
                "overview": [_stat("Version", r.get("version")), _stat("Machines", r.get("machines")),
                             _stat("Hosts", host_val, OK if hosts and ok_ == len(hosts) else WARN if hosts else None,
                                   hint=None if host_val else "Requires vCenter read-only account"),
                             _stat("Datastores", len(dss) if dss else None), _stat("Datastores low", low if dss else None, WARN if low else OK if dss else None),
                             _stat("Certificate", f"{r['certDaysLeft']} days" if r.get("certDaysLeft") is not None else None, r.get("certLevel"))] + app_ov,
                "serviceHealth": self._vc_service_rows(r)
                                 + [_hrow("sub:" + x["name"], f"Seen by {x['name'].split('.')[0].lower()}", _svc_word(x.get("status"), x["level"]), x["level"], "vCenter",
                                          None, None if x["level"] == OK else x.get("status"), x["name"]) for x in r.get("subs") or []]
                                 + self._vc_appliance_rows(r)
                                 + [_hrow("hosts", "ESXi hosts", f"{ok_} of {len(hosts)} OK" if hosts else "Unknown", (OK if ok_ == len(hosts) else WARN) if hosts else UNKNOWN,
                                          "ESXi hosts", None, None if hosts else NEEDS_VC)]
                                 + [cert_hrow(r)],
                "health": health, "config": [cfg], "tables": tables,
                "members": _members("ESXi hosts", ["Host", "Cluster", "Status", "CPU %", "Mem %", "VMs"],
                                    [_mrow([h["name"], h.get("group"), (h.get("status") or "").replace("_", " ").title() or None,
                                            _pv((h.get("metrics") or {}).get("cpuPercent")), _pv((h.get("metrics") or {}).get("memoryPercent")),
                                            (h.get("metrics") or {}).get("vmCount")], h["level"], "esxi", h.get("id") or h["name"]) for h in hosts]),
                "links": [{"label": "Open vSphere Client", "url": f"https://{r['name']}/ui/"},
                          {"label": "Open VAMI (:5480)", "url": f"https://{r['name']}:5480/"}]}

    def _esxi(self, p, id_):
        _, r = self._section_row(p, "esxi", id_)
        if r is None:
            return None
        cfg, health = self._infra_common(r)
        if r.get("group"):
            cfg["rows"].insert(1, {"label": "Cluster", "value": r["group"]})
        st = r.get("status")
        m = r.get("metrics") or {}
        cfg["rows"] += [x for x in (_f("vCenter", r.get("vCenter")), _f("CPU cores", m.get("cpuCores")),
                                    _f("CPU used", f"{m['cpuUsedMhz']:,} of {m['cpuCores'] * m['cpuMhz']:,} MHz" if m.get("cpuUsedMhz") is not None and m.get("cpuCores") and m.get("cpuMhz") else None),
                                    _f("Memory used", f"{m['memoryUsedGb']:g} of {m['memoryGb']:g} GB" if m.get("memoryUsedGb") is not None and m.get("memoryGb") else None))
                        if x["value"] is not None]
        hz = r.get("horizon") or {}  # Horizon numbers kept beside the vCenter read
        cfg["rows"] += [x for x in (_f("CPU % (Horizon)", _pv(hz.get("cpuPercent"))), _f("Memory % (Horizon)", _pv(hz.get("memoryPercent"))),
                                    _f("VMs (Horizon)", hz.get("vmCount"))) if x["value"] is not None]
        hw = r.get("hardware")  # vCenter read (cached, last good kept with its age)
        d = r.get("direct") or {}
        if hw:
            cfg["rows"] += [x for x in (_f("Model", " ".join(v for v in (hw.get("vendor"), hw.get("model")) if v) or None),
                                        _f("ESXi version", " ".join(v for v in ("ESXi " + hw["version"] if hw.get("version") else None, hw.get("build")) if v) or None),
                                        _f("Service tag", hw.get("serial")), _f("Management IP", hw.get("managementIp")),
                                        _f("Connection (vCenter)", hw.get("connection")),
                                        _f("Power", hw.get("power")), _f("Maintenance", _yn(hw.get("maintenance"))),
                                        _f("Boot time", hw.get("bootTime")),
                                        _f("Uptime (days)", hw.get("uptimeDays")), _f("Cluster HA", _yn(hw.get("clusterHa"))),
                                        _f("Cluster DRS", _yn(hw.get("clusterDrs"))),
                                        _f("vCenter read", f"{hw['ageMin']} min ago, {hw['source']}"))
                            if x["value"] is not None]
        sensors = (hw or {}).get("sensors") or []
        ok_n = sum(1 for x in sensors if x["level"] == OK)
        hw_lv = hw["level"] if hw else UNKNOWN
        if not hw:
            hw_status, hw_reason = "Not read", ("vCenter read is off" if d.get("state") == "off" else (d.get("error") or "Not read yet"))
        elif not sensors:
            hw_status, hw_reason = "No sensor data", hw.get("lastError")
        else:
            hw_status, hw_reason = ("OK" if hw_lv == OK else f"{sum(1 for x in sensors if x['level'] in (WARN, DOWN))} not OK"), hw.get("lastError")
        hw_rows = [_hrow("hw", "Hardware (vCenter)", hw_status, hw_lv, "Hardware", None, hw_reason)]
        if sensors:
            hw_rows.append(_hrow("hw-count", "Sensors OK", f"{ok_n} of {len(sensors)}", OK if ok_n == len(sensors) else WARN, "Hardware"))
            for x in sensors:
                if x["level"] not in (WARN, DOWN):
                    continue
                word, reading = sensor_status(x)
                hw_rows.append(_hrow("sensor:" + x["name"], x["name"], word, x["level"], "Hardware", _sensor_type(x.get("type")), reading))
        ome = r.get("ome") or {"state": "off"}
        if ome.get("state") == "ok":
            cfg["rows"] += [x for x in (_f("OME status", ome.get("status")), _f("OME power", ome.get("power")),
                                        _f("OME connection", ome.get("connection")),
                                        _f("OME read", f"{ome['ageMin']} min ago" if ome.get("ageMin") is not None else None))
                            if x["value"] is not None]
            hw_rows.append(_hrow("ome", "Dell OME", ome.get("status") or "Unknown", ome.get("level") or UNKNOWN, "Dell OME", None, ome.get("lastError")))
        elif ome.get("state") == "unmatched":
            n = ome.get("servers")
            if not n:
                why = "No Dell OME server for this host"
            elif ome.get("serial"):
                why = f"Service tag not in {n} Dell OME servers"
            else:
                why = f"Not in {n} Dell OME servers by name; no service tag from vCenter"
            hw_rows.append(_hrow("ome", "Dell OME", "No match", UNKNOWN, "Dell OME", None, why))
        elif ome.get("state") == "unread":
            hw_rows.append(_hrow("ome", "Dell OME", "Not read", UNKNOWN, "Dell OME", None, ome.get("error") or "Not read yet"))
        idrac = ome.get("idracUrl") or (hw or {}).get("idracUrl")
        return {"id": r.get("id") or r["name"], "name": r["name"], "level": r["level"], "historyPrefix": f"esxi:{r['name']}:",
                "ome": ome,
                "metrics": _metrics(r, m) if m.get("cpuPercent") is not None or m.get("memoryPercent") is not None else None,
                "overview": [_stat("Status", (st or "–").replace("_", " ").title(), r["level"]), _stat("Cluster", r.get("group")),
                             _stat("CPU %", _pv(m.get("cpuPercent")) or "Not reported", _load_lv(r, "cpu", m.get("cpuPercent")), sub="vCenter" if hw else None),
                             _stat("Memory %", _pv(m.get("memoryPercent")) or "Not reported", _load_lv(r, "memory", m.get("memoryPercent")), sub="vCenter" if hw else None),
                             _stat("VMs", m.get("vmCount"), sub="vCenter" if hw else None)],
                "serviceHealth": [_hrow("conn", "Connection state (via Horizon)", _svc_word(st, r["level"]) if st else "Unknown", r["level"] if st else UNKNOWN,
                                        "Host", None, None if st else "Not returned by Horizon", st)] + hw_rows,
                "health": health, "config": [cfg],
                "links": [{"label": "iDRAC", "url": idrac}] if idrac else []}

    def _pool(self, p, id_):
        r = next((x for x in _items(p["capacity"].get("pools")) if _same(x["id"], id_) or _same(x["name"], id_)), None)
        if r is None:
            return None
        pms = [m for m in _items(p["capacity"].get("problemMachines")) if _same(m.get("poolId"), r["id"]) or _same(m.get("pool"), r["name"])]
        free = r.get("freePercent")
        return {"id": r["id"], "name": r["name"], "level": r["level"], "historyPrefix": f"pool:{r['id']}:",
                "sessionValues": [r["id"], r["name"]],
                "overview": [_stat("Sessions", r.get("sessions")), _stat("Machines", r.get("machines")),
                             _stat("Free capacity", _pct(free), None if free is None else OK if r["level"] == OK else WARN),
                             _stat("Problem machines", r.get("problemMachines"), WARN if r.get("problemMachines") else OK if r.get("problemMachines") == 0 else None)],
                "health": _flags_health(r.get("flags")),
                "config": [_cfg("Pool", [_f("Pool ID", r["id"]), _f("Type", r.get("type")), _f("Source", r.get("source")), _f("Assignment", r.get("assignment")),
                                         _f("Enabled", _yn(r.get("enabled"))), _f("Provisioning enabled", _yn(r.get("provisioningEnabled"))), _f("vCenter", r.get("vCenter"))]),
                           _cfg("Image", [_f("Image / snapshot", r.get("image")), _f("Pending image", r.get("pendingImage")), _f("Image state", r.get("imageState")),
                                          _f("Last error", r.get("lastError")), _f("Last error at", r.get("lastErrorCt")),
                                          _f("Datastores", ", ".join(r.get("datastores") or []) or None)])],
                "members": _members("Problem machines", ["Machine", "State", "Host", "Agent"],
                                    [_mrow([m["name"], (m.get("state") or "").replace("_", " ").lower(), m.get("host"), m.get("agentVersion")], m["level"]) for m in pms],
                                    note="Only machines in a problem state are kept from the poll." if not pms else None)}

    def _farm(self, p, id_):
        r = next((x for x in _items(p["capacity"].get("farms")) if _same(x["id"], id_) or _same(x["name"], id_)), None)
        if r is None:
            return None
        hosts = [h for h in _items(p["capacity"].get("rdsHosts")) if _same(h.get("farmId"), r["id"])]
        loads = [h["loadPercent"] for h in hosts if h.get("loadPercent") is not None]
        avg = round(sum(loads) / len(loads), 1) if loads else None
        return {"id": r["id"], "name": r["name"], "level": r["level"], "historyPrefix": f"farm:{r['id']}:",
                "overview": [_stat("Sessions", r.get("sessions")), _stat("RDS hosts", r.get("hosts")), _stat("Average load", _pct(avg)),
                             _stat("Hosts off snapshot", r.get("hostsOnOtherSnapshot"), WARN if r.get("hostsOnOtherSnapshot") else OK)],
                "health": _flags_health(r.get("flags")),
                "config": [_cfg("Farm", [_f("Farm ID", r["id"]), _f("Type", r.get("type")), _f("Enabled", _yn(r.get("enabled"))),
                                         _f("Provisioning enabled", _yn(r.get("provisioningEnabled"))), _f("vCenter", r.get("vCenter"))]),
                           _cfg("Image", [_f("Image / snapshot", r.get("image")), _f("Pending image", r.get("pendingImage")), _f("Image state", r.get("imageState")),
                                          _f("Last error", r.get("lastError")), _f("Last error at", r.get("lastErrorCt")),
                                          _f("Datastores", ", ".join(r.get("datastores") or []) or None)])],
                "members": _members("RDS hosts", ["Host", "State", "Sessions", "Load", "CPU", "Memory"],
                                    [_mrow([h["name"], (h.get("state") or "").replace("_", " ").lower(),
                                            f"{h['sessions']}/{h['maxSessions']}" if h.get("sessions") is not None and h.get("maxSessions") else h.get("sessions"),
                                            _pct(h.get("loadPercent")), _pct(h.get("cpuPercent")), _pct(h.get("memoryPercent"))], h["level"], "rds", h["id"]) for h in hosts])}

    def _rds(self, p, id_):
        h = next((x for x in _items(p["capacity"].get("rdsHosts")) if _same(x["id"], id_) or _same(x["name"], id_)), None)
        if h is None:
            return None
        return {"id": h["id"], "name": h["name"], "level": h["level"], "historyPrefix": f"rds:{h['id']}:", "sessionValues": [h["id"]],
                "overview": [_stat("Sessions", f"{h['sessions']} of {h['maxSessions']}" if h.get("sessions") is not None and h.get("maxSessions") else h.get("sessions")),
                             _stat("Load", _pct(h.get("loadPercent")), None if h.get("loadPercent") is None else OK if h["level"] == OK else WARN,
                                   h.get("loadSource")),
                             _stat("CPU", _pct(h.get("cpuPercent"))), _stat("Memory", _pct(h.get("memoryPercent")))],
                "health": _flags_health(h.get("flags")),
                "config": [_cfg("RDS host", [_f("Farm", h.get("farm")), _f("State", h.get("state")), _f("Enabled", _yn(h.get("enabled"))),
                                             _f("Max sessions", h.get("maxSessions")), _f("Load preference", h.get("loadPreference")),
                                             _f("Agent version", h.get("agentVersion")), _f("Snapshot", h.get("snapshot")),
                                             _f("On the Farm snapshot", _yn(None if h.get("snapshotDrift") is None else not h["snapshotDrift"]))])]}

    def _datastore(self, p, id_):
        d = next((x for x in _items(p["capacity"].get("datastores")) if _same(x["id"], id_) or _same(x["name"], id_)), None)
        if d is None:
            return None
        return {"id": d["id"], "name": d["name"], "level": d["level"], "historyPrefix": f"datastore:{d['id']}:",
                "overview": [_stat("Free", _pct(d.get("freePercent")), d["level"]), _stat("Free GB", d.get("freeGb")), _stat("Capacity GB", d.get("capacityGb")),
                             _stat("Used by", len(d.get("usedBy") or []))],
                "health": [{"label": d.get("status") or ("Free space OK" if d["level"] == OK else "Free space low"), "level": d["level"], "code": "free"}],
                "config": [_cfg("Datastore", [_f("vCenter", d.get("vCenter")), _f("Type", d.get("type")), _f("Status", d.get("status"))])],
                "members": _members("Used by", ["Pool or Farm"], [_mrow([u]) for u in d.get("usedBy") or []])}

    def _gateways(self, *names):
        """What each Connection Server reports for this gateway (monitor/gateways): UAG, Security Server or internal gateway."""
        out = []
        for p in self.snapshot.pods():
            for s in (p.get("infra") or {}).get("sections") or []:
                if s.get("kind") != K_GW:
                    continue
                for r in s.get("rows") or []:
                    if any(n and (same_host(r.get("name"), n) or _same(r.get("id"), n)) for n in names):
                        out.append(dict(r, pod=p["podName"], podId=p["podId"]))
        return out

    @staticmethod
    def _cs_view(gws):
        """The Connection Server half of the merged UAG page (state, connections, certificate per reporting pod)."""
        if not gws:
            return {"overview": [], "health": [], "config": []}
        lv = worst([g["level"] for g in gws])
        conn = [g.get("sessions") for g in gws if g.get("sessions") is not None]
        return {
            "level": lv,
            "overview": [_stat("CS state", gws[0].get("status") or "Not reported", lv,
                               hint=", ".join(sorted({g["pod"] for g in gws})) or None),
                         _stat("Connections (CS)", sum(conn) if conn else None)],
            "health": [{"label": f"{g['pod']}: CS {(g.get('status') or 'no state').replace('_', ' ').lower()}",
                        "level": g["level"], "code": "cs-state"} for g in gws]
                      + [{"label": g.get("certNote") or "Certificate OK", "level": cert_health(g["certLevel"], g.get("certDaysLeft"), g.get("certNote")), "code": "cert"} for g in gws[:1] if g.get("certLevel")],
            "config": [_cfg(f"Connection Server view ({g['pod']})", [_f("Name", g["name"]), _f("State", g.get("status")), _f("Reported as", g.get("detail")),
                                                                    _f("Connections", g.get("sessions")), _f("Type", (g.get("gatewayType") or "").replace("_", " ").title() or None),
                                                                    _f("Network", None if g.get("internal") is None else ("Internal" if g["internal"] else "External")),
                                                                    _f("Version", g.get("version")), _f("Last contacted", g.get("lastContactCt")),
                                                                    _f("Service errors", ", ".join(g["serviceErrors"]) if g.get("serviceErrors") else None),
                                                                    _f("Certificate expires", g.get("certExpiresCt"))])
                       for g in gws],
        }

    def _gateway_only(self, id_):
        """A gateway Horizon knows about but that has no UAG admin connection (Security Server, internal gateway, or a UAG not added yet)."""
        gws = self._gateways(id_)
        if not gws:
            return None
        g, cs = gws[0], self._cs_view(gws)
        nm = g["name"]

        def total(k):
            xs = [x.get(k) for x in gws if x.get(k) is not None]
            return max(xs) if xs else None
        cert = next((x for x in gws if x.get("certLevel")), None)
        return {"id": nm, "name": nm, "level": cs["level"], "pod": g["pod"], "podId": g["podId"],
                # Session trend from the gateway monitor samples (uag:<name>:sessions), same chart as a monitored UAG.
                "historyPrefix": f"uag:{nm.strip().lower()}:",
                "sessionValues": list(dict.fromkeys(x for x in [nm, *[x["name"] for x in gws if x.get("name")]] if x)),
                "overview": cs["overview"] + [_stat("Blast", total("blast")), _stat("PCoIP", total("pcoip")), _stat("Tunnel", total("tunnel")),
                                              _stat("Version", g.get("version")),
                                              _stat("Certificate", (cert or {}).get("certExpiresCt") or "Not reported", (cert or {}).get("certLevel")),
                                              _stat("UAG admin API", "Not monitored", UNKNOWN)],
                "health": cs["health"] + [{"label": "No UAG admin connection. Add it in Settings > Monitored components > UAGs for edge service state.",
                                            "level": UNKNOWN, "code": "admin"}],
                "config": cs["config"],
                "links": [{"label": "Open UAG admin (:9443)", "url": f"https://{nm}:9443/admin/"}]}

    def _uag(self, id_):
        rows = self.directory.uags() if self.directory is not None else []
        u = next((x for x in rows if same_host(x["host"], id_) or _same(x["name"], id_)), None)
        if u is None:
            return self._gateway_only(id_)
        host = u["host"]
        key = HistoryStore.key("uag", host, "")
        up, sessions = self._latest(key + "up"), self._latest(key + "sessions")
        lv = UNKNOWN if up is None else OK if up >= 1 else DOWN
        # The admin API check failed (cert / sign-in / unreachable) but the Connection Servers report the gateway
        # serving: Unknown - check failed, never Critical/Down.
        from ..monitoring.uag import LAST_CHECK, cs_serving
        chk = LAST_CHECK.get(host.lower()) or {}
        serving, conn = cs_serving(self.snapshot, host, u["name"])
        failed_why = chk.get("reason") if chk.get("ok") is False else None
        if chk.get("ok") is True and up is not None and up < 1:
            lv = OK  # the latest admin API read (e.g. a manual Refresh) succeeded after the last poll sample
        if failed_why is None and chk.get("ok") is not True and up is not None and up < 1:
            failed_why = "admin API check failed"
        path_fail = bool(failed_why) and serving
        status_txt = "Up" if lv == OK else "Down" if up is not None else "Not polled yet"
        if path_fail:
            lv, status_txt = UNKNOWN, f"Unknown – check failed: {failed_why}"
        peers = [x for x in rows if x is not u and ((u.get("site") and x.get("site") == u["site"]) or (u.get("pod") and x.get("pod") == u["pod"]))]
        gws = self._gateways(host, u["name"])
        cs = self._cs_view(gws)
        level = UNKNOWN if path_fail else worst(lv, cs["level"]) if cs.get("level") else lv
        # Include CS-reported gateway names so Sessions matches when Horizon's domain_name differs from the admin host.
        sess = [host, host.split(".")[0], u["name"], *[g["name"] for g in gws if g.get("name")]]
        return {"id": host, "name": u["name"], "level": level, "pod": u.get("pod"), "env": u.get("env"), "historyPrefix": key,
                "monitoringPathFailed": path_fail, "checkFailed": failed_why if path_fail else None,
                "sessionValues": list(dict.fromkeys(x for x in sess if x)),
                "overview": [_stat("Status", status_txt, lv, f"Connection Servers report {conn or 0} connections" if path_fail else None),
                             _stat("Sessions", None if sessions is None else int(sessions)),
                             _stat("Session limit", int(chk["limit"]) if chk.get("limit") else None),
                             _stat("LB members", len(peers) if (u.get("site") or u.get("pod")) else None)] + cs["overview"],
                "health": [{"label": (f"Unknown – check failed: {failed_why} (monitoring path; the gateway is serving)" if path_fail else
                                      "Reachable on the admin API" if lv == OK else "Not answering the admin API" if lv == DOWN else "No poll result yet"),
                            "level": WARN if path_fail else lv, "code": "up"}] + cs["health"],
                "config": [_cfg("UAG admin", [_f("Name", u["name"]), _f("Admin URL", u["adminUrl"]), _f("Site", u.get("site")), _f("Pod", u.get("pod")),
                                            _f("Env", u.get("env")), _f("Source", u.get("source")), _f("Monitoring account", u.get("credentialNote"))])] + cs["config"],
                "members": _members("Load-balanced members", ["Gateway", "Admin URL", "Site"],
                                    [_mrow([x["name"], x["adminUrl"], x.get("site")], None, "uag", x["host"]) for x in [u] + peers],
                                    note=None if peers else "No other gateway shares this site. Set Site on the gateway to group LB members."),
                "links": [{"label": "Open UAG admin", "url": u["adminUrl"].rstrip("/") + "/admin/"}]}

    def _manual(self, kind, id_):
        want = {"uag": UAG, "vcenter": VCENTER}.get(kind, "connection-server")
        manual = self.components.list() if self.components is not None else []
        m = next((c for c in manual if c["enabled"] and (c["kind"] == want or (kind == "cs" and c["kind"] == "cs"))
                  and (same_host(c["host"], id_) or _same(c["name"], id_))), None)
        if m is None:
            return None
        lv = OK if m["lastTestOk"] is True else DOWN if m["lastTestOk"] is False else UNKNOWN
        host = m["host"]
        out = {"id": host, "name": m["name"], "level": lv, "pod": m.get("pod"), "env": m.get("env"),
               "historyPrefix": f"{kind}:{host}:",
               "overview": [_stat("Last test", "OK" if m["lastTestOk"] else "Failed" if m["lastTestOk"] is False else "Not tested", lv,
                                  self.clock.format_ms(m["lastTestUtc"]) if m.get("lastTestUtc") else None)],
               "health": [{"label": m.get("lastTestNote") or "Not tested yet", "level": lv, "code": "test"}],
               "config": [_cfg("Monitored component", [_f("Name", m["name"]), _f("URL", m.get("url")), _f("Host", host), _f("Port", m.get("port")),
                                                       _f("Pod", m.get("pod")), _f("Env", m.get("env")), _f("Account", m.get("username")),
                                                       _f("Last test note", m.get("lastTestNote"))])]}
        if kind == "uag":
            out["sessionValues"] = [host, host.split(":")[0], m["name"]]
            out["links"] = [{"label": "Open UAG admin", "url": (m.get("url") or f"https://{host}").rstrip("/") + "/admin/"}]
        return out
