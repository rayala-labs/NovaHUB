"""Health tree: environment -> component type -> items, from the last alarm poll plus Settings > Monitored components."""
from __future__ import annotations

import logging
import threading

from ..monitoring.directory import same_host
from ..monitoring.store import CS, RESTRICTED, STANDARD, UAG, VCENTER, normalize_env
from .alarm_store import OPEN
from .core import DOWN, OK, UNKNOWN, WARN, rank, worst
from .infra import K_CS, K_ESX, K_GW, K_VC, host_of

log = logging.getLogger(__name__)
MAX_ITEMS_PER_TYPE = 500


def _short_host(name):
    """'host01.corp.example:443/sdk' -> 'host01'; an IP address or a plain name stays as is."""
    h = str(name).split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    if not h or h.replace(".", "").isdigit():
        return str(name)
    return h.split(".", 1)[0]


class InfraTreeSnapshot:
    def __init__(self):
        self._lock = threading.Lock()
        self._pods = {}
        self._cs = {}  # host -> last alarm-poll state of that Connection Server
        self.updated_utc = None

    def mark_cs(self, host, state, at, reason=None, pod=None, active=None):
        """'polling' (read OK), 'failed' (with the reason) or 'standby' (same pod as the active Connection Server)."""
        h = (host or "").lower()
        if not h:
            return
        with self._lock:
            prev = self._cs.get(h) or {}
            self._cs[h] = {"state": state, "at": at if state != "standby" else prev.get("at") if prev.get("state") == "polling" else at,
                           "reason": reason, "pod": pod or prev.get("pod"), "active": active}

    def cs_state(self, host):
        h = (host or "").lower()
        with self._lock:
            hit = self._cs.get(h)
            if hit is None:
                hit = next((v for k, v in self._cs.items() if k.split(".")[0] == h.split(".")[0]), None)
            return dict(hit) if hit else None

    scorer = None  # pod -> Health from the Health rules (reach.podhealth), wired by the app context

    def _health(self, entry):
        if self.scorer is None:
            return entry
        try:
            h = self.scorer(entry)
        except Exception as ex:  # noqa: BLE001 - the pod keeps its infrastructure level
            log.warning("Pod Health not scored for %s: %s", entry.get("podName"), ex)
            return entry
        return dict(entry, level=h["level"], health=h)

    def record(self, broker, infra, capacity, now, replaces=None):
        """replaces(host): may this read drop the fallback entry of that Connection Server? None = yes (read by the Hub)."""
        entry = self._health({"podId": infra["podId"], "podName": infra["podName"], "broker": broker,
                              "level": worst(infra["level"], capacity["level"]), "infraLevel": worst(infra["level"], capacity["level"]),
                              "infra": infra, "capacity": capacity, "at": now})
        with self._lock:
            # A first read can temporarily use server:<host> when CPA identity is unavailable.
            # Once the real pod is known, remove every fallback belonging to one of that
            # pod's Connection Servers so Pods remains one row per pod.
            if not str(infra["podId"]).lower().startswith("server:"):
                members = [host_of(str(broker or "")) or str(broker or "")]
                for section in infra.get("sections") or []:
                    if section.get("kind") != K_CS:
                        continue
                    for row in section.get("rows") or []:
                        if row.get("name"):
                            members.append(row["name"])
                        members.extend(row.get("addresses") or [])
                for key, prior in list(self._pods.items()):
                    if not key.startswith("server:"):
                        continue
                    fallback = key[len("server:"):]
                    prior_host = host_of(str(prior.get("broker") or "")) or fallback
                    if replaces is not None and not replaces(fallback):
                        continue
                    if any(same_host(fallback, member) or same_host(prior_host, member) for member in members if member):
                        self._pods.pop(key, None)
            self._pods[infra["podId"].lower()] = entry
            self.updated_utc = now

    def forget(self, pod_id):
        """Drop an entry whose Connection Server turned out to belong to another pod."""
        with self._lock:
            self._pods.pop(pod_id.lower(), None)

    def rescore(self):
        """A saved Health rule applies straight away."""
        with self._lock:
            cur = list(self._pods.items())
        done = {k: self._health(dict(v, level=v.get("infraLevel", v["level"]))) for k, v in cur}
        with self._lock:
            for k, v in done.items():
                if self._pods.get(k) is not None and self._pods[k].get("at") == v.get("at"):
                    self._pods[k] = v

    def health_of(self, pod_id=None, pod_name=None):
        """By pod id. The name counts only when one side has no real pod id: two pods can carry the same name."""
        def real(x):
            x = str(x or "").lower()
            return bool(x) and x != "local" and not x.startswith("server:")
        with self._lock:
            pods = list(self._pods.values())
        hit = next((v for v in pods if pod_id and str(v["podId"]).lower() == str(pod_id).lower()), None)
        if hit is None and pod_name:
            hit = next((v for v in pods if str(v["podName"]).lower() == str(pod_name).lower() and not (real(pod_id) and real(v["podId"]))), None)
        return (hit.get("health"), hit["level"]) if hit is not None else (None, None)

    def pods(self):
        with self._lock:
            return list(self._pods.values())

    def polled_at(self, host):
        """By exact host, so a host name that is a prefix of another never borrows its poll time."""
        h = (host or "").lower()
        with self._lock:
            st = self._cs.get(h)
            if st and st.get("state") == "polling":
                return st.get("at")
            ts = [v.get("at") for v in self._pods.values() if h and same_host(host_of(str(v.get("broker") or "")) or "", h) and v.get("at")]
        return max(ts) if ts else None

    def forget_broker(self, host):
        """A deleted Connection Server leaves no cached pod behind."""
        h = (host or "").lower()
        with self._lock:
            for k, v in list(self._pods.items()):
                if h and same_host(host_of(str(v.get("broker") or "")) or "", h):
                    self._pods.pop(k, None)
            self._cs.pop(h, None)


def name_looks_restricted(name):
    n = (name or "").upper().replace(" ", "").replace("_", "-")
    return "RESTRICTED" in n


def _norm(env, known=None):
    return normalize_env(env, known, allow_new=True) or ""


def _f0(v):
    import math
    return str(int(math.floor(v + 0.5)))


CATALOG = [("pods", "Pods", None), ("connection-servers", "Connection Servers", None), ("uags", "UAGs", None), ("vcenters", "vCenters & ESXi", None),
           ("pools", "Desktop Pools", None), ("farms", "RDS Farms", None), ("datastores", "Datastores", None),
           ("global", "Global Entitlements", "Listed on the Global Entitlements tab.")]


class InfraTreeService:
    def __init__(self, snapshot, alarms, components, servers, clock):
        self.snapshot, self.alarms, self.components, self.servers, self.clock = snapshot, alarms, components, servers or [], clock

    def env_of(self, pod_name, broker, manual):
        from . import core
        if core._ENV_RESOLVER is not None:  # stored Env (pod / Connection Server row), not the pod name
            return core.env_of(pod_name, broker)
        host = host_of(broker or "")
        cs = next((m for m in manual if m["kind"] == CS and ((host is not None and same_host(m["host"], host)) or
                                                             (m.get("pod") or "").lower() == (pod_name or "").lower() and m.get("pod") is not None)), None)
        if cs is not None:
            return _norm(cs["env"], self.env_names())
        cfg = next((s for s in self.servers if host is not None and same_host(host_of(s.get("url") or ""), host)), None)
        if cfg is not None and cfg.get("env"):
            return _norm(cfg.get("env"), self.env_names())
        return ""

    env_names = staticmethod(lambda: [])  # set by AppContext -> user-defined environment names

    @staticmethod
    def _menv(m):
        return m["env"] if m.get("env") else ""

    def build(self):
        manual = self.components.list() if self.components is not None else []
        open_ = self.alarms.list(OPEN, None, None, 2000)

        def alarms_for(kind, id_, name):
            return sum(1 for a in open_ if (a["objectKind"] == kind or kind == "*") and
                       ((a["objectId"] or "").lower() == (id_ or "").lower() or (a["objectName"] or "").lower() == (name or "").lower()))

        def worse(level, n):
            return worst(level, WARN) if n > 0 else level
        by_env = {}
        for e in self.env_names():
            by_env.setdefault(e, {})

        def add(env, typ, item):
            lst = by_env.setdefault(env, {}).setdefault(typ, [])
            # De-dup per pod: datastore ids fall back to names and vSphere morefs repeat across vCenters, so two pods that
            # each have a datastore of the same name must both keep their row.
            if len(lst) < MAX_ITEMS_PER_TYPE and not any(i["kind"] == item["kind"] and (i["id"] or "").lower() == (item["id"] or "").lower()
                                                         and (i.get("pod") or "").lower() == (item.get("pod") or "").lower() for i in lst):
                lst.append(item)

        def it(kind, id_, name, level, n, pod, detail):
            return {"kind": kind, "id": id_, "name": name, "level": level, "alarms": n, "pod": pod, "detail": detail}
        for p in self.snapshot.pods():
            env = self.env_of(p["podName"], p["broker"], manual)
            pa = sum(1 for a in open_ if a["podId"] == p["podId"])
            lv = p["level"] if p.get("health") else worse(p["level"], pa)  # rule-based pod Health ignores open alarms
            add(env, "pods", it("pod", p["podId"], p["podName"], lv, pa, p["podName"], p["broker"]))
            for s in p["infra"]["sections"]:
                tk = {K_CS: ("connection-servers", "cs"), K_VC: ("vcenters", "vcenter"), K_ESX: ("vcenters", "esxi"), K_GW: ("uags", "uag")}.get(s["kind"])
                if tk is None:
                    continue
                for r in s["rows"]:
                    # Gateways (monitor/gateways) are listed by name, so the sidebar and detail URL never show a GUID.
                    rid = r["name"] if s["kind"] == K_GW else (r.get("id") or r["name"])
                    n = alarms_for(s["kind"], rid, r["name"])
                    item = it(tk[1], rid, r["name"], worse(r["level"], n), n, p["podName"], r.get("status"))
                    if s["kind"] in (K_CS, K_VC, K_ESX) and r["name"]:
                        item["fqdn"] = r["name"]  # the side menu shows the short host name; the FQDN is the hover title
                        item["name"] = _short_host(r["name"])
                    add(env, tk[0], item)
            # A list page may record infra before capacity is read; the tree then shows what it has, never a 500.
            cap = p["capacity"]
            for r in ((cap or {}).get("pools") or {}).get("items") or []:
                n = alarms_for("*", r["id"], r["name"])
                add(env, "pools", it("pool", r["id"], r["name"], worse(r["level"], n), n, p["podName"],
                                     f"{_f0(r['freePercent'])}% free" if r.get("freePercent") is not None else None))
            for r in ((cap or {}).get("farms") or {}).get("items") or []:
                n = alarms_for("*", r["id"], r["name"])
                h = r.get("hosts") or 0
                add(env, "farms", it("farm", r["id"], r["name"], worse(r["level"], n), n, p["podName"], f"{h} host{'' if h == 1 else 's'}"))
            for r in ((cap or {}).get("datastores") or {}).get("items") or []:
                n = alarms_for("*", r["id"], r["name"])
                add(env, "datastores", it("datastore", r["id"], r["name"], worse(r["level"], n), n, p["podName"],
                                          f"{_f0(r['freePercent'])}% free" if r.get("freePercent") is not None else None))
        for m in (m for m in manual if m["enabled"] and m["kind"] in (UAG, VCENTER, "cs")):
            typ = "uags" if m["kind"] == UAG else "vcenters" if m["kind"] == VCENTER else "connection-servers"
            kind = "uag" if m["kind"] == UAG else "vcenter" if m["kind"] == VCENTER else "cs"
            known = by_env.setdefault(self._menv(m), {}).get(typ)
            if typ != "uags" and known and any(same_host(i.get("fqdn") or i["name"], m["host"]) or same_host(i["name"], m["host"]) or same_host(i["id"], m["host"]) for i in known):
                continue
            if typ == "uags" and known:
                # A UAG Horizon already reports (monitor/gateways) gets one row; the admin connection's host opens the richer page.
                hit = next((i for i in known if same_host(i["name"], m["host"]) or same_host(i["name"], m["name"])), None)
                if hit is not None:
                    hit.update(id=m["host"], name=m["name"])
                    continue
            n = alarms_for("*", m["host"], m["name"])
            lv = OK if m["lastTestOk"] is True else DOWN if m["lastTestOk"] is False else UNKNOWN
            add(self._menv(m), typ, it(kind, m["host"], m["name"], worse(lv, n), n, m.get("pod"), m["host"]))
        envs = []
        order = sorted((e for e in by_env if e), key=str.lower)
        if "" in by_env:
            order.append("")
        for eid in order:
            elabel = eid or "Unassigned"
            types = []
            for tid, tlabel, note in CATALOG:
                items = by_env[eid].get(tid, [])
                ordered = sorted(items, key=lambda i: i["name"].lower())
                ordered.sort(key=lambda i: -i["alarms"])
                ordered.sort(key=lambda i: -rank(i["level"]))
                types.append({"id": tid, "label": tlabel, "tab": tid, "level": UNKNOWN if not items else worst([i["level"] for i in items]),
                              "alarms": sum(i["alarms"] for i in items), "total": len(items), "items": ordered, "note": note})
            with_data = [t for t in types if t["total"] > 0]
            if not with_data and not eid:
                continue
            envs.append({"id": eid or "unassigned", "label": elabel, "level": UNKNOWN if not with_data else worst([t["level"] for t in with_data]),
                         "alarms": sum(t["alarms"] for t in types), "types": types})
        u = self.snapshot.updated_utc
        return {"updatedCt": self.clock.format(u) if u else None, "pollerData": u is not None, "envs": envs}
