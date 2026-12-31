"""Certificate and licence expiry, soonest first. Connection Server / vCenter certificates and the Horizon licence come from the last
alarm poll (Horizon monitor GETs). vCenter, ESXi and UAG certificates that Horizon doesn't report are read with a plain TLS handshake
(no HTTP request, nothing changed). Every Connection Server, UAG and vCenter handshake also gives the name on its certificate. Red at or under ExpiryCriticalDays (default 7) or expired, amber at or under the warning days (certificates 30), otherwise green."""
from __future__ import annotations

import asyncio
import logging
import re

from ..monitoring.store import UAG, VCENTER
from ..monitoring.tlscert import cert_cn_expiry
from .alarms import new_obs, scope_of
from .core import DOWN, OK, UNKNOWN, WARN, env_of
from .infra import K_CS, K_ESX, K_GW, K_VC, host_of
from .expiry_owners import key_of

log = logging.getLogger("hhd.reach.expiry")
KIND_CERT_TLS = "cert-tls"
_LABEL = {"cs": "Connection Server", "uag": "UAG", "vcenter": "vCenter", "esxi": "ESXi host", "license": "Horizon license", "gateway": "Gateway"}


_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _short(h):
    return (h or "").strip().lower().split(".")[0]


def level_for(days, critical, warn):
    if days is None:
        return UNKNOWN
    if days < 0 or days <= critical:  # <= critical days (or expired) red, <= warning days amber, otherwise healthy
        return DOWN
    if days <= warn:
        return WARN
    return OK


def _days_word(d):
    return f"expired {-d} day{'' if d == -1 else 's'} ago" if d < 0 else f"expires in {d} day{'' if d == 1 else 's'}"


def _read(res):
    """The TLS probe gives {'cn', 'notAfter'} (or a bare expiry date from older callers) -> (expiry, name on certificate)."""
    if isinstance(res, dict):
        return res.get("notAfter"), (res.get("cn") or None)
    return res, None


class ExpiryService:
    def __init__(self, snapshot, components, reach, clock, probe=None, owners=None):
        self.snapshot, self.components, self.reach, self.clock = snapshot, components, reach, clock
        self.probe = probe or cert_cn_expiry
        self.owners = owners  # ExpiryOwnerStore | None
        self._cache = {}          # host -> (expiry_utc | None, checked_utc)
        self._names = {}          # host -> name on the certificate (CN), from the same handshake
        self._task = None
        self.last_refresh_utc = None

    @property
    def o(self):
        return self.reach.Expiry

    @property
    def critical(self):
        return int(self.reach.Thresholds.ExpiryCriticalDays)

    def _warn(self, kind):
        t = self.reach.Thresholds
        return int(t.LicenseWarnDays if kind == "license" else t.CertWarnDays)

    # ------------------------------------------------------------------ inventory
    def _inventory(self):
        """[(kind, id, name, pod, podId, host, expiry_ct, days, source, note)] from the last poll plus monitored components."""
        out = []
        for p in self.snapshot.pods():
            pod, pid = p["podName"], p["podId"]
            for s in (p.get("infra") or {}).get("sections") or []:
                kind = {K_CS: "cs", K_VC: "vcenter", K_ESX: "esxi", K_GW: "uag"}.get(s["kind"])
                if kind is None:
                    continue
                for r in s["rows"]:
                    has = r.get("certDaysLeft") is not None
                    # Horizon-reported UAGs get a TLS read of their edge certificate too (handshake only, nothing trusted).
                    host = self._gw_host(r) if kind == "uag" else self._fqdn(r["name"]) if kind in ("vcenter", "cs") else r["name"]
                    if kind == "uag" and any(i["kind"] == "uag" and i["host"] == host for i in out):
                        continue
                    out.append({"kind": kind, "id": r.get("id") or r["name"], "name": r["name"], "pod": pod, "podId": pid, "host": host,
                                "env": env_of(pod, p.get("broker")),
                                "expiresCt": r.get("certExpiresCt"), "daysLeft": r.get("certDaysLeft"), "source": "Horizon monitor" if has else None,
                                "note": r.get("certNote"), "sectionKind": s["kind"]})
            lic = (p.get("infra") or {}).get("license") or {}
            if lic:
                out.append({"kind": "license", "id": pid, "name": f"Horizon license ({pod})", "pod": pod, "podId": pid, "host": None,
                            "env": env_of(pod, p.get("broker")),
                            "expiresCt": lic.get("expiresCt"), "daysLeft": lic.get("daysLeft"), "source": "Horizon license",
                            "note": lic.get("note") if lic.get("daysLeft") is None else (lic.get("edition") or None), "sectionKind": "license"})
        if self.components is not None:
            known = {(i["kind"], (i["host"] or "").lower()) for i in out} | {(i["kind"], _short(i["host"])) for i in out if i["host"]}
            for m in self.components.list():
                if not m.get("enabled") or m["kind"] not in (UAG, VCENTER):
                    continue
                kind = "uag" if m["kind"] == UAG else "vcenter"
                host = host_of(m["host"]) or m["host"]
                if (kind, host.lower()) in known or (kind, (m["name"] or "").lower()) in known or (kind, _short(host)) in known:
                    continue
                out.append({"kind": kind, "id": m["host"], "name": m["name"], "pod": m.get("pod"), "podId": f"{kind}:{host.lower()}", "host": host,
                            "env": env_of(m.get("pod")),
                            "expiresCt": None, "daysLeft": None, "source": None, "note": None, "sectionKind": kind})
        return out

    def _domain(self):
        """DNS suffix of the first monitored FQDN, for Horizon gateway rows that only carry a short name."""
        for m in (self.components.list() if self.components is not None else []):
            h = (host_of(m.get("host") or "") or m.get("host") or "").strip().lower()
            if "." in h and not _IP.match(h):
                return h.split(".", 1)[1]
        return None

    def _fqdn(self, name):
        """Horizon often names a vCenter / ESXi host by its short name. The TLS read needs the FQDN, so use the monitored
        component with that short name (Settings > Monitored components), else the DNS suffix of the monitored components."""
        n = (name or "").strip()
        if not n or "." in n or _IP.match(n):
            return n
        for m in (self.components.list() if self.components is not None else []):
            h = (host_of(m.get("host") or "") or m.get("host") or "").strip()
            if "." in h and _short(h) == n.lower():
                return h.lower()
        d = self._domain()
        return f"{n.lower()}.{d}" if d else n

    def _gw_host(self, r):
        addr = (r.get("address") or "").strip()
        addr = (host_of(addr) or addr).split(":")[0] if addr else ""
        if addr and not _IP.match(addr) and "." in addr:
            return addr.lower()
        n = (r.get("name") or "").strip().lower()
        if n and "." not in n:
            d = self._domain()
            if d:
                return f"{n}.{d}"
        return n or (addr.lower() or None)

    def _probe_hosts(self):
        if not getattr(self.o, "TlsProbe", True):
            return []
        hosts = []
        for i in self._inventory():
            # Every Connection Server is read too, for the name on its certificate (its expiry still comes from the poll).
            if i["kind"] == "cs" or (i["kind"] in ("vcenter", "esxi", "uag") and i["daysLeft"] is None):
                if (i["host"] or "").strip():
                    hosts.append(i["host"].strip().lower())
        return list(dict.fromkeys(hosts))[: max(0, int(getattr(self.o, "MaxHosts", 200)))]

    def stale(self):
        if self.last_refresh_utc is None:
            return True
        return (self.clock.utc_now() - self.last_refresh_utc).total_seconds() > float(getattr(self.o, "CacheHours", 12)) * 3600

    async def refresh(self, force=False):
        """TLS handshake (read only) to each host Horizon gives no certificate date for; cached for CacheHours."""
        now = self.clock.utc_now()
        ttl = float(getattr(self.o, "CacheHours", 12)) * 3600
        todo = [h for h in self._probe_hosts() if force or h not in self._cache or (now - self._cache[h][1]).total_seconds() > ttl]
        sem = asyncio.Semaphore(max(1, int(getattr(self.o, "Concurrency", 8))))
        port, timeout = int(getattr(self.o, "Port", 443) or 443), float(getattr(self.o, "TimeoutSeconds", 5))

        async def one(h):
            async with sem:
                try:
                    exp, cn = _read(await self.probe(h, port, timeout))
                except Exception as ex:  # noqa: BLE001
                    log.debug("TLS read of %s failed: %s", h, ex)
                    exp, cn = None, None
                self._cache[h] = (exp, self.clock.utc_now())
                if cn:
                    self._names[h] = cn
                else:
                    self._names.pop(h, None)
        await asyncio.gather(*[one(h) for h in todo])
        self.last_refresh_utc = self.clock.utc_now()
        return len(todo)

    def kick(self):
        """Start a background refresh when the cache is stale (the page never waits for handshakes)."""
        if (self._task is None or self._task.done()) and self.stale() and self._probe_hosts():
            try:
                self._task = asyncio.get_running_loop().create_task(self.refresh())
            except RuntimeError:
                return False
            return True
        return bool(self._task is not None and not self._task.done())

    # ------------------------------------------------------------------ views
    def items(self):
        rows = []
        for i in self._inventory():
            r = dict(i)
            if r["daysLeft"] is None and r["kind"] in ("vcenter", "esxi", "uag") and (r["host"] or "").lower() in self._cache:
                exp, checked = self._cache[r["host"].lower()]
                if exp is not None:
                    r["expiresCt"] = self.clock.format(exp)
                    r["daysLeft"] = int((exp - self.clock.utc_now()).total_seconds() // 86400)
                    r["source"] = "TLS handshake"
                else:
                    r["note"] = "Not readable: the TLS handshake didn't return a certificate."
                r["checkedCt"] = self.clock.format(checked)
            elif r["daysLeft"] is None and r["note"] is None:
                r["note"] = "Not reported by Horizon." if r["kind"] in ("cs", "license") else \
                    ("Not checked yet." if getattr(self.o, "TlsProbe", True) else "TLS reads are off (Reach:Expiry:TlsProbe).")
            r["level"] = level_for(r["daysLeft"], self.critical, self._warn(r["kind"]))
            r["typeLabel"] = _LABEL.get(r["kind"], r["kind"])
            r["key"] = key_of(r["kind"], r.get("id"), r.get("host"))
            r["certName"] = self._names.get((r.get("host") or "").lower()) if r.get("host") else None
            r["owner"] = None
            r["env"] = r.get("env")
            rows.append(r)
        owners = self.owners.map() if self.owners is not None else {}
        for r in rows:
            r["owner"] = owners.get(r["key"]) if r.get("key") else None
        rows.sort(key=lambda r: (r["daysLeft"] is None, r["daysLeft"] if r["daysLeft"] is not None else 0, r["name"].lower()))
        return rows

    def build(self, checking=False):
        rows = self.items()
        cnt = {lv: sum(1 for r in rows if r["level"] == lv) for lv in (DOWN, WARN, OK, UNKNOWN)}
        soon = next((r for r in rows if r["daysLeft"] is not None), None)
        runway = [r for r in rows if r["daysLeft"] is not None and r["daysLeft"] <= max(self.critical, self._warn("cert"), self._warn("license"), 60)]
        return {"generatedCt": self.clock.format(self.clock.utc_now()), "criticalDays": self.critical, "certWarnDays": self._warn("cert"),
                "licenseWarnDays": self._warn("license"), "items": rows, "counts": {"red": cnt[DOWN], "amber": cnt[WARN], "green": cnt[OK], "unknown": cnt[UNKNOWN]},
                "soonest": None if soon is None else {"name": soon["name"], "typeLabel": soon["typeLabel"], "daysLeft": soon["daysLeft"], "level": soon["level"]},
                "runway": [{"key": r["key"], "name": r["name"], "typeLabel": r["typeLabel"], "kind": r["kind"], "daysLeft": r["daysLeft"],
                            "level": r["level"], "owner": r.get("owner"), "env": r.get("env"), "pod": r.get("pod"), "expiresCt": r.get("expiresCt")}
                           for r in runway],
                "pollerData": self.snapshot.updated_utc is not None, "checking": checking,
                "lastTlsReadCt": self.clock.format(self.last_refresh_utc) if self.last_refresh_utc else None,
                "tlsProbe": bool(getattr(self.o, "TlsProbe", True))}

    def covered(self):
        """Scopes this service speaks for, so TLS-read certificate alarms clear when the certificate is renewed."""
        return {scope_of(i["podId"], KIND_CERT_TLS) for i in self._inventory()
                if i["kind"] in ("vcenter", "esxi") and (i["host"] or "").lower() in self._cache}

    def observations(self):
        """Alarms for certificates read by TLS handshake (Horizon-reported ones already alarm in the poll)."""
        out = []
        for r in self.items():
            if r.get("source") != "TLS handshake" or r["kind"] == "uag" or r["level"] not in (WARN, DOWN):
                continue
            out.append(new_obs(r["podId"], r["pod"] or r["name"], "Certificate", KIND_CERT_TLS, r["id"], r["name"], "cert", r["level"],
                               f"{r['typeLabel']} {r['name']} certificate {_days_word(r['daysLeft'])} ({r['expiresCt']})"))
        return out
