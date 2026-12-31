"""Horizon reports a Connection Server certificate as not valid when it has no SAN for the server's own name, which is what
a load-balancer VIP certificate looks like. Hub reads that certificate itself (read-only TLS handshake, no HTTP request): the chain must be
trusted and in date, and Hub records what it is issued for (SANs), the issuer, the expiry and its SHA-256 thumbprint. An administrator
accepts that exact certificate once (Settings > Monitored components > Connection Servers > Certificates); every Connection Server
presenting it is then shown as valid. Nothing is typed: a renewed certificate has a new thumbprint and needs one new Accept.
Reach:Expiry:VipNames (file) and the pod's broker host still verify by name. Background, cached like the expiry reads."""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import logging
import re
import ssl
import time

from .. import tlstrust

log = logging.getLogger("hhd.reach.vipcert")
FAIL_TTL_S = 3600
SETTING = "cs_cert_accepted"  # hub.db setting: {"<sha256>": {"sans": [...], "issuer": "...", "notAfter": ms, "by": "...", "at": ms}}
MAX_ACCEPTED = 50
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
POD: contextvars.ContextVar[str] = contextvars.ContextVar("hhd_vip_pod", default="")


def _key(name):
    return (name or "").strip().lower().split(".")[0]


def _pod(p):
    return (p or "").strip().lower()


def _tidy(err):
    return re.sub(r"\s*\(_ssl\.c:\d+\)\s*$", "", re.sub(r"^\[SSL: [A-Z_]+\]\s*", "", err or "")).strip()


def _rdn(seq, key):
    return next((v for rdn in seq or () for k, v in rdn if k == key), None)


async def verified_handshake(host, port, name, timeout):
    """Raises unless the certificate ``host`` presents chains to a trusted root, is in date and is valid for ``name``."""
    ctx = tlstrust.context(None, tlstrust.HOST_BUNDLES.get(host.lower()))
    _r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=name), timeout)
    w.close()


async def cert_info(host, port, timeout):
    """The certificate ``host`` presents, chain and dates verified (host name not): SANs, issuer, expiry, SHA-256 thumbprint."""
    ctx = tlstrust.names_context(None, tlstrust.HOST_BUNDLES.get(host.lower()))
    _r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout)
    try:
        so = w.get_extra_info("ssl_object")
        c = so.getpeercert() or {}
        der = so.getpeercert(binary_form=True) or b""
    finally:
        w.close()
    sans = [v for k, v in c.get("subjectAltName", ()) if k == "DNS"] or [n for n in [_rdn(c.get("subject"), "commonName")] if n]
    na = c.get("notAfter")
    not_after = int(ssl.cert_time_to_seconds(na) * 1000) if na else None
    return {"sha256": hashlib.sha256(der).hexdigest(), "sans": sans, "issuer": _rdn(c.get("issuer"), "commonName") or _rdn(c.get("issuer"), "organizationName") or "",
            "notAfter": not_after}


class VipCertCheck:
    def __init__(self, opts, fqdn=None, probe=None, now=time.time, info_probe=None, settings=None):
        self.o = opts  # reach.Expiry
        self.settings = settings  # hub.db settings store (get_setting / set_setting); None = nothing can be accepted
        self.fqdn = fqdn or (lambda n: n)
        self.probe = probe or verified_handshake
        self.info_probe = info_probe or (cert_info if probe is None else None)
        self.now = now
        self.brokers: dict[str, set[str]] = {}  # pod -> broker hosts
        self._want: set[tuple[str, str]] = set()  # (pod, server name)
        self._cache: dict[tuple[str, str], tuple[bool, str | None, float, str | None]] = {}  # (pod, short) -> (ok, label, checked_s, error)
        self._known: dict[tuple[str, str], str] = {}  # (pod, short) -> server name as Horizon lists it
        self._info: dict[tuple[str, str], dict] = {}  # (pod, short) -> cert_info of the certificate it presented
        self._flagged: set[tuple[str, str]] = set()  # (pod, short) Horizon reports "certificate not valid"
        self._task = None

    # ---- accepted certificates
    def accepted(self):
        if self.settings is None:
            return {}
        try:
            hit = self.settings.get_setting(SETTING)
            v = json.loads(hit[0]) if hit else {}
        except (ValueError, TypeError, OSError):
            return {}
        return {k: x for k, x in v.items() if _SHA.match(k) and isinstance(x, dict)} if isinstance(v, dict) else {}

    def _store(self, v, by, now_utc):
        self.settings.set_setting(SETTING, json.dumps(v, separators=(",", ":"), sort_keys=True), by, now_utc)
        for k in list(self._known):
            if not self._judge(k):
                self._cache.pop(k, None)
        self._want.update((p, nm) for (p, _k), nm in self._known.items())

    def _judge(self, k):
        """Decide a flagged server from the certificate it last presented, without waiting for a new handshake (Accept, Remove,
        newly flagged). Not accepted = re-checked on the next kick (VIP names may still verify it). False when nothing was read yet."""
        info = self._info.get(k)
        if not info or k not in self._flagged:
            return False
        exp = info.get("notAfter")
        expired = bool(exp and exp < self.now() * 1000)
        if self.accepted().get(info["sha256"]) and not expired:
            self._cache[k] = (True, f"{(info.get('sans') or ['certificate'])[0]} (accepted)", self.now(), None)
        else:
            self._cache[k] = (False, None, 0.0, "certificate expired" if expired else "certificate not accepted")
        return True

    def accept(self, sha256, by, now_utc):
        """Accept the certificate with this thumbprint. Only a certificate a Connection Server presented (chain trusted, in date) can be
        accepted. Returns (entry, None) or (None, why)."""
        sha = (sha256 or "").strip().lower()
        if self.settings is None:
            return None, "Certificates cannot be accepted here."
        if not _SHA.match(sha):
            return None, "Unknown certificate."
        info = next((i for i in self._info.values() if i.get("sha256") == sha), None)
        if info is None:
            return None, "No Connection Server presents this certificate now."
        v = self.accepted()
        if sha not in v and len(v) >= MAX_ACCEPTED:
            return None, f"At most {MAX_ACCEPTED} accepted certificates."
        v[sha] = {"sans": list(info.get("sans") or [])[:20], "issuer": info.get("issuer") or "", "notAfter": info.get("notAfter"),
                  "by": by, "at": int(self.now() * 1000)}
        self._store(v, by, now_utc)
        return v[sha], None

    def revoke(self, sha256, by, now_utc):
        sha = (sha256 or "").strip().lower()
        v = self.accepted()
        if self.settings is None or sha not in v:
            return None, "Not accepted."
        entry = v.pop(sha)
        self._store(v, by, now_utc)
        return entry, None

    # ---- names (file + pod broker) still verify by host name
    def configured(self):
        return [n for n in (str(x).strip().lower() for x in (getattr(self.o, "VipNames", None) or [])) if n]

    def names(self, pod=None):
        p = _pod(POD.get() if pod is None else pod)
        return [n for n in dict.fromkeys(self.configured() + sorted(self.brokers.get(p, ()))) if n]

    def note_broker(self, host, pod=None):
        h = (host or "").strip().lower()
        if "." in h and not _IP.match(h):
            self.brokers.setdefault(_pod(POD.get() if pod is None else pod), set()).add(h)

    # ---- read by the health build
    def verified(self, name):
        """What this server's certificate verified as ("<SAN> (accepted)" or the VIP name), or None. The last result stands while a re-check runs."""
        hit = self._cache.get((_pod(POD.get()), _key(name)))
        return hit[1] if hit and hit[0] else None

    def reason(self, name):
        """Why a flagged server isn't shown as valid (short, for the certificate note), or None when it verified."""
        if not getattr(self.o, "TlsProbe", True):
            return "certificate check off"
        hit = self._cache.get((_pod(POD.get()), _key(name)))
        if hit is None:
            return "certificate check pending"
        if hit[0]:
            return None
        err = _tidy(hit[3])
        return err[:150] if err else "certificate not accepted"

    def want(self, name, flagged=True):
        """Every Connection Server of a polled pod is read (the Certificates list); only flagged ones need an Accept."""
        if _key(name):
            p = _pod(POD.get())
            k = (p, _key(name))
            newly = flagged and k in self._known and k not in self._flagged
            (self._flagged.add if flagged else self._flagged.discard)(k)
            if newly and not self._judge(k):
                self._cache.pop(k, None)
            self._want.add((p, name.strip()))
            self._known[k] = name.strip()

    def _stale(self, pod, name):
        hit = self._cache.get((pod, _key(name)))
        if hit is None:
            return True
        ttl = float(getattr(self.o, "CacheHours", 12)) * 3600 if hit[0] or (pod, _key(name)) not in self._flagged else FAIL_TTL_S
        return self.now() - hit[2] > ttl

    def kick(self):
        """Start a background check for the servers Horizon flagged; the poll never waits for handshakes."""
        if self._task is not None and not self._task.done():
            return False
        todo = [x for x in self._want if self._stale(*x)]
        self._want.clear()
        if not getattr(self.o, "TlsProbe", True):
            return False
        todo = [x for x in todo if self.info_probe is not None or self.names(x[0])]
        if not todo:
            return False
        try:
            self._task = asyncio.get_running_loop().create_task(self.check(todo))
        except RuntimeError:
            return False
        return True

    async def check(self, servers):
        """servers: [(pod, name)], or plain names (no pod)."""
        items = [s if isinstance(s, tuple) else ("", s) for s in servers]
        port, timeout = int(getattr(self.o, "Port", 443) or 443), float(getattr(self.o, "TimeoutSeconds", 5))
        sem = asyncio.Semaphore(max(1, int(getattr(self.o, "Concurrency", 8))))

        def _err(ex):
            a = ex.args[-1] if ex.args and isinstance(ex.args[-1], str) else None
            return getattr(ex, "verify_message", None) or a or str(ex) or type(ex).__name__

        async def one(pod, server):
            host = self.fqdn(server) or server
            k = (pod, _key(server))
            err, read = None, False
            async with sem:
                if self.info_probe is not None:
                    try:
                        info = await self.info_probe(host, port, timeout)
                    except (OSError, asyncio.TimeoutError, ssl.SSLError, AttributeError) as ex:
                        info, err = None, _err(ex)
                    if info:
                        read = True
                        self._info[k] = info
                        if k not in self._flagged:
                            self._cache[k] = (False, None, self.now(), None)
                            return
                        acc = self.accepted().get(info["sha256"])
                        exp = info.get("notAfter")
                        if acc and not (exp and exp < self.now() * 1000):
                            san = (info.get("sans") or ["certificate"])[0]
                            self._cache[k] = (True, f"{san} (accepted)", self.now(), None)
                            return
                    else:
                        self._info.pop(k, None)
                for vip in self.names(pod):
                    try:
                        await self.probe(host, port, vip, timeout)
                        self._cache[k] = (True, vip, self.now(), None)
                        return
                    except (OSError, asyncio.TimeoutError, ssl.SSLError) as ex:
                        err = err or _err(ex)
            if read:
                exp = self._info[k].get("notAfter")
                err = "certificate expired" if exp and exp < self.now() * 1000 else "certificate not accepted"
            self._cache[k] = (False, None, self.now(), err)
            if err:
                log.info("Certificate of %s could not be read or verified: %s", host, err)

        await asyncio.gather(*(one(p, s) for p, s in items))

    # ---- the Settings view: one row per certificate (thumbprint), plus servers whose certificate could not be read
    def view(self):
        acc = self.accepted()
        certs: dict[str, dict] = {}
        unread = []
        for (p, key), name in sorted(self._known.items(), key=lambda kv: (kv[0][0], kv[1].lower())):
            hit = self._cache.get((p, key))
            ok_h = (p, key) not in self._flagged
            srv = {"name": name, "pod": p, "horizonValid": ok_h,
                   "state": "pending" if hit is None else ("ok" if hit[0] or ok_h else "failed"),
                   "checkedAgoS": None if hit is None else max(0, int(self.now() - hit[2])), "error": (_tidy(hit[3]) or None) if hit and not hit[0] and not ok_h else None}
            info = self._info.get((p, key))
            if not info:
                unread.append(srv)
                continue
            row = certs.setdefault(info["sha256"], {"sha256": info["sha256"], "sans": info.get("sans") or [], "issuer": info.get("issuer") or "",
                                                     "notAfter": info.get("notAfter"), "accepted": None, "servers": []})
            row["servers"].append(srv)
        for sha, a in acc.items():
            row = certs.setdefault(sha, {"sha256": sha, "sans": a.get("sans") or [], "issuer": a.get("issuer") or "", "notAfter": a.get("notAfter"),
                                         "accepted": None, "servers": []})
            row["accepted"] = {"by": a.get("by"), "atMs": a.get("at")}
        rows = sorted(certs.values(), key=lambda r: (r["accepted"] is not None, -len(r["servers"]), r["sans"][:1]))
        return {"probe": bool(getattr(self.o, "TlsProbe", True)), "configured": self.configured(), "certificates": rows, "unread": unread,
                "nowMs": int(self.now() * 1000)}
