"""TLS trust for Horizon / UAG / vCenter calls.

Verification stays ON. Internal CAs are trusted the way Windows trusts them: the machine Root and Intermediate stores
(``truststore`` when installed, else ssl.create_default_context(), which on Windows loads the ROOT and CA system stores),
plus certifi, plus an optional CA bundle (global ``Tls:CaBundle`` or per server: the component's CA bundle field or
``Tls:CaBundles:{host}``). Nothing here disables verification.
"""
from __future__ import annotations

import logging
import os
import ssl
import threading

log = logging.getLogger("hhd.tls")
_lock = threading.Lock()
_cache: dict[str, ssl.SSLContext] = {}
GLOBAL_BUNDLE: str | None = None
HOST_BUNDLES: dict[str, str] = {}
# Per-host pinned leaf certificate (SHA-256 of the DER, lower-case hex). A pinned host accepts exactly that
# certificate and nothing else (not even a CA-valid replacement) until it is trusted again. Never a blanket verify=False.
HOST_PINS: dict[str, str] = {}
CHANGED_PREFIX = "Certificate changed"
UNTRUSTED_PREFIX = "Certificate not trusted"


def norm_fp(fp) -> str:
    return "".join(ch for ch in str(fp or "").lower() if ch in "0123456789abcdef")


def configure(global_bundle=None, host_bundles=None, host_pins=None):
    global GLOBAL_BUNDLE, HOST_BUNDLES, HOST_PINS
    GLOBAL_BUNDLE = (global_bundle or "").strip() or None
    HOST_BUNDLES = {str(k).lower(): str(v) for k, v in (host_bundles or {}).items() if v}
    HOST_PINS = {str(k).lower(): norm_fp(v) for k, v in (host_pins or {}).items() if norm_fp(v)}
    with _lock:
        _cache.clear()


def fingerprint(der: bytes) -> str:
    import hashlib
    return hashlib.sha256(der).hexdigest()


class PinMismatch(ssl.SSLCertVerificationError):
    pass


def _check_pin(obj, want):
    der = obj.getpeercert(binary_form=True)
    got = fingerprint(der) if der else ""
    if got != want:
        raise PinMismatch(f"{CHANGED_PREFIX}: the server presented SHA-256 {got[:16]}…, not the trusted {want[:16]}…. Trust it again to accept it.")


class _PinnedSocket(ssl.SSLSocket):
    def do_handshake(self, *a, **k):
        r = super().do_handshake(*a, **k)
        _check_pin(self, self.context._pin)  # type: ignore[attr-defined]
        return r


class _PinnedObject(ssl.SSLObject):
    def do_handshake(self):
        r = super().do_handshake()  # raises SSLWantReadError until the handshake is done (non-blocking BIO)
        _check_pin(self, self.context._pin)  # type: ignore[attr-defined]
        return r


class PinnedContext(ssl.SSLContext):
    """Chain and host-name checks are replaced by an exact leaf-certificate match: only the pinned SHA-256 is accepted."""
    sslsocket_class = _PinnedSocket
    sslobject_class = _PinnedObject


def pinned_context(pin: str) -> ssl.SSLContext:
    ctx = PinnedContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # replaced by the pin check after every handshake (above); never a bypass on its own
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx._pin = norm_fp(pin)  # type: ignore[attr-defined]
    return ctx


def pin_for(host: str | None) -> str | None:
    return HOST_PINS.get((host or "").lower())


def client_key(host: str | None):
    """Which shared client a host can use: None = the default verifying client; otherwise a per-trust key."""
    h = (host or "").lower()
    if h in HOST_PINS:
        return "pin:" + HOST_PINS[h]
    if h in HOST_BUNDLES:
        return "ca:" + HOST_BUNDLES[h]
    return None


def _base() -> ssl.SSLContext:
    try:
        import truststore  # type: ignore
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:  # noqa: BLE001 - optional dependency
        pass
    ctx = ssl.create_default_context()  # Windows: loads the machine ROOT + CA (intermediate) stores
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except Exception:  # noqa: BLE001
        pass
    return ctx


def context(host: str | None = None, bundle: str | None = None) -> ssl.SSLContext:
    """Verifying SSL context for one server. ``bundle`` (a PEM path) is added to the system + certifi roots."""
    pin = pin_for(host)
    if pin:
        with _lock:
            hit = _cache.get("pin:" + pin)
            if hit is None:
                hit = _cache["pin:" + pin] = pinned_context(pin)
            return hit
    extra = [b for b in ((bundle or "").strip() or None, HOST_BUNDLES.get((host or "").lower()), GLOBAL_BUNDLE) if b]
    key = "|".join(extra)
    with _lock:
        hit = _cache.get(key)
        if hit is not None:
            return hit
        ctx = _base()
        for b in extra:
            try:
                if os.path.isdir(b):
                    ctx.load_verify_locations(capath=b)
                else:
                    ctx.load_verify_locations(cafile=b)
            except Exception as ex:  # noqa: BLE001
                log.warning("CA bundle %s could not be loaded: %s", b, ex)
        _cache[key] = ctx
        return ctx


def names_context(host: str | None = None, bundle: str | None = None) -> ssl.SSLContext:
    """Like context() for a server's certificate NAMES: the chain is still verified, the host name is not. A fresh object, never cached
    (context() hands out shared ones)."""
    extra = [b for b in ((bundle or "").strip() or None, HOST_BUNDLES.get((host or "").lower()), GLOBAL_BUNDLE) if b]
    ctx = _base()
    for b in extra:
        try:
            ctx.load_verify_locations(capath=b) if os.path.isdir(b) else ctx.load_verify_locations(cafile=b)
        except Exception as ex:  # noqa: BLE001
            log.warning("CA bundle %s could not be loaded: %s", b, ex)
    ctx.check_hostname = False
    return ctx


def verify_arg(verify: bool, host: str | None = None, bundle: str | None = None):
    """httpx ``verify=`` value: False only when the operator bypass is configured; otherwise a system-store context."""
    return context(host, bundle) if verify else False
