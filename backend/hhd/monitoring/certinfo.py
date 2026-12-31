"""Read the certificate a component presents (one TLS handshake, no HTTP request) for the 'View & trust' dialog.

Returns subject, issuer, SANs, validity, the SHA-256 fingerprint of the leaf and why normal verification fails.
Only the public certificate is read; nothing is trusted here.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import os
import ssl
import tempfile

from .. import tlstrust


def decode(der: bytes) -> dict:
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        info = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - stdlib decoder, no crypto dependency
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

    def name(seq):
        return ", ".join(f"{k}={v}" for rdn in (seq or ()) for k, v in rdn)

    def when(s):
        return dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(s), dt.timezone.utc) if s else None
    nb, na = when(info.get("notBefore")), when(info.get("notAfter"))
    fp = tlstrust.fingerprint(der)
    return {"subject": name(info.get("subject")), "issuer": name(info.get("issuer")), "sans": [v for k, v in info.get("subjectAltName", ()) if k in ("DNS", "IP Address")],
            "notBeforeUtc": nb, "notAfterUtc": na, "serial": info.get("serialNumber"), "sha256": fp,
            "sha256Display": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)).upper(), "selfSigned": name(info.get("subject")) == name(info.get("issuer"))}


async def _handshake(host, port, ctx, timeout):
    _r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout)
    try:
        obj = w.get_extra_info("ssl_object")
        return obj.getpeercert(binary_form=True) if obj is not None else None
    finally:
        w.close()


async def inspect(host, port, bundle=None, timeout=10):
    """{'cert': {...} | None, 'verifyError': str | None, 'error': str | None}. verifyError is what the normal (CA) check says."""
    raw = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    raw.check_hostname = False
    raw.verify_mode = ssl.CERT_NONE  # read-only: fetch the public certificate to show it; no request is sent
    try:
        der = await _handshake(host, port, raw, timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as ex:
        return {"cert": None, "verifyError": None, "error": f"Couldn't read the certificate: {ex or type(ex).__name__}"}
    if not der:
        return {"cert": None, "verifyError": None, "error": "The server presented no certificate."}
    verr = None
    try:
        ctx = tlstrust.context(None, bundle or tlstrust.HOST_BUNDLES.get(host.lower()))  # the normal CA + host-name check, ignoring any pin
        await _handshake(host, port, ctx, timeout)
    except ssl.SSLCertVerificationError as ex:
        verr = getattr(ex, "verify_message", None) or str(ex)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as ex:
        verr = str(ex) or type(ex).__name__
    return {"cert": decode(der), "verifyError": verr, "error": None}
