"""Reads the expiry date of the certificate a server presents, with a plain TLS handshake (no HTTP request is sent)."""
from __future__ import annotations

import asyncio
import datetime as dt
import os
import ssl
import tempfile


def _not_after(der):
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        info = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - stdlib decoder, avoids a crypto dependency
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    na = info.get("notAfter")
    return None if not na else dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(na), dt.timezone.utc)


async def cert_expiry(host, port=443, timeout=10):
    """Returns the UTC expiry of host:port's leaf certificate, or None if it can't be read."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    try:
        obj = w.get_extra_info("ssl_object")
        der = obj.getpeercert(binary_form=True) if obj is not None else None
        return _not_after(der) if der else None
    except (ValueError, ssl.SSLError):
        return None
    finally:
        w.close()


def _decode(der):
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        return ssl._ssl._test_decode_cert(path)  # noqa: SLF001
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


async def cert_cn_expiry(host, port=443, timeout=4):
    """{'cn', 'notAfter' (UTC datetime)} of host:port's leaf certificate (handshake only), or None."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    try:
        obj = w.get_extra_info("ssl_object")
        der = obj.getpeercert(binary_form=True) if obj is not None else None
        if not der:
            return None
        info = _decode(der)
        cn = next((v for rdn in info.get("subject", ()) for k, v in rdn if k == "commonName"), None)
        na = info.get("notAfter")
        return {"cn": cn, "notAfter": dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(na), dt.timezone.utc) if na else None}
    except (ValueError, ssl.SSLError):
        return None
    finally:
        w.close()
