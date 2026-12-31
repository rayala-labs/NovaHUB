"""The Hub base URL used for links in Teams and Monitoring messages. Not a UI setting: an override in config
(Notifications:HubUrl) or install.json (HubUrl), else derived from what the service is bound to (scheme from the
certificate, host from the certificate CN, else the bound host or this machine's FQDN; the bound port)."""
from __future__ import annotations

import json
import os
import pathlib
import re
import socket
import ssl
import urllib.parse


def _dns_name(value):
    name = str(value or "").strip().rstrip(".")
    if not name or len(name) > 253 or not re.fullmatch(r"[A-Za-z0-9.-]+", name):
        return None
    labels = name.split(".")
    if any(not x or len(x) > 63 or x.startswith("-") or x.endswith("-") for x in labels):
        return None
    return name


def _fqdn(value, fallback=None):
    """Return a DNS FQDN for a short host when Windows/DNS can identify one."""
    name = _dns_name(value)
    if not name or "." in name or name.lower() == "localhost":
        return name
    for candidate in (fallback, socket.getfqdn(name), socket.getfqdn()):
        full = _dns_name(candidate)
        if full and "." in full:
            return full
    return name


def _cert_cn(path):
    try:
        d = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - stdlib PEM reader, no extra dependency
    except Exception:  # noqa: BLE001
        return None
    common = []
    for rdn in d.get("subject", ()):
        for k, v in rdn:
            if k == "commonName" and v and "*" not in v and _dns_name(v):
                common.append(v)
    alternate = []
    for k, v in d.get("subjectAltName", ()):
        if k == "DNS" and v and "*" not in v and _dns_name(v):
            alternate.append(v)
    # RFC 6125 identity is SAN-first. Prefer a routable FQDN over a short CN.
    return next((v for v in alternate if "." in v.rstrip(".")),
                next((v for v in common if "." in v.rstrip(".")), (alternate + common + [None])[0]))


def canonical_url(value, fqdn=None):
    """Replace only a short DNS host with its FQDN; preserve scheme, port and path."""
    raw = str(value or "").strip().rstrip("/")
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = parsed.hostname
        if parsed.username is not None or parsed.password is not None:
            return raw
        full = _fqdn(host, fqdn)
        if not host or not full or full.lower() == host.lower():
            return raw
        netloc = full.lower() + (f":{parsed.port}" if parsed.port is not None else "")
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment)).rstrip("/")
    except ValueError:
        return raw


def install_json_url(start=None):
    """HubUrl from install.json in the install folder (HHD_INSTALL_DIR, else a parent of the app folder)."""
    dirs = []
    if os.environ.get("HHD_INSTALL_DIR"):
        dirs.append(pathlib.Path(os.environ["HHD_INSTALL_DIR"]))
    here = pathlib.Path(start or __file__).resolve()
    dirs += list(here.parents)[:5]
    for d in dirs:
        f = d / "install.json"
        if f.is_file():
            try:
                v = json.loads(f.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                return None
            u = (v.get("HubUrl") or v.get("hubUrl") or "") if isinstance(v, dict) else ""
            return u.strip().rstrip("/") or None
    return None


def derive(host=None, port=None, cert=None, fqdn=None):
    host = host if host is not None else os.environ.get("HHD_HOST", "0.0.0.0")
    port = int(port if port is not None else os.environ.get("HHD_PORT", "8080") or 8080)
    cert = cert if cert is not None else os.environ.get("HHD_TLS_CERT")
    scheme = "https" if cert else "http"
    name = _cert_cn(cert) if cert else None
    if not name:
        name = host if host and host not in ("0.0.0.0", "::", "") else (fqdn or socket.getfqdn() or "localhost")
    name = _fqdn(name, fqdn)
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{name.lower()}" + ("" if port == default else f":{port}")


def hub_base_url(override=None, **kw):
    """override (config) > install.json > derived from the bound host/port/certificate."""
    o = (override or "").strip().rstrip("/")
    installed = install_json_url()
    return canonical_url(o or installed, kw.get("fqdn")) if (o or installed) else derive(**kw)
