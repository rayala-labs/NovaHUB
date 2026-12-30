"""Minimal, read-only X.509 (DER) reader for the Hub's own TLS certificate. No crypto: it only decodes the fields
Settings > Certificate shows (subject, issuer, SANs, validity, EKU, thumbprint). Malformed input raises ValueError."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import re

SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)
_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "S", "2.5.4.10": "O", "2.5.4.11": "OU",
          "0.9.2342.19200300.100.1.25": "DC", "1.2.840.113549.1.9.1": "E", "2.5.4.5": "SERIALNUMBER"}


def pem_certs(text: str) -> list[bytes]:
    return [base64.b64decode(re.sub(r"\s", "", m)) for m in _PEM.findall(text or "")]


def _tlv(b: bytes, i: int):
    """(tag, value_start, value_end) of the TLV at i."""
    if i + 2 > len(b):
        raise ValueError("truncated DER")
    tag = b[i]
    n = b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or i + k > len(b):
            raise ValueError("bad DER length")
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + n > len(b):
        raise ValueError("truncated DER")
    return tag, i, i + n


def _children(b: bytes, start: int, end: int):
    out = []
    i = start
    while i < end:
        t, s, e = _tlv(b, i)
        out.append((t, s, e))
        i = e
    return out


def _oid(v: bytes) -> str:
    if not v:
        raise ValueError("empty OID")
    parts = [v[0] // 40, v[0] % 40] if v[0] < 80 else [2, v[0] - 80]
    n = 0
    for c in v[1:]:
        n = (n << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def _text(tag: int, v: bytes) -> str:
    if tag == 0x1E:
        return v.decode("utf-16-be", "replace")
    return v.decode("utf-8" if tag == 0x0C else "latin-1", "replace")


def _name(b: bytes, s: int, e: int) -> str:
    rdns = []
    for _t, rs, re_ in _children(b, s, e):              # SET
        for _t2, as_, ae in _children(b, rs, re_):     # SEQUENCE { oid, value }
            (ot, os_, oe), (vt, vs, ve) = _children(b, as_, ae)[:2]
            oid = _oid(b[os_:oe])
            rdns.append(f"{_NAMES.get(oid, oid)}={_text(vt, b[vs:ve])}")
    return ", ".join(reversed(rdns))                   # most specific first, like Windows (CN=..., O=..., C=...)


def _time(tag: int, v: bytes) -> dt.datetime:
    s = v.decode("ascii")
    if tag == 0x17:                                     # UTCTime YYMMDDHHMMSSZ
        y = int(s[:2])
        s = ("19" if y >= 50 else "20") + s
    return dt.datetime.strptime(s[:14], "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)


def _san(b: bytes, v: bytes) -> list[str]:
    out = []
    _t, s, e = _tlv(v, 0)
    for t, cs, ce in _children(v, s, e):
        if t == 0x82:
            out.append("DNS:" + v[cs:ce].decode("ascii", "replace"))
        elif t == 0x87:
            try:
                out.append("IP:" + str(ipaddress.ip_address(v[cs:ce])))
            except ValueError:
                pass
    return out


def _eku(v: bytes) -> list[str]:
    _t, s, e = _tlv(v, 0)
    return [_oid(v[cs:ce]) for t, cs, ce in _children(v, s, e) if t == 0x06]


def cert_info(der: bytes) -> dict:
    t, s, e = _tlv(der, 0)
    if t != 0x30:
        raise ValueError("not a certificate")
    tbs_t, ts, te = _tlv(der, s)
    f = _children(der, ts, te)
    k = 1 if f and f[0][0] == 0xA0 else 0              # [0] version
    serial = der[f[k][1]:f[k][2]].hex().upper()
    issuer_raw = der[f[k + 2][1]:f[k + 2][2]]
    subject_raw = der[f[k + 4][1]:f[k + 4][2]]
    (nbt, nbs, nbe), (nat, nas, nae) = _children(der, f[k + 3][1], f[k + 3][2])
    sans: list[str] = []
    eku: list[str] = []
    ca = False
    for tag, xs, xe in f[k + 6:]:
        if tag != 0xA3:
            continue
        _t, ls, le = _tlv(der, xs)
        for _t2, es, ee in _children(der, ls, le):
            parts = _children(der, es, ee)
            oid = _oid(der[parts[0][1]:parts[0][2]])
            val = der[parts[-1][1]:parts[-1][2]]
            if oid == "2.5.29.17":
                sans = _san(der, val)
            elif oid == "2.5.29.37":
                eku = _eku(val)
            elif oid == "2.5.29.19":
                _bt, bs, be = _tlv(val, 0)
                inner = _children(val, bs, be)
                ca = bool(inner and inner[0][0] == 0x01 and val[inner[0][1]] != 0)
    return {
        "subject": _name(der, f[k + 4][1], f[k + 4][2]), "issuer": _name(der, f[k + 2][1], f[k + 2][2]),
        "sans": sans, "notBefore": _time(nbt, der[nbs:nbe]), "notAfter": _time(nat, der[nas:nae]),
        "thumbprint": hashlib.sha1(der).hexdigest().upper(), "sha256": hashlib.sha256(der).hexdigest().upper(),
        "serial": serial, "eku": eku, "serverAuth": SERVER_AUTH in eku, "isCa": ca,
        "selfSigned": issuer_raw == subject_raw,
    }


def read_pem_file(path: str) -> list[dict]:
    with open(path, "r", encoding="ascii", errors="replace") as fh:
        return [cert_info(d) for d in pem_certs(fh.read())]


RSA_OID = "1.2.840.113549.1.1.1"


def cert_rsa_modulus(der: bytes) -> int | None:
    """RSA modulus of a certificate's public key; None when the key is not RSA."""
    t, s, e = _tlv(der, 0)
    if t != 0x30:
        raise ValueError("not a certificate")
    _tt, ts, te = _tlv(der, s)
    f = _children(der, ts, te)
    k = 1 if f and f[0][0] == 0xA0 else 0
    spki = f[k + 5]                                    # subjectPublicKeyInfo (after subject)
    parts = _children(der, spki[1], spki[2])
    alg = _children(der, parts[0][1], parts[0][2])
    if _oid(der[alg[0][1]:alg[0][2]]) != RSA_OID:
        return None
    bits = der[parts[1][1]:parts[1][2]]
    if parts[1][0] != 0x03 or not bits or bits[0] != 0:
        raise ValueError("bad public key")
    _rt, rs, re_ = _tlv(bits, 1)                       # RSAPublicKey ::= SEQUENCE { modulus, exponent }
    first = _children(bits, rs, re_)[0]
    return int.from_bytes(bits[first[1]:first[2]], "big")