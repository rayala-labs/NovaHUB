"""Rocky Linux: check a PEM certificate chain and an unencrypted RSA private key without any Windows API or new dependency.

Uses the same rules as the Windows Settings > Certificate checks (tlscert.evaluate), plus two appliance checks: the leaf
must not be a CA certificate, and the RSA key must be at least 2048 bits (3072 or larger is recommended and reported as a
warning). Certificate chains are not verified against a trust store here; that is reported as a warning.
Nothing in this module logs or returns the key."""
from __future__ import annotations

import base64
import binascii
import re

from . import tlscert as T
from . import x509

RSA_OID = "1.2.840.113549.1.1.1"
MIN_RSA_BITS = 2048
RECOMMENDED_RSA_BITS = 3072
KEY_PEM_RE = re.compile(r"-----BEGIN (RSA PRIVATE KEY|PRIVATE KEY)-----(.*?)-----END \1-----", re.S)


class TlsError(ValueError):
    """A user-facing reason the pair can't be used."""


def _parse_key_der(der: bytes, pkcs8: bool) -> int:
    t, s, e = x509._tlv(der, 0)
    if t != 0x30:
        raise ValueError("not a sequence")
    kids = x509._children(der, s, e)
    if pkcs8:
        if len(kids) < 3 or kids[0][0] != 0x02:
            raise ValueError("bad PKCS#8")
        alg = x509._children(der, kids[1][1], kids[1][2])
        if x509._oid(der[alg[0][1]:alg[0][2]]) != RSA_OID or kids[2][0] != 0x04:
            raise ValueError("not RSA")
        return _parse_key_der(der[kids[2][1]:kids[2][2]], pkcs8=False)
    # RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, privateExponent, prime1, prime2, exp1, exp2, coefficient }
    if len(kids) != 9 or any(k[0] != 0x02 for k in kids):
        raise ValueError("bad RSAPrivateKey")
    return int.from_bytes(der[kids[1][1]:kids[1][2]], "big")


def rsa_modulus_from_key(pem: str) -> tuple[int, int]:
    """(modulus, bit length) of an unencrypted PEM RSA private key."""
    text = pem or ""
    if "ENCRYPTED" in text or "Proc-Type:" in text:
        raise TlsError("The private key is encrypted. Upload the unencrypted key.")
    m = KEY_PEM_RE.search(text)
    if not m:
        raise TlsError("The key isn't a PEM RSA private key (-----BEGIN RSA PRIVATE KEY----- or -----BEGIN PRIVATE KEY-----).")
    try:
        der = base64.b64decode("".join(m.group(2).split()), validate=True)
        n = _parse_key_der(der, pkcs8=(m.group(1) == "PRIVATE KEY"))
    except (ValueError, IndexError, TypeError, binascii.Error):
        raise TlsError("The key isn't a valid RSA private key.") from None
    if n <= 0:
        raise TlsError("The key isn't a valid RSA private key.")
    return n, n.bit_length()


def check_pair(cert_pem: str, key_pem: str, names: dict, now=None) -> tuple[dict, list[dict]]:
    """(certificate info, checks). Any check with level 'error' blocks the change (T.can_apply)."""
    if len((cert_pem or "").encode("utf-8")) > T.MAX_PEM_CERT:
        raise TlsError("The certificate file is too large.")
    ders = x509.pem_certs(cert_pem or "")
    if not ders:
        raise TlsError("The certificate isn't PEM (-----BEGIN CERTIFICATE-----).")
    try:
        info = x509.cert_info(ders[0])
        modulus = x509.cert_rsa_modulus(ders[0])
    except (ValueError, IndexError):
        raise TlsError("The certificate can't be read.") from None
    n, bits = rsa_modulus_from_key(key_pem)
    info = {**info, "hasPrivateKey": True, "keyAlgorithm": "RSA" if modulus is not None else "other",
            "keyMatches": modulus == n}
    checks = T.evaluate(info, names, now)
    if info.get("isCa"):
        checks.append({"id": "ca", "label": "Certificate type", "level": "error",
                       "detail": "CA certificate. Upload the server certificate."})
    if bits < MIN_RSA_BITS:
        checks.append({"id": "keysize", "label": "Key size", "level": "error", "detail": f"RSA {bits} (2048 bits or larger required)"})
    elif bits < RECOMMENDED_RSA_BITS:
        checks.append({"id": "keysize", "label": "Key size", "level": "warn", "detail": f"RSA {bits} (3072 bits or larger recommended)"})
    else:
        checks.append({"id": "keysize", "label": "Key size", "level": "ok", "detail": f"RSA {bits}"})
    checks.append({"id": "chain", "label": "Chain", "level": "warn",
                   "detail": f"{len(ders)} certificate(s) in the file; not verified against a trust store on this appliance"})
    return info, checks
