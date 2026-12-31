"""Root one-shot: self-signed Hub certificate at first boot, so https://<appliance>:8443 answers right after deploy.

Runs only while no live pair exists (unit ConditionPathExists). Generates RSA 3072 with SANs for the FQDN, the short
host name and the global IPv4 addresses, then installs it through tls_init.install_initial (same checks, permissions
and ownership) without starting the Hub; unit ordering starts it. Replace it in Settings > Certificate."""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile

from .. import tlscert as T
from . import tls_apply as A
from . import tls_init as TI

IP = "/usr/sbin/ip"
VALID_DAYS = 365
KEY_BITS = 3072


def global_ipv4(run=subprocess.run) -> list[str]:
    try:
        r = run([IP, "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, timeout=10, check=False,
                shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for line in (r.stdout or b"").decode("ascii", "replace").splitlines():
        parts = line.split()
        if "inet" in parts:
            addr = parts[parts.index("inet") + 1].split("/", 1)[0]
            try:
                ipaddress.IPv4Address(addr)
            except ValueError:
                continue
            if addr not in out:
                out.append(addr)
    return out


def make_pair(fqdn: str, host: str, ips: list[str], now: dt.datetime | None = None) -> tuple[bytes, bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = now or dt.datetime.now(dt.timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    names = [n for n in dict.fromkeys([fqdn, host]) if n]
    sans = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.IPv4Address(a)) for a in ips]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=VALID_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def create(*, names=T.host_names, ips=global_ipv4, install=TI.install_initial) -> tuple[bool, str]:
    if os.path.exists(A.LIVE_CERT) or os.path.exists(A.LIVE_KEY):
        return True, "A certificate is already installed."
    n = names()
    cert_pem, key_pem = make_pair(n["fqdn"], n["host"], ips())
    work = tempfile.mkdtemp(prefix="hub-tls-")
    try:
        cert_path, key_path = os.path.join(work, "cert.pem"), os.path.join(work, "key.pem")
        for path, data in ((cert_path, cert_pem), (key_path, key_pem)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
        ok, msg, _ = install(cert_path, key_path, start=False)
        return ok, msg
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    try:
        ok, msg = create()
    except Exception as exc:  # noqa: BLE001 - class name only
        ok, msg = False, f"Self-signed certificate failed: {type(exc).__name__}."
    print(msg, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
