"""Root CLI: install the Entra sign-in client certificate on the appliance.

  sudo /opt/nova-hub/current/venv/bin/python -m hhd.appliance.entra_cert --generate [--force]
  sudo /opt/nova-hub/current/venv/bin/python -m hhd.appliance.entra_cert --cert cert.pem --key key.pem [--force]

--generate creates an RSA 3072 key on the appliance (it never leaves it) and a 2-year self-signed certificate; upload the
printed certificate to the Entra app registration. --cert/--key imports an existing unencrypted PEM pair (RSA >= 2048,
key matches certificate, not expired). Writes /etc/nova-hub/entra/sso-cert.pem (0644 root) and sso-key.pem (0640
root:nova-hub) atomically, then prints the certificate thumbprint (SHA-1, as Entra and Settings > Access control >
Entra ID show it) and the SHA-256."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import subprocess
import sys

from ..security import sso_cert as S

GROUP = "nova-hub"
MAX_PEM = 64 * 1024
MIN_BITS = 2048
GEN_BITS = 3072
GEN_DAYS = 730
RESTORECON = "/usr/sbin/restorecon"


class CertError(ValueError):
    pass


def _read(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        data = os.read(fd, MAX_PEM + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_PEM:
        raise CertError(f"{os.path.basename(path)} is larger than {MAX_PEM} bytes.")
    return data


def validate(cert_pem: bytes, key_pem: bytes, now: dt.datetime | None = None) -> tuple[bytes, bytes]:
    """Returns normalised (cert PEM, PKCS8 key PEM)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except ValueError:
        raise CertError("The certificate is not a PEM X.509 certificate.") from None
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except TypeError:
        raise CertError("The private key is encrypted. Provide an unencrypted PEM key.") from None
    except ValueError:
        raise CertError("The private key is not a PEM private key.") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CertError("The private key must be RSA.")
    if key.key_size < MIN_BITS:
        raise CertError(f"The RSA key must be at least {MIN_BITS} bits.")
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    if cert.public_key().public_bytes(*spki) != key.public_key().public_bytes(*spki):
        raise CertError("The private key does not match the certificate.")
    now = now or dt.datetime.now(dt.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise CertError("The certificate is expired or not yet valid.")
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def generate(common_name: str, now: dt.datetime | None = None) -> tuple[bytes, bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = now or dt.datetime.now(dt.timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=GEN_BITS)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=GEN_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def thumbprints(cert_pem: bytes) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    der = x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)
    return hashlib.sha1(der).hexdigest().upper(), hashlib.sha256(der).hexdigest().upper()  # noqa: S324 - Entra x5t id


def _write(path: str, data: bytes, mode: int, gid: int) -> None:
    tmp = f"{path}.tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def install(cert_pem: bytes, key_pem: bytes, *, force: bool = False, folder: str = S.SSO_DIR,
            group: str = GROUP, run=subprocess.run) -> tuple[str, str]:
    cert_path, key_path = os.path.join(folder, "sso-cert.pem"), os.path.join(folder, "sso-key.pem")
    if not force and (os.path.lexists(cert_path) or os.path.lexists(key_path)):
        raise CertError("A sign-in certificate is already installed. Use --force to replace it.")
    import grp
    gid = grp.getgrnam(group).gr_gid
    if not os.path.lexists(folder):
        os.mkdir(folder, 0o750)
        os.chown(folder, 0, gid)
        os.chmod(folder, 0o750)
    st = os.lstat(folder)
    if not os.path.isdir(folder) or os.path.islink(folder) or st.st_uid != 0 or st.st_mode & 0o022:
        raise CertError(f"{folder} must be a root-owned folder not writable by others.")
    _write(key_path, key_pem, 0o640, gid)
    _write(cert_path, cert_pem, 0o644, 0)
    if os.path.exists(RESTORECON):
        run([RESTORECON, "-RF", folder], capture_output=True, timeout=30, check=False, shell=False)
    return thumbprints(cert_pem)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="hhd.appliance.entra_cert", description="Install the Entra sign-in certificate.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--generate", action="store_true")
    src.add_argument("--cert")
    p.add_argument("--key")
    p.add_argument("--force", action="store_true")
    a = p.parse_args(argv)
    if os.geteuid() != 0:
        print("Run as root.", file=sys.stderr)
        return 1
    try:
        if a.generate:
            from .. import tlscert as T
            cert_pem, key_pem = generate(f"Nova Hub sign-in {T.host_names()['fqdn']}")
        else:
            if not a.key:
                raise CertError("--key is required with --cert.")
            cert_pem, key_pem = validate(_read(a.cert), _read(a.key))
        sha1, sha256 = install(cert_pem, key_pem, force=a.force)
    except (CertError, OSError, KeyError) as exc:
        print(f"Entra certificate not installed: {exc}", file=sys.stderr)
        return 1
    print(f"Installed {S.SSO_CERT}")
    print(f"Certificate thumbprint: {sha1}")
    print(f"SHA-256:                {sha256}")
    if a.generate:
        print("Upload this certificate to the Entra app registration (Certificates & secrets):")
        print(cert_pem.decode("ascii"), end="")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
