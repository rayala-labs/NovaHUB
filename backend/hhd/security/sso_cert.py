"""Entra sign-in client certificate on Linux.

Windows keeps the non-exportable key in Cert:\\LocalMachine\\My (ps_signer). On the appliance the certificate and RSA key
are PEM files under /etc/nova-hub/entra, separate from the push-target key: certificate 0644, key 0640
root:nova-hub, folder 0750 root:nova-hub (SELinux nova_hub_conf_t). Installed only by root through
`python -m hhd.appliance.entra_cert`. The signer refuses a key file that other users can read or that is a symlink."""
from __future__ import annotations

import os
import stat
import sys

from ..push.auth import AuthError, pem_signer, ps_signer

SSO_DIR = "/etc/nova-hub/entra"
SSO_CERT = os.environ.get("HHD_SSO_CERT_PATH") or os.path.join(SSO_DIR, "sso-cert.pem")
SSO_KEY = os.environ.get("HHD_SSO_KEY_PATH") or os.path.join(SSO_DIR, "sso-key.pem")
NOT_READY_REASON = "Sign-in certificate not installed on this appliance"


def key_problem(path: str) -> str | None:
    try:
        st = os.lstat(path)
    except OSError:
        return "missing"
    if not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if st.st_mode & 0o007:
        return "readable by other users"
    return None


def ready(cert_path: str | None = None, key_path: str | None = None, platform: str | None = None) -> bool:
    if (platform or sys.platform) == "win32":
        return True
    cert, key = cert_path or SSO_CERT, key_path or SSO_KEY
    return os.path.isfile(cert) and not os.path.islink(cert) and key_problem(key) is None


def linux_signer(thumbprint, _store=None, cert_path: str | None = None, key_path: str | None = None):
    cert, key = cert_path or SSO_CERT, key_path or SSO_KEY
    inner = pem_signer(cert, key, thumbprint=thumbprint)

    def sign(mode, data):
        if not os.path.isfile(cert) or os.path.islink(cert):
            raise AuthError("Entra sign-in certificate is not installed on this appliance.")
        problem = key_problem(key)
        if problem:
            raise AuthError(f"Entra sign-in key is {problem}.")
        return inner(mode, data)
    return sign


def signer_factory(thumbprint, store, platform: str | None = None):
    if (platform or sys.platform) == "win32":
        return ps_signer(thumbprint, store)
    return linux_signer(thumbprint, store)
