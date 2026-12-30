"""Target credentials. Bearer tokens come from a Hub API key credential set (DPAPI), or an environment variable (machine
scope for the service); Delinea ids are accepted but not looked up. Certificate-authenticated targets: Entra client
credentials with an RS256 client assertion signed by the certificate in Cert:\\LocalMachine\\My (the key stays in the
store), the access token cached until 5 minutes before expiry.
Nothing here logs or returns a token.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import threading
import time
import urllib.parse
import uuid

from .. import pwsh

SIGN_HELPER = pwsh.collector("EntraCertSign.ps1")
REFRESH_BEFORE_S = 300


class AuthError(RuntimeError):
    """A safe message (no secret)."""


def secret_from_ref(ref, env=os.environ, set_secret=None):
    """set_secret: callable(set id) -> the API key credential set's secret or None."""
    kind, _, name = str(ref or "").partition(":")
    if kind == "set":
        v = set_secret(int(name)) if set_secret is not None else None
        if not v:
            raise AuthError(f"Credential set #{name} has no saved token (Credential sets).")
        return v
    if kind == "env":
        v = env.get(name, "")
        if not v:
            raise AuthError(f"Environment variable {name} is not set for the Hub service.")
        return v
    if kind == "delinea":
        raise AuthError("Delinea lookup isn't set up on this Hub yet. Pick a credential set.")
    raise AuthError("Token: a credential set, env:<NAME> or delinea:<id>.")


def entra_failure(r):
    """A safe Entra error: status, error code, and the description with the trace lines removed."""
    from .mask import mask
    data = r.json() if getattr(r, "body", None) else None
    data = data if isinstance(data, dict) else {}
    desc = str(data.get("error_description") or "")
    for cut in ("Trace ID:", "Correlation ID:", "Timestamp:"):
        desc = desc.split(cut)[0]
    desc = mask(desc).strip()[:220]
    head = f"HTTP {r.status}" if r.status else (r.error or "no response")
    parts = [p for p in (head, str(data.get("error") or "").strip(), desc) if p]
    return "Entra: " + " — ".join(parts)


def _b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def assertion(tenant, client, thumbprint, store, signer):
    """RS256 client assertion. signer(mode, data_b64) -> dict from the certificate signing helper. Header carries x5t#S256 only (SHA-256)."""
    got = signer("der", "")
    der = base64.b64decode(got.get("der") or "")
    if not der:
        raise AuthError(got.get("error") or "The certificate could not be read.")
    now = int(time.time())
    hdr = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "x5t#S256": _b64url(hashlib.sha256(der).digest())}, separators=(",", ":")).encode())
    pld = _b64url(json.dumps({"iss": client, "sub": client, "aud": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
                              "jti": str(uuid.uuid4()), "nbf": now, "iat": now, "exp": now + 600}, separators=(",", ":")).encode())
    signed = signer("sign", base64.b64encode(f"{hdr}.{pld}".encode()).decode())
    sig = base64.b64decode(signed.get("signature") or "")
    if not sig:
        raise AuthError(signed.get("error") or "The certificate could not sign.")
    return f"{hdr}.{pld}.{_b64url(sig)}"


def ps_signer(thumbprint, store):
    def sign(mode, data):
        out, error = pwsh.run(SIGN_HELPER, {"mode": mode, "thumbprint": thumbprint, "store": store, "data": data}, 30)
        if error or not isinstance(out, dict):
            raise AuthError(error or "No output from the certificate helper.")
        if out.get("error"):
            raise AuthError(str(out["error"])[:300])
        return out
    return sign


def pem_signer(cert_path, key_path, thumbprint=None):
    """Native Linux RS256 signer for Entra client assertions using PEM cert + RSA key."""
    def sign(mode, data):
        if not cert_path or not key_path:
            raise AuthError("Entra certificate and key PEM paths are not configured on this appliance.")
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError as ex:
            raise AuthError("The cryptography library is not installed on this server.") from ex
        try:
            with open(cert_path, "rb") as fh:
                cert = x509.load_pem_x509_certificate(fh.read())
            der = cert.public_bytes(serialization.Encoding.DER)
        except Exception as ex:
            raise AuthError(f"Could not read Entra certificate PEM: {type(ex).__name__}.") from None
        if thumbprint:
            want = "".join(c for c in str(thumbprint) if c.isalnum()).upper()
            sha1 = hashlib.sha1(der).hexdigest().upper()
            sha256 = hashlib.sha256(der).hexdigest().upper()
            if want not in (sha1, sha256):
                raise AuthError("Configured certificate thumbprint does not match the PEM certificate.")
        if mode == "der":
            return {"der": base64.b64encode(der).decode()}
        if mode == "sign":
            try:
                with open(key_path, "rb") as fh:
                    key = serialization.load_pem_private_key(fh.read(), password=None)
            except Exception as ex:
                raise AuthError(f"Could not read Entra private key PEM: {type(ex).__name__}.") from None
            if not isinstance(key, rsa.RSAPrivateKey):
                raise AuthError("Entra client assertion requires an RSA private key.")
            raw = base64.b64decode(data or "")
            sig = key.sign(raw, padding.PKCS1v15(), hashes.SHA256())
            return {"signature": base64.b64encode(sig).decode()}
        raise AuthError(f"Unsupported signer mode: {mode}.")
    return sign


def default_signer(auth, platform: str | None = None):
    if (platform or sys.platform) == "win32":
        return ps_signer(auth.get("certThumbprint"), auth.get("certStore", "LocalMachine"))
    return pem_signer(
        auth.get("certPath") or os.environ.get("HHD_PUSH_CERT_PATH"),
        auth.get("keyPath") or os.environ.get("HHD_PUSH_KEY_PATH"),
        thumbprint=auth.get("certThumbprint"),
    )


class EntraToken:
    """One cached access token per target."""

    def __init__(self, auth, transport, signer=None):
        self.auth, self.transport = auth, transport
        self.signer = signer or default_signer(auth)
        self._token, self._until, self._lock = None, 0.0, threading.Lock()

    def invalidate(self):
        with self._lock:
            self._token, self._until = None, 0.0

    def get(self, timeout=30):
        with self._lock:
            if self._token and time.monotonic() < self._until:
                return self._token
            a = self.auth
            if not a.get("certThumbprint"):
                raise AuthError("Certificate thumbprint is not set.")
            jwt = assertion(a["tenantId"], a["clientId"], a["certThumbprint"], a.get("certStore", "LocalMachine"), self.signer)
            body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": a["clientId"], "scope": a["scope"],
                                           "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                                           "client_assertion": jwt}).encode()
            r = self.transport("POST", f"https://login.microsoftonline.com/{a['tenantId']}/oauth2/v2.0/token",
                               {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, body, timeout)
            data = r.json() if r.status == 200 else None
            if not data or not data.get("access_token"):
                raise AuthError(entra_failure(r))
            self._token = str(data["access_token"])
            self._until = time.monotonic() + max(60, int(data.get("expires_in") or 3600) - REFRESH_BEFORE_S)
            return self._token
