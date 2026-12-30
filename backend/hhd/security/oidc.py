r"""Microsoft Entra OpenID Connect client.

Configuration and role mappings live in hub.db. On Windows the client certificate
private key remains non-exportable in Cert:\LocalMachine\My and signs only a
bounded private_key_jwt assertion through the existing PowerShell helper. On the
Linux appliance the PEM pair under /etc/nova-hub/entra signs it (sso_cert).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass

import httpx
from authlib.oauth2.rfc6749.parameters import prepare_grant_uri
from joserfc import jwk, jwt
from joserfc.jwt import JWTClaimsRegistry

from ..push.auth import AuthError as CertificateError
from ..push.auth import assertion
from .sessions import AppPrincipal
from .sso_cert import signer_factory as sso_signer_factory

MICROSOFT_HOST = "login.microsoftonline.com"
CALLBACK_PATH = "/api/app/auth/oidc/callback"
TX_TTL_S = 600
MAX_USED_TX = 4096
MAX_RESPONSE_BYTES = 1024 * 1024
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)


class OidcError(RuntimeError):
    """Safe operator/user-facing failure with no token or secret."""


@dataclass(frozen=True)
class OidcTransaction:
    state: str
    nonce: str
    verifier: str
    redirect_uri: str
    created: float


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _json_part(token: str, index: int) -> dict:
    try:
        part = token.split(".")[index]
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return {}


def _safe_endpoint(url: str, tenant: str) -> str:
    try:
        u = urllib.parse.urlsplit(str(url or ""))
        port = u.port
    except ValueError as ex:
        raise OidcError("Microsoft returned an invalid OIDC endpoint.") from ex
    prefix = f"/{tenant.lower()}/"
    if u.scheme != "https" or (u.hostname or "").lower() != MICROSOFT_HOST or u.username or u.password \
            or port not in (None, 443) or not u.path.lower().startswith(prefix):
        raise OidcError("Microsoft returned an OIDC endpoint outside the configured tenant.")
    return urllib.parse.urlunsplit(("https", MICROSOFT_HOST, u.path, u.query, ""))


class EntraOidc:
    def __init__(self, store, request=None, signer_factory=sso_signer_factory, clock=time.time):
        self.store = store
        self._request_fn = request
        self.signer_factory = signer_factory
        self.clock = clock
        self._tx_key = secrets.token_bytes(32)
        self._used_tx: dict[str, float] = {}
        self._lock = threading.Lock()
        self._metadata: dict[str, tuple[float, dict]] = {}
        self._metadata_fail: dict[str, float] = {}
        self._metadata_locks: dict[str, asyncio.Lock] = {}
        self._exchange_slots = asyncio.Semaphore(4)

    @staticmethod
    def callback_url(cfg: dict) -> str:
        return str(cfg.get("publicBaseUrl") or "").rstrip("/") + CALLBACK_PATH

    def configured(self, cfg: dict, mappings: list[dict]) -> bool:
        return bool(not self.store.setup_required and cfg.get("enabled") and cfg.get("tenantId") and cfg.get("clientId")
                    and cfg.get("publicBaseUrl") and cfg.get("certThumbprint") and mappings)

    async def _request(self, method: str, url: str, **kwargs):
        if self._request_fn is not None:
            return await self._request_fn(method, url, **kwargs)
        timeout = httpx.Timeout(15.0, connect=5.0)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            async with client.stream(method, url, **kwargs) as response:
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    content.extend(chunk)
                    if len(content) > MAX_RESPONSE_BYTES:
                        raise OidcError("Microsoft OIDC response exceeded the size limit.")
                return httpx.Response(response.status_code, headers=response.headers, content=bytes(content))

    async def _json(self, method: str, url: str, **kwargs) -> dict:
        try:
            response = await self._request(method, url, **kwargs)
        except (httpx.HTTPError, asyncio.TimeoutError) as ex:
            raise OidcError("Microsoft sign-in is unavailable.") from ex
        if int(getattr(response, "status_code", 0)) != 200:
            raise OidcError(f"Microsoft sign-in returned HTTP {getattr(response, 'status_code', 0)}.")
        try:
            data = response.json()
        except (ValueError, json.JSONDecodeError) as ex:
            raise OidcError("Microsoft returned an invalid OIDC response.") from ex
        if not isinstance(data, dict):
            raise OidcError("Microsoft returned an invalid OIDC response.")
        return data

    async def metadata(self, cfg: dict, fresh: bool = False) -> dict:
        tenant = cfg["tenantId"].lower()
        with self._lock:
            cached = self._metadata.get(tenant)
            if cached and not fresh and self.clock() - cached[0] < 3600:
                return cached[1]
            if not fresh and self._metadata_fail.get(tenant, 0) > self.clock():
                raise OidcError("Microsoft sign-in is unavailable.")
            refresh_lock = self._metadata_locks.setdefault(tenant, asyncio.Lock())
        async with refresh_lock:
            with self._lock:
                cached = self._metadata.get(tenant)
                if cached and not fresh and self.clock() - cached[0] < 3600:
                    return cached[1]
                if not fresh and self._metadata_fail.get(tenant, 0) > self.clock():
                    raise OidcError("Microsoft sign-in is unavailable.")
            try:
                discovery = f"https://{MICROSOFT_HOST}/{tenant}/v2.0/.well-known/openid-configuration"
                data = await self._json("GET", discovery, headers={"Accept": "application/json"})
                expected_issuer = f"https://{MICROSOFT_HOST}/{tenant}/v2.0"
                if str(data.get("issuer") or "").rstrip("/").lower() != expected_issuer.lower():
                    raise OidcError("Microsoft OIDC issuer does not match the configured tenant.")
                out = {
                    "issuer": expected_issuer,
                    "authorization_endpoint": _safe_endpoint(data.get("authorization_endpoint"), tenant),
                    "token_endpoint": _safe_endpoint(data.get("token_endpoint"), tenant),
                    "jwks_uri": _safe_endpoint(data.get("jwks_uri"), tenant),
                }
            except OidcError:
                with self._lock:
                    self._metadata_fail[tenant] = self.clock() + 10
                raise
            with self._lock:
                self._metadata[tenant] = (self.clock(), out)
                self._metadata_fail.pop(tenant, None)
            return out

    def begin(self, cfg: dict, metadata: dict) -> tuple[str, str]:
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        redirect_uri = self.callback_url(cfg)
        challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        payload = _b64url(json.dumps(
            {"s": state, "n": nonce, "v": verifier, "r": redirect_uri, "t": self.clock()},
            separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii"))
        signature = _b64url(hmac.new(self._tx_key, payload.encode("ascii"), hashlib.sha256).digest())
        txid = payload + "." + signature
        url = prepare_grant_uri(
            metadata["authorization_endpoint"], cfg["clientId"], "code", redirect_uri=redirect_uri,
            scope="openid profile", state=state, nonce=nonce, code_challenge=challenge,
            code_challenge_method="S256", response_mode="query",
        )
        return url, txid

    def consume(self, txid: str | None, state: str | None) -> OidcTransaction:
        token = txid or ""
        if len(token) > 2048 or token.count(".") != 1:
            raise OidcError("Microsoft sign-in expired or did not match this browser. Start again.")
        payload, signature = token.split(".", 1)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,1900}", payload) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", signature):
            raise OidcError("Microsoft sign-in expired or did not match this browser. Start again.")
        expected = _b64url(hmac.new(self._tx_key, payload.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, signature):
            raise OidcError("Microsoft sign-in expired or did not match this browser. Start again.")
        try:
            raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
            data = json.loads(raw)
            tx = OidcTransaction(data["s"], data["n"], data["v"], data["r"], float(data["t"]))
            valid = isinstance(data["s"], str) and 20 <= len(data["s"]) <= 128 \
                and isinstance(data["n"], str) and 20 <= len(data["n"]) <= 128 \
                and isinstance(data["v"], str) and 43 <= len(data["v"]) <= 128 \
                and isinstance(data["r"], str) and 1 <= len(data["r"]) <= 2048 \
                and not isinstance(data["t"], bool)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError, UnicodeDecodeError):
            valid, tx = False, None
        if not valid or tx is None or self.clock() - tx.created > TX_TTL_S or tx.created > self.clock() + 60 \
                or not state or not hmac.compare_digest(tx.state, state):
            raise OidcError("Microsoft sign-in expired or did not match this browser. Start again.")
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._lock:
            cutoff = self.clock() - TX_TTL_S
            self._used_tx = {key: at for key, at in self._used_tx.items() if at >= cutoff}
            if digest in self._used_tx:
                raise OidcError("Microsoft sign-in expired or did not match this browser. Start again.")
            while len(self._used_tx) >= MAX_USED_TX:
                self._used_tx.pop(next(iter(self._used_tx)))
            self._used_tx[digest] = self.clock()
        return tx

    async def exchange(self, cfg: dict, metadata: dict, tx: OidcTransaction, code: str) -> AppPrincipal:
        try:
            await asyncio.wait_for(self._exchange_slots.acquire(), timeout=0.1)
        except TimeoutError as ex:
            raise OidcError("Microsoft sign-in is busy. Wait and try again.") from ex
        try:
            return await self._exchange(cfg, metadata, tx, code)
        finally:
            self._exchange_slots.release()

    async def _exchange(self, cfg: dict, metadata: dict, tx: OidcTransaction, code: str) -> AppPrincipal:
        if not code or len(code) > 4096:
            raise OidcError("Microsoft did not return a valid authorization code.")

        def signed_assertion():
            signer = self.signer_factory(cfg["certThumbprint"], "LocalMachine")
            return assertion(cfg["tenantId"], cfg["clientId"], cfg["certThumbprint"], "LocalMachine", signer)

        try:
            client_assertion = await asyncio.to_thread(signed_assertion)
        except (CertificateError, ValueError) as ex:
            raise OidcError(str(ex)[:300]) from ex
        token = await self._json("POST", metadata["token_endpoint"], data={
            "grant_type": "authorization_code", "client_id": cfg["clientId"], "code": code,
            "redirect_uri": tx.redirect_uri, "code_verifier": tx.verifier,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": client_assertion,
        }, headers={"Accept": "application/json"})
        raw = str(token.get("id_token") or "")
        if len(raw) > 32768 or raw.count(".") != 2:
            raise OidcError("Microsoft did not return a valid ID token.")
        header = _json_part(raw, 0)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str) or len(header["kid"]) > 256:
            raise OidcError("Microsoft ID token signing algorithm or key is not allowed.")
        jwks = await self._json("GET", metadata["jwks_uri"], headers={"Accept": "application/json"})
        try:
            keys = jwk.KeySet.import_key_set(jwks)
            token = jwt.decode(raw, keys, algorithms=["RS256"])
            claims = token.claims
            JWTClaimsRegistry(
                now=lambda: int(self.clock()), leeway=60,
                iss={"essential": True, "value": metadata["issuer"]},
                aud={"essential": True, "value": cfg["clientId"]},
                exp={"essential": True}, iat={"essential": True}, nonce={"essential": True},
            ).validate(claims)
        except Exception as ex:  # joserfc exposes several JOSE/claims exception classes.
            raise OidcError("Microsoft ID token validation failed.") from ex
        expires_at = claims.get("exp")
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            raise OidcError("Microsoft ID token expiry is invalid.")
        if not isinstance(claims.get("nonce"), str) or not hmac.compare_digest(claims["nonce"], tx.nonce):
            raise OidcError("Microsoft ID token nonce did not match this sign-in.")
        tenant = str(claims.get("tid") or "").lower()
        oid = str(claims.get("oid") or "").lower()
        if tenant != cfg["tenantId"].lower() or not UUID_RE.fullmatch(oid):
            raise OidcError("Microsoft ID token tenant or object ID is invalid.")
        roles = claims.get("roles")
        if not isinstance(roles, list) or not 1 <= len(roles) <= 64 \
                or any(not isinstance(x, str) or not 1 <= len(x) <= 120 for x in roles):
            raise OidcError("No valid Entra app roles were included in the ID token.")
        mapped = {m["entraRole"].lower() for m in self.store.oidc_role_mappings()}
        matched = tuple(sorted({r for r in roles if r.lower() in mapped}, key=str.lower))
        if not matched:
            raise OidcError("Your Entra app roles are not mapped to a Nova Hub role.")
        name = str(claims.get("name") or "Entra user").strip()[:128] or "Entra user"
        principal = AppPrincipal(f"entra:{oid}", name, "oidc", None, (), False, matched, float(expires_at))
        self.store.audit(principal.username, "signin", principal.username, "Microsoft Entra OIDC via mapped app role(s).")
        return principal

    async def test(self, cfg: dict) -> dict:
        metadata = await self.metadata(cfg, fresh=True)

        def certificate_der():
            signer = self.signer_factory(cfg["certThumbprint"], "LocalMachine")
            return signer("der", "")

        try:
            got = await asyncio.to_thread(certificate_der)
            der = base64.b64decode(got.get("der") or "", validate=True)
        except (CertificateError, ValueError, TypeError) as ex:
            raise OidcError(str(ex)[:300]) from ex
        if not der:
            raise OidcError("The configured certificate could not be read.")
        return {"ok": True, "issuer": metadata["issuer"], "certificateSha256": hashlib.sha256(der).hexdigest().upper()}
