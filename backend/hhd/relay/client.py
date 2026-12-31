"""Outbound Relay protocol client: HTTPS only, no redirects, signed bounded requests."""
from __future__ import annotations

import secrets
import time
from urllib.parse import urlsplit

import httpx

from .. import tlstrust
from .contracts import CONTRACT_VERSION, MAX_BODY_BYTES, PROFILES, json_bytes, signature


class HubRefused(RuntimeError):
    """The Hub read the request and will not take it. Sending the same data again cannot help."""


class RelayClient:
    def __init__(self, state, *, transport=None, timeout=30.0, now=time.time):
        self.state, self.transport, self.timeout, self.now = state, transport, timeout, now

    @staticmethod
    def hub_url(value):
        p = urlsplit(str(value or "").strip())
        if p.scheme.lower() != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
            raise ValueError("Hub URL must be an HTTPS origin.")
        if p.path not in ("", "/"):
            raise ValueError("Hub URL must not contain a path.")
        return f"https://{p.hostname}" + (f":{p.port}" if p.port and p.port != 443 else "")

    @staticmethod
    def hub_pin(value):
        """SHA-256 of the Hub's own certificate, or None: then the chain must be trusted by Windows."""
        pin = tlstrust.norm_fp(value)
        if not pin and not str(value or "").strip():
            return None
        if len(pin) != 64:
            raise ValueError("The Hub certificate fingerprint must be a SHA-256 value.")
        return pin

    def _client(self, hub, pin):
        # Always verified: Windows certificate stores (company CA included), or exactly the pinned certificate.
        verify = tlstrust.pinned_context(pin) if pin else tlstrust.context(urlsplit(hub).hostname)
        kw = {"transport": self.transport} if self.transport is not None else {"verify": verify}
        return httpx.AsyncClient(timeout=self.timeout, follow_redirects=False, **kw)

    async def enroll(self, hub_url, code, machine, version, hub_sha256=None):
        hub, pin = self.hub_url(hub_url), self.hub_pin(hub_sha256)
        payload = {"schemaVersion": CONTRACT_VERSION, "code": str(code), "machine": str(machine)[:128],
                   "version": str(version)[:32], "capabilities": sorted(PROFILES)}
        async with self._client(hub, pin) as client:
            response = await client.post(hub + "/api/relay/agent/enroll", content=json_bytes(payload),
                                         headers={"Content-Type": "application/json"})
        if response.status_code >= 400:
            raise RuntimeError(f"Relay enrollment was refused (HTTP {response.status_code}).")
        if len(response.content) > 16_384:
            raise RuntimeError("Hub enrollment response is too large.")
        value = response.json()
        self.state.save_enrollment(hub, value, version, pin)
        return self.state.view()

    async def signed_post(self, path, payload):
        view, body = self.state.view(), json_bytes(payload)
        if len(body) > MAX_BODY_BYTES:
            raise RuntimeError("Relay request body is too large.")
        relay_id, sequence = str(view.get("relayId") or ""), self.state.reserve_sequence()
        timestamp, nonce = int(self.now()), secrets.token_urlsafe(18)
        headers = {"Content-Type": "application/json", "X-Relay-Id": relay_id,
                   "X-Relay-Timestamp": str(timestamp), "X-Relay-Nonce": nonce,
                   "X-Relay-Sequence": str(sequence), "X-Relay-Version": str(view.get("version") or ""),
                   "X-Relay-Queue": str(self.state.queue_depth()),
                   "X-Relay-Signature": signature(self.state.key(), "POST", path, relay_id, timestamp, nonce, sequence, body)}
        async with self._client(str(view["hubUrl"]), view.get("hubSha256")) as client:
            response = await client.post(str(view["hubUrl"]) + path, content=body, headers=headers)
        if len(response.content) > MAX_BODY_BYTES:
            raise RuntimeError("Hub response is too large.")
        if response.status_code in (401, 403):
            raise PermissionError("Relay authentication was refused.")
        if response.status_code in (400, 413):
            raise HubRefused(f"Hub answered HTTP {response.status_code}.")
        if response.status_code >= 400:
            raise RuntimeError(f"Hub answered HTTP {response.status_code}.")
        return response.json()

    async def lease(self):
        return await self.signed_post("/api/relay/agent/lease", {"limit": 4})

    async def upload(self, results):
        return await self.signed_post("/api/relay/agent/results", {"results": list(results)})
