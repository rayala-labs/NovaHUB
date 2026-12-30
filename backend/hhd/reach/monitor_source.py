"""GET-only reader for Horizon /rest/monitor endpoints with the not-found / forbidden / unreachable classification."""
from __future__ import annotations

import asyncio
import json
import logging
import time

import httpx

log = logging.getLogger("hhd.reach")
SLOW_GET_S = 10.0

OKS, NOTFOUND, FORBIDDEN, HTTPERR, UNREACH = "ok", "notfound", "forbidden", "httperror", "unreachable"
MISDIRECTED_NOTE = "Name doesn't match the server certificate; use the FQDN"  # HTTP 421


class FetchResult:
    __slots__ = ("status", "path", "body", "http_status", "error")

    def __init__(self, status, path, body=None, http_status=None, error=None):
        self.status, self.path, self.body, self.http_status, self.error = status, path, body, http_status, error


class HorizonMonitorSource:
    def __init__(self, reach, bypass_cert=True, transport=None):
        self.reach = reach
        self._verify = not bypass_cert
        self._transport = transport
        self._c = None
        self._per = {}

    def _client(self, server=None):
        from urllib.parse import urlsplit
        from .. import tlstrust
        host = (urlsplit(server).hostname or "") if server else ""
        key = tlstrust.client_key(host)  # pinned / CA-bundle hosts use their own verifying client
        if key and not self._transport:
            c = self._per.get(key)
            if c is None:
                c = self._per[key] = httpx.AsyncClient(timeout=60, follow_redirects=False, verify=tlstrust.verify_arg(self._verify, host))
            return c
        if self._c is None:
            from ..tlstrust import verify_arg
            kw = {"transport": self._transport} if self._transport else {"verify": verify_arg(self._verify)}
            self._c = httpx.AsyncClient(timeout=60, follow_redirects=False, **kw)
        return self._c

    async def _cn_of(self, server):
        """The leaf certificate's CN for server's host:port (cached), used as SNI / Host after a 421."""
        from urllib.parse import urlsplit
        from ..monitoring.tlscert import cert_cn_expiry
        u = urlsplit(server)
        key = (u.hostname or "").lower(), u.port or 443
        cache = self.__dict__.setdefault("_cn", {})
        if key not in cache:
            info = await cert_cn_expiry(key[0], key[1]) if key[0] else None
            cache[key] = (info or {}).get("cn")
        return cache[key]

    async def _retry_misdirected(self, server, url, token, timeout):
        from urllib.parse import urlsplit
        cn = await self._cn_of(server)
        u = urlsplit(server)
        if not cn or cn.startswith("*") or cn.lower() == (u.hostname or "").lower():
            return None
        host = cn + (f":{u.port}" if u.port and u.port != 443 else "")
        try:
            return await asyncio.wait_for(self._client(server).get(url, headers={"Authorization": "Bearer " + token, "Accept": "application/json", "Host": host},
                                                                    extensions={"sni_hostname": cn}), timeout)
        except (asyncio.TimeoutError, httpx.HTTPError) as ex:
            log.warning("Reach GET %s retry with certificate name failed: %s", url, ex)
            return None

    async def get(self, server, token, path) -> FetchResult:
        url = server.rstrip("/") + path
        timeout = max(3, self.reach.RequestTimeoutSeconds)
        t0 = time.perf_counter()
        try:
            res = await asyncio.wait_for(self._client(server).get(url, headers={"Authorization": "Bearer " + token, "Accept": "application/json"}), timeout)
        except (asyncio.TimeoutError, httpx.TimeoutException):
            log.warning("Reach GET %s on %s timed out after %.0f s", path.split("?", 1)[0], server, time.perf_counter() - t0)
            return FetchResult(UNREACH, path, error="Timed out")
        except httpx.HTTPError as ex:
            log.warning("Reach GET %s on %s failed: %s", path, server, ex)
            return FetchResult(UNREACH, path, error=str(ex) or type(ex).__name__)
        took = time.perf_counter() - t0
        if took >= SLOW_GET_S:
            log.info("Reach GET %s on %s slow: %.1f s (HTTP %s)", path.split("?", 1)[0], server, took, res.status_code)
        code = res.status_code
        if code == 421:
            res = await self._retry_misdirected(server, url, token, timeout)
            if res is None or res.status_code == 421:
                return FetchResult(HTTPERR, path, http_status=421, error=MISDIRECTED_NOTE)
            code = res.status_code
        if code in (404, 405, 410, 501):
            return FetchResult(NOTFOUND, path, http_status=code)
        if code in (401, 403):
            return FetchResult(FORBIDDEN, path, http_status=code)
        if not 200 <= code < 300:
            return FetchResult(HTTPERR, path, http_status=code, error=f"Horizon returned {code}")
        text = res.text
        if not text.strip():
            return FetchResult(OKS, path, [], code)
        try:
            return FetchResult(OKS, path, json.loads(text), code)
        except ValueError as ex:
            return FetchResult(HTTPERR, path, error="Response was not JSON: " + str(ex))
