"""Login Enterprise Public API v7 client (documented endpoints only).

TLS: an exact SHA-256 pin of the appliance certificate (LE ships a self-signed one) or a CA bundle; verification is never
turned off. GETs retry on no response / 5xx; start, enable, disable, stop and time-slot writes are never retried.
Redirects are not followed. The token is never logged or put in an error message.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..push.mask import mask

API = "/publicApi/v7"
GET_RETRIES = 3
BACKOFF_S = (1, 3, 6)
TERMINAL_LOGIN = ("succeeded", "failed", "aborted", "abandoned")
TERMINAL_SESSION = ("completed", "aborted", "abandoned", "faulted")


class LeError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(mask(message))
        self.status = status


@dataclass
class Resp:
    status: int | None
    body: bytes = b""
    error: str | None = None

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8")) if self.body else None
        except ValueError:
            return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def ssl_context(host, pin=None, ca_bundle=None):
    from .. import tlstrust
    if pin:
        return tlstrust.pinned_context(pin)
    return tlstrust.context(host, ca_bundle or None)


def http_transport(method, url, headers, body, timeout, ctx):
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310 - https only (validated in store.py)
            return Resp(r.status, r.read(2_000_000))
    except urllib.error.HTTPError as ex:
        try:
            raw = ex.read(4096)
        except Exception:  # noqa: BLE001
            raw = b""
        return Resp(ex.code, raw, f"HTTP {ex.code}")
    except Exception as ex:  # noqa: BLE001
        reason = getattr(ex, "reason", None)
        return Resp(None, b"", type(reason or ex).__name__ + (f": {reason}" if reason and not isinstance(reason, Exception) else ""))


def presented_certificate(base_url, timeout=10):
    """SHA-256 and subject of the certificate the appliance presents (no token sent). For the Trust step in Settings."""
    import hashlib
    import socket
    import ssl
    p = urlsplit(base_url)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # read only: nothing is sent; the result is shown for the operator to trust
    with socket.create_connection((p.hostname, p.port or 443), timeout) as raw, ctx.wrap_socket(raw, server_hostname=p.hostname) as s:
        der = s.getpeercert(True)
    return {"sha256": hashlib.sha256(der).hexdigest()}


def is_terminal(s):
    """A session is over when its login is decided and the session ended (or LE stamped sessionEndTime)."""
    login = str(s.get("loginState") or "").lower()
    sess = str(s.get("sessionState") or "").lower()
    return login in TERMINAL_LOGIN and (sess in TERMINAL_SESSION or bool(s.get("sessionEndTime")))


class LeClient:
    def __init__(self, base_url, token, pin=None, ca_bundle=None, transport=None, timeout=15, sleep=time.sleep):
        self.base = str(base_url or "").rstrip("/")
        self._token = token
        self.timeout, self.sleep = timeout, sleep
        host = urlsplit(self.base).hostname
        if transport is None:
            ctx = ssl_context(host, pin, ca_bundle)
            transport = lambda m, u, h, b, t: http_transport(m, u, h, b, t, ctx)  # noqa: E731
        self.transport = transport

    def _headers(self, body):
        h = {"Authorization": "Bearer " + self._token, "Accept": "application/json", "User-Agent": "NovaHub-le"}
        if body is not None:
            h["Content-Type"] = "application/json"
        return h

    def _url(self, path, params=None):
        q = {k: v for k, v in (params or {}).items() if v is not None}
        return self.base + API + path + ("?" + urllib.parse.urlencode(q) if q else "")

    def call(self, method, path, params=None, body=None, ok=(200,)):
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        url = self._url(path, params)
        tries = GET_RETRIES + 1 if method == "GET" else 1
        r = Resp(None, b"", "not sent")
        for i in range(tries):
            r = self.transport(method, url, self._headers(body), data, self.timeout)
            if r.status is not None and r.status < 500:
                break
            if i < tries - 1:
                self.sleep(BACKOFF_S[min(i, len(BACKOFF_S) - 1)])
        if r.status not in ok:
            raise LeError(f"{method} {path.split('?')[0]}: {self._why(r)}", r.status)
        return r.json()

    @staticmethod
    def _why(r):
        if r.status is None:
            return r.error or "no response"
        d = r.json() if r.body else None
        detail = (d.get("detail") or d.get("title")) if isinstance(d, dict) else None
        return f"HTTP {r.status}" + (f" — {str(detail)[:200]}" if detail else "")

    # --------------------------------------------------------------- reads
    def system_version(self):
        return self.call("GET", "/system/version")

    def get_test(self, test_id):
        return self.call("GET", f"/tests/{test_id}", {"include": "all"})

    def list_tests(self, count=100, pages=3):
        """Every test (continuous, load, application): summaries only, no connection resources or workload."""
        return self._pages("/tests", {"orderBy": "name", "direction": "asc", "include": "none"}, count, pages)

    def list_accounts(self, count=100, pages=5):
        return self._pages("/accounts", {"orderBy": "username", "direction": "asc"}, count, pages)

    def accounts_total(self):
        d = self.call("GET", "/accounts", {"count": 1, "includeTotalCount": "true"}) or {}
        return d.get("totalCount")

    def get_run(self, run_id):
        return self.call("GET", f"/test-runs/{run_id}")

    def get_active_time_slots(self, test_id):
        return self.call("GET", f"/tests/{test_id}/active-time-slots")

    def list_test_runs(self, test_id, count=5):
        d = self.call("GET", f"/tests/{test_id}/test-runs", {"orderBy": "created", "direction": "desc", "count": count, "include": "properties"})
        return (d or {}).get("items") or []

    def _pages(self, path, params, count, pages):
        out = []
        for i in range(pages):
            d = self.call("GET", path, dict(params, count=count, offset=i * count))
            items = (d or {}).get("items") or []
            out.extend(items)
            if len(items) < count:
                break
        return out

    def list_user_sessions(self, run_id, since, until, count=100, pages=5):
        return self._pages(f"/test-runs/{run_id}/user-sessions", {"from": since, "to": until, "direction": "desc"}, count, pages)

    def get_user_session(self, run_id, session_id):
        return self.call("GET", f"/test-runs/{run_id}/user-sessions/{session_id}")

    def list_events(self, run_id, since, until, count=200, pages=5):
        return self._pages(f"/test-runs/{run_id}/events", {"from": since, "to": until, "direction": "desc"}, count, pages)

    def list_launchers(self):
        d = self.call("GET", "/launchers", {"count": 100})
        return (d or {}).get("items") or []

    # --------------------------------------------------------------- writes (never retried)
    def start(self, test_id, comment):
        return self.call("PUT", f"/tests/{test_id}/start", body={"comment": str(comment)[:200]}, ok=(200, 201, 202, 204))

    def stop(self, test_id):
        return self.call("PUT", f"/tests/{test_id}/stop", ok=(200, 202, 204))

    def enable(self, ids):
        return self._bulk("/tests/enable", ids)

    def disable(self, ids):
        return self._bulk("/tests/disable", ids)

    def _bulk(self, path, ids):
        d = self.call("PATCH", path, body=list(ids), ok=(200, 204)) or {}
        failed = d.get("failedIds") or []
        if failed:
            raise LeError(f"PATCH {path}: LVSI did not change {', '.join(map(str, failed))}", 200)
        return d

    def put_active_time_slots(self, test_id, mode, slots):
        return self.call("PUT", f"/tests/{test_id}/active-time-slots", body={"mode": mode, "timeSlots": list(slots)}, ok=(200, 204))
