"""Sign-in, the sign-in gate in front of every API route, and request size limits."""
from __future__ import annotations

import asyncio
import re
import unittest

from .support import HubCase

# Reachable without a session: sign-in itself, health checks, and routes that check a signature or a code of their own.
OPEN = ("/api/health", "/api/settings/client-config", "/api/app/auth", "/api/relay/agent/", "/api/ha/role", "/api/ha/peer/")


def api_routes(routes):
    for r in routes:
        inner = getattr(r, "original_router", None) or (r if hasattr(r, "routes") and not hasattr(r, "methods") else None)
        if inner is not None:
            yield from api_routes(inner.routes)
        elif getattr(r, "path", "").startswith("/api"):
            for method in sorted((getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}):
                yield method, r.path


class SignIn(HubCase):
    def test_setup_then_sign_in(self):
        self.admin()
        c = self.client()
        self.assertEqual(c.post("/api/app/auth/login", json={"username": "admin", "password": "wrong"}).status_code, 401)
        self.assertEqual(c.post("/api/app/auth/login", json={"username": "admin", "password": self.password}).status_code, 200)
        self.assertEqual(c.get("/api/relay").status_code, 200)

    def test_setup_works_once(self):
        self.admin()
        again = self.client().post("/api/app/auth/setup", json={"password": "Another-Passw0rd-1", "confirm": "Another-Passw0rd-1"})
        self.assertEqual(again.status_code, 409)

    def test_every_api_route_needs_a_session(self):
        self.admin()
        c, checked, answered = self.client(), 0, []
        for method, path in api_routes(self.app.routes):
            if path.startswith(OPEN):
                continue
            checked += 1
            r = c.request(method, re.sub(r"\{[^}]*\}", "1", path), json=None if method == "GET" else {})
            if r.status_code not in (401, 403):
                answered.append((method, path, r.status_code))
        self.assertGreater(checked, 200)
        self.assertEqual(answered, [])

    def test_no_page_fails_on_an_empty_hub(self):
        c, checked, broken = self.admin(), 0, []
        for method, path in api_routes(self.app.routes):
            if method != "GET" or "{" in path or any(x in path for x in ("oidc", "stream", "events/live")):
                continue
            checked += 1
            if (status := c.get(path).status_code) == 500:
                broken.append((path, status))
        self.assertGreater(checked, 100)
        self.assertEqual(broken, [])


class BodyLimits(HubCase):
    CHUNK, CHUNKS = b"x" * 65_536, 512  # 32 MB

    def send(self, path, headers=(), declared=False):
        """Streams 32 MB at the app. Returns the status and how many bytes the app took before it answered."""
        taken, out = [0], {}

        async def receive():
            taken[0] += 1
            return {"type": "http.request", "body": self.CHUNK, "more_body": taken[0] < self.CHUNKS}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
        head = [(b"host", b"localhost"), (b"content-type", b"application/json"), (b"x-hub-request", b"1"), *headers]
        if declared:
            head.append((b"content-length", str(len(self.CHUNK) * self.CHUNKS).encode()))
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "https", "path": path,
                 "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": head, "client": ("127.0.0.1", 50000),
                 "server": ("localhost", 443)}
        asyncio.run(self.app(scope, receive, send))
        return out["status"], taken[0] * len(self.CHUNK)

    def test_large_requests_are_not_read_before_sign_in(self):
        self.ctx.ha.set_pair_key("k" * 40)
        self.ctx.ha.save(enabled=True, role="active")
        cases = (("/api/app/auth/setup", 413), ("/api/app/auth/login", 413), ("/api/relay/agent/enroll", 413),
                 ("/api/relay/agent/lease", 401), ("/api/relay/agent/results", 401), ("/api/ha/peer/pages", 403))
        for path, want in cases:
            for declared in (False, True):
                with self.subTest(path=path, declared=declared):
                    status, taken = self.send(path, declared=declared)
                    self.assertEqual(status, want)
                    self.assertLessEqual(taken, 4 * len(self.CHUNK))

    def test_forged_peer_headers_do_not_lift_the_limit(self):
        import time
        self.ctx.ha.set_pair_key("k" * 40)
        self.ctx.ha.save(enabled=True, role="active")
        forged = ((b"x-ha-time", str(int(time.time())).encode()), (b"x-ha-nonce", b"abcdefgh12345678"), (b"x-ha-sig", b"a" * 64))
        status, taken = self.send("/api/ha/peer/pages", forged)
        self.assertEqual(status, 413)
        self.assertLessEqual(taken, 4 * len(self.CHUNK))


if __name__ == "__main__":
    unittest.main()
