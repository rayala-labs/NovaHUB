"""High availability: a standby copies the active node, and only signed, current, unused requests are answered."""
from __future__ import annotations

import datetime as dt
import os
import sqlite3
import time
import unittest

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from hhd import ha as HA

from .support import HubCase

KEY = "k" * 40


def certificate() -> str:
    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=9)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class HighAvailability(HubCase):
    def setUp(self):
        super().setUp()
        self.standby, pem = self.new_hub(self.new_folder()), certificate()
        for c, role in ((self.ctx, "active"), (self.standby, "standby")):
            c.ha.set_pair_key(KEY)
            c.ha.save(enabled=True, role=role, peerUrl="https://localhost", peerCertPem=pem, nodeName=role)
        self.http = self.client()

    def test_standby_copies_the_active_node(self):
        http, sizes = self.http, []

        class Net(httpx.BaseTransport):
            def handle_request(self, request):
                body = request.read()
                sizes.append(len(body))
                r = http.request(request.method, str(request.url), content=body,
                                 headers={k: v for k, v in request.headers.items() if k.lower().startswith("x-ha")})
                return httpx.Response(r.status_code, headers={"X-HA-Sig": r.headers.get("x-ha-sig", "")}, content=r.content)
        db = sqlite3.connect(self.ctx.db_path)
        self.addCleanup(db.close)
        db.execute("CREATE TABLE filler(x BLOB)")
        db.executemany("INSERT INTO filler VALUES(?)", [(os.urandom(3900),) for _ in range(4500)])
        db.commit()
        moved = []
        for _ in range(2):
            with HA.PeerClient(self.standby.ha, transport=Net()) as peer:
                state = self.standby.ha.sync_once(peer)
            self.assertTrue(state["complete"])
            moved.append(state["bytes"])
        self.assertEqual(max(sizes), HA.CHUNK_PAGES * HA.DIGEST)   # the largest real request fits under the size limit
        self.assertLess(moved[1], moved[0] // 10)                  # the second copy moves only what changed

    def hello(self, body=b"{}", key=KEY, at=None, nonce=None):
        at, nonce, target = str(int(at or time.time())), nonce or os.urandom(8).hex(), "/api/ha/peer/hello"
        return self.http.post(target, content=body, headers={
            "X-HA-Time": at, "X-HA-Nonce": nonce, "X-HA-Sig": HA.sign_request(HA.auth_key(key), "POST", target, at, nonce, body)}).status_code

    def test_only_signed_current_unused_requests_are_answered(self):
        self.assertEqual(self.hello(nonce="n" * 12), 200)
        self.assertEqual(self.hello(nonce="n" * 12), 403)
        self.assertEqual(self.hello(key="z" * 40), 403)
        self.assertEqual(self.hello(at=time.time() - 3600), 403)
        self.assertEqual(self.http.post("/api/ha/peer/secrets").status_code, 403)


if __name__ == "__main__":
    unittest.main()
