"""Shared test setup: a real Hub on an empty temporary data folder. No pollers and no network."""
from __future__ import annotations

import json
import logging
import os
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from hhd.app import create_app  # noqa: E402
from hhd.context import AppContext  # noqa: E402
from hhd.relay.contracts import PROFILES  # noqa: E402

HEADERS = {"X-Hub-Request": "1"}


class PlainProtector:
    """Stands in for Windows DPAPI on the Relay side, so the queue tests run anywhere."""
    available = True

    @staticmethod
    def protect(text):
        return text.encode("utf-8")

    @staticmethod
    def unprotect(blob):
        return bytes(blob).decode("utf-8")


class HubCase(unittest.TestCase):
    """self.ctx and self.app are a fresh Hub for every test."""

    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.tmp = self.new_folder()
        self.ctx = self.new_hub(self.tmp)
        self.app = create_app(self.ctx, start_pollers=False)

    def new_folder(self) -> str:
        d = tempfile.TemporaryDirectory(prefix="novahub-test-", ignore_cleanup_errors=True)
        self.addCleanup(d.cleanup)
        return d.name

    @staticmethod
    def new_hub(folder: str) -> AppContext:
        cfg = os.path.join(folder, "appsettings.json")
        with open(cfg, "w", encoding="utf-8") as fh:
            json.dump({"HelpDesk": {"DataDirectory": os.path.join(folder, "data"), "LogDirectory": os.path.join(folder, "logs"),
                                    "SettingsDirectory": os.path.join(folder, "prefs")}}, fh)
        before = os.environ.get("HHD_CONFIG")
        os.environ["HHD_CONFIG"] = cfg
        try:
            return AppContext()
        finally:
            if before is None:
                del os.environ["HHD_CONFIG"]
            else:
                os.environ["HHD_CONFIG"] = before

    def client(self) -> TestClient:
        return TestClient(self.app, base_url="https://localhost", client=("127.0.0.1", 50000), headers=HEADERS,
                          raise_server_exceptions=False)

    def admin(self) -> TestClient:
        """First-run setup through the API; the client is then signed in as the built-in administrator."""
        c = self.client()
        self.password = secrets.token_urlsafe(18) + "aA1!"
        r = c.post("/api/app/auth/setup", json={"password": self.password, "confirm": self.password})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def component(self, name: str, env: str = "Prod") -> int:
        row = self.ctx.components_store.create({"kind": "uag", "name": name, "url": f"https://{name}.example.com:9443", "env": env}, None, "test")
        row = row[0] if isinstance(row, tuple) else row
        return int(row["id"] if isinstance(row, dict) else row)

    def relay(self, name: str) -> str:
        code = self.ctx.relays.create_enrollment(name, "outbound", None, "test")["code"]
        rid = self.ctx.relays.enroll(code, "server", "1.1.1", list(PROFILES))["relayId"]
        self.ctx.relays.approve(rid, "test")
        return rid
