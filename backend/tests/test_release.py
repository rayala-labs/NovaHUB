"""Release checks: one version everywhere, and the license travels with every package."""
from __future__ import annotations

import json
import re
import unittest

from .support import ROOT


def text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8-sig")


class Release(unittest.TestCase):
    def test_versions_match(self):
        version = re.search(r'^VERSION = .*"(\d+\.\d+\.\d+)"', text("backend/hhd/context.py"), re.M).group(1)
        lock = json.loads(text("mcp/package-lock.json"))
        self.assertIn(f'else {{ "{version}" }}', text("deploy/Setup-NovaHubWizard.ps1"))
        self.assertEqual({json.loads(text("mcp/package.json"))["version"], lock["version"], lock["packages"][""]["version"]}, {version})

    def test_every_package_carries_the_license(self):
        self.assertIn("Commons Clause", text("LICENSE"))
        self.assertRegex(text("NOTICE"), r"Copyright \d{4} \S")
        for script in ("deploy/Build-NovaHubPackage.ps1", "deploy/Build-NovaHubRelayInstaller.ps1", "deploy/tools/build_appliance_payload.py"):
            with self.subTest(script=script):
                self.assertIn('"LICENSE"', text(script))
                self.assertIn('"NOTICE"', text(script))


if __name__ == "__main__":
    unittest.main()
