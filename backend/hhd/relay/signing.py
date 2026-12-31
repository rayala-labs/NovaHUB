"""Windows Authenticode verification for Relay installer publication."""
from __future__ import annotations

import json
import os
import re
import subprocess


def normalize_thumbprint(value) -> str:
    return "".join(str(value or "").split()).upper()


def read_pinned_sha256(path: str) -> str:
    """The approved SHA-256 of an unsigned installer shipped with this release, or "" when there is none."""
    try:
        with open(path, encoding="ascii") as f:
            value = f.read(256).strip().upper()
    except (OSError, UnicodeDecodeError):
        return ""
    return value if re.fullmatch(r"[0-9A-F]{64}", value) else ""


def verify_authenticode(path: str, expected_thumbprint: str) -> bool:
    expected = normalize_thumbprint(expected_thumbprint)
    if os.name != "nt" or not expected or not os.path.isfile(path):
        return False
    script = (
        "$s=Get-AuthenticodeSignature -LiteralPath $args[0];"
        "[pscustomobject]@{status=\"$($s.Status)\";thumbprint=$(if($s.SignerCertificate)"
        "{$s.SignerCertificate.Thumbprint}else{''})}|ConvertTo-Json -Compress"
    )
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        run = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, path],
            capture_output=True, text=True, timeout=15, check=False, creationflags=flags,
        )
        value = json.loads(run.stdout.strip() or "{}")
        return run.returncode == 0 and value.get("status") == "Valid" and normalize_thumbprint(value.get("thumbprint")) == expected
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
