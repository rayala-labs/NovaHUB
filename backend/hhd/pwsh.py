"""Runs a read-only PowerShell collector: JSON request on stdin, one JSON object on stdout."""
from __future__ import annotations

import json
import os
import subprocess

COLLECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors")


def collector(name):
    return os.path.join(COLLECTORS, name)


def run(script, request, timeout=45):
    """Returns (obj|None, error|None)."""
    if os.name != "nt":
        return None, "This check needs Windows PowerShell on the server."
    try:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script],
                           input=json.dumps(request), capture_output=True, text=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return None, "The check timed out."
    except OSError as ex:
        return None, str(ex)
    out = (p.stdout or "").strip()
    if not out:
        return None, (p.stderr or "").strip()[:1000] or "No output."
    try:
        return json.loads(out.splitlines()[-1]), None
    except ValueError:
        return None, "Unreadable output from the check."
