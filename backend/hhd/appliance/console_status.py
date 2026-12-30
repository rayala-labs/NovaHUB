"""Root one-shot before the console login prompt: Nova Hub version, web address and first-boot result on the
VM console, and the same result in guestinfo.novahub.status for automation.

agetty expands \\4 to the current IPv4 address each time it shows the prompt, so the text never goes stale on DHCP."""
from __future__ import annotations

import os
import re
import subprocess
import sys

from .vmware import VMTOOLSD

SYSTEMCTL = "/usr/bin/systemctl"
CURRENT = "/opt/nova-hub/current"
ISSUE = "/etc/issue.d/nova-hub.issue"
STATUS_KEY = "guestinfo.novahub.status"
UNITS = (
    ("nova-hub-accounts.service", "accounts"),
    ("nova-hub-firstboot.service", "network"),
    ("nova-hub-keys.service", "keys"),
    ("nova-hub-tls-init.service", "certificate"),
)
TIMEOUT = 15


def _run(argv: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, timeout=TIMEOUT, check=False, shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""
    return r.returncode, (r.stdout or b"").decode("ascii", "replace").strip()


def failed_steps(run=_run) -> list[str]:
    out = []
    for unit, label in UNITS:
        code, result = run([SYSTEMCTL, "show", "-p", "Result", "--value", unit])
        if code != 0 or result not in ("success", ""):
            out.append(label)
    return out


def version(current: str = CURRENT) -> str:
    v = os.path.basename(os.path.realpath(current))
    return v if re.fullmatch(r"\d+\.\d+\.\d+", v) else "unknown"


def issue_text(ver: str, failed: list[str]) -> str:
    status = "OK" if not failed else "failed (" + ", ".join(failed) + ")"
    return (f"Nova Hub {ver}\n"
            "Web:        https://\\4:8443\n"
            "SSH:        admin@\\4\n"
            f"First boot: {status}\n\n")


def write_issue(text: str, path: str = ISSUE) -> None:
    temp = path + ".tmp"
    try:
        os.unlink(temp)
    except FileNotFoundError:
        pass
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        os.write(fd, text.encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(temp, 0o644)
    os.replace(temp, path)


def report(*, run=_run, write=write_issue, current: str = CURRENT) -> list[str]:
    failed = failed_steps(run)
    write(issue_text(version(current), failed))
    value = "ok" if not failed else "failed:" + ",".join(failed)
    run([VMTOOLSD, "--cmd", f"info-set {STATUS_KEY} {value}"])
    return failed


def main() -> int:
    try:
        failed = report()
    except Exception as exc:  # noqa: BLE001
        print(f"Nova Hub console status failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print("First boot: OK" if not failed else "First boot failed: " + ", ".join(failed))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
