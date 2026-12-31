"""Root-only CLI that sets or resets the built-in Nova Hub "admin" password on the Rocky Linux appliance.

Rocky counterpart of deploy/Set-NovaHubAdminPassword.ps1, for a lost password (the first one comes from the OVF admin
password). Run over admin SSH (su -). The password is read twice without echo and
passed on stdin to `python -m hhd --set-admin-password`, run as the nova-hub account (never root, so the SQLite
database and its journal files keep the Hub's ownership) with the Hub unit's environment. Then nova-hub.service is
restarted if it is running so existing admin sessions end. The password is never on a command line, in the environment,
on disk or in a log."""
from __future__ import annotations

import argparse
import getpass
import os
import subprocess
import sys

HUB_USER = "nova-hub"
APP_DIR = "/opt/nova-hub/current"
PYTHON = APP_DIR + "/venv/bin/python"
RUNUSER = "/usr/sbin/runuser"
SYSTEMCTL = "/usr/bin/systemctl"
SERVICE = "nova-hub.service"
TIMEOUT = 120
MAX_OUTPUT = 4000
# Must match the Environment= lines of deploy/appliance/systemd/nova-hub.service that decide config and data paths.
HUB_ENV = {
    "HHD_SERVICE": "1",
    "HHD_CONFIG": "/etc/nova-hub/appsettings.Local.json",
    "ProgramData": "/var/lib",
}
EXIT_TEXT = {
    2: "Password rejected (too short or contains the user name). Nothing changed.",
    3: "The admin account could not be updated. See the message above.",
}


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _text(raw) -> str:
    if not isinstance(raw, bytes):
        return ""
    return raw[:MAX_OUTPUT].decode("utf-8", "replace").strip()


def set_password(password: str, *, restart: bool = True, run=subprocess.run, is_root=_is_root) -> tuple[int, list[str]]:
    """Returns (exit code, lines to print). 0 ok, 1 error, 2 rejected, 3 store error."""
    if not is_root():
        return 1, ["Run this command as root (su -)."]
    if not password:
        return 2, ["No password entered; nothing changed."]
    if "\n" in password or "\r" in password or "\0" in password:
        return 2, ["The password can't contain line breaks or NUL; nothing changed."]
    env = dict(HUB_ENV, PATH="/usr/bin:/usr/sbin", LANG="C.UTF-8")
    try:
        r = run([RUNUSER, "-u", HUB_USER, "--", PYTHON, "-m", "hhd", "--set-admin-password"],
                input=(password + "\n").encode("utf-8"), capture_output=True, timeout=TIMEOUT, env=env, cwd=APP_DIR,
                check=False, shell=False, start_new_session=True)  # no controlling tty: the Hub account can't reach root's terminal
    except subprocess.TimeoutExpired:
        return 1, [f"Setting the password timed out after {TIMEOUT} seconds; check the Hub data folder."]
    except OSError as ex:
        return 1, [f"Could not run the Hub as {HUB_USER} ({type(ex).__name__})."]
    lines = [t for t in (_text(r.stdout), _text(r.stderr)) if t]
    if r.returncode != 0:
        lines.append(EXIT_TEXT.get(r.returncode, f"python -m hhd --set-admin-password exited with code {r.returncode}."))
        return (r.returncode if r.returncode in EXIT_TEXT else 1), lines
    if not restart:
        lines.append(f"Restart {SERVICE} so existing admin sessions end.")
        return 0, lines
    try:
        rr = run([SYSTEMCTL, "try-restart", SERVICE], capture_output=True, timeout=TIMEOUT, check=False, shell=False)
        ok = rr.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        ok = False
    lines.append(f"Restarted {SERVICE} (if it was running)." if ok
                 else f"Password set, but restarting {SERVICE} failed; run: systemctl restart {SERVICE}")
    return 0, lines


def main(argv: list[str] | None = None, *, prompt=getpass.getpass) -> int:
    p = argparse.ArgumentParser(prog="python -m hhd.appliance.admin_password",
                                description="Set or reset the Nova Hub built-in admin password on Rocky Linux.")
    p.add_argument("--no-restart", action="store_true", help="Do not restart nova-hub.service afterwards.")
    args = p.parse_args(argv)
    if not _is_root():
        print("Run this command as root (su -).", file=sys.stderr)
        return 1
    try:
        first = prompt("New Nova Hub admin password (not shown): ")
        second = prompt("Type it again: ")
    except (EOFError, KeyboardInterrupt):
        print("\nNothing changed.", file=sys.stderr)
        return 1
    if first != second:
        print("The two passwords don't match; nothing changed.", file=sys.stderr)
        return 2
    code, lines = set_password(first, restart=not args.no_restart)
    first = second = ""
    for line in lines:
        print(line, file=sys.stdout if code == 0 else sys.stderr)
    return code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
