"""Root-only CLI: read-only SMB mounts for DEM/FSLogix profile shares on the Rocky appliance.

    python -m hhd.appliance.share_mount add \\\\server\\share --user DOMAIN\\account
    python -m hhd.appliance.share_mount remove \\\\server\\share
    python -m hhd.appliance.share_mount list

The share is mounted read-only at /mnt/nova-hub/<server>/<share> (lower case), readable by the Hub account only.
The SMB password is prompted (never on the command line) and kept in a root-only 0600 file the Hub cannot read.
"""
from __future__ import annotations

import argparse
import getpass
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

MOUNT_ROOT = "/mnt/nova-hub"
CRED_DIR = "/etc/nova-hub/smb"
FSTAB = "/etc/fstab"
HUB_USER = "nova-hub"
MARK = "# nova-hub-share"
_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_SHARE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._$-]{0,79}$")
_ACCOUNT = re.compile(r"^(?:([A-Za-z0-9][A-Za-z0-9.-]{0,254})\\)?([A-Za-z0-9][A-Za-z0-9._-]{0,63})$")


class ShareMountError(RuntimeError):
    """Operator-facing message; never contains the password."""


def parse_unc(unc: str) -> tuple[str, str]:
    s = str(unc or "").strip()
    parts = s[2:].split("\\") if s.startswith("\\\\") else []
    if len(parts) != 2 or not _HOST.match(parts[0]) or not _SHARE.match(parts[1]):
        raise ShareMountError("Use \\\\server\\share (share root only, no sub-folder).")
    return parts[0].lower(), parts[1].lower()


def parse_account(account: str) -> tuple[str, str]:
    m = _ACCOUNT.match(str(account or "").strip())
    if not m:
        raise ShareMountError("Use DOMAIN\\account.")
    return (m.group(1) or ""), m.group(2)


def _key(server: str, share: str) -> str:
    return f"{server}/{share}"


def _octal(s: str) -> str:
    return s.replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011")


def fstab_line(server: str, share: str, cred: str, uid: int, gid: int, *, mount_root: str = MOUNT_ROOT) -> str:
    opts = ",".join(("ro", "soft", "nosuid", "nodev", "noexec", "vers=3.1.1", "seal", "sec=ntlmssp",
                     f"credentials={_octal(cred)}", f"uid={uid}", f"gid={gid}", "forceuid", "forcegid",
                     "file_mode=0440", "dir_mode=0550", "echo_interval=15", "nofail", "_netdev"))
    where = _octal(os.path.join(mount_root, server, share).replace("\\", "/"))
    return f"//{_octal(server)}/{_octal(share)} {where} cifs {opts} 0 0 {MARK} {_key(server, share)}"


def _atomic_write(path: str, text: str, mode: int) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".hhd-", dir=d)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _fstab_without(lines: list[str], key: str) -> list[str]:
    return [ln for ln in lines if not ln.rstrip().endswith(f"{MARK} {key}")]


def managed(fstab: str = FSTAB) -> list[str]:
    try:
        lines = Path(fstab).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    return [ln.rsplit(MARK, 1)[1].strip() for ln in lines if MARK in ln]


def _run(argv: list[str]) -> None:
    r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise ShareMountError(f"{argv[0]} failed (exit {r.returncode}): {(r.stderr or '').strip()[:200]}")


def _cred_path(cred_dir: str, server: str, share: str) -> str:
    return os.path.join(cred_dir, f"{server}--{share.replace('%', '%25').replace('$', '%24').replace(' ', '%20')}.cred")


def _drop(fstab: str, key: str, cred: str) -> None:
    lines = Path(fstab).read_text(encoding="utf-8").splitlines()
    _atomic_write(fstab, "\n".join(_fstab_without(lines, key)) + "\n", 0o644)
    if os.path.isfile(cred):
        os.unlink(cred)


def add(unc: str, account: str, password: str, *, fstab: str = FSTAB, cred_dir: str = CRED_DIR, mount_root: str = MOUNT_ROOT,
        runner=_run, ismount=os.path.ismount, uid_gid: tuple[int, int] | None = None) -> str:
    server, share = parse_unc(unc)
    domain, user = parse_account(account)
    if not password or any(c in password for c in "\r\n\0"):
        raise ShareMountError("The password is empty or has a line break.")
    if uid_gid is None:
        import pwd
        pw = pwd.getpwnam(HUB_USER)
        uid_gid = (pw.pw_uid, pw.pw_gid)
    os.makedirs(cred_dir, mode=0o700, exist_ok=True)
    os.chmod(cred_dir, 0o700)
    cred = _cred_path(cred_dir, server, share)
    body = f"username={user}\npassword={password}\n" + (f"domain={domain}\n" if domain else "")
    _atomic_write(cred, body, 0o600)
    mnt = os.path.join(mount_root, server, share)
    os.makedirs(mnt, mode=0o755, exist_ok=True)
    key = _key(server, share)
    lines = _fstab_without(Path(fstab).read_text(encoding="utf-8").splitlines(), key)
    lines.append(fstab_line(server, share, cred, *uid_gid, mount_root=mount_root))
    _atomic_write(fstab, "\n".join(lines) + "\n", 0o644)
    try:
        runner(["systemctl", "daemon-reload"])
        if ismount(mnt):
            runner(["umount", mnt])
        runner(["mount", mnt])
        if not ismount(mnt):
            raise ShareMountError(f"{mnt} is not mounted.")
    except BaseException:
        _drop(fstab, key, cred)
        raise
    return mnt


def remove(unc: str, *, fstab: str = FSTAB, cred_dir: str = CRED_DIR, mount_root: str = MOUNT_ROOT,
           runner=_run, ismount=os.path.ismount) -> None:
    server, share = parse_unc(unc)
    mnt = os.path.join(mount_root, server, share)
    if ismount(mnt):
        runner(["umount", mnt])
    _drop(fstab, _key(server, share), _cred_path(cred_dir, server, share))
    runner(["systemctl", "daemon-reload"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m hhd.appliance.share_mount", description="Read-only profile share mounts.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    a.add_argument("unc")
    a.add_argument("--user", required=True)
    r = sub.add_parser("remove")
    r.add_argument("unc")
    sub.add_parser("list")
    args = ap.parse_args(argv)
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("Run as root.", file=sys.stderr)
        return 2
    try:
        if args.cmd == "list":
            for k in managed():
                state = "mounted" if os.path.ismount(os.path.join(MOUNT_ROOT, k)) else "not mounted"
                print(f"\\\\{k.replace('/', chr(92))}  {state}")
            return 0
        if args.cmd == "remove":
            remove(args.unc)
            print("Removed.")
            return 0
        p1 = getpass.getpass("SMB password: ")
        p2 = getpass.getpass("Again: ")
        if p1 != p2:
            print("The passwords don't match.", file=sys.stderr)
            return 1
        print(f"Mounted read-only at {add(args.unc, args.user, p1)}.")
        return 0
    except ShareMountError as ex:
        print(str(ex), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
