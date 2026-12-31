"""Root oneshot CLI to provision per-purpose AEAD host keys on Rocky.

Creates 32-byte CSPRNG key files (`secrets-v1.key`, `transit-v1.key`) in `/etc/nova-hub/keys`
(0700 root:root, files 0400). Never overwrites any existing key file for a purpose.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from ..security.linux_secrets import DEFAULT_KEY_DIR, KEY_BYTES

PURPOSES = ("secrets", "transit")
_EXISTING_RE = re.compile(r"^([a-z0-9_-]+)-v[1-9][0-9]*\.key$")


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _write_key_exclusive(path: Path, raw: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o400)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    if os.name == "posix":
        os.chmod(path, 0o400)


def provision_keys(key_dir: str | os.PathLike[str] = DEFAULT_KEY_DIR) -> dict[str, str]:
    """Ensure each purpose has a key file in `key_dir`. Never overwrites existing keys."""
    root = Path(key_dir)
    root.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(root, 0o700)

    existing: set[str] = set()
    for entry in root.iterdir():
        m = _EXISTING_RE.match(entry.name)
        if m:
            existing.add(m.group(1))

    result: dict[str, str] = {}
    for purpose in PURPOSES:
        if purpose in existing:
            result[purpose] = "existing"
            continue
        target = root / f"{purpose}-v1.key"
        _write_key_exclusive(target, os.urandom(KEY_BYTES))
        result[purpose] = "created"
    _fsync_dir(root)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision Nova Hub appliance host keys.")
    parser.add_argument("--dir", default=DEFAULT_KEY_DIR, help="Key directory (default: /etc/nova-hub/keys)")
    args = parser.parse_args(argv)
    status = provision_keys(args.dir)
    for purpose, state in status.items():
        print(f"{purpose}: {state}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
