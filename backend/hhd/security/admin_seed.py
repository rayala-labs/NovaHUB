"""First Hub admin password from the OVF deployment.

The appliance accounts one-shot (root, before the Hub starts) writes a PBKDF2 hash of the OVF admin password to the seed
file. On startup, while setup is still required, the Hub sets that hash as the built-in admin password with
must-change, then removes the file. The plain password never reaches the Hub process or its disk."""
from __future__ import annotations

import os

from . import passwords

ACTOR = "ovf-deploy"
MAX_BYTES = 512


def _read(path: str) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    try:
        raw = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        return ""
    return raw.decode("ascii", "replace").strip()


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def apply(store, path: str) -> str:
    """Returns "none", "applied", "ignored" (setup already done) or "invalid"."""
    if not path:
        return "none"
    h = _read(path)
    if h is None:
        return "none"
    if not store.setup_required:
        _remove(path)
        return "ignored"
    if passwords.needs_rehash(h, 1000):
        _remove(path)
        return "invalid"
    applied = store.complete_setup(h, ACTOR, must_change=True)
    _remove(path)
    return "applied" if applied else "ignored"
