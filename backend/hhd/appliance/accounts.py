"""Root-only one-shot: set the appliance admin and root passwords from masked OVF properties.

vCenter keeps vApp property values, so both passwords expire on first use and the stored values
stop working once an administrator signs in.
"""
from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from typing import Any

from ..security.passwords import hash_password
from .vmware import VMTOOLSD, read_properties

ADMIN_PASSWORD = "guestinfo.novahub.admin.password"
ROOT_PASSWORD = "guestinfo.novahub.root.password"
ACCOUNT_KEYS = (ADMIN_PASSWORD, ROOT_PASSWORD)

ADMIN_USER = "admin"
CHPASSWD = "/usr/sbin/chpasswd"
CHAGE = "/usr/bin/chage"
USERMOD = "/usr/sbin/usermod"
STATE_DIR = "/var/lib/nova-hub-accounts"
COMPLETE_MARKER = "complete"
COMPLETE_CONTENT = b"nova-hub-accounts v1\n"
CONSUMED = "consumed"
HUB_USER = "nova-hub"
HUB_SEED = "/var/lib/nova-hub/admin-seed"

MIN_LENGTH = 12
MAX_LENGTH = 128
COMMAND_TIMEOUT_SECONDS = 30


class AccountSetupError(RuntimeError):
    """Safe message only; never carries a password."""


def validate_password(value: str | None, label: str) -> str:
    if value is None:
        raise AccountSetupError(f"The {label} password property is missing.")
    value = value.rstrip("\r\n")
    if value == CONSUMED:
        raise AccountSetupError(f"The {label} password property was already used.")
    if not MIN_LENGTH <= len(value) <= MAX_LENGTH:
        raise AccountSetupError(f"The {label} password must be {MIN_LENGTH}-{MAX_LENGTH} characters.")
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in value) or ":" in value or value != value.strip():
        raise AccountSetupError(f"The {label} password must be printable ASCII without ':' or edge spaces.")
    classes = (
        any(ch.islower() for ch in value),
        any(ch.isupper() for ch in value),
        any(ch.isdigit() for ch in value),
        any(not ch.isalnum() for ch in value),
    )
    if sum(classes) < 3:
        raise AccountSetupError(f"The {label} password needs three of: lower case, upper case, digit, symbol.")
    return value


def _run(argv: list[str], stdin: bytes | None = None) -> int:
    try:
        result = subprocess.run(argv, input=stdin, capture_output=True, shell=False, check=False,
                                timeout=COMMAND_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AccountSetupError(f"{os.path.basename(argv[0])} failed: {type(exc).__name__}.") from None
    return result.returncode


def _write_marker(state_dir: str) -> None:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    final = os.path.join(state_dir, COMPLETE_MARKER)
    temp = final + ".tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, COMPLETE_CONTENT)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, final)
    if not hasattr(os, "O_DIRECTORY"):
        return
    dfd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_hub_seed(password: str, path: str = HUB_SEED, owner: str = HUB_USER) -> None:
    """PBKDF2 hash only, owned by the Hub account (it removes the file once applied)."""
    import pwd

    try:
        ent = pwd.getpwnam(owner)
    except KeyError:
        raise AccountSetupError("The Hub service account does not exist.") from None
    data = (hash_password(password) + "\n").encode("ascii")
    temp = path + ".tmp"
    try:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            st = os.fstat(fd)
            if st.st_nlink != 1:
                raise OSError("link count")
            os.fchown(fd, ent.pw_uid, ent.pw_gid)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, path)
    except OSError as exc:
        raise AccountSetupError(f"Could not write the Hub admin seed: {type(exc).__name__}.") from None


def set_accounts(
    *,
    reader: Callable[..., dict[str, str]] = read_properties,
    run: Callable[..., int] = _run,
    user_exists: Callable[[str], bool] | None = None,
    state_dir: str = STATE_DIR,
    seed_writer: Callable[[str], None] | None = None,
) -> bool:
    """Apply both passwords once (admin also seeds the Hub admin). Returns False when already complete."""
    if os.path.exists(os.path.join(state_dir, COMPLETE_MARKER)):
        return False
    exists = user_exists or _user_exists
    if not exists(ADMIN_USER):
        raise AccountSetupError("The appliance admin account does not exist.")

    values: dict[str, Any] = reader(list(ACCOUNT_KEYS))
    admin = validate_password(values.get(ADMIN_PASSWORD), "admin")
    root = validate_password(values.get(ROOT_PASSWORD), "root")
    if admin == root:
        raise AccountSetupError("The admin and root passwords must differ.")

    (seed_writer or write_hub_seed)(admin)
    if run([CHPASSWD], f"{ADMIN_USER}:{admin}\nroot:{root}\n".encode("ascii")) != 0:
        raise AccountSetupError("chpasswd rejected the new passwords.")
    for user in (ADMIN_USER, "root"):
        if run([CHAGE, "-d", "0", user]) != 0:
            for locked in (ADMIN_USER, "root"):
                run([USERMOD, "--lock", locked])
            raise AccountSetupError(f"chage could not expire the {user} password; both accounts were locked.")

    cleared = all(run([VMTOOLSD, "--cmd", f"info-set {key} {CONSUMED}"]) == 0 for key in ACCOUNT_KEYS)
    _write_marker(state_dir)
    if not cleared:
        print("Nova Hub accounts: guest copy of the password properties was not cleared.", file=sys.stderr)
    return True


def _user_exists(name: str) -> bool:
    import pwd

    try:
        pwd.getpwnam(name)
    except KeyError:
        return False
    return True


def main() -> int:
    try:
        changed = set_accounts()
    except Exception as exc:  # noqa: BLE001 - safe class/message only; systemd retries
        message = str(exc) if isinstance(exc, AccountSetupError) else type(exc).__name__
        print(f"Nova Hub accounts failed: {message}", file=sys.stderr)
        return 1
    print("Nova Hub accounts are set; both passwords must change at first sign-in." if changed
          else "Nova Hub accounts were already set.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
