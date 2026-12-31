"""Linux AEAD secret and transit providers (design in docs/NOVA-HUB-LINUX-SECRETS.md).

Keys are provisioned by the root oneshot `nova-hub-keys.service` under `/etc/nova-hub/keys`
(0400 root:root) and handed to the non-root Hub service via systemd `LoadCredential=` in
`$CREDENTIALS_DIRECTORY`. The runtime never generates keys and fails closed when keys are absent,
corrupt or world-readable.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

MAGIC = b"HHS1"
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32
SECRET_AAD = b"NovaHub.Secret.v1"
TRANSIT_AAD = b"NovaHub.Transit.v1"
DEFAULT_KEY_DIR = "/etc/nova-hub/keys"
UNAVAILABLE_REASON = "Secure credential storage is not configured for this appliance."
TRANSIT_UNAVAILABLE_REASON = "Secure transit key is not configured for this appliance."

_KEY_FILE_RE = re.compile(r"^([a-z0-9_-]+)-v([1-9][0-9]*)(?:\.key)?$")


def _aesgcm(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as ex:
        raise RuntimeError("The encryption library is not installed on this server.") from ex
    return AESGCM(key)


def _crypto_available() -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except ImportError:
        return False


def _read_key_file(path: Path) -> bytes | None:
    """Read a 32-byte regular, non-symlink, non-world-readable key file; None on any violation."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if os.name == "posix" and (st.st_mode & 0o007):
            return None
        if st.st_size != KEY_BYTES:
            return None
        data = os.read(fd, KEY_BYTES + 1)
        return data if len(data) == KEY_BYTES else None
    except OSError:
        return None
    finally:
        os.close(fd)


def load_purpose_keys(directory: str | os.PathLike[str] | None, purpose: str) -> dict[int, bytes]:
    """Load all `<purpose>-v<N>.key` files from `directory`. Fails closed ({}) on any bad key file."""
    if not directory:
        return {}
    root = Path(directory)
    try:
        if not root.is_dir():
            return {}
        entries = list(root.iterdir())
    except OSError:
        return {}

    keys: dict[int, bytes] = {}
    for entry in entries:
        m = _KEY_FILE_RE.match(entry.name)
        if not m or m.group(1) != purpose:
            continue
        ver = int(m.group(2))
        if ver < 1 or ver > 255:
            return {}
        raw = _read_key_file(entry)
        if raw is None:
            return {}
        keys[ver] = raw
    return keys


class LinuxKeySecretProtector:
    """AES-256-GCM secret protector backed by root-provisioned host keys."""

    method = "Linux AEAD host key (AES-256-GCM)"

    def __init__(self, keys: dict[int, bytes], *, aad: bytes = SECRET_AAD):
        valid: dict[int, bytes] = {}
        for ver, raw in (keys or {}).items():
            if isinstance(ver, int) and 1 <= ver <= 255 and isinstance(raw, (bytes, bytearray)) and len(raw) == KEY_BYTES:
                valid[ver] = bytes(raw)
        self._keys = valid
        self._active = max(valid) if valid else None
        self._aad = aad

    @property
    def available(self) -> bool:
        return self._active is not None and _crypto_available()

    @property
    def unavailable_reason(self) -> str | None:
        return None if self.available else UNAVAILABLE_REASON

    @property
    def active_version(self) -> int | None:
        return self._active

    def protect_bytes(self, plain: bytes) -> bytes:
        if not self.available or self._active is None:
            raise RuntimeError(self.unavailable_reason or UNAVAILABLE_REASON)
        nonce = os.urandom(NONCE_BYTES)
        ct = _aesgcm(self._keys[self._active]).encrypt(nonce, bytes(plain), self._aad)
        return MAGIC + bytes([self._active]) + nonce + ct

    def unprotect_bytes(self, blob: bytes | None) -> bytes | None:
        if not self.available or not blob:
            return None
        raw = bytes(blob)
        if len(raw) < len(MAGIC) + 1 + NONCE_BYTES + TAG_BYTES or raw[:4] != MAGIC:
            return None
        key = self._keys.get(raw[4])
        if key is None:
            return None
        try:
            return _aesgcm(key).decrypt(raw[5 : 5 + NONCE_BYTES], raw[5 + NONCE_BYTES :], self._aad)
        except Exception:
            return None

    def protect(self, plain: str) -> bytes:
        return self.protect_bytes(plain.encode("utf-8"))

    def unprotect(self, blob: bytes | None) -> str | None:
        out = self.unprotect_bytes(blob)
        if out is None:
            return None
        try:
            return out.decode("utf-8")
        except UnicodeDecodeError:
            return None


class LinuxAeadTransit:
    """AES-256-GCM transit for backup restore staging and HA key storage on Linux."""

    available = True

    def __init__(self, keys: dict[int, bytes]):
        self._protector = LinuxKeySecretProtector(keys, aad=TRANSIT_AAD)

    def protect(self, data: bytes) -> bytes:
        return self._protector.protect_bytes(data)

    def unprotect(self, blob: bytes) -> bytes:
        out = self._protector.unprotect_bytes(blob)
        if out is None:
            raise RuntimeError("Transit decryption failed.")
        return out


class UnavailableTransit:
    """Fail closed on non-Windows when no transit key is configured."""

    available = False

    def protect(self, data: bytes) -> bytes:
        raise RuntimeError(TRANSIT_UNAVAILABLE_REASON)

    def unprotect(self, blob: bytes) -> bytes:
        raise RuntimeError(TRANSIT_UNAVAILABLE_REASON)


def linux_secret_protector(cred_dir: str | None = None) -> LinuxKeySecretProtector | None:
    """Return a ready LinuxKeySecretProtector if valid secrets keys exist, else None."""
    directory = cred_dir if cred_dir is not None else os.environ.get("CREDENTIALS_DIRECTORY")
    keys = load_purpose_keys(directory, "secrets")
    if not keys or not _crypto_available():
        return None
    return LinuxKeySecretProtector(keys, aad=SECRET_AAD)


def linux_transit(cred_dir: str | None = None) -> LinuxAeadTransit | UnavailableTransit:
    """Return a ready LinuxAeadTransit if valid transit keys exist, else UnavailableTransit."""
    directory = cred_dir if cred_dir is not None else os.environ.get("CREDENTIALS_DIRECTORY")
    keys = load_purpose_keys(directory, "transit")
    if not keys or not _crypto_available():
        return UnavailableTransit()
    return LinuxAeadTransit(keys)
