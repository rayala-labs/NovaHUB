"""Windows DPAPI (CurrentUser scope) through ctypes; the entropy is fixed so saved passwords stay readable."""
from __future__ import annotations

import ctypes
import sys

ENTROPY = b"NovaHub.Components.v1"  # DPAPI entropy: changing it makes saved secrets unreadable


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _Blob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


class DpapiSecretProtector:
    method = "Windows DPAPI (the account this app runs as)"

    @property
    def available(self) -> bool:
        return sys.platform == "win32"

    @property
    def unavailable_reason(self) -> str | None:
        return None if self.available else "Passwords can only be saved when this app runs on Windows (DPAPI)."

    def _call(self, fn_name: str, data: bytes) -> bytes:
        crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        inp, ent, out = _blob(data), _blob(ENTROPY), _Blob()
        fn = getattr(crypt32, fn_name)
        ok = fn(ctypes.byref(inp), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out))  # UI_FORBIDDEN
        if not ok:
            raise OSError(f"{fn_name} failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)

    def protect(self, plain: str) -> bytes:
        if not self.available:
            raise RuntimeError(self.unavailable_reason)
        return self._call("CryptProtectData", plain.encode("utf-8"))

    def unprotect(self, blob: bytes | None) -> str | None:
        if not self.available or not blob:
            return None
        try:
            return self._call("CryptUnprotectData", bytes(blob)).decode("utf-8")
        except Exception:
            return None


class MemorySecretProtector:
    """Tests and non-Windows previews only: reversible, never used on the server."""

    method = "In-memory (test only)"
    available = True
    unavailable_reason = None

    def protect(self, plain: str) -> bytes:
        return b"T:" + plain.encode()[::-1]

    def unprotect(self, blob: bytes | None) -> str | None:
        if not blob or not bytes(blob).startswith(b"T:"):
            return None
        return bytes(blob)[2:][::-1].decode()


class UnavailableSecretProtector:
    """Fail closed on an unsupported server platform; never persist reversible credentials."""

    method = "Unavailable"
    available = False
    unavailable_reason = "Secure credential storage is not configured for this server platform."

    def protect(self, plain: str) -> bytes:
        raise RuntimeError(self.unavailable_reason)

    def unprotect(self, blob: bytes | None) -> str | None:
        return None


def default_secret_protector(platform: str | None = None):
    if (platform or sys.platform) == "win32":
        return DpapiSecretProtector()
    from .linux_secrets import linux_secret_protector
    return linux_secret_protector() or UnavailableSecretProtector()


def dpapi_unprotect(blob: bytes, entropy: bytes) -> str | None:
    """Decrypts a DPAPI blob (CurrentUser or LocalMachine scope) with the given entropy. Windows only; None on failure."""
    if sys.platform != "win32" or not blob:
        return None
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    inp, ent, out = _blob(bytes(blob)), _blob(entropy), _Blob()
    if not crypt32.CryptUnprotectData(ctypes.byref(inp), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):
        return None
    try:
        return ctypes.string_at(out.pbData, out.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(out.pbData)
