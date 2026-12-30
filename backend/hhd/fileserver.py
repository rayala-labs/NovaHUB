"""SMB open files on a profile file server (NetApp ONTAP or Windows), read and closed as the Help Desk admin.

Uses the same server API as Computer Management > Shared Folders > Open Files (NetFileEnum / NetSessionEnum / NetFileClose), which
ONTAP CIFS servers answer for members of the SVM's BUILTIN\\Administrators. The calls run on a worker thread impersonating the admin
with network-only credentials (LogonUser LOGON32_LOGON_NEW_CREDENTIALS, like runas /netonly); the thread always reverts. Nothing here
logs or keeps the password.
"""
from __future__ import annotations

import ctypes
import ntpath
import os
import socket
from ctypes import wintypes

LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50 = 9, 3
MAX_PREFERRED_LENGTH, ERROR_MORE_DATA, MAX_ROWS = 0xFFFFFFFF, 234, 200_000


class FileServerError(Exception):
    pass


class FILE_INFO_3(ctypes.Structure):
    _fields_ = [("id", wintypes.DWORD), ("permissions", wintypes.DWORD), ("num_locks", wintypes.DWORD),
                ("pathname", wintypes.LPWSTR), ("username", wintypes.LPWSTR)]


class SESSION_INFO_10(ctypes.Structure):
    _fields_ = [("cname", wintypes.LPWSTR), ("username", wintypes.LPWSTR), ("time", wintypes.DWORD), ("idle_time", wintypes.DWORD)]


def split_unc(path):
    """(server, share) of \\\\server\\share\\..., or (None, None)."""
    parts = [p for p in (path or "").split("\\") if p] if (path or "").startswith("\\\\") else []
    return (parts[0], parts[1]) if len(parts) >= 3 else (None, None)


def under_roots(path, roots):
    """True when path is a .vhd / .vhdx file below one of the configured container roots (no .., UNC only)."""
    p = (path or "").strip()
    if not p.startswith("\\\\") or ".." in p.split("\\") or "\0" in p or not p.lower().endswith((".vhd", ".vhdx")):
        return False
    n = ntpath.normcase(ntpath.normpath(p))
    for r in roots or []:
        rr = ntpath.normcase(ntpath.normpath((r or "").strip())).rstrip("\\")
        if rr.startswith("\\\\") and n.startswith(rr + "\\"):
            return True
    return False


def file_tail(path):
    """Last two parts of a path: profile folder and file."""
    return "\\".join([p for p in (path or "").replace("/", "\\").split("\\") if p][-2:])


def tail_matches(path, tail):
    p, t = (path or "").replace("/", "\\").lower(), (tail or "").lower()
    return bool(t) and (p == t or p.endswith("\\" + t))


def client_host(cname):
    """Session client (\\\\10.1.2.3 or \\\\NAME) -> short host name when it resolves, else the address."""
    c = (cname or "").lstrip("\\").strip()
    try:
        socket.inet_aton(c)
        return socket.gethostbyaddr(c)[0].split(".")[0].upper()
    except OSError:
        return c.split(".")[0].upper() if c else None


class WinFileServer:
    """Real file server calls (Windows only)."""

    def _api(self):
        if os.name != "nt":
            raise FileServerError("Open-file reads need Windows.")
        return ctypes.WinDLL("netapi32"), ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32")

    def run_as(self, cred, fn):
        net, adv, k32 = self._api()
        domain, user, password = cred
        h = wintypes.HANDLE()
        if not adv.LogonUserW(user, domain or None, password, LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, ctypes.byref(h)):
            raise FileServerError(f"Sign-in for the file server failed ({ctypes.get_last_error()}).")
        try:
            if not adv.ImpersonateLoggedOnUser(h):
                raise FileServerError(f"Impersonation failed ({ctypes.get_last_error()}).")
            try:
                return fn()
            finally:
                adv.RevertToSelf()
        finally:
            k32.CloseHandle(h)

    def _enum(self, server, level, struct, call):
        net = self._api()[0]
        out, resume = [], ctypes.c_size_t(0)
        while True:
            buf, read, total = ctypes.c_void_p(), wintypes.DWORD(), wintypes.DWORD()
            rc = call(net, ctypes.byref(buf), ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume))
            if rc not in (0, ERROR_MORE_DATA):
                raise FileServerError(f"{server}: {ctypes.FormatError(rc).strip() or 'error ' + str(rc)} ({rc})")
            try:
                if buf.value:
                    arr = ctypes.cast(buf, ctypes.POINTER(struct * read.value)).contents
                    out.extend(level(x) for x in arr)
            finally:
                if buf.value:
                    net.NetApiBufferFree(buf)
            if rc == 0 or len(out) >= MAX_ROWS:
                return out

    def open_files(self, server, tail):
        """Open files whose path ends with tail (folder\\file, so a same-named VHD in another profile folder never matches)."""
        srv = "\\\\" + server
        rows = self._enum(server, lambda x: {"id": int(x.id), "path": x.pathname or "", "user": x.username or "", "locks": int(x.num_locks)}, FILE_INFO_3,
                          lambda net, b, r, t, h: net.NetFileEnum(srv, None, None, 3, b, wintypes.DWORD(MAX_PREFERRED_LENGTH), r, t, h))
        return [r for r in rows if tail_matches(r["path"], tail)]

    def sessions(self, server, user=None):
        srv = "\\\\" + server
        return self._enum(server, lambda x: {"client": x.cname or "", "user": x.username or "", "idleSeconds": int(x.idle_time)}, SESSION_INFO_10,
                          lambda net, b, r, t, h: net.NetSessionEnum(srv, None, user or None, 10, b, wintypes.DWORD(MAX_PREFERRED_LENGTH), r, t, h))

    def close(self, server, file_id):
        rc = self._api()[0].NetFileClose("\\\\" + server, wintypes.DWORD(file_id))
        if rc != 0:
            raise FileServerError(f"{server}: close failed ({ctypes.FormatError(rc).strip() or rc})")
