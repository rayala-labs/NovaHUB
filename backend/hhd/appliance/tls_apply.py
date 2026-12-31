"""Root worker for Settings > Certificate on Rocky Linux (nova-hub-tls.service: oneshot, root, started by
nova-hub-tls.path when the Hub writes request.json).

Sequence: consume request.json; re-check the staged PEM pair with the same rules as the Hub; back up the live pair;
write a pending marker; install the new pair; restart nova-hub.service; confirm the new certificate is served on the
HTTPS port. If not, restore the backup, restart, and confirm the previous certificate. A pending marker left by a crash
is undone at the next start. Staged key files are removed on every outcome. The Hub process never runs this code."""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import time

from .. import tlscert as T
from .. import tlsvalidate as V
from .. import x509

LIVE_DIR = os.environ.get("HHD_TLS_LIVE_DIR", "/etc/nova-hub/tls")
LIVE_CERT = os.path.join(LIVE_DIR, "hub-cert.pem")
LIVE_KEY = os.path.join(LIVE_DIR, "hub-key.pem")
REQUESTS = os.environ.get("HHD_TLS_REQUESTS", "/var/lib/nova-hub/tls/requests")
STATE_DIR = os.environ.get("HHD_TLS_STATE_DIR", "/var/lib/nova-hub-tls")
BACKUPS = os.path.join(STATE_DIR, "backups")
PENDING = os.path.join(STATE_DIR, "pending.json")
SERVICE = "nova-hub.service"
SYSTEMCTL = "/usr/bin/systemctl"
HUB_USER = "nova-hub"
PORT = int(os.environ.get("HHD_PORT") or 8443)
HEALTH_SECONDS = 60
ID_RE = re.compile(r"^[0-9a-f]{32}$")
THUMB_RE = re.compile(r"^[0-9A-F]{40}$")


def _account() -> tuple[int | None, int | None]:
    """(uid, gid) of the Hub runtime account; (None, None) where there is no such account (tests on Windows)."""
    try:
        import grp
        import pwd
        return pwd.getpwnam(HUB_USER).pw_uid, grp.getgrnam(HUB_USER).gr_gid
    except (ImportError, KeyError):
        return None, None


def _fchown(fd: int, uid, gid) -> None:
    """Owner is set on the open descriptor, never by path: the requests folder is writable by the Hub account, so a path
    could be swapped for a symlink to a live file between create and chown."""
    if hasattr(os, "fchown") and uid is not None and gid is not None:
        os.fchown(fd, uid, gid)


def _open_requests_dir() -> int | None:
    """On POSIX, pin REQUESTS once with O_DIRECTORY|O_NOFOLLOW so a swapped directory symlink is never followed."""
    if not hasattr(os, "O_DIRECTORY"):
        return None
    return os.open(REQUESTS, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))


def _req_path(name: str, dir_fd: int | None) -> str:
    return name if dir_fd is not None else os.path.join(REQUESTS, name)


def _open_new(path: str, mode: int, *, dir_fd: int | None = None):
    """Create a new file; an existing entry (including a symlink) is removed first and O_EXCL|O_NOFOLLOW never follows one."""
    try:
        os.remove(path, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode, dir_fd=dir_fd)


def _read_regular(path: str, limit: int, *, dir_fd: int | None = None) -> bytes:
    """Bounded read of a regular file: no symlink, FIFO or device is followed or waited on."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file too large")
    return data


def _json_read(path: str, *, dir_fd: int | None = None):
    try:
        v = json.loads(_read_regular(path, 64 * 1024, dir_fd=dir_fd).decode("utf-8-sig"))
        return v if isinstance(v, dict) else None
    except (OSError, ValueError):
        return None


def _atomic_json(path: str, obj: dict, owner=None, *, dir_fd: int | None = None) -> None:
    tmp = path + ".tmp"
    with os.fdopen(_open_new(tmp, 0o600, dir_fd=dir_fd), "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
        fh.flush()
        os.fsync(fh.fileno())
        _fchown(fh.fileno(), *(owner or (None, None)))
    os.replace(tmp, path, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _write_file(path: str, data: bytes, mode: int, gid) -> None:
    """Atomic replace: temp file in the same folder, exact mode and group set on the descriptor, then rename."""
    tmp = path + ".new"
    fd = _open_new(tmp, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
        if hasattr(os, "fchmod"):
            os.fchmod(fh.fileno(), mode)  # the umask is 0077, so the mode is set explicitly
        _fchown(fh.fileno(), 0, gid)
    os.replace(tmp, path)


def _write_private(path: str, data: bytes) -> None:
    with os.fdopen(_open_new(path, 0o600), "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _read_bytes(path: str) -> bytes | None:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def _staged_text(name: str, limit: int, dir_fd: int | None = None) -> str:
    return _read_regular(_req_path(name, dir_fd), limit, dir_fd=dir_fd).decode("utf-8")


def served_thumbprint(port: int = PORT, host: str = "127.0.0.1", timeout: float = 3.0) -> str | None:
    """SHA-1 of the leaf certificate the Hub is serving on the HTTPS port (TLS 1.2+; no trust check: we test what is served)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname="localhost") as tls:
            der = tls.getpeercert(binary_form=True)
    return hashlib.sha1(der).hexdigest().upper() if der else None


def _restart() -> str | None:
    """Never raises: a timeout is a failed restart, so the status is always written."""
    try:
        p = subprocess.run([SYSTEMCTL, "restart", SERVICE], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as ex:
        return f"systemctl could not run ({type(ex).__name__})"
    return None if p.returncode == 0 else f"systemctl restart exited {p.returncode}"


def _wait_served(thumb: str, d: dict) -> bool:
    deadline = d["clock"]() + HEALTH_SECONDS
    while True:
        try:
            if d["probe"]() == thumb:
                return True
        except OSError:
            pass
        if d["clock"]() >= deadline:
            return False
        d["sleep"](2)


def _live_thumbprint() -> str | None:
    try:
        certs = x509.read_pem_file(LIVE_CERT)
        return certs[0]["thumbprint"].upper() if certs else None
    except (OSError, ValueError, IndexError):
        return None


def _save(st: dict, dir_fd: int | None = None) -> None:
    st["updatedAt"] = T._now().isoformat()
    _atomic_json(_req_path("status.json", dir_fd), st, owner=_account(), dir_fd=dir_fd)


def _finish(st: dict, state: str, message: str, dir_fd: int | None = None) -> dict:
    st["state"], st["message"] = state, message[:500]
    _save(st, dir_fd)
    return st


def _clean_staged(dir_fd: int | None = None) -> None:
    if dir_fd is None:
        T._clean_staged({"requests": REQUESTS})
        return
    for name in ("hub-cert.pem", "hub-key.pem", "request.json"):
        try:
            os.remove(name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def _backup_dir(ident: str) -> str:
    return os.path.join(BACKUPS, ident)


def _backup(ident: str) -> None:
    d = _backup_dir(ident)
    os.makedirs(d, mode=0o700, exist_ok=False)
    for name, live in (("hub-cert.pem", LIVE_CERT), ("hub-key.pem", LIVE_KEY)):
        data = _read_bytes(live)
        if data is not None:  # absent in the backup means "did not exist", so a restore removes the new file
            _write_private(os.path.join(d, name), data)


def _restore(ident: str) -> None:
    d = _backup_dir(ident)
    gid = _account()[1]
    for name, live, mode in (("hub-cert.pem", LIVE_CERT, 0o644), ("hub-key.pem", LIVE_KEY, 0o640)):
        data = _read_bytes(os.path.join(d, name))
        if data is not None:
            _write_file(live, data, mode, gid)
        else:
            try:
                os.remove(live)
            except FileNotFoundError:
                pass


def _discard_backup(ident: str) -> None:
    d = _backup_dir(ident)
    for name in ("hub-cert.pem", "hub-key.pem"):
        try:
            os.remove(os.path.join(d, name))
        except FileNotFoundError:
            pass
    try:
        os.rmdir(d)
    except OSError:
        pass


def _recover(dir_fd: int | None = None, *, write_status: bool = True) -> None:
    """A crash after the pending marker was written: put the backed-up pair back before anything else."""
    pending = _json_read(PENDING)
    if pending is None:
        return
    ident = str(pending.get("id") or "")
    if not ID_RE.match(ident):
        os.remove(PENDING)
        return
    if os.path.isdir(_backup_dir(ident)):
        _restore(ident)
    os.remove(PENDING)
    if not write_status:
        return
    st = _json_read(_req_path("status.json", dir_fd), dir_fd=dir_fd) or {}
    if st.get("state") in (None, "queued", "applying") and st.get("id") == ident:
        _finish(st, "failed", "An interrupted change was undone; the previous certificate was restored.", dir_fd)


def _apply(st: dict, ident: str, d: dict, dir_fd: int | None = None) -> dict:
    try:
        cert_pem = _staged_text("hub-cert.pem", T.MAX_PEM_CERT, dir_fd)
        key_pem = _staged_text("hub-key.pem", T.MAX_PEM_KEY, dir_fd)
    except (OSError, ValueError):  # missing, not a plain file, too large, or not UTF-8
        return _finish(st, "failed", "The staged certificate files are missing, unreadable or too large.", dir_fd)
    try:
        info, checks = V.check_pair(cert_pem, key_pem, T.host_names())
    except V.TlsError as ex:
        return _finish(st, "failed", str(ex), dir_fd)
    if not T.can_apply(checks):
        bad = ", ".join(c["label"] for c in checks if c["level"] == "error")
        return _finish(st, "failed", f"The certificate didn't pass the checks ({bad}).", dir_fd)
    new_thumb = info["thumbprint"].upper()
    if new_thumb != st["thumbprint"]:
        return _finish(st, "failed", "The staged certificate changed after it was checked.", dir_fd)

    st["previousThumbprint"] = _live_thumbprint()
    _backup(ident)
    _atomic_json(PENDING, {"id": ident})
    reason = None
    try:
        gid = _account()[1]
        _write_file(LIVE_CERT, cert_pem.encode("utf-8"), 0o644, gid)
        _write_file(LIVE_KEY, key_pem.encode("utf-8"), 0o640, gid)
        reason = d["restart"]()
        if reason is None and _wait_served(new_thumb, d):
            os.remove(PENDING)
            _discard_backup(ident)
            return _finish(st, "applied", "The new certificate is being served.", dir_fd)
        reason = reason or "The new certificate wasn't served on the HTTPS port within 60 seconds."
    except Exception as ex:  # noqa: BLE001 - recorded by class only; the key is never echoed
        reason = f"The change failed ({type(ex).__name__})."

    prev = st["previousThumbprint"]
    try:
        _restore(ident)
    except OSError:
        return _finish(st, "failed", f"{reason} The previous certificate could not be restored; backup kept for recovery.", dir_fd)
    if not prev:
        d["restart"]()
        os.remove(PENDING)
        _discard_backup(ident)
        return _finish(st, "failed", f"{reason} There was no previous certificate to restore.", dir_fd)
    restarted = d["restart"]() is None and _wait_served(prev, d)
    os.remove(PENDING)
    _discard_backup(ident)
    if restarted:
        return _finish(st, "rolledBack", f"{reason} The previous certificate was restored.", dir_fd)
    return _finish(st, "failed", f"{reason} The previous certificate was restored but the service did not confirm it.", dir_fd)


def run(*, restart=_restart, probe=served_thumbprint, sleep=time.sleep, clock=time.monotonic):
    d = {"restart": restart, "probe": probe, "sleep": sleep, "clock": clock}
    try:
        req_fd = _open_requests_dir()
    except OSError:
        _recover(None, write_status=False)
        return None
    try:
        _recover(req_fd)
        req = _json_read(_req_path("request.json", req_fd), dir_fd=req_fd)
        if req is None:
            return None
        try:
            os.remove(_req_path("request.json", req_fd), dir_fd=req_fd)
        except FileNotFoundError:
            pass
        ident = str(req.get("id") or "")
        thumb = str(req.get("thumbprint") or "").upper()
        st = {"id": ident, "state": "applying", "source": "pem", "thumbprint": thumb,
              "subject": str(req.get("subject") or "")[:300], "requestedBy": str(req.get("requestedBy") or "")[:200],
              "requestedAt": str(req.get("requestedAt") or ""), "previousThumbprint": None, "message": ""}
        try:
            if not ID_RE.match(ident) or req.get("source") != "pem" or not THUMB_RE.match(thumb):
                return _finish(st, "failed", "The certificate request was not valid.", req_fd)
            _save(st, req_fd)
            return _apply(st, ident, d, req_fd)
        finally:
            _clean_staged(req_fd)
    finally:
        if req_fd is not None:
            os.close(req_fd)


def main() -> int:
    try:
        run()
    except Exception as ex:  # noqa: BLE001
        print(f"Nova Hub certificate change failed: {type(ex).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
