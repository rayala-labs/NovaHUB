"""Offline Linux appliance update with SHA-256 verification, atomic switch and rollback.

Stages a verified release tarball into `<releases_dir>/<version>`, backs up the SQLite database,
atomically switches `<current_link>`, restarts `nova-hub.service`, health-checks HTTPS `/api/health`,
and automatically rolls back both the release pointer and database on failure.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Callable

DEFAULT_RELEASES_DIR = "/opt/nova-hub/releases"
DEFAULT_CURRENT_LINK = "/opt/nova-hub/current"
DEFAULT_DB_PATH = "/var/lib/nova-hub/data/hub.db"
DEFAULT_HEALTH_URL = "https://127.0.0.1:8443/api/health"
DEFAULT_HUB_CERT = "/etc/nova-hub/tls/hub-cert.pem"
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")


class UpdateError(RuntimeError):
    """Safe, operator-facing update error."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_archive(archive_path: Path, expected_sha256: str) -> None:
    if not archive_path.is_file():
        raise UpdateError(f"Update archive not found: {archive_path}")
    want = str(expected_sha256 or "").strip().lower()
    if len(want) != 64 or any(c not in "0123456789abcdef" for c in want):
        raise UpdateError("Expected SHA-256 must be a 64-character hex digest.")
    got = sha256_file(archive_path)
    if not hmac.compare_digest(got, want):
        raise UpdateError("Update archive SHA-256 verification failed.")


def safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    """Extract tar archive while rejecting traversal, absolute paths, device nodes and escaping links."""
    dest_resolved = dest_dir.resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        for m in members:
            if m.isdev() or m.isfifo():
                raise UpdateError(f"Refusing special file in update archive: {m.name}")
            if m.name.startswith("/") or m.name.startswith("\\"):
                raise UpdateError(f"Refusing absolute path in update archive: {m.name}")
            target = (dest_dir / m.name).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise UpdateError(f"Refusing path traversal in update archive: {m.name}")
            if m.issym() or m.islnk():
                link_target = Path(m.linkname)
                resolved_link = (target.parent / link_target).resolve() if not link_target.is_absolute() else link_target.resolve()
                if resolved_link != dest_resolved and dest_resolved not in resolved_link.parents:
                    raise UpdateError(f"Refusing escaping link in update archive: {m.name}")
        tf.extractall(dest_dir, members=members, filter="data")


def _backup_db(db_path: Path, backup_path: Path) -> bool:
    if db_path.is_symlink():
        raise UpdateError(f"Refusing symlink database path: {db_path}")
    if not db_path.is_file():
        return False
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    if backup_path.is_symlink() or backup_path.exists():
        raise UpdateError(f"Refusing existing or symlink backup path: {backup_path}")
    fd = os.open(str(backup_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    try:
        src = sqlite3.connect(str(db_path))
        dst = sqlite3.connect(str(backup_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
    except sqlite3.DatabaseError:
        shutil.copyfile(db_path, backup_path)
    return True


def _restore_db(backup_path: Path, db_path: Path, owner: tuple[int, int, int] | None = None) -> None:
    if not backup_path.is_file():
        return
    if db_path.is_symlink():
        raise UpdateError(f"Refusing symlink database path on rollback: {db_path}")
    for suffix in ("-wal", "-shm"):
        side = db_path.with_name(db_path.name + suffix)
        if side.exists() and not side.is_symlink():
            try:
                side.unlink()
            except OSError:
                pass
    fd, tmp_name = tempfile.mkstemp(prefix=".hub-rollback-", dir=str(db_path.parent))
    os.close(fd)
    try:
        shutil.copyfile(backup_path, tmp_name)
        if owner is not None:
            if hasattr(os, "chown"):
                os.chown(tmp_name, owner[0], owner[1])
            os.chmod(tmp_name, owner[2])
        os.replace(tmp_name, db_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_current(current_link: Path) -> Path | None:
    if current_link.is_symlink():
        return Path(os.readlink(current_link))
    pointer = current_link.with_name(current_link.name + ".target")
    if pointer.is_file():
        return Path(pointer.read_text(encoding="utf-8").strip())
    return None


def _switch_current(current_link: Path, target: Path) -> None:
    current_link.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        tmp_link = current_link.with_name(f".{current_link.name}.next.{os.getpid()}")
        if tmp_link.exists() or tmp_link.is_symlink():
            tmp_link.unlink()
        os.symlink(str(target), tmp_link)
        os.replace(tmp_link, current_link)
    else:
        pointer = current_link.with_name(current_link.name + ".target")
        tmp = pointer.with_name(pointer.name + ".tmp")
        tmp.write_text(str(target), encoding="utf-8")
        os.replace(tmp, pointer)


def _clear_current(current_link: Path) -> None:
    if current_link.is_symlink():
        current_link.unlink()
    pointer = current_link.with_name(current_link.name + ".target")
    if pointer.is_file():
        pointer.unlink()


def default_restart() -> None:
    subprocess.run(["systemctl", "restart", "nova-hub.service"], check=True, timeout=90)


def default_stop() -> None:
    subprocess.run(["systemctl", "stop", "nova-hub.service"], check=True, timeout=90)


def _leaf_pem(cert_path: str) -> str:
    text = Path(cert_path).read_text(encoding="ascii", errors="strict")
    m = re.search(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----", text)
    if not m:
        raise ssl.SSLError("No certificate in the Hub certificate file.")
    return m.group(0) + "\n"


def pinned_context(cert_path: str = DEFAULT_HUB_CERT) -> ssl.SSLContext:
    """Trust exactly the Hub's own leaf certificate for the loopback check (verification stays on).
    Only the first certificate is loaded: a full-chain file must not make its whole CA trusted."""
    ctx = ssl.create_default_context(cadata=_leaf_pem(cert_path))
    ctx.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    # The served certificate names the appliance, not 127.0.0.1; the pinned anchor replaces the name check.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def default_health_check(url: str = DEFAULT_HEALTH_URL, *, timeout_s: int = 60, cert_path: str = DEFAULT_HUB_CERT) -> bool:
    try:
        ctx = pinned_context(cert_path)
    except (OSError, ssl.SSLError):
        return False
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5, context=ctx) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(1)
    return False


def default_relabel(release: Path) -> None:
    """Apply the nova_hub file contexts: extracted files inherit the releases folder label,
    so without this venv/bin/nova-hub is not nova_hub_exec_t and the Hub leaves its domain."""
    if os.name != "posix" or not Path("/sys/fs/selinux/enforce").exists():
        return
    try:
        subprocess.run(["/usr/sbin/restorecon", "-RF", str(release)], check=True, capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as ex:
        raise UpdateError(f"SELinux relabel of {release} failed: {ex}") from ex


def apply_update(
    archive_path: str | os.PathLike[str],
    expected_sha256: str,
    version: str,
    *,
    releases_dir: str | os.PathLike[str] = DEFAULT_RELEASES_DIR,
    current_link: str | os.PathLike[str] = DEFAULT_CURRENT_LINK,
    db_path: str | os.PathLike[str] = DEFAULT_DB_PATH,
    restart_fn: Callable[[], None] = default_restart,
    health_fn: Callable[[], bool] = default_health_check,
    stop_fn: Callable[[], None] = default_stop,
    relabel_fn: Callable[[Path], None] | None = None,
) -> dict[str, str]:
    """Verify, stage, switch, health-check and roll back on failure."""
    if not _VERSION_RE.match(str(version or "")):
        raise UpdateError(f"Invalid release version: {version!r}")

    archive = Path(archive_path)
    if not archive.is_file():
        raise UpdateError(f"Update archive not found: {archive}")

    if relabel_fn is None:
        relabel_fn = default_relabel
    rel_root = Path(releases_dir)
    rel_root.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(rel_root, 0o755)
    target_dir = rel_root / version
    if target_dir.exists():
        raise UpdateError(f"Release directory already exists: {target_dir}")

    # Hash and extract the same root-owned copy so the source cannot change in between.
    fd, incoming_name = tempfile.mkstemp(prefix=".incoming-", suffix=".tar", dir=str(rel_root))
    os.close(fd)
    incoming = Path(incoming_name)
    staging_dir = rel_root / f".staging-{version}-{os.getpid()}"
    placed = False
    try:
        shutil.copyfile(archive, incoming)
        verify_archive(incoming, expected_sha256)
        if staging_dir.exists():
            shutil.rmtree(staging_dir)
        safe_extract_tar(incoming, staging_dir)
        os.replace(staging_dir, target_dir)
        placed = True
        relabel_fn(target_dir)
    except Exception:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        if placed:
            shutil.rmtree(target_dir, ignore_errors=True)
        raise
    finally:
        try:
            incoming.unlink()
        except OSError:
            pass

    cur_link = Path(current_link)
    previous = _read_current(cur_link)
    db = Path(db_path)
    owner = None
    if db.is_file() and not db.is_symlink():
        st = db.stat()
        owner = (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
    backups = rel_root / ".update-backups"
    backups.mkdir(mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(backups, 0o700)
    db_backup = backups / f"hub-{version}-{os.getpid()}.db"
    had_db = _backup_db(db, db_backup)

    _switch_current(cur_link, target_dir)
    try:
        restart_fn()
        ok = bool(health_fn())
    except Exception:
        ok = False

    if not ok:
        try:
            stop_fn()
        except Exception:
            pass
        if previous is not None:
            _switch_current(cur_link, previous)
        else:
            _clear_current(cur_link)
        if had_db:
            _restore_db(db_backup, db, owner)
        if previous is not None:
            try:
                restart_fn()
            except Exception:
                pass
        raise UpdateError("Update failed health check; rolled back to previous release.")

    try:
        db_backup.unlink()
    except OSError:
        pass
    return {"version": version, "release": str(target_dir), "previous": str(previous or "")}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply a verified offline Nova Hub appliance update.")
    parser.add_argument("--archive", required=True, help="Path to release .tar.gz archive")
    parser.add_argument("--sha256", required=True, help="Expected 64-char hex SHA-256 of archive")
    parser.add_argument("--version", required=True, help="Release version identifier")
    parser.add_argument("--releases-dir", default=DEFAULT_RELEASES_DIR)
    parser.add_argument("--current", default=DEFAULT_CURRENT_LINK)
    parser.add_argument("--db", default=DEFAULT_DB_PATH)
    args = parser.parse_args(argv)
    res = apply_update(
        args.archive,
        args.sha256,
        args.version,
        releases_dir=args.releases_dir,
        current_link=args.current,
        db_path=args.db,
    )
    print(f"updated to {res['version']} ({res['release']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
