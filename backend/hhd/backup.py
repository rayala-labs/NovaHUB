"""Settings › Backup & restore. Move a Nova Hub to a new server.

A .hubbackup package is a zip:
  manifest.json            format, app version, schema version, source host, time, row counts, sha256 of every member
  hub.db                   consistent SQLite copy (backup API, safe while the service runs); saved passwords removed.
  appsettings.Local.json   when present
  secrets.bin              saved credentials (components, credential sets, notification secrets, DPAPI password files)
                           and the TLS private key, sealed with the export passphrase (format 2: scrypt +
                           AES-256-GCM; format 1 packages, HMAC-SHA256 CTR with encrypt-then-MAC, still restore).
                           DPAPI ties the originals to this machine and account, so they are re-encrypted.
  tls/hub-cert.pem         when HTTPS is set up

Restore stages <DataDir>\\data\\restore\\pending (DB migrated to this build's schema, settings with data paths rewritten,
secrets re-sealed for this machine only), then the service restarts. On start, before any store opens, apply_pending()
backs up the current DB, swaps the files in and encrypts the credentials for the service account. Secrets are never
logged, returned or written in clear text.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import time
import uuid
import zipfile

from .db import DB_NAME

log = logging.getLogger("hhd.backup")

EXT = ".hubbackup"
FORMAT = "NovaHubBackup"
FORMAT_VERSION = 2       # 1 = HMAC-SHA256 CTR packages; 2 = AES-256-GCM
HUB_SCHEMA = 3            # 1 = original; 2 = adds app_domains.bind_ref and AD group history; 3 = adds the reach_* tables
MIN_PASSPHRASE = 12
MAGIC_V1 = b"HHB1"      # format 1 (read always; written only by HA replica secrets, see ha.py)
MAGIC_V2 = b"HHB2"      # format 2: AES-256-GCM over the scrypt key, AAD = magic
KDF = {"name": "scrypt", "n": 2 ** 15, "r": 8, "p": 1}
VERIFIER = b"Nova Hub backup"
TRANSIT_ENTROPY = b"NovaHub.Restore.v1"
SECRET_COLS = (("monitored_components", "id", "secret"), ("credential_sets", "id", "secret"))
PENDING = "pending"


class BackupError(Exception):
    pass


# ---------------------------------------------------------------- crypto (stdlib only)
def _keys(passphrase: str, salt: bytes, kdf=None) -> tuple[bytes, bytes]:
    k = kdf or KDF
    d = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=int(k["n"]), r=int(k["r"]), p=int(k["p"]),
                       maxmem=256 * 1024 * 1024, dklen=64)
    return d[:32], d[32:]


def _stream(key: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def seal_v1(keys, data: bytes) -> bytes:
    """Format 1 (legacy): HMAC-SHA256 counter stream, encrypt-then-MAC. Still used for HA replica secrets."""
    enc, mac = keys
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(data, _stream(enc, nonce, len(data))))
    return MAGIC_V1 + nonce + ct + hmac.new(mac, MAGIC_V1 + nonce + ct, hashlib.sha256).digest()


def _aesgcm(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as ex:  # the Windows wheelhouse and Linux venv must carry the pinned cryptography package
        raise BackupError("The backup encryption library is not installed.") from ex
    return AESGCM(key)


def seal_v2(keys, data: bytes) -> bytes:
    """Format 2: AES-256-GCM with a random 96-bit nonce per package; the magic is bound as associated data."""
    nonce = os.urandom(12)
    return MAGIC_V2 + nonce + _aesgcm(keys[0]).encrypt(nonce, data, MAGIC_V2)


def unseal(keys, blob: bytes) -> bytes:
    """Reads both formats; the magic bytes pick the cipher. A failed check is reported as a wrong passphrase or a damaged file."""
    if blob[:4] == MAGIC_V2:
        if len(blob) < 4 + 12 + 16:
            raise BackupError("The backup is damaged.")
        aead = _aesgcm(keys[0])  # BackupError when the library is missing (before any decrypt)
        from cryptography.exceptions import InvalidTag
        try:
            return aead.decrypt(blob[4:16], blob[16:], MAGIC_V2)
        except InvalidTag as ex:
            raise BackupError("Wrong passphrase.") from None
    if blob[:4] != MAGIC_V1 or len(blob) < 52:
        raise BackupError("The backup is damaged.")
    enc, mac = keys
    nonce, ct, tag = blob[4:20], blob[20:-32], blob[-32:]
    if not hmac.compare_digest(tag, hmac.new(mac, MAGIC_V1 + nonce + ct, hashlib.sha256).digest()):
        raise BackupError("Wrong passphrase.")
    return bytes(a ^ b for a, b in zip(ct, _stream(enc, nonce, len(ct))))


seal = seal_v2   # packages and their verifier (export) use format 2


class MachineTransit:
    """Seals the staged secrets for this machine only (DPAPI LocalMachine) between staging and the service start."""

    def protect(self, data: bytes) -> bytes:
        return _dpapi("CryptProtectData", data, TRANSIT_ENTROPY)

    def unprotect(self, blob: bytes) -> bytes:
        return _dpapi("CryptUnprotectData", blob, TRANSIT_ENTROPY)


class PlainTransit:
    """Tests only; never returned by default_transit()."""

    def protect(self, data: bytes) -> bytes:
        return b"P:" + data

    def unprotect(self, blob: bytes) -> bytes:
        return blob[2:]


def default_transit(platform: str | None = None):
    if (platform or sys.platform) == "win32":
        return MachineTransit()
    from .security.linux_secrets import linux_transit
    return linux_transit()


def _dpapi(fn_name, data: bytes, entropy: bytes) -> bytes:
    import ctypes
    from .security.secrets import _Blob, _blob
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32  # type: ignore[attr-defined]
    inp, ent, out = _blob(data), _blob(entropy), _Blob()
    flags = 0x1 | (0x4 if fn_name == "CryptProtectData" else 0)          # UI_FORBIDDEN | LOCAL_MACHINE
    if not getattr(crypt32, fn_name)(ctypes.byref(inp), None, ctypes.byref(ent), None, None, flags, ctypes.byref(out)):
        raise BackupError("Windows DPAPI failed.")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def write_dpapi_file(path: str, plain: str, entropy: bytes):
    """Same format as Set-NovaHubAlarmCredential.ps1 / Set-NovaHubUagCredential.ps1 (LocalMachine scope)."""
    blob = _dpapi("CryptProtectData", plain.encode("utf-8"), entropy)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(blob)


# ---------------------------------------------------------------- schema
def _tables(c) -> list[str]:
    return [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]


def _cols(c, t) -> list[str]:
    return [r[1] for r in c.execute(f'PRAGMA table_info("{t}")')]


def schema_of(c) -> int:
    t = _tables(c)
    if "hub_meta" in t:
        r = c.execute("SELECT v FROM hub_meta WHERE k='schema'").fetchone()
        if r:
            return int(r[0])
    if "app_domains" in t and "bind_ref" in _cols(c, "app_domains"):
        return 2
    return 1


def stamp_schema(db_path: str, version: int = HUB_SCHEMA):
    c = sqlite3.connect(db_path, timeout=10)
    try:
        c.execute("CREATE TABLE IF NOT EXISTS hub_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        c.execute("INSERT INTO hub_meta(k, v) VALUES('schema', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(version),))
        c.commit()
    finally:
        c.close()


def _m1_to_2(c):
    if "app_domains" in _tables(c) and "bind_ref" not in _cols(c, "app_domains"):
        c.execute("ALTER TABLE app_domains ADD COLUMN bind_ref TEXT NOT NULL DEFAULT ''")


def _m2_to_3(c):
    from . import reach_tables  # additive only
    reach_tables.ensure(c)


MIGRATIONS = {1: _m1_to_2, 2: _m2_to_3}   # from version -> step to version + 1; the stores add new tables on start


def migrate(db_path: str) -> tuple[int, int]:
    c = sqlite3.connect(db_path)
    try:
        v0 = v = schema_of(c)
        while v < HUB_SCHEMA:
            MIGRATIONS[v](c)
            v += 1
        c.execute("CREATE TABLE IF NOT EXISTS hub_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        c.execute("INSERT INTO hub_meta(k, v) VALUES('schema', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(v),))
        c.commit()
        return v0, v
    finally:
        c.close()


def counts(db_path: str) -> dict:
    if not db_path or not os.path.isfile(db_path):
        return {}
    c = sqlite3.connect(db_path, timeout=10)
    try:
        return {t: c.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in _tables(c)}
    finally:
        c.close()


# ---------------------------------------------------------------- export
def _sha(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _snapshot(db_path: str, out: str):
    src = sqlite3.connect(db_path, timeout=10)
    dst = sqlite3.connect(out)
    try:
        src.backup(dst)
    finally:
        src.close()
    try:
        dst.execute("PRAGMA journal_mode=DELETE")
        return dst
    except Exception:
        dst.close()
        raise


def _take_secrets(c, protector) -> tuple[dict, int]:
    """Reads and removes the DPAPI-bound blobs from the copy. Returns ({table: {id: plain}}, unreadable)."""
    out, bad, tables = {}, 0, _tables(c)
    for t, key, col in SECRET_COLS:
        if t not in tables:
            continue
        for rid, blob in c.execute(f'SELECT "{key}", "{col}" FROM "{t}" WHERE "{col}" IS NOT NULL').fetchall():
            plain = protector.unprotect(blob) if protector is not None else None
            if plain is None:
                bad += 1
            else:
                out.setdefault(t, {})[str(rid)] = plain
        c.execute(f'UPDATE "{t}" SET "{col}" = NULL')
    if "notify_secrets" in tables:
        for k, blob in c.execute("SELECT k, v FROM notify_secrets").fetchall():
            plain = protector.unprotect(blob) if protector is not None else None
            if plain is None:
                bad += 1
            else:
                out.setdefault("notify_secrets", {})[k] = plain
        c.execute("DELETE FROM notify_secrets")
    return out, bad


def export(dest: str, passphrase: str, *, db_path: str, protector, data_dir: str | None = None, local_config: str | None = None,
           tls_cert: str | None = None, tls_key: str | None = None, password_files: dict | None = None,
           app_version: str = "", actor: str = "", host: str | None = None, kdf=None) -> dict:
    """Writes a .hubbackup to dest. password_files: {name: (path, plaintext)} already decrypted by the caller."""
    if len(passphrase or "") < MIN_PASSPHRASE:
        raise BackupError(f"The passphrase needs at least {MIN_PASSPHRASE} characters.")
    if not os.path.isfile(db_path):
        raise BackupError("The Hub database was not found.")
    kdf = dict(kdf or KDF)
    salt = os.urandom(16)
    keys = _keys(passphrase, salt, kdf)
    work = tempfile.mkdtemp(prefix="hubbackup-")
    try:
        dbc = os.path.join(work, DB_NAME)
        c = _snapshot(db_path, dbc)
        try:
            schema = schema_of(c)
            sec, unreadable = _take_secrets(c, protector)
            c.commit()
            c.execute("VACUUM")
        finally:
            c.close()
        files = {DB_NAME: dbc}
        if local_config and os.path.isfile(local_config):
            files["appsettings.Local.json"] = local_config
        tls = {}
        if tls_cert and os.path.isfile(tls_cert):
            files["tls/hub-cert.pem"] = tls_cert
            if tls_key and os.path.isfile(tls_key):
                with open(tls_key, encoding="utf-8") as fh:
                    tls["key"] = fh.read()
        pw = {n: {"path": p, "password": v} for n, (p, v) in (password_files or {}).items() if v}
        blob = seal(keys, json.dumps({"db": sec, "files": pw, "tls": tls}).encode("utf-8"))
        sp = os.path.join(work, "secrets.bin")
        with open(sp, "wb") as fh:
            fh.write(blob)
        files["secrets.bin"] = sp
        n_creds = sum(len(v) for v in sec.values()) + len(pw)
        manifest = {"format": FORMAT, "formatVersion": FORMAT_VERSION, "appVersion": app_version, "schemaVersion": schema,
                    "sourceHost": host or socket.gethostname(), "createdUtc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                    "createdBy": actor, "dataRoot": os.path.dirname(os.path.normpath(data_dir)) if data_dir else "",
                    "kdf": dict(kdf, salt=salt.hex()), "verifier": seal(keys, VERIFIER).hex(),
                    "tables": counts(dbc), "credentials": n_creds, "unreadableCredentials": unreadable,
                    "settings": "appsettings.Local.json" in files, "tls": "tls/hub-cert.pem" in files, "tlsKey": bool(tls),
                    "files": {n: _sha(p) for n, p in files.items()}}
        tmp = dest + ".part"
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("manifest.json", json.dumps(manifest, indent=1))
            for n, p in files.items():
                z.write(p, n)
        os.replace(tmp, dest)
        return {k: manifest[k] for k in ("appVersion", "schemaVersion", "sourceHost", "createdUtc", "tables", "credentials",
                                         "unreadableCredentials", "settings", "tls")} | {"size": os.path.getsize(dest), "sha256": _sha(dest)}
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------- read / dry run
class Package:
    def __init__(self, path: str):
        if not path or not os.path.isfile(path):
            raise BackupError("The backup file was not found.")
        try:
            self.z = zipfile.ZipFile(path)
            manifest = self.z.getinfo("manifest.json")
            if manifest.file_size > 1024 * 1024:
                raise BackupError("The backup manifest is too large.")
            self.m = json.loads(self.z.read(manifest))
        except BackupError:
            if hasattr(self, "z"):
                self.z.close()
            raise
        except (zipfile.BadZipFile, KeyError, ValueError):
            if hasattr(self, "z"):
                self.z.close()
            raise BackupError("Not a Nova Hub backup.") from None
        try:
            if self.m.get("format") != FORMAT:
                raise BackupError("Not a Nova Hub backup.")
            if int(self.m.get("formatVersion", 0)) > FORMAT_VERSION:
                raise BackupError("This backup was made by a newer Nova Hub. Upgrade this server first.")
            self._validate_archive()
        except Exception:
            self.z.close()
            raise

    def _validate_archive(self):
        infos = self.z.infolist()
        names = [x.filename for x in infos]
        allowed = {"manifest.json", DB_NAME, "appsettings.Local.json", "secrets.bin", "tls/hub-cert.pem"}
        if len(names) != len(set(names)) or len(names) > len(allowed):
            raise BackupError("The backup has duplicate or unexpected files.")
        if any(n not in allowed or n.startswith(("/", "\\")) or "\\" in n or ".." in n.split("/") for n in names):
            raise BackupError("The backup has an unsafe or unexpected file name.")
        archive = set(names) - {"manifest.json"}
        files = self.m.get("files")
        if not isinstance(files, dict) or set(files) != archive:
            raise BackupError("The backup manifest does not match its files.")
        if DB_NAME not in archive or "secrets.bin" not in archive:
            raise BackupError("The backup is incomplete.")
        if bool(self.m.get("settings")) != ("appsettings.Local.json" in archive):
            raise BackupError("The backup settings manifest is inconsistent.")
        if bool(self.m.get("tls")) != ("tls/hub-cert.pem" in archive):
            raise BackupError("The backup certificate manifest is inconsistent.")
        limits = {
            "manifest.json": 1024 * 1024,
            "appsettings.Local.json": 4 * 1024 * 1024,
            "tls/hub-cert.pem": 1024 * 1024,
            "secrets.bin": 512 * 1024 * 1024,
            DB_NAME: 2 * 1024 ** 3,
        }
        for info in infos:
            if info.is_dir() or info.file_size < 0 or info.file_size > limits[info.filename]:
                raise BackupError(f"The backup member is too large or invalid ({info.filename}).")
        for name, digest in files.items():
            if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
                raise BackupError(f"The backup manifest has an invalid checksum ({name}).")

    def close(self):
        self.z.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def db_member(self) -> str:
        if DB_NAME in self.z.namelist():
            return DB_NAME
        raise BackupError("The backup is incomplete (no database).")

    def check_files(self):
        names = set(self.z.namelist())
        for n, want in (self.m.get("files") or {}).items():
            if n not in names:
                raise BackupError(f"The backup is incomplete ({n} missing).")
            h = hashlib.sha256()
            with self.z.open(n) as fh:
                for b in iter(lambda: fh.read(1 << 20), b""):
                    h.update(b)
            if h.hexdigest() != want:
                raise BackupError(f"The backup is damaged ({n} checksum).")

    def keys(self, passphrase: str):
        k = self.m.get("kdf") or {}
        keys = _keys(passphrase or "", bytes.fromhex(k.get("salt", "")), k)
        if unseal(keys, bytes.fromhex(self.m.get("verifier", ""))) != VERIFIER:
            raise BackupError("Wrong passphrase.")
        return keys

    def secrets(self, keys) -> dict:
        return json.loads(unseal(keys, self.z.read("secrets.bin")).decode("utf-8"))

    def check_schema(self):
        s = int(self.m.get("schemaVersion", 0))
        if s > HUB_SCHEMA:
            raise BackupError(f"This backup is from Nova Hub {self.m.get('appVersion') or 'newer'} (schema {s}); this server "
                              f"supports schema {HUB_SCHEMA}. Upgrade this server to {self.m.get('appVersion') or 'that version'} or later first.")
        return s


def inspect(path: str, passphrase: str, db_path: str, app_version: str = "", tls_cert: str | None = None) -> dict:
    with Package(path) as p:
        schema = p.check_schema()
        p.check_files()
        keys = p.keys(passphrase)
        sec = p.secrets(keys)
        m = p.m
    cur = counts(db_path)
    rows = []
    for t in sorted((set(m.get("tables") or {}) | set(cur)) - {"hub_meta"}):
        a, b = (m.get("tables") or {}).get(t), cur.get(t)
        rows.append({"table": t, "backup": a or 0, "current": b or 0, "inBackup": a is not None, "replaced": bool(b)})
    conflicts = [r["table"] for r in rows if r["current"] and r["inBackup"]]
    lost = [r["table"] for r in rows if r["current"] and not r["inBackup"]]
    creds = {t: len(v) for t, v in (sec.get("db") or {}).items()} | {f"file:{n}": 1 for n in (sec.get("files") or {})}
    cur_tls = None
    if tls_cert and os.path.isfile(tls_cert):
        cur_tls = _sha(tls_cert)
    return {"appVersion": m.get("appVersion", ""), "schemaVersion": schema, "thisVersion": app_version, "thisSchema": HUB_SCHEMA,
            "migrate": schema < HUB_SCHEMA, "sourceHost": m.get("sourceHost", ""), "createdUtc": m.get("createdUtc", ""),
            "createdBy": m.get("createdBy", ""), "tables": rows, "conflicts": conflicts, "notInBackup": lost,
            "credentials": sum(creds.values()), "credentialsBy": creds, "unreadableCredentials": int(m.get("unreadableCredentials", 0)),
            "settings": bool(m.get("settings")), "tls": bool(m.get("tls")), "tlsKey": bool(m.get("tlsKey")),
            "tlsSame": bool(cur_tls and m.get("files", {}).get("tls/hub-cert.pem") == cur_tls)}


# ---------------------------------------------------------------- stage (restore step 1)
def pending_dir(data_dir: str) -> str:
    return os.path.join(data_dir, "restore", PENDING)


def has_pending(data_dir: str | None) -> bool:
    return bool(data_dir) and os.path.isfile(os.path.join(pending_dir(data_dir), "restore.json"))


def _rewrite(v, old: str, new: str):
    if isinstance(v, dict):
        return {k: _rewrite(x, old, new) for k, x in v.items()}
    if isinstance(v, list):
        return [_rewrite(x, old, new) for x in v]
    if isinstance(v, str) and old and v.lower().startswith(old.lower()):
        return new + v[len(old):]
    return v


def stage(path: str, passphrase: str, data_dir: str, transit=None, actor: str = "", app_version: str = "") -> dict:
    """Validates, migrates and stages the package for the next service start. Returns the summary."""
    transit = transit or default_transit()
    root = os.path.join(data_dir, "restore")
    os.makedirs(root, exist_ok=True)
    work = os.path.join(root, "staging-" + uuid.uuid4().hex[:8])
    os.makedirs(work)
    try:
        with Package(path) as p:
            schema = p.check_schema()
            p.check_files()
            keys = p.keys(passphrase)
            sec = p.secrets(keys)
            m = p.m
            member = p.db_member()
            with p.z.open(member) as src, open(os.path.join(work, DB_NAME), "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            if m.get("settings"):
                cfg = json.loads(p.z.read("appsettings.Local.json").decode("utf-8-sig"))
                new_root = os.path.dirname(os.path.normpath(data_dir))
                cfg = _rewrite(cfg, m.get("dataRoot") or "", new_root)
                with open(os.path.join(work, "appsettings.Local.json"), "w", encoding="utf-8") as fh:
                    json.dump(cfg, fh, indent=2)
            if m.get("tls"):
                os.makedirs(os.path.join(work, "tls"))
                with open(os.path.join(work, "tls", "hub-cert.pem"), "wb") as fh:
                    fh.write(p.z.read("tls/hub-cert.pem"))
        v0, v1 = migrate(os.path.join(work, DB_NAME))
        with open(os.path.join(work, "secrets.bin"), "wb") as fh:
            fh.write(transit.protect(json.dumps(sec).encode("utf-8")))
        info = {"id": uuid.uuid4().hex, "stagedUtc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "stagedBy": actor,
                "sourceHost": m.get("sourceHost", ""), "appVersion": m.get("appVersion", ""), "fromSchema": v0, "toSchema": v1,
                "settings": bool(m.get("settings")), "tls": bool(m.get("tls")), "tlsKey": bool((sec.get("tls") or {}).get("key")),
                "thisVersion": app_version}
        with open(os.path.join(work, "restore.json"), "w", encoding="utf-8") as fh:
            json.dump(info, fh, indent=1)
        dst = pending_dir(data_dir)
        if os.path.isdir(dst):
            shutil.rmtree(dst)
        os.replace(work, dst)
        return info
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise


# ---------------------------------------------------------------- hand-off (console -> service)
def _read_secrets(db_path: str, protector) -> tuple[dict, int]:
    """{table: {id: plain}} for every secret the protector can read in the live database (nothing is changed)."""
    out, bad = {}, 0
    c = sqlite3.connect(db_path, timeout=30)
    try:
        tables = _tables(c)
        for t, key, col in SECRET_COLS:
            if t not in tables:
                continue
            for rid, blob in c.execute(f'SELECT "{key}", "{col}" FROM "{t}" WHERE "{col}" IS NOT NULL').fetchall():
                plain = protector.unprotect(blob)
                if plain is None:
                    bad += 1
                else:
                    out.setdefault(t, {})[str(rid)] = plain
        if "notify_secrets" in tables:
            for k, blob in c.execute("SELECT k, v FROM notify_secrets").fetchall():
                plain = protector.unprotect(blob)
                if plain is None:
                    bad += 1
                else:
                    out.setdefault("notify_secrets", {})[k] = plain
    finally:
        c.close()
    return out, bad


def stage_handoff(db_path: str, data_dir: str, protector, transit=None, actor: str = "setup") -> dict:
    """Saved credentials of a Hub that ran in a console are bound to that Windows user (DPAPI CurrentUser), which the
    NovaHub service account can't read. Setup runs this as that user: the readable secrets are sealed for this machine
    (DPAPI LocalMachine) and the service re-protects them for itself on its next start (apply_pending). A staged restore
    is never overwritten."""
    if not db_path or not os.path.isfile(db_path):
        return {"state": "none", "credentials": 0, "unreadable": 0}
    if has_pending(data_dir):
        return {"state": "skipped", "reason": "a restore is already staged", "credentials": 0, "unreadable": 0}
    # Own folder (not restore\pending): an older Hub started after a rollback must never read it as a restore.
    transit = transit or default_transit()
    sec, bad = _read_secrets(db_path, protector)
    n = sum(len(v) for v in sec.values())
    if not n:
        return {"state": "none", "credentials": 0, "unreadable": bad}
    root = os.path.join(data_dir, "restore")
    os.makedirs(root, exist_ok=True)
    work = os.path.join(root, "staging-" + uuid.uuid4().hex[:8])
    os.makedirs(work)
    with open(os.path.join(work, "secrets.bin"), "wb") as fh:
        fh.write(transit.protect(json.dumps({"db": sec}).encode("utf-8")))
    info = {"id": uuid.uuid4().hex, "kind": "handoff", "stagedUtc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "stagedBy": actor, "sourceHost": socket.gethostname(), "credentials": n, "unreadable": bad}
    with open(os.path.join(work, "restore.json"), "w", encoding="utf-8") as fh:
        json.dump(info, fh, indent=1)
    dst = handoff_dir(data_dir)
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.replace(work, dst)
    return dict(info, state="staged")


def handoff_dir(data_dir: str) -> str:
    return os.path.join(data_dir, "restore", "handoff")


def has_handoff(data_dir: str | None) -> bool:
    return bool(data_dir) and os.path.isfile(os.path.join(handoff_dir(data_dir), "restore.json"))


def apply_handoff(data_dir: str, db_path: str, protector, transit=None) -> dict | None:
    """Service start: re-protects the handed-over credentials for this account. Result in restore/handoff.json."""
    if not has_handoff(data_dir):
        return None
    transit = transit or default_transit()
    d = handoff_dir(data_dir)
    info = json.load(open(os.path.join(d, "restore.json"), encoding="utf-8"))
    res = dict(info, appliedUtc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), state="applied")
    try:
        _apply_handoff(d, db_path, protector, transit, res)
    except Exception as ex:  # noqa: BLE001 - never log a value
        res.update(state="failed", error=type(ex).__name__)
    finally:
        with open(os.path.join(data_dir, "restore", "handoff.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1)
        shutil.rmtree(d, ignore_errors=True)
    log.info("Credential hand-off %s: %s credential(s) now readable by this account", res["state"], res.get("credentials", 0))
    return res


def _apply_handoff(d: str, db_path: str, protector, transit, res: dict) -> dict:
    sec = json.loads(transit.unprotect(open(os.path.join(d, "secrets.bin"), "rb").read()).decode("utf-8"))
    c = sqlite3.connect(db_path, timeout=30)
    n = 0
    try:
        tables = _tables(c)
        for t, key, col in SECRET_COLS:
            for rid, plain in ((sec.get("db") or {}).get(t) or {}).items():
                if t in tables:
                    n += c.execute(f'UPDATE "{t}" SET "{col}" = ? WHERE "{key}" = ?', (protector.protect(plain), int(rid))).rowcount
        for k, plain in ((sec.get("db") or {}).get("notify_secrets") or {}).items():
            c.execute("CREATE TABLE IF NOT EXISTS notify_secrets (k TEXT PRIMARY KEY, v BLOB NOT NULL)")
            c.execute("INSERT OR REPLACE INTO notify_secrets(k, v) VALUES(?, ?)", (k, protector.protect(plain)))
            n += 1
        c.commit()
    finally:
        c.close()
    res["credentials"] = n
    return res


def tls_pair(data_dir: str, transit=None) -> tuple[bytes, str] | None:
    """(cert PEM, key PEM) from the staged restore, for the certificate task or the console script."""
    d = pending_dir(data_dir)
    cp = os.path.join(d, "tls", "hub-cert.pem")
    if not os.path.isfile(cp):
        return None
    sec = json.loads((transit or default_transit()).unprotect(open(os.path.join(d, "secrets.bin"), "rb").read()))
    key = (sec.get("tls") or {}).get("key")
    return (open(cp, "rb").read(), key) if key else None


# ---------------------------------------------------------------- apply (restore step 2, on service start)
def _sqlite_backup(src: str, dst: str):
    s = sqlite3.connect(src, timeout=30)
    d = sqlite3.connect(dst)
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def apply_pending(data_dir: str, db_path: str, local_config: str | None, protector, transit=None, password_file_entropy=None,
                  write_file=None, now=None) -> dict | None:
    """Swaps a staged restore in. Call before any store opens the database. Returns the result (also written to
    <DataDir>\\restore\\last.json) or None when nothing is staged."""
    if not has_pending(data_dir):
        return None
    transit = transit or default_transit()
    d = pending_dir(data_dir)
    info = json.load(open(os.path.join(d, "restore.json"), encoding="utf-8"))
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now or time.time()))
    res = dict(info, appliedUtc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), state="applied", notes=[])
    try:
        sec = json.loads(transit.unprotect(open(os.path.join(d, "secrets.bin"), "rb").read()).decode("utf-8"))
        bdir = os.path.join(os.path.dirname(os.path.abspath(db_path)), "backups")
        os.makedirs(bdir, exist_ok=True)
        if os.path.isfile(db_path):
            res["backup"] = os.path.join(bdir, f"hub-before-restore-{stamp}.db")
            _sqlite_backup(db_path, res["backup"])
        new_db = os.path.join(d, DB_NAME)
        c = sqlite3.connect(new_db)
        try:
            n = 0
            tables = _tables(c)
            for t, key, col in SECRET_COLS:
                for rid, plain in ((sec.get("db") or {}).get(t) or {}).items():
                    if t in tables:
                        c.execute(f'UPDATE "{t}" SET "{col}" = ? WHERE "{key}" = ?', (protector.protect(plain), int(rid)))
                        n += 1
            ns = (sec.get("db") or {}).get("notify_secrets") or {}
            if ns:
                c.execute("CREATE TABLE IF NOT EXISTS notify_secrets (k TEXT PRIMARY KEY, v BLOB NOT NULL)")
                for k, plain in ns.items():
                    c.execute("INSERT OR REPLACE INTO notify_secrets(k, v) VALUES(?, ?)", (k, protector.protect(plain)))
                    n += 1
            c.commit()
        finally:
            c.close()
        res["credentials"] = n
        for ext in ("-wal", "-shm", "-journal"):
            try:
                os.remove(db_path + ext)
            except FileNotFoundError:
                pass
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        shutil.copyfile(new_db, db_path + ".restore")
        os.replace(db_path + ".restore", db_path)
        cfg_src = os.path.join(d, "appsettings.Local.json")
        if os.path.isfile(cfg_src) and local_config:
            if os.path.isfile(local_config):
                shutil.copyfile(local_config, os.path.join(bdir, f"appsettings.Local-before-restore-{stamp}.json"))
            os.makedirs(os.path.dirname(os.path.abspath(local_config)), exist_ok=True)
            _keep_database_path(cfg_src, local_config)
            shutil.copyfile(cfg_src, local_config)
            res["settingsRestored"] = True
        files = sec.get("files") or {}
        if files:
            cfg = json.load(open(local_config, encoding="utf-8-sig")) if local_config and os.path.isfile(local_config) else {}
            writer = write_file or (write_dpapi_file if sys.platform == "win32" else None)
            for name, f in files.items():
                ent = (password_file_entropy or {}).get(name)
                target = _cfg_path(cfg, name) or f.get("path")
                if writer is None or ent is None or not target:
                    res["notes"].append(f"{name}: re-enter")
                    continue
                try:
                    writer(os.path.expandvars(target), f["password"], ent)
                except Exception:  # noqa: BLE001 - never log the value
                    res["notes"].append(f"{name}: re-enter")
        shutil.rmtree(os.path.join(d, "tls"), ignore_errors=True)
    except Exception as ex:  # noqa: BLE001
        res.update(state="failed", error=type(ex).__name__ + (f": {ex}" if isinstance(ex, (BackupError, OSError)) else ""))
        log.error("restore failed: %s", res["error"])
    finally:
        last = os.path.join(data_dir, "restore", "last.json")
        with open(last, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1)
        shutil.rmtree(d, ignore_errors=True)
    log.info("restore %s from %s (schema %s -> %s)", res["state"], res.get("sourceHost"), res.get("fromSchema"), res.get("toSchema"))
    return res


def _keep_database_path(staged: str, local_config: str) -> None:
    """The database location belongs to this server: the restored settings get this server's value, or none."""
    here = {}
    if os.path.isfile(local_config):
        with open(local_config, encoding="utf-8-sig") as fh:
            here = json.load(fh)
    with open(staged, encoding="utf-8-sig") as fh:
        cfg = json.load(fh)
    mine = ((here.get("Reach") or {}).get("Alarms") or {}).get("DatabasePath") or ""
    alarms = (cfg.get("Reach") or {}).get("Alarms") or {}
    if not mine and "DatabasePath" not in alarms:
        return
    alarms["DatabasePath"] = mine
    cfg["Reach"] = dict(cfg.get("Reach") or {}, Alarms=alarms)
    with open(staged, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)


def _cfg_path(cfg: dict, name: str) -> str:
    def g(*ks):
        v = cfg
        for k in ks:
            if not isinstance(v, dict):
                return ""
            v = next((v[x] for x in v if x.lower() == k.lower()), None)
        return v if isinstance(v, str) else ""
    return {"alarmPoller": g("Reach", "Alarms", "Poller", "PasswordFile"), "uag": g("Reach", "Insights", "Uag", "PasswordFile")}.get(name, "")


def last_result(data_dir: str | None) -> dict | None:
    p = os.path.join(data_dir or "", "restore", "last.json")
    try:
        return json.load(open(p, encoding="utf-8"))
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- AppContext glue (web + CLI)
def _password_files(ctx) -> dict:
    from .reach.alarms import ALARM_ENTROPY
    from .monitoring.uag import UAG_ENTROPY
    from .security.secrets import dpapi_unprotect
    out = {}
    for name, path, ent in (("alarmPoller", getattr(ctx.alarm_options.Poller, "PasswordFile", ""), ALARM_ENTROPY),
                            ("uag", getattr(ctx.reach.Insights.Uag, "PasswordFile", ""), UAG_ENTROPY)):
        p = os.path.expandvars((path or "").strip())
        if not p or not os.path.isfile(p):
            continue
        reader = getattr(ctx, "password_file_reader", None) or dpapi_unprotect
        with open(p, "rb") as fh:
            v = reader(fh.read(), ent)
        if v:
            out[name] = (path, v.rstrip("\r\n"))
    return out


def ctx_tls(ctx) -> tuple[str, str]:
    from . import tlscert
    p = tlscert.paths(ctx, getattr(ctx, "env", None))
    return p["cert"], p["key"]


def ctx_export(ctx, dest: str, passphrase: str, actor: str = "", kdf=None) -> dict:
    from . import config as C
    cert, key = ctx_tls(ctx)
    return export(dest, passphrase, db_path=ctx.db_path, protector=ctx.protector, data_dir=ctx.hosting.data_dir,
                  local_config=C.local_config_path(ctx.env), tls_cert=cert, tls_key=key, password_files=_password_files(ctx),
                  app_version=app_version(), actor=actor, kdf=kdf)


def app_version() -> str:
    from .context import VERSION
    return VERSION


def file_name(ctx, now=None) -> str:
    host = (socket.gethostname() or "hub").split(".")[0]
    return f"NovaHub-{host}-{time.strftime('%Y%m%d-%H%M', time.localtime(now or time.time()))}{EXT}"
