"""High availability (active / warm standby, manual Promote).

The active node polls and serves users. The standby polls nothing; every SyncSeconds it pulls from the active node
over HTTPS (peer certificate pinned, every request and response signed with the pair key):
  - hub.db and user_activity.db as page diffs of a consistent copy (SQLite backup API), saved passwords removed,
  - the state files under the data folder (*.json, last-good answers),
  - saved credentials, sealed with the pair key and re-sealed here with DPAPI LocalMachine.
Promote stages the replica through the restore path (backup.apply_pending) plus ha\\promote for the other files, then the
service restarts as active. A node that finds its peer active with a newer epoch steps down to standby, so two nodes never
poll at the same time.
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import hmac
import json
import logging
import os
import shutil
import socket
import sqlite3
import ssl
import struct
import sys
import threading
import time
import uuid
from urllib.parse import urlencode, urlsplit

from . import backup as BK
from .db import DB_NAME

log = logging.getLogger("hhd.ha")

HA_DIR = "ha"
ACTIVITY_DB = "user_activity.db"
ENTROPY = b"NovaHub.HA.v1"
AUTH_INFO = b"NovaHub HA auth v1"
MIN_KEY = 20
SKEW_S = 60
CHUNK_PAGES = 4096
DIGEST = 16
MAX_FILE = 20 * 1024 * 1024
SKIP_DIRS = {"ha", "restore", "backups", "push-queue", "uploads", "logs"}
SYNC_MIN, SYNC_MAX, SYNC_DEFAULT = 30, 3600, 60
WATCH_S = 60


class HaError(Exception):
    pass


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _vtuple(v: str) -> tuple:
    out = []
    for p in str(v or "0").split("."):
        try:
            out.append(int(p))
        except ValueError:
            out.append(0)
    return tuple(out)


def app_version() -> str:
    from .context import VERSION
    return VERSION


# ---------------------------------------------------------------- key at rest
class _KeyTransit:
    def protect(self, data: bytes) -> bytes:
        if sys.platform == "win32":
            return BK._dpapi("CryptProtectData", data, ENTROPY)
        from .security.linux_secrets import linux_transit
        return linux_transit().protect(data)

    def unprotect(self, blob: bytes) -> bytes:
        if sys.platform == "win32":
            return BK._dpapi("CryptUnprotectData", blob, ENTROPY)
        from .security.linux_secrets import linux_transit
        return linux_transit().unprotect(blob)


# ---------------------------------------------------------------- signing
def auth_key(pair_key: str) -> bytes:
    return hmac.new(pair_key.encode("utf-8"), AUTH_INFO, hashlib.sha256).digest()


def sign_request(key: bytes, method: str, target: str, ts: str, nonce: str, body: bytes) -> str:
    msg = "\n".join((method.upper(), target, ts, nonce, hashlib.sha256(body or b"").hexdigest())).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def sign_response(key: bytes, nonce: str, body: bytes) -> str:
    return hmac.new(key, b"resp\n" + nonce.encode("utf-8") + b"\n" + hashlib.sha256(body or b"").digest(), hashlib.sha256).hexdigest()


def thumbprint(pem: str) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()


def page_hashes(path: str, page_size: int, start: int = 0, count: int | None = None) -> bytes:
    out = bytearray()
    if not path or not os.path.isfile(path) or page_size <= 0:
        return bytes(out)
    with open(path, "rb") as fh:
        fh.seek(start * page_size)
        n = 0
        while count is None or n < count:
            b = fh.read(page_size)
            if not b:
                break
            out += hashlib.blake2b(b, digest_size=DIGEST).digest()
            n += 1
    return bytes(out)


def file_hash(path: str) -> str:
    h = hashlib.blake2b(digest_size=32)
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sqlite_page_size(path: str) -> int:
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(100)
        if len(hdr) < 100 or not hdr.startswith(b"SQLite format 3\x00"):
            return 0
        v = struct.unpack(">H", hdr[16:18])[0]
        return 65536 if v == 1 else v
    except OSError:
        return 0


def safe_rel(rel: str) -> str | None:
    r = (rel or "").replace("\\", "/").strip("/")
    if not r or ":" in r or r.startswith("/") or any(p in ("", ".", "..") for p in r.split("/")):
        return None
    if r.split("/")[0].lower() in SKIP_DIRS:
        return None
    return r


def check_peer_url(url: str) -> str:
    u = (url or "").strip().rstrip("/")
    s = urlsplit(u)
    if s.scheme != "https" or not s.hostname or s.path not in ("", "/") or s.query or s.username:
        raise HaError("Peer URL must look like https://server:port")
    return u


def fetch_peer_cert(url: str, timeout: float = 10.0) -> dict:
    s = urlsplit(check_peer_url(url))
    try:
        pem = ssl.get_server_certificate((s.hostname, s.port or 443), timeout=timeout)
    except (OSError, ssl.SSLError) as ex:
        raise HaError(f"Can't reach {s.hostname}:{s.port or 443} ({type(ex).__name__}).") from None
    return {"pem": pem, "thumbprint": thumbprint(pem)}


def strip_db_secrets(conn: sqlite3.Connection) -> int:
    """Clears saved credentials (DPAPI blobs) from an open Hub database. Returns rows changed."""
    n, tables = 0, BK._tables(conn)
    for t, _key, col in BK.SECRET_COLS:
        if t in tables:
            n += conn.execute(f'UPDATE "{t}" SET "{col}" = NULL WHERE "{col}" IS NOT NULL').rowcount
    if "notify_secrets" in tables:
        n += conn.execute("DELETE FROM notify_secrets").rowcount
    conn.commit()
    return n


def pinned_context(pem: str) -> ssl.SSLContext:
    c = ssl.create_default_context(cadata=pem)
    c.check_hostname = False                       # trust anchor is the exact pinned certificate
    c.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


# ---------------------------------------------------------------- node
class HaNode:
    def __init__(self, data_dir: str | None, db_path: str, clock=time.time, transit=None):
        self.data_dir = data_dir or os.path.dirname(os.path.abspath(db_path))
        self.db_path = db_path
        self.db_dir = os.path.dirname(os.path.abspath(db_path))
        self.dir = os.path.join(self.data_dir, HA_DIR)
        self.clock = clock
        self.transit = transit or _KeyTransit()
        self._lock = threading.RLock()
        self._snap_lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._snap: dict | None = None
        self._nonces: dict[str, float] = {}
        self._cfg: dict = {}
        self._key: str | None = None
        self.peer_seen: dict = {}
        self.conflict = ""
        self.reload()

    # ---- config
    @property
    def cfg_path(self) -> str:
        return os.path.join(self.dir, "ha.json")

    @property
    def key_path(self) -> str:
        return os.path.join(self.dir, "pair.key")

    def reload(self):
        with self._lock:
            try:
                with open(self.cfg_path, encoding="utf-8") as fh:
                    self._cfg = json.load(fh)
            except (OSError, ValueError):
                self._cfg = {}
            try:
                with open(self.key_path, "rb") as fh:
                    self._key = self.transit.unprotect(fh.read()).decode("utf-8")
            except Exception:  # noqa: BLE001 - missing or unreadable key = not paired
                self._key = None

    def cfg(self) -> dict:
        c = dict(self._cfg)
        c.setdefault("enabled", False)
        c.setdefault("role", "active")
        c.setdefault("nodeName", socket.gethostname().split(".")[0])
        c.setdefault("peerUrl", "")
        c.setdefault("peerCertPem", "")
        c.setdefault("syncSeconds", SYNC_DEFAULT)
        c.setdefault("epoch", 1)
        return c

    def save(self, **changes):
        with self._lock:
            c = self.cfg()
            c.update(changes)
            os.makedirs(self.dir, exist_ok=True)
            tmp = self.cfg_path + ".part"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(c, fh, indent=1)
            os.replace(tmp, self.cfg_path)
            self._cfg = c

    def set_pair_key(self, key: str):
        if len(key or "") < MIN_KEY:
            raise HaError(f"The pair key needs at least {MIN_KEY} characters.")
        os.makedirs(self.dir, exist_ok=True)
        with open(self.key_path, "wb") as fh:
            fh.write(self.transit.protect(key.encode("utf-8")))
        self._key = key

    @property
    def enabled(self) -> bool:
        return bool(self.cfg()["enabled"])

    @property
    def role(self) -> str:
        """single (HA off), active, standby, or decommissioned (retired from a pair: runs nothing)."""
        c = self.cfg()
        if c.get("decommissioned"):
            return "decommissioned"
        return (c["role"] if c["role"] in ("active", "standby") else "active") if c["enabled"] else "single"

    @property
    def is_standby(self) -> bool:
        """No pollers and the 503 gate: a standby or a decommissioned node."""
        return self.role in ("standby", "decommissioned")

    @property
    def paired(self) -> bool:
        c = self.cfg()
        return bool(self._key and c["peerUrl"] and c["peerCertPem"])

    def _auth(self) -> bytes:
        if not self._key:
            raise HaError("The pair key isn't set.")
        return auth_key(self._key)

    # ---- inbound peer requests
    def precheck(self, target: str, headers) -> str | None:
        """What can be refused before the body is read: HA off, or no current signature headers. Returns an error or None."""
        tombstone = not self.enabled and bool(self.cfg().get("removedPeer"))
        if not (self.enabled or tombstone) or not self._key or (tombstone and target != "/api/ha/peer/hello"):
            return "High availability is off on this node."
        ts, nonce, sig = headers.get("x-ha-time") or "", headers.get("x-ha-nonce") or "", headers.get("x-ha-sig") or ""
        try:
            t = int(ts)
        except ValueError:
            return "Unsigned request."
        now = self.clock()
        if abs(now - t) > SKEW_S:
            return "Clock difference with the peer is over 60 s."
        return None if 8 <= len(nonce) <= 64 and len(sig) == 64 and sig.isascii() else "Bad signature."

    def verify(self, method: str, target: str, headers, body: bytes) -> str | None:
        """Returns an error or None. headers: case-insensitive mapping."""
        if (why := self.precheck(target, headers)):
            return why
        ts, nonce, sig = headers.get("x-ha-time") or "", headers.get("x-ha-nonce") or "", headers.get("x-ha-sig") or ""
        now = self.clock()
        if not hmac.compare_digest(sig, sign_request(self._auth(), method, target, ts, nonce, body)):
            return "Bad signature."
        with self._lock:
            for k in [k for k, exp in self._nonces.items() if exp < now]:
                del self._nonces[k]
            if nonce in self._nonces:
                return "Replayed request."
            self._nonces[nonce] = now + 2 * SKEW_S
        self.peer_seen = {"node": headers.get("x-ha-node") or "", "at": int(now), "path": target.split("?")[0]}
        return None

    def hello(self) -> dict:
        c = self.cfg()
        return {"node": c["nodeName"], "role": self.role, "epoch": int(c["epoch"]), "version": app_version(),
                "peerRemoved": bool(c.get("removedPeer")), "removedPeer": (c.get("removedPeer") or {}).get("node", "")}

    # ---- active: snapshot / pages / files / secrets
    def _data_files(self) -> list[dict]:
        out = []
        root = self.data_dir
        for base, dirs, files in os.walk(root):
            rel_base = os.path.relpath(base, root).replace("\\", "/")
            if rel_base == ".":
                dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
                rel_base = ""
            for f in files:
                if not f.lower().endswith(".json"):
                    continue
                p = os.path.join(base, f)
                rel = f"{rel_base}/{f}" if rel_base else f
                if safe_rel(rel) is None:
                    continue
                try:
                    if os.path.getsize(p) > MAX_FILE:
                        continue
                    out.append({"rel": rel, "hash": file_hash(p)})
                except OSError:
                    continue
        return sorted(out, key=lambda x: x["rel"])

    def _copy_db(self, src: str, dst: str, strip_secrets: bool):
        s = sqlite3.connect(src, timeout=30)
        d = sqlite3.connect(dst)
        try:
            s.backup(d)
            d.execute("PRAGMA journal_mode=DELETE")
            if strip_secrets:
                strip_db_secrets(d)
        finally:
            d.close()
            s.close()

    def manifest(self, secrets_reader) -> dict:
        """secrets_reader() -> {"db": {...}, "files": {...}} plaintext, kept in memory only. A node that stepped down in the last
        10 minutes still serves its last state (the final sync of a Promote); its pollers stopped when it stepped down."""
        if self.role != "active" and not (self.role == "standby" and self.clock() - float(self.cfg().get("demotedAt") or 0) < 600):
            raise HaError("This node isn't active.")
        with self._snap_lock:
            out_dir = os.path.join(self.dir, "out")
            os.makedirs(out_dir, exist_ok=True)
            dbs = []
            for name in (DB_NAME, ACTIVITY_DB):
                src = self.db_path if name == DB_NAME else os.path.join(self.db_dir, name)
                if not os.path.isfile(src):
                    continue
                dst = os.path.join(out_dir, name)
                self._copy_db(src, dst, strip_secrets=(name == DB_NAME))
                ps = sqlite_page_size(dst)
                size = os.path.getsize(dst)
                dbs.append({"name": name, "path": dst, "pageSize": ps, "pages": size // ps if ps else 0, "size": size, "hash": file_hash(dst)})
            sec = secrets_reader() or {}
            fp = hmac.new(self._auth(), json.dumps(sec, sort_keys=True).encode("utf-8"), hashlib.sha256).hexdigest()
            c = self.cfg()
            self._snap = {"id": uuid.uuid4().hex, "made": self.clock(), "dbs": {d["name"]: d for d in dbs}, "secrets": sec}
            files = self._data_files()
            self._snap["files"] = {f["rel"] for f in files}
            return {"syncId": self._snap["id"], "node": c["nodeName"], "epoch": int(c["epoch"]), "version": app_version(),
                    "schema": BK.HUB_SCHEMA, "createdUtc": _now_iso(),
                    "dbs": [{k: d[k] for k in ("name", "pageSize", "pages", "size", "hash")} for d in dbs],
                    "files": files, "secretsFp": fp}

    def _need_snap(self, sync_id: str) -> dict:
        s = self._snap
        if not s or s["id"] != sync_id or self.clock() - s["made"] > 600:
            raise HaError("Sync expired; start again.")
        return s

    def pages(self, sync_id: str, name: str, start: int, theirs: bytes) -> bytes:
        s = self._need_snap(sync_id)
        d = s["dbs"].get(name)
        if not d:
            raise HaError("Unknown database.")
        ps, total = d["pageSize"], d["pages"]
        start = max(0, int(start))
        count = min(CHUNK_PAGES, max(0, total - start))
        out = bytearray(struct.pack(">II", total, 0))
        n = 0
        with open(d["path"], "rb") as fh:
            fh.seek(start * ps)
            for i in range(count):
                b = fh.read(ps)
                mine = hashlib.blake2b(b, digest_size=DIGEST).digest()
                if theirs[i * DIGEST:(i + 1) * DIGEST] != mine:
                    out += struct.pack(">I", start + i) + b
                    n += 1
        struct.pack_into(">II", out, 0, total, n)
        return gzip.compress(bytes(out), compresslevel=1)

    def file(self, sync_id: str, rel: str) -> bytes:
        s = self._need_snap(sync_id)
        r = safe_rel(rel)
        if r is None or r not in s["files"]:
            raise HaError("Unknown file.")
        with open(os.path.join(self.data_dir, *r.split("/")), "rb") as fh:
            return fh.read()

    def secrets_blob(self, sync_id: str) -> bytes:
        s = self._need_snap(sync_id)
        salt = os.urandom(16)
        return salt + BK.seal_v1(BK._keys(self._key or "", salt), json.dumps(s["secrets"]).encode("utf-8"))

    # ---- standby: replica
    @property
    def replica_dir(self) -> str:
        return os.path.join(self.dir, "replica")

    def state(self) -> dict:
        try:
            with open(os.path.join(self.replica_dir, "state.json"), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _write_state(self, st: dict):
        os.makedirs(self.replica_dir, exist_ok=True)
        p = os.path.join(self.replica_dir, "state.json")
        with open(p + ".part", "w", encoding="utf-8") as fh:
            json.dump(st, fh, indent=1)
        os.replace(p + ".part", p)

    def sync_once(self, peer) -> dict:
        """peer: PeerClient. Pulls one consistent copy. Returns the new state."""
        if not self._sync_lock.acquire(blocking=False):
            raise HaError("A sync is already running.")
        t0 = time.monotonic()
        st = self.state()
        try:
            m = peer.call("POST", "/api/ha/peer/manifest", b"{}", json_out=True)
            if _vtuple(m.get("version")) > _vtuple(app_version()):
                raise HaError(f"Active node runs {m.get('version')}; this node runs {app_version()}. Upgrade this node first.")
            if int(m.get("schema") or 0) > BK.HUB_SCHEMA:
                raise HaError("Active node has a newer database schema. Upgrade this node first.")
            os.makedirs(self.replica_dir, exist_ok=True)
            st["complete"] = False
            self._write_state(st)
            moved = 0
            for d in m.get("dbs") or []:
                name = d["name"]
                if name not in (DB_NAME, ACTIVITY_DB):
                    continue
                moved += self._pull_db(peer, m["syncId"], d)
            files_dir = os.path.join(self.replica_dir, "files")
            have = set()
            for f in m.get("files") or []:
                r = safe_rel(f.get("rel"))
                if r is None:
                    continue
                have.add(r)
                p = os.path.join(files_dir, *r.split("/"))
                if os.path.isfile(p) and file_hash(p) == f.get("hash"):
                    continue
                data = peer.call("POST", "/api/ha/peer/file?" + urlencode({"sync": m["syncId"], "rel": r}), b"")
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p + ".part", "wb") as fh:
                    fh.write(data)
                if file_hash(p + ".part") != f.get("hash"):
                    os.remove(p + ".part")
                    raise HaError(f"File {r} changed during sync.")
                os.replace(p + ".part", p)
                moved += len(data)
            for base, _dirs, fs in os.walk(files_dir):
                for x in fs:
                    rel = os.path.relpath(os.path.join(base, x), files_dir).replace("\\", "/")
                    if rel not in have:
                        os.remove(os.path.join(base, x))
            if m.get("secretsFp") != st.get("secretsFp") or not os.path.isfile(os.path.join(self.replica_dir, "secrets.bin")):
                blob = peer.call("POST", "/api/ha/peer/secrets?" + urlencode({"sync": m["syncId"]}), b"")
                plain = BK.unseal(BK._keys(self._key or "", blob[:16]), blob[16:])
                with open(os.path.join(self.replica_dir, "secrets.bin"), "wb") as fh:
                    fh.write(self.transit.protect(plain))
                moved += len(blob)
            st = {"complete": True, "syncedUtc": _now_iso(), "syncedAt": int(self.clock()), "activeNode": m.get("node"),
                  "activeVersion": m.get("version"), "activeEpoch": int(m.get("epoch") or 1), "secretsFp": m.get("secretsFp"),
                  "dbs": {d["name"]: {"size": d["size"], "hash": d["hash"]} for d in m.get("dbs") or []},
                  "files": len(have), "bytes": moved, "ms": int((time.monotonic() - t0) * 1000), "lastError": ""}
            self._write_state(st)
            return st
        except Exception as ex:  # noqa: BLE001
            msg = str(ex) if isinstance(ex, HaError) else type(ex).__name__
            st.update(lastError=msg, lastErrorUtc=_now_iso())
            self._write_state(st)
            raise HaError(msg) from None
        finally:
            self._sync_lock.release()

    def _pull_db(self, peer, sync_id: str, d: dict) -> int:
        name, ps, total = d["name"], int(d["pageSize"]), int(d["pages"])
        path = os.path.join(self.replica_dir, name)
        if os.path.isfile(path) and sqlite_page_size(path) not in (0, ps):
            os.remove(path)
        if not os.path.isfile(path):
            open(path, "wb").close()
        moved = 0
        with open(path, "r+b") as fh:
            for start in range(0, max(total, 1), CHUNK_PAGES):
                theirs = page_hashes(path, ps, start, CHUNK_PAGES)
                raw = gzip.decompress(peer.call("POST", "/api/ha/peer/pages?" + urlencode({"sync": sync_id, "name": name, "start": start}), theirs))
                moved += len(raw)
                got_total, n = struct.unpack(">II", raw[:8])
                if got_total != total:
                    raise HaError("Database changed during sync.")
                off = 8
                for _ in range(n):
                    (idx,) = struct.unpack(">I", raw[off:off + 4])
                    fh.seek(idx * ps)
                    fh.write(raw[off + 4:off + 4 + ps])
                    off += 4 + ps
            fh.truncate(total * ps)
        if file_hash(path) != d["hash"]:
            os.remove(path)
            raise HaError(f"{name} copy didn't match; a full copy runs next time.")
        return moved

    # ---- promote / demote
    def stage_promote(self, actor: str, restore_transit=None, retire_peer: bool = False) -> dict:
        st = self.state()
        rep = os.path.join(self.replica_dir, DB_NAME)
        if not st.get("complete") or not os.path.isfile(rep):
            raise HaError("No complete copy of the active node yet. Run a sync first.")
        if BK.has_pending(self.data_dir):
            raise HaError("A restore is already staged on this node.")
        transit = restore_transit or BK.default_transit()
        sec = json.loads(self.transit.unprotect(open(os.path.join(self.replica_dir, "secrets.bin"), "rb").read()).decode("utf-8"))
        root = os.path.join(self.data_dir, "restore")
        os.makedirs(root, exist_ok=True)
        work = os.path.join(root, "staging-" + uuid.uuid4().hex[:8])
        os.makedirs(work)
        try:
            shutil.copyfile(rep, os.path.join(work, DB_NAME))
            v0, v1 = BK.migrate(os.path.join(work, DB_NAME))
            with open(os.path.join(work, "secrets.bin"), "wb") as fh:
                fh.write(transit.protect(json.dumps({"db": sec.get("db") or {}, "files": sec.get("files") or {}}).encode("utf-8")))
            info = {"id": uuid.uuid4().hex, "kind": "ha-promote", "stagedUtc": _now_iso(), "stagedBy": actor,
                    "sourceHost": st.get("activeNode", ""), "appVersion": st.get("activeVersion", ""), "fromSchema": v0, "toSchema": v1,
                    "settings": False, "tls": False, "tlsKey": False, "thisVersion": app_version()}
            with open(os.path.join(work, "restore.json"), "w", encoding="utf-8") as fh:
                json.dump(info, fh, indent=1)
            pdir = os.path.join(self.dir, "promote")
            shutil.rmtree(pdir, ignore_errors=True)
            os.makedirs(pdir)
            act = os.path.join(self.replica_dir, ACTIVITY_DB)
            if os.path.isfile(act):
                shutil.copyfile(act, os.path.join(pdir, ACTIVITY_DB))
            fsrc = os.path.join(self.replica_dir, "files")
            if os.path.isdir(fsrc):
                shutil.copytree(fsrc, os.path.join(pdir, "files"))
            epoch = max(int(self.cfg()["epoch"]), int(st.get("activeEpoch") or 1)) + 1
            with open(os.path.join(pdir, "promote.json"), "w", encoding="utf-8") as fh:
                json.dump({"epoch": epoch, "stagedUtc": info["stagedUtc"], "stagedBy": actor, "from": st.get("activeNode", ""),
                           "retirePeer": bool(retire_peer)}, fh)
            dst = BK.pending_dir(self.data_dir)
            if os.path.isdir(dst):
                shutil.rmtree(dst)
            os.replace(work, dst)
            return dict(info, epoch=epoch)
        except Exception:
            shutil.rmtree(work, ignore_errors=True)
            shutil.rmtree(os.path.join(self.dir, "promote"), ignore_errors=True)
            raise

    def apply_promote(self) -> dict | None:
        """Service start, after backup.apply_pending and before any store opens: other files in, role active."""
        pdir = os.path.join(self.dir, "promote")
        meta = os.path.join(pdir, "promote.json")
        if not os.path.isfile(meta):
            return None
        info = json.load(open(meta, encoding="utf-8"))
        res = dict(info, state="applied", appliedUtc=_now_iso())
        try:
            act = os.path.join(pdir, ACTIVITY_DB)
            if os.path.isfile(act):
                target = os.path.join(self.db_dir, ACTIVITY_DB)
                for ext in ("-wal", "-shm", "-journal"):
                    try:
                        os.remove(target + ext)
                    except FileNotFoundError:
                        pass
                shutil.copyfile(act, target + ".promote")
                os.replace(target + ".promote", target)
            fsrc = os.path.join(pdir, "files")
            n = 0
            for base, _dirs, fs in os.walk(fsrc):
                for x in fs:
                    rel = safe_rel(os.path.relpath(os.path.join(base, x), fsrc))
                    if rel is None:
                        continue
                    dst = os.path.join(self.data_dir, *rel.split("/"))
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copyfile(os.path.join(base, x), dst)
                    n += 1
            res["files"] = n
            self.save(role="active", epoch=int(info.get("epoch") or 2), retirePeerPending=bool(info.get("retirePeer")))
        except Exception as ex:  # noqa: BLE001
            res.update(state="failed", error=type(ex).__name__)
        finally:
            with open(os.path.join(self.dir, "last-promote.json"), "w", encoding="utf-8") as fh:
                json.dump(res, fh, indent=1)
            shutil.rmtree(pdir, ignore_errors=True)
        log.info("HA promote %s (epoch %s)", res["state"], info.get("epoch"))
        return res

    def step_down(self):
        self.save(role="standby", demotedAt=int(self.clock()))

    def step_down_if_peer_newer(self, peer_hello: dict | None) -> bool:
        """Active node: True when the peer is active with a newer epoch (or wins the tie); this node is then saved as standby."""
        if self.role != "active" or not peer_hello or peer_hello.get("role") != "active":
            self.conflict = ""
            return False
        mine, theirs = int(self.cfg()["epoch"]), int(peer_hello.get("epoch") or 0)
        if theirs > mine or (theirs == mine and str(peer_hello.get("node") or "") < self.cfg()["nodeName"]):
            self.save(role="standby", epoch=max(mine, theirs), demotedAt=0)
            self.conflict = ""
            log.warning("HA: peer %s is active (epoch %s); this node is now standby.", peer_hello.get("node"), theirs)
            return True
        self.conflict = f"Peer {peer_hello.get('node')} also reports active (epoch {theirs})."
        return False

    # ---- decommission
    def forget_peer(self, peer_node: str):
        """Survivor: HA off, peer and replica gone. The pair key stays so a returning old node is told it was removed."""
        with self._lock:
            shutil.rmtree(self.replica_dir, ignore_errors=True)
            self.save(enabled=False, role="active", peerUrl="", peerCertPem="", demotedAt=0,
                      removedPeer={"node": peer_node or "", "at": int(self.clock()), "utc": _now_iso()})
            self.peer_seen, self.conflict = {}, ""

    def retire(self, by: str):
        """Departing node: replica, pair key and peer removed; role decommissioned (no pollers, 503 gate) until uninstalled."""
        with self._lock:
            shutil.rmtree(self.replica_dir, ignore_errors=True)
            shutil.rmtree(os.path.join(self.dir, "promote"), ignore_errors=True)
            for p in (self.key_path, os.path.join(self.dir, "last-promote.json")):
                try:
                    os.remove(p)
                except OSError:
                    pass
            self._key = None
            self.save(enabled=False, peerUrl="", peerCertPem="", removedPeer=None,
                      decommissioned={"at": int(self.clock()), "utc": _now_iso(), "by": by})
            self.peer_seen, self.conflict = {}, ""

    def removed_by_peer(self, peer_hello: dict | None) -> bool:
        """The peer answered with the pair key but has removed its peer: in a two-node pair that is this node."""
        if not peer_hello or not peer_hello.get("peerRemoved"):
            return False
        name = str(peer_hello.get("removedPeer") or "").lower()
        return not name or name == self.cfg()["nodeName"].lower()

    def status(self) -> dict:
        c = self.cfg()
        st = self.state()
        return {"enabled": c["enabled"], "role": self.role, "nodeName": c["nodeName"], "peerUrl": c["peerUrl"],
                "decommissioned": c.get("decommissioned"), "removedPeer": c.get("removedPeer"),
                "peerThumbprint": thumbprint(c["peerCertPem"]) if c["peerCertPem"] else "", "pairKeySet": bool(self._key),
                "syncSeconds": int(c["syncSeconds"]), "epoch": int(c["epoch"]), "version": app_version(), "replica": st,
                "peerSeen": self.peer_seen, "conflict": self.conflict, "lastPromote": self._last_promote()}

    def _last_promote(self) -> dict | None:
        try:
            return json.load(open(os.path.join(self.dir, "last-promote.json"), encoding="utf-8"))
        except (OSError, ValueError):
            return None


# ---------------------------------------------------------------- outbound
class PeerClient:
    def __init__(self, node: HaNode, transport=None, timeout: float = 30.0):
        c = node.cfg()
        if not node.paired:
            raise HaError("Set the peer URL, confirm its certificate and set the pair key first.")
        self.node = node
        self.base = check_peer_url(c["peerUrl"])
        self.key = node._auth()
        import httpx
        kw = {"transport": transport} if transport is not None else {"verify": pinned_context(c["peerCertPem"])}
        self.http = httpx.Client(base_url=self.base, timeout=httpx.Timeout(timeout, read=120.0), follow_redirects=False, **kw)

    def close(self):
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def call(self, method: str, target: str, body: bytes, json_out: bool = False):
        import httpx
        ts, nonce = str(int(self.node.clock())), uuid.uuid4().hex
        h = {"X-HA-Time": ts, "X-HA-Nonce": nonce, "X-HA-Node": self.node.cfg()["nodeName"],
             "X-HA-Sig": sign_request(self.key, method, target, ts, nonce, body), "Content-Type": "application/octet-stream"}
        try:
            r = self.http.request(method, target, content=body, headers=h)
        except httpx.HTTPError as ex:
            raise HaError(f"Peer not reachable ({type(ex).__name__}).") from None
        if r.status_code != 200:
            try:
                why = r.json().get("error")
            except ValueError:
                why = None
            raise HaError(why or f"Peer answered HTTP {r.status_code}.")
        if not hmac.compare_digest(r.headers.get("x-ha-sig") or "", sign_response(self.key, nonce, r.content)):
            raise HaError("Peer answer isn't signed with the pair key.")
        return r.json() if json_out else r.content

    def hello(self) -> dict:
        return self.call("POST", "/api/ha/peer/hello", b"{}", json_out=True)
