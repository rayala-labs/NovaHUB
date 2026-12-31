"""Settings > Backup & restore > Support bundle. One zip an administrator can hand over for troubleshooting.

Contains: build / host details, Hub health and per-route request timings (About > Health), the app logs of the last N days, the
service stdout / stderr tails, database file sizes and per-table row counts, installed Python packages, and (optional) the local
settings file. Never contains: database contents, saved credentials, TLS private keys, the SID name table. Secret-looking settings
values are masked and the log lines are scrubbed for tokens, passwords, cookies and webhook URLs before they go in the zip.
Reads local files and hub.db only; no Horizon, Connection Server or UAG call."""
from __future__ import annotations

import datetime as dt
import glob
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import sys
import time
import zipfile

MAX_LOG_BYTES = 25 * 1024 * 1024      # per log file (newest part kept)
MAX_TOTAL_LOG_BYTES = 80 * 1024 * 1024
STD_TAIL_BYTES = 2 * 1024 * 1024
COUNT_BUDGET_S = 8.0
DAYS = (1, 3, 7, 14, 30)
MASK = "[REDACTED]"

_KEY = re.compile(r"(pass(word|wd|phrase)?|pwd|secret|token|api[-_]?key|credential|private|cookie|authorization|thumbprint|"
                  r"connection[-_]?string|salt|webhook|sas|signature|cert(ificate)?[-_]?(data|pem|base64)|bearer)", re.I)
_PAIR = re.compile(r"(?i)\b(authorization|passw(?:or)?d|passwd|pwd|secret|client_secret|api[-_]?key|access_token|refresh_token|id_token|token|cookie|set-cookie|passphrase)"
                   r"(\"?\s*[:=]\s*\"?)(?:Bearer\s+|Basic\s+|Negotiate\s+)?([^\s\",;&}]+)")
_BEARER = re.compile(r"(?i)\b(Bearer|Basic|Negotiate)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_QUERY = re.compile(r"(?i)([?&](?:token|access_token|code|key|sig|signature|sv|se|sp|skoid|password|secret)=)[^&\s\"']+")
_HOOK = re.compile(r"(?i)https?://[^\s\"']*(?:webhook|logic\.azure|powerautomate|api\.flow|hooks\.slack)[^\s\"']*")


def scrub(s):
    """Mask secrets in one text value / log line."""
    if not s:
        return s
    s = _HOOK.sub(MASK + " URL", s)
    s = _JWT.sub(MASK, s)
    s = _BEARER.sub(lambda m: m.group(1) + " " + MASK, s)
    s = _PAIR.sub(lambda m: m.group(1) + m.group(2) + MASK, s)
    return _QUERY.sub(lambda m: m.group(1) + MASK, s)


def redact(o, key=""):
    """Settings JSON with secret-looking values masked (by key name) and every string scrubbed."""
    if isinstance(o, dict):
        return {k: redact(v, str(k)) for k, v in o.items()}
    if isinstance(o, list):
        return [redact(v, key) for v in o]
    if isinstance(o, str):
        return MASK if (o and _KEY.search(key)) else scrub(o)
    if o and _KEY.search(key) and not isinstance(o, bool):
        return MASK
    return o


def _utc():
    return dt.datetime.now(dt.timezone.utc)


def _put(z, name, obj):
    z.writestr(name, json.dumps(obj, indent=2, default=str, ensure_ascii=False))


def _scrubbed_file(z, src, arc, max_bytes):
    """Copies a text file into the zip line by line, scrubbed; only the newest max_bytes of a large file. Returns bytes kept."""
    size = os.path.getsize(src)
    n = 0
    with open(src, "rb") as f, z.open(arc, "w") as out:
        if size > max_bytes:
            f.seek(size - max_bytes)
            f.readline()  # a cut line
            out.write(f"[older part of this file left out: {size - max_bytes:,} bytes]\n".encode())
        for raw in f:
            b = scrub(raw.decode("utf-8", "replace").rstrip("\r\n")).encode("utf-8") + b"\n"
            out.write(b)
            n += len(b)
    return n


def log_files(log_dir, days, now=None):
    """helpdesk.log and its daily rolls changed in the last `days` days, newest first."""
    if not log_dir or not os.path.isdir(log_dir):
        return []
    cut = (now or time.time()) - days * 86400
    out = []
    for p in glob.glob(os.path.join(log_dir, "helpdesk.log*")):
        try:
            m = os.path.getmtime(p)
        except OSError:
            continue
        if m >= cut:
            out.append((m, p))
    return [p for _, p in sorted(out, reverse=True)]


def table_counts(db_path, budget=COUNT_BUDGET_S):
    """{table: rows} from a read-only connection; tables not reached inside the time budget say "skipped"."""
    out = {}
    if not db_path or not os.path.isfile(db_path):
        return out
    c = sqlite3.connect("file:" + db_path.replace("\\", "/") + "?mode=ro", uri=True, timeout=3)
    try:
        t0 = time.monotonic()
        for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
            if time.monotonic() - t0 > budget:
                out[name] = "skipped"
                continue
            out[name] = c.execute('SELECT COUNT(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
    finally:
        c.close()
    return out


def _packages():
    from importlib import metadata
    return sorted(f"{d.metadata['Name']}=={d.version}" for d in metadata.distributions() if d.metadata and d.metadata["Name"])


def file_name(now=None):
    host = (socket.gethostname() or "hub").split(".")[0]
    return f"NovaHub-support-{host}-{time.strftime('%Y%m%d-%H%M', time.localtime(now or time.time()))}.zip"


def build(c, dest, days=7, include_settings=True, actor=None):
    """Writes the bundle to `dest`; returns {"files": n, "bytes": size, "logFiles": n, "days": d, "settings": bool, "errors": [..]}."""
    from .context import COMMIT, VERSION
    days = days if days in DAYS else 7
    errors = []
    log_dir, data_dir = c.hosting.log_dir, c.hosting.data_dir
    logs = log_files(log_dir, days)
    manifest = {"product": "Nova Hub", "version": VERSION, "commit": COMMIT, "host": socket.gethostname(), "createdUtc": _utc().isoformat(timespec="seconds"),
                "createdBy": actor, "service": bool(c.hosting.is_service), "dataDir": data_dir, "logDir": log_dir, "dbPath": c.db_path,
                "python": sys.version.split()[0], "platform": platform.platform(), "logDays": days, "settingsIncluded": bool(include_settings),
                "logFiles": [os.path.basename(p) for p in logs]}
    n_files = 0
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        _put(z, "manifest.json", manifest)
        n_files += 1

        def section(name, fn):
            nonlocal n_files
            try:
                _put(z, name, fn())
                n_files += 1
            except Exception as ex:  # noqa: BLE001 - one failing section never stops the bundle
                errors.append(f"{name}: {type(ex).__name__}: {scrub(str(ex))[:200]}")

        def health():
            from .hubhealth import view
            return view(c)

        def requests():
            from .perf import TIMINGS
            return TIMINGS.view(top=60)

        def database():
            files = {}
            if data_dir and os.path.isdir(data_dir):
                for p in sorted(glob.glob(os.path.join(data_dir, "*.db*"))):
                    files[os.path.basename(p)] = os.path.getsize(p)
            try:
                du = shutil.disk_usage(os.path.dirname(c.db_path))
                disk = {"freeBytes": du.free, "totalBytes": du.total}
            except OSError:
                disk = None
            return {"files": files, "disk": disk, "tables": table_counts(c.db_path)}

        def settings():
            lc = c.hosting.local_config
            if not lc or not os.path.isfile(lc):
                return {"note": "no appsettings.Local.json"}
            with open(lc, encoding="utf-8-sig") as f:
                return redact(json.load(f))

        section("health.json", health)
        section("requests.json", requests)
        section("database.json", database)
        section("packages.json", _packages)
        if include_settings:
            section("settings/appsettings.Local.json", settings)

        total = 0
        for p in logs:
            if total >= MAX_TOTAL_LOG_BYTES:
                errors.append(f"logs/{os.path.basename(p)}: left out (bundle log limit)")
                continue
            try:
                total += _scrubbed_file(z, p, "logs/" + os.path.basename(p), min(MAX_LOG_BYTES, MAX_TOTAL_LOG_BYTES - total))
                n_files += 1
            except OSError as ex:
                errors.append(f"logs/{os.path.basename(p)}: {type(ex).__name__}")
        svc_dir = os.environ.get("HHD_SERVICE_LOG_DIR") or log_dir  # Rocky: root-owned folder outside the Hub's log dir
        for nm in ("service-stderr.log", "service-stdout.log"):
            p = os.path.join(svc_dir or "", nm)
            if svc_dir and os.path.isfile(p):
                try:
                    _scrubbed_file(z, p, "logs/" + nm, STD_TAIL_BYTES)
                    n_files += 1
                except OSError as ex:
                    errors.append(f"logs/{nm}: {type(ex).__name__}")
        if not logs:
            errors.append("logs: no helpdesk.log in the chosen days" if log_dir else "logs: no log folder configured")
        if errors:
            z.writestr("errors.txt", "\n".join(errors) + "\n")
            n_files += 1
    return {"files": n_files, "bytes": os.path.getsize(dest), "logFiles": len(logs), "days": days, "settings": bool(include_settings), "errors": errors}
