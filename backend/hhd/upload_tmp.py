"""Backup & restore › Browse. The browser streams the chosen file to <DataDir>\\import\\tmp (admin only,
2 GB limit); the temp file is deleted after the dry run or import. Server paths stay available for local/UNC files,
with a clear error when the Hub service can't read them (per-user mapped drives are invisible to the service)."""
from __future__ import annotations

import os
import re
import tempfile
import time
import uuid

MAX_UPLOAD = 2 * 1024 ** 3
STALE_S = 6 * 3600
SERVICE_CANT_READ = "The Hub service can't read this path. Mapped drives aren't visible to the service; use Browse or a local path."
_ID = re.compile(r"^[0-9a-f]{32}$")
_WIN_ABS = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)")


class UploadError(Exception):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


def tmp_dir(c):
    d = os.path.join(c.hosting.data_dir or tempfile.gettempdir(), "import", "tmp")
    os.makedirs(d, exist_ok=True)
    return d


def _prune(d):
    now = time.time()
    for f in os.listdir(d):
        p = os.path.join(d, f)
        try:
            if now - os.path.getmtime(p) > STALE_S:
                os.remove(p)
        except OSError:
            pass


async def save(request, c, suffix, limit=MAX_UPLOAD):
    """Streams the request body to a temp file; returns (id, path, size)."""
    d = tmp_dir(c)
    _prune(d)
    try:
        if int(request.headers.get("content-length") or 0) > limit:
            raise UploadError("The file is larger than 2 GB.", 413)
    except ValueError:
        pass
    fid = uuid.uuid4().hex
    dest = os.path.join(d, fid + suffix)
    n = 0
    try:
        with open(dest, "wb") as fh:
            async for chunk in request.stream():
                n += len(chunk)
                if n > limit:
                    raise UploadError("The file is larger than 2 GB.", 413)
                fh.write(chunk)
    except BaseException:
        discard(dest)
        raise
    if not n:
        discard(dest)
        raise UploadError("The file is empty.")
    return fid, dest, n


def resolve(c, fid, suffix):
    if not isinstance(fid, str) or not _ID.match(fid):
        raise UploadError("Choose the file again (Browse).")
    p = os.path.join(tmp_dir(c), fid + suffix)
    if not os.path.isfile(p):
        raise UploadError("Choose the file again (Browse).")
    return p


def discard(path):
    try:
        if path:
            os.remove(path)
    except OSError:
        pass


def is_abs(p):
    return os.path.isabs(p) or bool(_WIN_ABS.match(p))


def path_error(p):
    """None when the service can read the file at `p`, else the message to show."""
    if os.path.isfile(p):
        try:
            with open(p, "rb"):
                return None
        except OSError:
            return SERVICE_CANT_READ
    parent = os.path.dirname(p.rstrip("\\/")) or p
    if not os.path.isdir(parent):
        return SERVICE_CANT_READ
    try:
        os.listdir(parent)
    except OSError:
        return SERVICE_CANT_READ
    return "No file at that path."
