"""One disk queue per target (DataDir/push-queue/<target>/). One JSON file per snapshot, oldest first.

A retry re-sends the same file, so the snapshot_id stays the same. Nothing is dropped: at max entries, or when the oldest
file is older than the max age, the queue is full and the Hub stops adding to it (Settings shows it) until it drains or an
admin clears it.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading

_FILE = re.compile(r"^(\d{13})-[0-9a-f-]{36}\.json$")


class DiskQueue:
    def __init__(self, folder, max_entries=500, max_age_h=24):
        self.folder, self.max_entries, self.max_age_h = folder, max_entries, max_age_h
        self._lock = threading.Lock()
        os.makedirs(folder, exist_ok=True)

    def _files(self):
        try:
            return sorted(f for f in os.listdir(self.folder) if _FILE.match(f))
        except OSError:
            return []

    def depth(self):
        return len(self._files())

    def oldest_ms(self):
        f = self._files()
        return int(_FILE.match(f[0]).group(1)) if f else None

    def full(self, now_ms):
        """None, or why nothing more is queued."""
        files = self._files()
        if len(files) >= self.max_entries:
            return f"Queue full ({len(files)} of {self.max_entries})"
        if files and now_ms - int(_FILE.match(files[0]).group(1)) > self.max_age_h * 3_600_000:
            return f"Queue full (oldest over {self.max_age_h} h)"
        return None

    def put(self, at_ms, snapshot):
        name = f"{int(at_ms):013d}-{snapshot['snapshot_id']}.json"
        with self._lock:
            fd, tmp = tempfile.mkstemp(dir=self.folder, prefix=".q-", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(snapshot, f, separators=(",", ":"), ensure_ascii=False)
                os.replace(tmp, os.path.join(self.folder, name))
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        return name

    def oldest(self):
        """(file name, snapshot) or None. An unreadable file is set aside (.bad) so it never blocks the queue."""
        with self._lock:
            for name in self._files():
                p = os.path.join(self.folder, name)
                try:
                    with open(p, encoding="utf-8") as f:
                        return name, json.load(f)
                except (OSError, ValueError):
                    try:
                        os.replace(p, p + ".bad")
                    except OSError:
                        pass
            return None

    def remove(self, name):
        with self._lock:
            try:
                os.unlink(os.path.join(self.folder, name))
            except OSError:
                pass

    def clear(self):
        """Admin action: delete every queued snapshot (set-aside .rejected / .bad files stay). Returns the count."""
        n = 0
        with self._lock:
            for name in self._files():
                try:
                    os.unlink(os.path.join(self.folder, name))
                    n += 1
                except OSError:
                    pass
        return n
