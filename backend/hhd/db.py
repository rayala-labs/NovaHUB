"""SQLite helpers shared by every store (one file: hub.db)."""
from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
from .paths import product_dir


def now_utc() -> int:
    return int(time.time())


class Db:
    """Opens a short-lived connection per call; a process-wide lock serialises writers."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        self.lock = threading.RLock()

    def connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=5, isolation_level=None, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=5000")
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def script(self, sql: str) -> None:
        with self.lock:
            c = self.connect()
            try:
                c.executescript(sql)
            finally:
                c.close()


DB_NAME = "hub.db"


def resolve_db_path(configured: str | None, data_dir: str | None) -> str:
    """Explicit path, else <data dir>/hub.db, else %ProgramData%/NovaHub/data/hub.db."""
    if configured and configured.strip():
        return os.path.abspath(os.path.expandvars(configured.strip()))
    if data_dir and data_dir.strip():
        return os.path.join(os.path.abspath(data_dir.strip()), DB_NAME)
    base = os.environ.get("ProgramData") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(product_dir(base), "data", DB_NAME)
