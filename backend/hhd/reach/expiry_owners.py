"""Optional owner per cert/license row (hub.db). Key = kind:id (or kind:host)."""
from __future__ import annotations

import re

from ..db import Db

SCHEMA = """
CREATE TABLE IF NOT EXISTS expiry_owners (
  k TEXT PRIMARY KEY COLLATE NOCASE,
  owner TEXT NOT NULL,
  updated_utc TEXT,
  updated_by TEXT
);
"""
OWNER_RE = re.compile(r"^.{1,120}$")


def key_of(kind, id_=None, host=None):
    kind = (kind or "").strip().lower()
    id_ = (id_ or host or "").strip()
    if not kind or not id_:
        return None
    return f"{kind}:{id_}".lower()


class ExpiryOwnerStore:
    def __init__(self, db_path):
        self.db = Db(db_path)
        self.db.script(SCHEMA)

    def map(self):
        c = self.db.connect()
        try:
            return {r["k"]: r["owner"] for r in c.execute("SELECT k, owner FROM expiry_owners")}
        finally:
            c.close()

    def get(self, k):
        if not k:
            return None
        c = self.db.connect()
        try:
            r = c.execute("SELECT owner FROM expiry_owners WHERE k = ?", (k,)).fetchone()
            return r["owner"] if r else None
        finally:
            c.close()

    def set(self, k, owner, by=None, now=None):
        k = (k or "").strip().lower()
        owner = (owner or "").strip()
        if not k or ":" not in k:
            return None, "Key: kind:id."
        if owner and not OWNER_RE.fullmatch(owner):
            return None, "Owner: up to 120 characters."
        with self.db.lock:
            c = self.db.connect()
            try:
                if not owner:
                    c.execute("DELETE FROM expiry_owners WHERE k = ?", (k,))
                else:
                    c.execute(
                        "INSERT INTO expiry_owners(k, owner, updated_utc, updated_by) VALUES(?,?,?,?) "
                        "ON CONFLICT(k) DO UPDATE SET owner=excluded.owner, updated_utc=excluded.updated_utc, updated_by=excluded.updated_by",
                        (k, owner, now, by),
                    )
            finally:
                c.close()
        return {"key": k, "owner": owner or None}, None
