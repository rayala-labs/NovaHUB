"""hub.db tables for Compliance: the in-scope KEV CVEs (last good read), feed status, the maintained latest list and CVE decisions."""
from __future__ import annotations

import json
import re

from ..db import Db, now_utc
from . import versions as V

SCHEMA = """
CREATE TABLE IF NOT EXISTS compliance_cve (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS compliance_feed (name TEXT PRIMARY KEY, last_ok INTEGER, last_try INTEGER, error TEXT, count INTEGER, version TEXT);
CREATE TABLE IF NOT EXISTS compliance_catalog (id INTEGER PRIMARY KEY AUTOINCREMENT, product TEXT NOT NULL, version TEXT NOT NULL, build TEXT,
  model TEXT, released TEXT, note TEXT, source TEXT NOT NULL DEFAULT 'manual', updated_by TEXT, updated INTEGER);
CREATE TABLE IF NOT EXISTS compliance_decision (cve TEXT NOT NULL, product TEXT NOT NULL, state TEXT NOT NULL, version TEXT, build TEXT,
  note TEXT, updated_by TEXT, updated INTEGER, PRIMARY KEY (cve, product));
CREATE TABLE IF NOT EXISTS compliance_seen (key TEXT PRIMARY KEY, data TEXT NOT NULL, seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS compliance_watch (cve TEXT PRIMARY KEY, added_by TEXT, added INTEGER);
CREATE TABLE IF NOT EXISTS compliance_note (cve TEXT PRIMARY KEY, change TEXT, notes TEXT, updated_by TEXT, updated INTEGER);
"""
MAX_WATCH = 200
MAX_CHANGE, MAX_NOTES = 1000, 2000
MAX_CATALOG = 500
DECISIONS = ("fixed_in", "not_affected")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_BUILD = re.compile(r"^\d{1,20}$")


def _s(d, k, n):
    v = d.get(k)
    return str(v).strip()[:n] if v is not None and str(v).strip() else None


class ComplianceStore:
    def __init__(self, db_path):
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self.gen = 0  # bumped on every write, so a cached view knows it is out of date

    def _q(self, sql, args=()):
        c = self.db.connect()
        try:
            return list(c.execute(sql, args))
        finally:
            c.close()

    def _w(self, fn):
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                out = fn(c)
                c.execute("COMMIT")
                return out
            except Exception:
                c.execute("ROLLBACK")
                raise
            finally:
                c.close()
                self.gen += 1

    # CVEs
    def cves(self):
        return {r["id"]: json.loads(r["data"]) for r in self._q("SELECT id, data FROM compliance_cve")}

    def replace_cves(self, records, now=None):
        now = now or now_utc()

        def go(c):
            c.execute("DELETE FROM compliance_cve")
            c.executemany("INSERT INTO compliance_cve (id, data, updated) VALUES (?, ?, ?)",
                          [(k, json.dumps(v, separators=(",", ":")), now) for k, v in records.items()])
        self._w(go)

    # Last seen components (a pod that stops answering keeps its rows, with the age)
    def seen(self):
        return {r["key"]: (json.loads(r["data"]), r["seen"]) for r in self._q("SELECT key, data, seen FROM compliance_seen")}

    def note_seen(self, items, now=None, keep_s=None):
        now = now or now_utc()

        def go(c):
            c.executemany("INSERT INTO compliance_seen (key, data, seen) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET data=excluded.data, seen=excluded.seen",
                          [(k, json.dumps(v, separators=(",", ":")), now) for k, v in items.items()])
            if keep_s:
                c.execute("DELETE FROM compliance_seen WHERE seen < ?", (now - keep_s,))
        self._w(go)

    # Feed status
    def feeds(self):
        return {r["name"]: {"lastOk": r["last_ok"], "lastTry": r["last_try"], "error": r["error"], "count": r["count"], "version": r["version"]}
                for r in self._q("SELECT * FROM compliance_feed")}

    def feed_result(self, name, ok, error=None, count=None, version=None, now=None):
        now = now or now_utc()

        def go(c):
            c.execute("INSERT OR IGNORE INTO compliance_feed (name) VALUES (?)", (name,))
            if ok:
                c.execute("UPDATE compliance_feed SET last_ok=?, last_try=?, error=NULL, count=?, version=? WHERE name=?", (now, now, count, version, name))
            else:
                c.execute("UPDATE compliance_feed SET last_try=?, error=? WHERE name=?", (now, (error or "failed")[:300], name))
        self._w(go)

    # Maintained latest list
    @staticmethod
    def _cat(r):
        return {"id": r["id"], "product": r["product"], "version": r["version"], "build": r["build"], "model": r["model"], "released": r["released"],
                "note": r["note"], "source": r["source"], "updatedBy": r["updated_by"], "updated": r["updated"]}

    def catalog(self):
        return [self._cat(r) for r in self._q("SELECT * FROM compliance_catalog ORDER BY product, id")]

    @staticmethod
    def clean_catalog(d):
        prod = _s(d, "product", 20)
        if prod not in V.PRODUCTS:
            return None, "Product: " + ", ".join(V.PRODUCTS) + "."
        ver = _s(d, "version", 40)
        if not ver or V.vkey(prod, ver) is None:
            return None, "Version is required (digits and dots)."
        build = _s(d, "build", 20)
        if build is not None and not _BUILD.match(build):
            return None, "Build: digits only."
        model = _s(d, "model", 60)
        if prod in V.DELL and not model:
            return None, "Model is required for Dell (e.g. PowerEdge R750)."
        rel = _s(d, "released", 10)
        if rel is not None and not _DATE.match(rel):
            return None, "Released: YYYY-MM-DD."
        return {"product": prod, "version": ver, "build": build, "model": model if prod in V.DELL else None, "released": rel,
                "note": _s(d, "note", 200)}, None

    def add_catalog(self, d, by, now=None):
        f, e = self.clean_catalog(d)
        if e:
            return None, e
        now = now or now_utc()

        def go(c):
            if c.execute("SELECT COUNT(*) FROM compliance_catalog").fetchone()[0] >= MAX_CATALOG:
                return None, f"The list holds up to {MAX_CATALOG} rows."
            dup = c.execute("SELECT id FROM compliance_catalog WHERE product=? AND version=? AND COALESCE(build,'')=? AND COALESCE(model,'')=?",
                            (f["product"], f["version"], f["build"] or "", f["model"] or "")).fetchone()
            if dup:
                return None, "That version is already listed."
            cur = c.execute("INSERT INTO compliance_catalog (product, version, build, model, released, note, source, updated_by, updated) "
                            "VALUES (?, ?, ?, ?, ?, ?, 'manual', ?, ?)",
                            (f["product"], f["version"], f["build"], f["model"], f["released"], f["note"], by, now))
            return cur.lastrowid, None
        rid, e = self._w(go)
        return (None, e) if e else (next(x for x in self.catalog() if x["id"] == rid), None)

    def delete_catalog(self, rid):
        hit = next((x for x in self.catalog() if x["id"] == rid), None)
        if hit is None:
            return None
        self._w(lambda c: c.execute("DELETE FROM compliance_catalog WHERE id=?", (rid,)))
        return hit

    # Searched CVEs kept on the list (read again on every refresh)
    def watched(self):
        return {r["cve"]: {"cve": r["cve"], "addedBy": r["added_by"], "added": r["added"]} for r in self._q("SELECT * FROM compliance_watch")}

    def add_watch(self, cve, by, now=None):
        cve = str(cve or "").strip().upper()
        if not _CVE.match(cve):
            return None, "CVE: CVE-YYYY-NNNN."
        now = now or now_utc()

        def go(c):
            if not c.execute("SELECT 1 FROM compliance_watch WHERE cve=?", (cve,)).fetchone() \
                    and c.execute("SELECT COUNT(*) FROM compliance_watch").fetchone()[0] >= MAX_WATCH:
                return f"The list holds up to {MAX_WATCH} searched CVEs."
            c.execute("INSERT INTO compliance_watch (cve, added_by, added) VALUES (?, ?, ?) ON CONFLICT(cve) DO NOTHING", (cve, by, now))
            return None
        e = self._w(go)
        return (None, e) if e else (self.watched()[cve], None)

    def remove_watch(self, cve):
        cve = str(cve or "").strip().upper()
        hit = self.watched().get(cve)
        if hit is None:
            return None
        self._w(lambda c: c.execute("DELETE FROM compliance_watch WHERE cve=?", (cve,)))
        return hit

    # CVE notes: the change made to fix it and anything else worth keeping (one per CVE)
    def notes(self):
        return {r["cve"]: {"cve": r["cve"], "change": r["change"], "notes": r["notes"], "updatedBy": r["updated_by"], "updated": r["updated"]}
                for r in self._q("SELECT * FROM compliance_note")}

    def set_note(self, d, by, now=None):
        """(row, error); both fields empty removes the note (row None)."""
        cve = (_s(d, "cve", 20) or "").upper()
        if not _CVE.match(cve):
            return None, "CVE: CVE-YYYY-NNNN."
        change, notes = _s(d, "change", MAX_CHANGE), _s(d, "notes", MAX_NOTES)
        if not change and not notes:
            self._w(lambda c: c.execute("DELETE FROM compliance_note WHERE cve=?", (cve,)))
            return None, None
        now = now or now_utc()
        self._w(lambda c: c.execute(
            "INSERT INTO compliance_note (cve, change, notes, updated_by, updated) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(cve) DO UPDATE SET change=excluded.change, notes=excluded.notes, updated_by=excluded.updated_by, updated=excluded.updated",
            (cve, change, notes, by, now)))
        return self.notes()[cve], None

    # CVE decisions
    def decisions(self):
        return {(r["cve"], r["product"]): {"cve": r["cve"], "product": r["product"], "state": r["state"], "version": r["version"], "build": r["build"],
                                           "note": r["note"], "updatedBy": r["updated_by"], "updated": r["updated"]}
                for r in self._q("SELECT * FROM compliance_decision")}

    @staticmethod
    def clean_decision(d):
        cve = (_s(d, "cve", 20) or "").upper()
        if not _CVE.match(cve):
            return None, "CVE: CVE-YYYY-NNNN."
        prod = _s(d, "product", 20)
        if prod not in V.PRODUCTS:
            return None, "Product: " + ", ".join(V.PRODUCTS) + "."
        state = _s(d, "state", 20)
        if state not in DECISIONS:
            return None, "Decision: fixed_in or not_affected."
        ver, build, note = _s(d, "version", 40), _s(d, "build", 20), _s(d, "note", 300)
        if state == "fixed_in" and (not ver or V.vkey(prod, ver) is None):
            return None, "Fixed in: a version is required."
        if build is not None and not _BUILD.match(build):
            return None, "Build: digits only."
        if state == "not_affected" and not note:
            return None, "Not affected: a reason is required."
        return {"cve": cve, "product": prod, "state": state, "version": ver if state == "fixed_in" else None,
                "build": build if state == "fixed_in" else None, "note": note}, None

    def set_decision(self, d, by, now=None):
        f, e = self.clean_decision(d)
        if e:
            return None, e
        now = now or now_utc()
        self._w(lambda c: c.execute(
            "INSERT INTO compliance_decision (cve, product, state, version, build, note, updated_by, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(cve, product) DO UPDATE SET state=excluded.state, version=excluded.version, build=excluded.build, note=excluded.note, "
            "updated_by=excluded.updated_by, updated=excluded.updated",
            (f["cve"], f["product"], f["state"], f["version"], f["build"], f["note"], by, now)))
        return self.decisions()[(f["cve"], f["product"])], None

    def clear_decision(self, cve, product):
        hit = self.decisions().get((str(cve or "").upper(), product))
        if hit is None:
            return None
        self._w(lambda c: c.execute("DELETE FROM compliance_decision WHERE cve=? AND product=?", (hit["cve"], hit["product"])))
        return hit
