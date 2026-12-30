"""Ignored health items (Settings > Ignored items). One row per type + name + pod, kept in hub.db (health_ignores).

An ignored row stays in the detail lists (flagged "ignored" with its reason) but counts as OK everywhere else: the section and
pod level, the health score, the top-bar chips, alarms, Monitoring publishing and Teams. Expired items stop applying on their own."""
from __future__ import annotations

from ..reach.core import cert_health
import threading
import time

from ..db import Db
from ..reach.core import DOWN, OK, WARN, level_from_status, worst

EXPIRY_DAYS = (0, 7, 30)  # 0 = never
MAX_REASON = 500

_lock = threading.Lock()
_active: list = []  # cached rows of the open store (module level so every poller sees the same list)


def norm(s):
    return " ".join(str(s or "").split()).lower()


def short(s):
    n = norm(s)
    return n.split(".")[0] if n and not n.replace(".", "").isdigit() else n


class IgnoreStore:
    def __init__(self, db_path):
        self.db = Db(db_path)
        self.db.script("CREATE TABLE IF NOT EXISTS health_ignores (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, name TEXT NOT NULL, "
                       "pod TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL, by_user TEXT NOT NULL, at REAL NOT NULL, until REAL, "
                       "UNIQUE(type, name, pod));")
        self.reload()

    def _rows(self):
        c = self.db.connect()
        try:
            return [dict(r) for r in c.execute("SELECT id, type, name, pod, reason, by_user, at, until FROM health_ignores ORDER BY at DESC")]
        finally:
            c.close()

    def reload(self):
        rows = self._rows()
        with _lock:
            _active[:] = rows
        return rows

    def list(self, now=None):
        now = time.time() if now is None else now
        return [view(r, now) for r in self._rows()]

    def add(self, typ, name, pod, reason, by, days=0, now=None):
        """(row, error). days: 0 never, 7 or 30."""
        now = time.time() if now is None else now
        typ, name, pod, reason = norm(typ), (name or "").strip(), (pod or "").strip(), (reason or "").strip()
        if not typ or not name:
            return None, "Type and name are required."
        if not reason:
            return None, "A reason is required."
        try:
            days = int(days or 0)
        except (TypeError, ValueError):
            days = -1
        if days not in EXPIRY_DAYS:
            return None, "Expiry must be Never, 7 days or 30 days."
        until = now + days * 86400 if days else None
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("INSERT INTO health_ignores(type, name, pod, reason, by_user, at, until) VALUES (?,?,?,?,?,?,?) "
                          "ON CONFLICT(type, name, pod) DO UPDATE SET reason=excluded.reason, by_user=excluded.by_user, at=excluded.at, until=excluded.until",
                          (typ, name[:300], pod[:200], reason[:MAX_REASON], str(by or "app")[:200], now, until))
            finally:
                c.close()
        self.reload()
        return next((view(r, now) for r in self._rows() if r["type"] == typ and norm(r["name"]) == norm(name) and norm(r["pod"]) == norm(pod)), None), None

    def apply_seed(self, entries, now=None):
        """Ignores shipped in configuration (HealthIgnores:Seed), applied once each (on install / upgrade). A seeded item the
        operator restores stays restored: the seed key is remembered in health_ignore_seeds. Returns the names added."""
        if not entries:
            return []
        self.db.script("CREATE TABLE IF NOT EXISTS health_ignore_seeds (k TEXT PRIMARY KEY, at REAL NOT NULL);")
        added = []
        for e in entries:
            if not isinstance(e, dict):
                continue
            g = lambda k: e.get(k) if e.get(k) is not None else e.get(k[:1].lower() + k[1:])  # noqa: E731
            typ, name, pod, reason = norm(g("Type")), str(g("Name") or "").strip(), str(g("Pod") or "").strip(), str(g("Reason") or "").strip()
            if not typ or not name or not reason:
                continue
            k = f"{typ}|{norm(name)}|{norm(pod)}"
            c = self.db.connect()
            try:
                seen = c.execute("SELECT 1 FROM health_ignore_seeds WHERE k=?", (k,)).fetchone()
            finally:
                c.close()
            if seen:
                continue
            row, err = self.add(typ, name, pod, reason, "install", 0, now)
            if err:
                continue
            with self.db.lock:
                c = self.db.connect()
                try:
                    c.execute("INSERT OR IGNORE INTO health_ignore_seeds(k, at) VALUES (?,?)", (k, time.time() if now is None else now))
                finally:
                    c.close()
            added.append(name)
        return added

    def remove(self, iid):
        with self.db.lock:
            c = self.db.connect()
            try:
                row = c.execute("SELECT id, type, name, pod, reason, by_user, at, until FROM health_ignores WHERE id=?", (int(iid),)).fetchone()
                if row:
                    c.execute("DELETE FROM health_ignores WHERE id=?", (int(iid),))
            finally:
                c.close()
        self.reload()
        return dict(row) if row else None


def view(r, now):
    exp = r.get("until")
    return {"id": r["id"], "type": r["type"], "name": r["name"], "pod": r["pod"] or None, "reason": r["reason"], "by": r["by_user"],
            "at": r["at"], "until": exp, "expired": bool(exp and exp <= now)}


def set_active(rows):
    """Tests / callers without a store."""
    with _lock:
        _active[:] = list(rows or [])


def active(now=None):
    now = time.time() if now is None else now
    with _lock:
        return [r for r in _active if not r.get("until") or r["until"] > now]


def find(typ, name, pod, rows=None):
    """The ignore matching type + name + pod (pod '' = every pod); names match on the short host name too."""
    t, n, sn, p = norm(typ), norm(name), short(name), norm(pod)
    for r in active() if rows is None else rows:
        if norm(r["type"]) != t:
            continue
        rn = norm(r["name"])
        if rn != n and short(rn) != sn:
            continue
        rp = norm(r.get("pod"))
        if rp and rp != p:
            continue
        return r
    return None


def _tag(r):
    return {"reason": r["reason"], "by": r.get("by_user") or r.get("by"), "at": r.get("at"), "until": r.get("until")}


def apply_infra(infra, rows=None):
    """Mark ignored rows / subs of one pod's sections and score them OK (idempotent; restores items no longer ignored).
    Returns True when any level changed. Section level = worst of its rows when it was read."""
    rows = active() if rows is None else rows
    if not isinstance(infra, dict):
        return False
    pod = infra.get("podName") or ""
    changed = False
    for s in infra.get("sections") or []:
        if "_origLevel" in s:
            s["level"] = s.pop("_origLevel")
            changed = True
        hit = False
        for r in s.get("rows") or []:
            if "_orig" in r:
                r.update(r.pop("_orig"))
                r.pop("ignored", None)
                changed = True
            orig = {k: r.get(k) for k in ("level", "baseLevel", "certLevel") if k in r}
            ig = find(s.get("kind"), r.get("name"), pod, rows)
            cert_ig = find("certificate", r.get("name"), pod, rows) if r.get("certLevel") in (DOWN, WARN) else None
            sub_hit = False
            for x in r.get("subs") or []:
                x.pop("ignored", None)
                si = find(s.get("kind"), x.get("name"), pod, rows) or find(s.get("kind") + ":sub", x.get("name"), pod, rows)
                if si and x.get("level") in (DOWN, WARN):
                    x["ignored"] = _tag(si)
                    sub_hit = True
            if ig:
                r["_orig"] = orig
                r["ignored"] = _tag(ig)
                for k in ("level", "baseLevel"):
                    if k in r:
                        r[k] = OK
                if r.get("certLevel") in (DOWN, WARN):
                    r["certLevel"] = OK
                hit = True
            elif sub_hit or cert_ig:
                live = [x["level"] for x in r.get("subs") or [] if not x.get("ignored")]
                cert = None if cert_ig else r.get("certLevel")
                lvl = worst(level_from_status(r.get("status")) if r.get("status") else OK, worst(live) if live else OK, cert_health(cert, r.get("certDaysLeft"), r.get("certNote")) if cert in (DOWN, WARN) else OK)
                if lvl != r.get("level"):
                    r["_orig"] = orig
                    r["level"] = lvl
                    if "baseLevel" in r:
                        r["baseLevel"] = lvl
                    if cert_ig:
                        r["certLevel"] = OK
                        r["ignored"] = _tag(cert_ig) | {"what": "certificate"}
                    hit = True
        if hit and s.get("rows"):
            s["_origLevel"] = s.get("level")
            s["level"] = worst([r.get("level") for r in s["rows"]])
            changed = True
    return changed


SECTION_KINDS = ("connection-server", "gateway", "virtual-center", "esxi-host", "ad-domain", "saml", "true-sso", "events-db", "certificate")


def drop_ignored(observations, rows=None):
    """Alarm observations for an ignored item never open (an open one clears on the next run)."""
    rows = active() if rows is None else rows
    if not rows:
        return list(observations)
    out = []
    for o in observations:
        n, p = o.get("objectName"), o.get("podName")
        if find(o.get("objectKind") or "", n, p, rows) or find("alarm", n, p, rows) or any(find(k, n, p, rows) for k in SECTION_KINDS):
            continue
        out.append(o)
    return out


def strip_private(infra):
    """Copy-free cleanup before JSON: drop the restore markers."""
    for s in (infra or {}).get("sections") or []:
        s.pop("_origLevel", None)
        for r in s.get("rows") or []:
            r.pop("_orig", None)
