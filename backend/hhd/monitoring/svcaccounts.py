"""Settings > Monitored components > Service accounts. Read-only AD polling of named accounts
(sAMAccountName or UPN) through collectors/AdProbe.ps1 op 'svcaccounts' (LDAP search + base read, no writes).
Accounts listed in HelpDesk:ServiceAccounts:Seed (comma separated) are seeded once. Each account gets a Healthy / Warning / Critical / Unknown pill."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
import re
import threading
import time

from ..ad import (UF_ACCOUNTDISABLE, UF_DONT_EXPIRE, UF_LOCKOUT_FLAG, UF_PASSWORD_EXPIRED_FLAG, _first, _int, _iso, filetime)
from ..db import Db

log = logging.getLogger("hhd.svcaccounts")

SEED: list = []  # no shipped account names; see seed_from()


def seed_from(text):
    """Seed rows from a comma-separated config value (HelpDesk:ServiceAccounts:Seed)."""
    out = []
    for a in (text or "").split(","):
        a = a.strip().split("\\")[-1]
        if a and ACCOUNT_RE.fullmatch(a):
            out.append({"account": a, "name": a, "purpose": "Service account", "owner": "", "warnDays": 14})
    return out
HEALTHY, WARNING, CRITICAL, UNKNOWN = "Healthy", "Warning", "Critical", "Unknown"
LEVEL = {HEALTHY: "ok", WARNING: "warn", CRITICAL: "down", UNKNOWN: "unknown"}
BAD_PWD_WARN = 3
STALE_LOGON_DAYS = 90
POLL_SECONDS = 15 * 60
SCHEMA = """
CREATE TABLE IF NOT EXISTS svc_accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL, purpose TEXT, owner TEXT, warn_days INTEGER NOT NULL DEFAULT 14, created_at INTEGER NOT NULL, created_by TEXT);
CREATE TABLE IF NOT EXISTS svc_accounts_meta (k TEXT PRIMARY KEY, v TEXT);
"""
ACCOUNT_RE = re.compile(r"^(?:[A-Za-z0-9._\-$]{1,64}|[A-Za-z0-9._\-]{1,64}@[A-Za-z0-9.\-]{1,190})$")


def clean(d, cur=None):
    cur = cur or {}
    acct = str(d.get("account", cur.get("account") or "")).strip()
    if "\\" in acct:
        acct = acct.split("\\", 1)[1]
    if not ACCOUNT_RE.fullmatch(acct or ""):
        return None, "Account: a sAMAccountName (e.g. svc-horizon-ro) or UPN (name@domain)."
    name = str(d.get("name", cur.get("name") or "") or acct).strip()[:80] or acct
    try:
        warn = int(d.get("warnDays", cur.get("warnDays", 14)))
    except (TypeError, ValueError):
        return None, "Warn days must be a whole number."
    if not 1 <= warn <= 365:
        return None, "Warn days must be 1 to 365."
    return {"account": acct, "name": name, "purpose": str(d.get("purpose", cur.get("purpose") or "") or "").strip()[:200],
            "owner": str(d.get("owner", cur.get("owner") or "") or "").strip()[:120], "warnDays": warn}, None


class ServiceAccountStore:
    def __init__(self, db_path, seed=None, now=time.time):
        seed = SEED if seed is None else seed
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self._now = now
        with self.db.lock:
            c = self.db.connect()
            try:
                if c.execute("SELECT 1 FROM svc_accounts_meta WHERE k = 'seeded'").fetchone() is None:
                    for s in seed:
                        c.execute("INSERT OR IGNORE INTO svc_accounts(account, name, purpose, owner, warn_days, created_at, created_by) VALUES(?,?,?,?,?,?,?)",
                                  (s["account"], s["name"], s["purpose"], s["owner"], s["warnDays"], int(now()), "seed"))
                    c.execute("INSERT INTO svc_accounts_meta(k, v) VALUES('seeded', '1')")
            finally:
                c.close()

    @staticmethod
    def _row(r):
        return {"id": r["id"], "account": r["account"], "name": r["name"], "purpose": r["purpose"] or "", "owner": r["owner"] or "",
                "warnDays": r["warn_days"], "createdBy": r["created_by"]}

    def list(self):
        c = self.db.connect()
        try:
            return [self._row(r) for r in c.execute("SELECT * FROM svc_accounts ORDER BY name COLLATE NOCASE")]
        finally:
            c.close()

    def get(self, aid):
        return next((a for a in self.list() if a["id"] == int(aid)), None)

    def add(self, d, by=None):
        v, e = clean(d)
        if e:
            return None, e
        if any(a["account"].lower() == v["account"].lower() for a in self.list()):
            return None, "That account is already monitored."
        with self.db.lock:
            c = self.db.connect()
            try:
                cur = c.execute("INSERT INTO svc_accounts(account, name, purpose, owner, warn_days, created_at, created_by) VALUES(?,?,?,?,?,?,?)",
                                (v["account"], v["name"], v["purpose"], v["owner"], v["warnDays"], int(self._now()), by))
                aid = cur.lastrowid
            finally:
                c.close()
        return self.get(aid), None

    def update(self, aid, d):
        cur = self.get(aid)
        if cur is None:
            return None, "Not found."
        v, e = clean(d, cur)
        if e:
            return None, e
        if any(a["account"].lower() == v["account"].lower() and a["id"] != cur["id"] for a in self.list()):
            return None, "That account is already monitored."
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("UPDATE svc_accounts SET account=?, name=?, purpose=?, owner=?, warn_days=? WHERE id=?",
                          (v["account"], v["name"], v["purpose"], v["owner"], v["warnDays"], cur["id"]))
            finally:
                c.close()
        return self.get(aid), None

    def delete(self, aid):
        cur = self.get(aid)
        if cur is None:
            return None
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("DELETE FROM svc_accounts WHERE id = ?", (cur["id"],))
            finally:
                c.close()
        return cur


def evaluate(acct, a, now):
    """One account's state from raw AD attributes. Never invents a value: missing attributes stay None."""
    base = {**acct, "found": bool(a)}
    if not a:
        return {**base, "status": CRITICAL, "level": "down", "reasons": ["Not found in AD."]}
    uac = _int(a, "userAccountControl") or 0
    calc = _int(a, "msDS-User-Account-Control-Computed")
    lock_raw = _int(a, "lockoutTime") or 0
    locked = bool(calc & UF_LOCKOUT_FLAG) if calc is not None else lock_raw > 0
    disabled = bool(uac & UF_ACCOUNTDISABLE)
    never = bool(uac & UF_DONT_EXPIRE)
    expired = bool((calc or 0) & UF_PASSWORD_EXPIRED_FLAG)
    exp = None if never else filetime(_int(a, "msDS-UserPasswordExpiryTimeComputed"))
    days = None if exp is None else int((exp - now).total_seconds() // 86400)
    if exp is not None and exp < now:
        expired = True
    acc_exp = filetime(_int(a, "accountExpires"))
    acc_days = None if acc_exp is None else int((acc_exp - now).total_seconds() // 86400)
    last = filetime(_int(a, "lastLogonTimestamp"))
    bad = _int(a, "badPwdCount")
    warn_days = int(acct.get("warnDays") or 14)
    crit, warn = [], []
    if disabled:
        crit.append("Disabled.")
    if locked:
        crit.append("Locked out.")
    if expired:
        crit.append("Password expired.")
    if acc_days is not None and acc_days < 0:
        crit.append("Account expired.")
    if days is not None and 0 <= days <= warn_days:
        warn.append(f"Password expires in {days} d.")
    if acc_days is not None and 0 <= acc_days <= warn_days:
        warn.append(f"Account expires in {acc_days} d.")
    if bad is not None and bad >= BAD_PWD_WARN and not locked:
        warn.append(f"{bad} bad password attempts.")
    if last is not None and (now - last).days > STALE_LOGON_DAYS:
        warn.append(f"No logon for {(now - last).days} d (lastLogonTimestamp).")
    status = CRITICAL if crit else WARNING if warn else HEALTHY
    return {**base, "sam": _first(a, "sAMAccountName"), "upn": _first(a, "userPrincipalName"), "displayName": _first(a, "displayName"),
            "enabled": not disabled, "locked": locked, "lockoutTimeUtc": _iso(filetime(lock_raw)) if lock_raw else None, "badPwdCount": bad,
            "pwdLastSetUtc": _iso(filetime(_int(a, "pwdLastSet"))), "passwordExpired": expired, "passwordNeverExpires": never,
            "passwordExpiresUtc": _iso(exp), "passwordDaysLeft": days, "lastLogonUtc": _iso(last), "accountExpiresUtc": _iso(acc_exp),
            "accountDaysLeft": acc_days, "status": status, "level": LEVEL[status], "reasons": crit + warn}


class ServiceAccountMonitor:
    """Polls every POLL_SECONDS (and on demand). AD unreachable -> every account Unknown with the reason."""

    def __init__(self, store, ad, domain=None, now=None, extra=None):
        self.store, self.ad = store, ad
        self._extra = extra or (lambda: [])  # credential-set usernames, read with the same read-only AD search
        self._domain = domain or (lambda: None)
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))
        self.result = {"atUtc": None, "ok": None, "error": None, "dc": None, "rows": {}}
        self._lock = threading.Lock()

    def refresh(self):
        accts = self.store.list()
        now = self._now()
        domain = (self._domain() or "").strip()
        res = {"atUtc": _iso(now), "ok": True, "error": None, "dc": None, "domain": domain or None, "rows": {}}
        try:
            extra = [u for u in (self._extra() or []) if u]
        except Exception:  # noqa: BLE001
            extra = []
        res["extra"] = {}
        names = [a["account"] for a in accts] + [u.split("\\")[-1].split("@")[0] for u in extra]
        if accts or extra:
            if not domain:
                r = {"ok": False, "error": "No AD domain is configured."}
            else:
                try:
                    r = self.ad.run({"op": "svcaccounts", "domain": domain, "accounts": list(dict.fromkeys(names))})
                except Exception as ex:  # noqa: BLE001
                    r = {"ok": False, "error": f"AD lookup failed ({type(ex).__name__})."}
            if not r.get("ok"):
                res.update(ok=False, error=r.get("error") or "AD lookup failed.")
            else:
                res["dc"] = r.get("dc")
                found = {str(k).lower(): v for k, v in (r.get("found") or {}).items()}
                res["rows"] = {a["id"]: evaluate(a, found.get(a["account"].lower()), now) for a in accts}
                for u in extra:
                    sam = u.split("\\")[-1].split("@")[0]
                    res["extra"][sam.lower()] = evaluate({"id": "cred:" + sam, "account": sam, "warnDays": 30}, found.get(sam.lower()), now)
        with self._lock:
            self.result = res
        return self.view()

    def view(self):
        with self._lock:
            res = dict(self.result)
        rows = []
        for a in self.store.list():
            r = res["rows"].get(a["id"])
            if r is None:
                r = {**a, "found": None, "status": UNKNOWN, "level": "unknown",
                     "reasons": [res["error"] or ("Not polled yet." if res["atUtc"] is None else "Added after the last poll.")]}
            else:
                r = {**r, **a}
            rows.append(r)
        counts = {k: sum(1 for r in rows if r["status"] == k) for k in (HEALTHY, WARNING, CRITICAL, UNKNOWN)}
        worst = CRITICAL if counts[CRITICAL] else WARNING if counts[WARNING] else UNKNOWN if counts[UNKNOWN] and not counts[HEALTHY] else HEALTHY
        return {"atUtc": res["atUtc"], "ok": res["ok"], "error": res["error"], "dc": res.get("dc"), "rows": rows, "counts": counts,
                "status": worst if rows else None}

    def section(self, now=None):
        """The poll as a pseudo-pod section, so the Monitoring 'svcacct' rule and node toggles work like every other component.
        Data older than 3 polls (45 min) or never polled is reported as Unknown (availability 'stale'), never as healthy."""
        v = self.view()
        rows = [{"name": r["account"], "level": r["level"], "status": r["status"], "detail": "; ".join(r.get("reasons") or [])} for r in v["rows"]]
        # Red / amber credential rows (failed sign-in, locked, expired, disabled, <30 d) count as service-account alarms too.
        try:
            for cr in (self.cred_rows() if getattr(self, "cred_rows", None) else []):
                if cr["level"] in ("down", "warn"):
                    rows.append({"name": cr.get("account") or cr["name"], "level": cr["level"], "status": CRITICAL if cr["level"] == "down" else WARNING,
                                 "detail": cr["detail"]})
        except Exception:  # noqa: BLE001
            pass
        av, note = "ok", None
        at = v.get("atUtc")
        try:
            age = ((now or self._now()) - dt.datetime.fromisoformat(str(at).replace("Z", "+00:00"))).total_seconds() if at else None
        except (ValueError, TypeError):
            age = None
        if at is None:
            av, note = "stale", "Service accounts have not been polled yet."
        elif age is not None and age > 3 * POLL_SECONDS:
            av, note = "stale", f"Service account data is {int(age // 60)} min old (more than 3 polls)."
        if av != "ok":
            rows = [dict(r, level="unknown", status=UNKNOWN) for r in rows]
        return {"infra": {"podName": "Active Directory", "sections": [{"kind": "svcacct", "availability": "ok" if av == "ok" else "stale", "note": note,
                                                                        "rows": rows}]}, "capacity": {}, "site": None}

    async def run(self, every=POLL_SECONDS):
        while True:
            try:
                await asyncio.to_thread(self.refresh)
            except Exception as ex:  # noqa: BLE001
                log.warning("Service account poll failed: %s", type(ex).__name__)
            await asyncio.sleep(every)
