"""App sign-in. Plain names are local accounts (PBKDF2); DOMAIN\\name or name@dns-domain go to LDAPS. Both share the
lockout counter: N failures lock the name for M minutes, and while locked nothing is checked."""
from __future__ import annotations

import logging
import math
import threading
import time
from collections import deque

from . import passwords as PW
from .identity_store import local_principal_key
from .sessions import AppPrincipal

log = logging.getLogger("hhd.signin")
GENERIC = "Sign-in failed. Check the user name and password."
STATUS = {"success": 200, "locked": 423, "denied": 403, "unavailable": 503, "setup": 409, "failed": 401}


class AppAuthOptions:
    def __init__(self, cfg=None):
        g = (lambda k, d: cfg.int("HelpDesk:AppAuth:" + k, d)) if cfg else (lambda k, d: d)
        c = lambda v, lo, hi: max(lo, min(hi, v))
        self.cookie_name = (cfg.str("HelpDesk:AppAuth:CookieName", "hd_app") if cfg else "hd_app") or "hd_app"
        self.session_idle_minutes = c(g("SessionIdleMinutes", 480), 5, 1440)
        self.session_max_hours = c(g("SessionMaxHours", 12), 1, 72)
        self.max_failed_attempts = c(g("MaxFailedAttempts", 5), 1, 100)
        self.lockout_minutes = c(g("LockoutMinutes", 15), 1, 1440)
        self.min_password_length = c(g("MinPasswordLength", 12), 8, 128)
        self.pbkdf2_iterations = c(g("Pbkdf2Iterations", PW.DEFAULT_ITERATIONS), 100_000, 5_000_000)
        self.login_source_per_minute = c(g("LoginSourceAttemptsPerMinute", 60), 5, 600)
        self.login_global_per_minute = c(g("LoginGlobalAttemptsPerMinute", 600), 50, 10_000)
        self.setup_from_localhost_only = cfg.bool("HelpDesk:AppAuth:SetupFromLocalhostOnly", True) if cfg else True
        self.admin_seed_file = (cfg.str("HelpDesk:AppAuth:AdminSeedFile", "") if cfg else "") or ""
        am = g("AuditMaxRows", 0)  # 0 (default) keeps the whole audit trail
        self.audit_max_rows = 0 if am <= 0 else c(am, 1000, 1_000_000)


class LoginThrottle:
    """Bounded in-memory rate limit keyed only by the direct TCP peer (never an untrusted forwarded header)."""

    def __init__(self, source_limit: int, global_limit: int, clock=time.monotonic):
        self.source_limit, self.global_limit, self.clock = source_limit, global_limit, clock
        self._global: deque[float] = deque()
        self._sources: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _trim(q: deque[float], cutoff: float) -> None:
        while q and q[0] <= cutoff:
            q.popleft()

    def attempt(self, source: str) -> int:
        now = self.clock()
        key = (source or "unknown")[:128]
        with self._lock:
            self._trim(self._global, now - 60)
            q = self._sources.setdefault(key, deque())
            self._trim(q, now - 60)
            blocked = len(self._global) >= self.global_limit or len(q) >= self.source_limit
            if blocked:
                first = min((self._global[0] if self._global else now), (q[0] if q else now))
                return max(1, math.ceil(60 - (now - first)))
            self._global.append(now)
            q.append(now)
            if len(self._sources) > 4096:
                for values in self._sources.values():
                    self._trim(values, now - 60)
                for old in [k for k, values in self._sources.items() if not values]:
                    self._sources.pop(old, None)
                while len(self._sources) > 4096:
                    old = next((k for k in self._sources if k != key), None)
                    if old is None:
                        break
                    self._sources.pop(old, None)
            return 0


class AppSignInService:
    def __init__(self, store, directory, dir_options, options: AppAuthOptions, clock):
        self.store, self.directory, self.dir, self.o, self.clock = store, directory, dir_options, options, clock

    def _entries(self):
        """(domain dict, authenticator) for every AD domain. A bare DirectoryAuthenticator is one default domain."""
        if hasattr(self.directory, "entries"):
            return self.directory.entries()
        d = self.dir
        return [({"id": 0, "netbios": (d.domain or "").strip().upper(), "dnsDomain": (d.dns_domain or "").strip(), "isDefault": True,
                  "enabled": d.enabled}, self.directory)]

    def resolve(self, typed: str | None):
        """-> (is_directory, account|None, (domain, authenticator)|None). DOMAIN\\user and user@dns pick that domain; a bare
        name is a local account when one exists (break-glass admin), otherwise an account in the Default domain."""
        t = (typed or "").strip()
        entries = self._entries()
        if "\\" in t:
            dom, acct = t.split("\\", 1)
            dl = dom.strip().lower()
            e = next((x for x in entries if dl and (x[0]["netbios"].lower() == dl or (x[0]["dnsDomain"] or "").lower() == dl)), None)
            return True, (acct.strip() if e else None), e
        if "@" in t:
            i = t.rfind("@")
            dns, acct = t[i + 1:].strip().lower(), t[:i].strip()
            e = next((x for x in entries if dns and (x[0]["dnsDomain"] or "").strip().lower() == dns), None)
            return True, (acct if e else None), e
        d = next((x for x in entries if x[0]["isDefault"]), entries[0] if entries else None)
        if t and d and d[1].enabled and self._groups_for(d[0]["netbios"]) and not self.store.find_user(t):
            return True, t, d
        return False, t, None

    def parse(self, typed: str | None):
        is_dir, account, _ = self.resolve(typed)
        return is_dir, account

    def _groups_for(self, netbios: str) -> list[str]:
        nb = (netbios or "").strip().lower()
        return [m["group"] for m in self.store.group_mappings() if (m.get("domain") or "").strip().lower() in ("", nb)]

    def sign_in(self, typed_user, password):
        """Returns (outcome, principal|None, error|None)."""
        if not typed_user or not typed_user.strip() or not password:
            return "failed", None, "User name and password are required."
        if len(password) > 256 or len(typed_user) > 300:
            return "failed", None, GENERIC
        is_dir, account, entry = self.resolve(typed_user)
        if is_dir:
            return self._directory(account, password, entry)
        if self.store.setup_required:
            return "setup", None, "First-run setup isn't finished. Set the admin password first."
        return self._local(account, password)

    def _local(self, username, password):
        key = local_principal_key(username)
        lk = self._locked(key)
        if lk:
            return lk
        user = self.store.find_user(username)
        h = self.store.password_hash_of(user["id"]) if user else None
        if not user or not h or not user["enabled"]:
            PW.verify_dummy(password, self.o.pbkdf2_iterations)
            return self._fail(key, "unknown local user" if not user else "account disabled or has no password")
        if not PW.verify(password, h):
            return self._fail(key, "wrong password")
        self.store.clear_failures(key)
        if PW.needs_rehash(h, self.o.pbkdf2_iterations):
            self.store.upgrade_hash(user["id"], PW.hash_password(password, self.o.pbkdf2_iterations))
        self.store.record_sign_in(user["id"])
        self.store.audit(user["username"], "signin", user["username"], "Local account.")
        return "success", AppPrincipal(user["username"], user["displayName"], "local", user["id"], (), user["mustChangePassword"]), None

    def _directory(self, account, password, entry=None):
        if not any(a.enabled for _, a in self._entries()):
            return "unavailable", None, "Domain sign-in is off on this server. Use a local account, or ask an administrator to add an AD domain."
        if entry is None or not account or not account.strip():
            names = ", ".join(d["netbios"] for d, a in self._entries() if a.enabled) or "DOMAIN"
            return "failed", None, f"Use DOMAIN\\username ({names})."
        dom, auth = entry
        if not auth.enabled:
            return "unavailable", None, f"Sign-in for {dom['netbios']} is turned off."
        key = f"{dom['netbios'].upper()}\\{account.strip().lower()}"
        lk = self._locked(key)
        if lk:
            return lk
        groups = self._groups_for(dom["netbios"])
        if not groups:
            return "denied", None, f"No {dom['netbios']} AD groups are mapped to Nova Hub roles yet. Ask an administrator."
        r = auth.authenticate(account.strip(), password, groups)
        o = r["outcome"]
        if o == "success":
            self.store.clear_failures(key)
            self.store.audit(r["username"], "signin", r["username"], "Domain account via " + ", ".join(r["matchedGroups"]) + ".")
            return "success", AppPrincipal(r["username"], r.get("displayName") or r["username"], "directory", None, tuple(r["matchedGroups"])), None
        if o == "nomapped":
            self.store.clear_failures(key)
            who = r.get("username") or key
            self.store.audit(who, "signin.denied", who, "Valid domain sign-in, but not in a mapped AD group.")
            return "denied", None, r.get("message")
        if o == "invalid":
            return self._fail(key, "directory rejected the credentials")
        return "unavailable", None, r.get("message") or "Domain sign-in is unavailable right now."

    def _locked(self, key):
        st = self.store.get_lockout(key)
        now = self.clock()
        if not st or not self.store.is_locked(st, now):
            return None
        mins = max(1, math.ceil((st["lockedUntilUtc"] - now) / 60.0))
        return "locked", None, f"Too many failed sign-ins. Try again in {mins} min, or ask an administrator to unlock the account."

    def _fail(self, key, reason):
        st, just = self.store.record_failure(key, self.o.max_failed_attempts, self.o.lockout_minutes)
        self.store.audit("system", "signin.failed", key, reason)
        log.warning("App sign-in failed for %s: %s%s", key, reason, " (now locked)" if just else "")
        if just:
            return "locked", None, f"Too many failed sign-ins. The account is locked for {self.o.lockout_minutes} min."
        return "failed", None, GENERIC
