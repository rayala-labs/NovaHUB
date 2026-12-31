"""In-memory app sessions (cookie hd_app) and Horizon broker sessions (cookie hd_sid). Tokens never leave the process."""
from __future__ import annotations

import os
import threading
import time
import uuid
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AppPrincipal:
    username: str
    display_name: str
    source: str  # "local" | "directory" | "oidc"
    local_user_id: int | None
    matched_groups: tuple = ()
    must_change_password: bool = False
    oidc_roles: tuple = ()
    expires_at: float | None = None

    @property
    def is_local(self) -> bool:
        return self.source == "local"


class AppSessionStore:
    def __init__(self, idle_minutes: int = 480, max_hours: int = 12, clock=time.time):
        self.idle = idle_minutes * 60
        self.max = max_hours * 3600
        self.clock = clock
        self._s: dict[str, dict] = {}
        self._lock = threading.Lock()

    def create(self, p: AppPrincipal) -> str:
        sid = os.urandom(32).hex().upper()
        now = self.clock()
        with self._lock:
            self._s[sid] = {"p": p, "created": now, "seen": now}
        return sid

    def get(self, sid: str | None) -> AppPrincipal | None:
        if not sid:
            return None
        with self._lock:
            e = self._s.get(sid)
            if not e:
                return None
            now = self.clock()
            if now - e["seen"] > self.idle or now - e["created"] > self.max \
                    or (e["p"].expires_at is not None and now >= e["p"].expires_at):
                self._s.pop(sid, None)
                return None
            e["seen"] = now
            return e["p"]

    def alive(self, sid: str | None) -> bool:
        """True while the session exists and isn't expired. Doesn't count as activity."""
        with self._lock:
            e = self._s.get(sid or "")
            now = self.clock()
            return e is not None and now - e["seen"] <= self.idle and now - e["created"] <= self.max \
                and (e["p"].expires_at is None or now < e["p"].expires_at)

    def replace(self, sid: str, p: AppPrincipal):
        with self._lock:
            if sid in self._s:
                self._s[sid]["p"] = p

    def remove(self, sid: str | None):
        if sid:
            with self._lock:
                self._s.pop(sid, None)

    def remove_local_user(self, user_id: int, except_sid: str | None = None) -> int:
        n = 0
        with self._lock:
            for k in [k for k, v in self._s.items() if v["p"].local_user_id == user_id and k != except_sid]:
                self._s.pop(k, None)
                n += 1
        return n

    @property
    def count(self) -> int:
        return len(self._s)


@dataclass
class CpaPodAuthState:
    pod_id: str
    pod_name: str | None
    base_url: str | None
    access_token: str | None
    auth_state: str
    error_message: str | None
    authed_at: float
    direct: bool = False  # signed in to that pod's own Connection Server (separate federation or standalone pod)


@dataclass
class HorizonBrokerSession:
    server: str
    access_token: str
    domain: str
    username: str
    display_name: str
    refresh_token: str | None = None
    session_id: str = ""
    last_seen: float = field(default_factory=time.time)
    pod_auth_map: dict = field(default_factory=dict)
    primary_pod: tuple | None = None  # (id, name) of the pod this session's server is in


class HorizonSessionStore:
    IDLE = 8 * 3600

    def __init__(self):
        self._s: dict[str, HorizonBrokerSession] = {}
        self._lock = threading.Lock()

    def create(self, s: HorizonBrokerSession) -> str:
        sid = uuid.uuid4().hex
        s.session_id = sid
        with self._lock:
            self._s[sid] = s
        return sid

    def get(self, sid: str | None) -> HorizonBrokerSession | None:
        if not sid or not sid.strip():
            return None
        with self._lock:
            s = self._s.get(sid)
            if not s:
                return None
            if time.time() - s.last_seen > self.IDLE:
                self._s.pop(sid, None)
                return None
            s.last_seen = time.time()
            return s

    def alive(self, sid: str | None) -> bool:
        """True while the session exists and isn't idle. Doesn't count as activity (background refreshes must not keep it open)."""
        with self._lock:
            s = self._s.get(sid or "")
            return s is not None and time.time() - s.last_seen <= self.IDLE

    def remove(self, sid: str | None) -> bool:
        if not sid:
            return False
        with self._lock:
            return self._s.pop(sid, None) is not None
