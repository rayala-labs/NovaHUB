"""Concurrent unique users for the licence report. Horizon CCU licences count users, not sessions: one user with three
sessions on two pods holds one licence. Each poll the session list already read for the session trend gives every pod's set of
users (user SID, else the user name without its domain); the sets are united across the pods of each environment and across all
environments, and recorded hourly as 'lic:<env>:users' / 'lic:all:users' (with the matching session totals) - kept forever like
the rest of the history."""
from __future__ import annotations

ALL = "all"
FRESH_S = 1200  # a pod's last set counts toward the union for 20 minutes (inventory reads are not every cycle)


def user_key(item) -> str | None:
    """SID (Horizon user_id / broker_user_id) first, else the normalized user name ('DOMAIN\\sam', 'sam@dns' and 'sam' -> 'sam')."""
    if not isinstance(item, dict):
        return None
    for k in ("user_id", "broker_user_id", "user_sid", "userId"):
        v = str(item.get(k) or "").strip()
        if v.upper().startswith("S-1-"):
            return v.lower()
    for k in ("user_name", "namespaced_user_name", "userName"):
        v = str(item.get(k) or "").strip().lower()
        if v:
            return (v.split("\\", 1)[1] if "\\" in v else v.split("@", 1)[0]) or None
    return None


def unique_users(items) -> set:
    return {u for u in (user_key(i) for i in items or []) if u}


class ConcurrentUsers:
    def __init__(self):
        self.pods: dict = {}  # pod id (lower) -> (seen_s, env, users set, sessions)
        self.fresh = False

    def update(self, pod_id, env, users, sessions, now_s):
        self.pods[str(pod_id).lower()] = (now_s, env or "Default", set(users or ()), int(sessions or 0))
        self.fresh = True

    def totals(self, now_s):
        """{env | 'all': (unique users, sessions)} over the pods read in the last FRESH_S seconds."""
        by: dict = {}
        for seen, env, us, n in self.pods.values():
            if now_s - seen > FRESH_S:
                continue
            for k in (env, ALL):
                u, s = by.setdefault(k, [set(), 0])
                u |= us
                by[k][1] = s + n
        return {k: (len(u), s) for k, (u, s) in by.items()}

    def samples(self, now_s, key):
        """History samples for this cycle; nothing when no pod's sessions were read since the last call (no zero rows)."""
        if not self.fresh:
            return []
        self.fresh = False
        out = []
        for env, (u, s) in sorted(self.totals(now_s).items()):
            out += [(key("lic", env, "users"), u), (key("lic", env, "sessions"), s)]
        return out
