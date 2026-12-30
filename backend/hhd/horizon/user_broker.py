"""Help Desk actions run with the signed-in admin's own Horizon login, never the read-only service account.

The admin types their AD password once in the Unlock dialog. It is sent to Horizon /rest/login on one Connection Server per pod.
Horizon's access / refresh tokens and a DPAPI-protected copy of the password (for AD unlock and FSLogix file handles) are kept in
memory only, keyed by the Hub session, and dropped on lock. Horizon applies the admin's own Horizon role and records the admin
(not the service account) in its event log. Locked again after IDLE seconds without an action, on Lock, on Hub sign-out or when
the Hub session ends; a restart forgets everything. A wrong password stops at the first pod (no AD lockout storm) and MAX_FAILS
failed unlocks per user in FAIL_WINDOW block further tries.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time

from ..reach.infra import host_of
from .service_account import _norm, split_account

log = logging.getLogger("hhd.user_broker")
BAD_PASSWORD = re.compile(r"401|403|unauthori[sz]ed|forbidden|invalid user credential|invalid credentials|authentication failed|password|locked|disabled|expired", re.I)


class Locked(Exception):
    """No Horizon login for this pod in this Hub session: the UI shows the Unlock dialog."""


class NoPod(Locked):
    """Several pods are unlocked and the request named none: never guess which Connection Server to act on."""


class UserBrokers:
    IDLE = 15 * 60
    REFRESH_AFTER = 20 * 60
    MAX_FAILS = 5
    FAIL_WINDOW = 15 * 60

    def __init__(self, c, now=time.monotonic):
        self.c, self._now = c, now
        self._s: dict[str, dict] = {}
        self._fails: dict[str, list] = {}
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------ which Connection Server per pod
    def _servers(self):
        """[(server, pod_id | None, pod_name | None)] in the service account's read order (the server the poller reads first)."""
        sa = self.c.service_account
        try:
            order = sa._order()
        except Exception:  # noqa: BLE001
            order = sa.poll_servers()
        out = []
        for srv in order:
            pod = sa._pods.get(srv.lower())
            out.append((_norm(srv), pod[0] if pod and pod[0] else None, pod[1] if pod and pod[0] else None))
        return out

    # ------------------------------------------------------------ unlock / lock
    def failures(self, user):
        t = self._now()
        f = [x for x in self._fails.get(user.lower(), []) if t - x < self.FAIL_WINDOW]
        self._fails[user.lower()] = f
        return len(f)

    async def unlock(self, sid, principal, password):
        """{ok, pods: [{podId, podName, host, ok, error}], error?}. Never logs the password."""
        if not sid or principal is None:
            return {"ok": False, "error": "Sign in to Nova Hub first.", "pods": []}
        if principal.is_local or "\\" not in principal.username:
            return {"ok": False, "error": "Help Desk actions need a domain account. Local Hub accounts have no Horizon login.", "pods": []}
        if not password:
            return {"ok": False, "error": "Password is required.", "pods": []}
        if self.failures(principal.username) >= self.MAX_FAILS:
            return {"ok": False, "error": "Too many failed unlocks. Try again in 15 minutes.", "pods": [], "blocked": True}
        domain, user = split_account(principal.username)
        await self.lock(sid)
        pods, rows, covered = {}, [], set()
        for srv, pod_id, pod_name in self._servers():
            key = (pod_id or "server:" + (host_of(srv) or srv)).lower()
            if key in covered:
                continue
            try:
                good, doc, error = await self.c.horizon.login_tokens(srv, domain, user, password)
            except Exception as ex:  # noqa: BLE001
                good, doc, error = False, None, str(ex) or type(ex).__name__
            if not good:
                rows.append({"podId": pod_id, "podName": pod_name, "host": host_of(srv) or srv, "ok": False, "error": (error or "Sign-in refused")[:200]})
                if BAD_PASSWORD.search(error or ""):
                    self._fails.setdefault(principal.username.lower(), []).append(self._now())
                    break
                continue
            if not pod_id:
                try:
                    got = await self.c.horizon.resolve_local_pod(srv, doc["access_token"])
                except Exception:  # noqa: BLE001
                    got = None
                if got and got[0]:
                    pod_id, pod_name = got[0], got[1]
                    key = pod_id.lower()
                    if key in covered:
                        await self.c.horizon.logout(srv, doc["access_token"], doc.get("refresh_token"))
                        continue
            covered.add(key)
            pods[key] = {"key": key, "server": srv, "podId": pod_id, "podName": pod_name, "access": doc["access_token"], "refresh": doc.get("refresh_token"),
                         "issued": self._now()}
            rows.append({"podId": pod_id, "podName": pod_name, "host": host_of(srv) or srv, "ok": True, "error": None})
        if not pods:
            err = next((r["error"] for r in rows if r["error"]), None) or "No Connection Server to sign in to."
            return {"ok": False, "error": err, "pods": rows}
        self._fails.pop(principal.username.lower(), None)
        try:
            pw = self.c.protector.protect(password)
        except Exception:  # noqa: BLE001
            pw = None
        self._s[sid] = {"user": principal.username, "pods": pods, "seen": self._now(), "at": time.time(), "pw": pw}
        return {"ok": True, "pods": rows}

    async def lock(self, sid):
        e = self._s.pop(sid, None) if sid else None
        for p in (e or {}).get("pods", {}).values():
            try:
                await asyncio.wait_for(self.c.horizon.logout(p["server"], p["access"], p["refresh"]), 6)
            except Exception:  # noqa: BLE001
                pass
        return e is not None

    async def lock_all(self):
        """Lock every unlocked Hub session (Help Desk actions turned off). Returns how many were unlocked."""
        sids = list(self._s)
        for sid in sids:
            await self.lock(sid)
        return len(sids)

    async def sweep(self):
        """Lock sessions idle past IDLE or whose Hub session is gone."""
        t = self._now()
        for sid in [k for k, v in self._s.items() if t - v["seen"] > self.IDLE or not self.c.app_sessions.alive(k)]:
            await self.lock(sid)

    # ------------------------------------------------------------ use
    def status(self, sid):
        e = self._s.get(sid or "")
        if not e or self._now() - e["seen"] > self.IDLE:
            return {"unlocked": False, "idleMinutes": self.IDLE // 60, "pods": []}
        left = max(0, int(self.IDLE - (self._now() - e["seen"])))
        return {"unlocked": True, "user": e["user"], "idleMinutes": self.IDLE // 60, "secondsLeft": left,
                "pods": [{"podId": p["podId"], "podName": p["podName"], "host": host_of(p["server"]) or p["server"]} for p in e["pods"].values()]}

    async def broker(self, sid, pod_id=None, pod_name=None):
        """(server, access_token, user) for the pod (by id, else by name), refreshing the token when old. Raises Locked."""
        e = self._s.get(sid or "")
        if not e:
            raise Locked("Unlock Help Desk actions first.")
        if self._now() - e["seen"] > self.IDLE:
            await self.lock(sid)
            raise Locked("Help Desk actions locked after 15 minutes without an action. Unlock again.")
        pods = e["pods"]
        if not pod_id and pod_name:
            pod_id = next((p["podId"] for p in pods.values() if p.get("podId") and str(p.get("podName") or "").strip().lower() == pod_name.strip().lower()), None)
        if not pod_id and len(pods) > 1:
            raise NoPod("Pod unknown for this item. Refresh the page and try again.")
        p = pods.get((pod_id or "").lower()) if pod_id else next(iter(pods.values()), None)
        if p is None:
            raise Locked("Your Horizon login doesn't cover this pod. Unlock again, or check your Horizon role on that pod.")
        if self._now() - p["issued"] > self.REFRESH_AFTER:
            tok = await self.c.horizon.refresh(p["server"], p["refresh"]) if p["refresh"] else None
            if not tok:
                pods.pop(p["key"], None)
                raise Locked("Your Horizon login expired. Unlock again.")
            p["access"], p["issued"] = tok, self._now()
        e["seen"] = self._now()
        return p["server"], p["access"], e["user"]

    async def credential(self, sid):
        """(domain, user, password) for AD / file server actions, from the DPAPI-protected copy kept for this unlock. Raises Locked."""
        e = self._s.get(sid or "")
        if not e:
            raise Locked("Unlock Help Desk actions first.")
        if self._now() - e["seen"] > self.IDLE:
            await self.lock(sid)
            raise Locked("Help Desk actions locked after 15 minutes without an action. Unlock again.")
        pw = self.c.protector.unprotect(e.get("pw"))
        if not pw:
            raise Locked("Unlock Help Desk actions again.")
        e["seen"] = self._now()
        domain, user = split_account(e["user"])
        return domain, user, pw
