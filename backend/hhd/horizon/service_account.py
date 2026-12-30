"""Server-side Horizon access with the read-only service account.

Nobody signs in to a Connection Server from the browser. Every Horizon read (help desk lookups, Reach views,
the alarm poller) runs here with the credential set assigned to that Connection Server under
Settings > Monitored components > Credential sets (DPAPI, never returned to the browser). If a server has no
credential set, the poller account from config (Reach:Alarms:Poller) is used. Tokens are cached per
server and refreshed; only the Horizon /rest/login and /rest/logout POSTs are sent, everything else is GET.
"""
from __future__ import annotations

import asyncio
import logging
import time

from ..monitoring.directory import same_host
from ..monitoring.store import CS
from ..reach.alarms import AlarmCredential
from ..reach.infra import host_of
from ..security.sessions import CpaPodAuthState, HorizonBrokerSession

log = logging.getLogger("hhd.service_account")
SETTINGS_HREF = "#/settings/components"
MISSING = ("No service account is set up for Horizon yet. An app admin adds a credential set under "
           "Settings > Monitored components > Credential sets and assigns it to each Connection Server.")


def split_account(user):
    u = (user or "").strip()
    if "\\" in u:
        d, n = u.split("\\", 1)
        return d.strip(), n.strip()
    return "", u


def _norm(url):
    v = (url or "").strip().rstrip("/")
    return v[:-4] if v.lower().startswith("https://") and v.endswith(":443") else v


class ServiceAccount:
    TTL = 20 * 60

    def __init__(self, c, now=time.monotonic):
        self.c, self._now = c, now
        self._cache, self._pods, self._errors, self._locks = {}, {}, {}, {}

    # ------------------------------------------------------------ which servers, which credential
    def _components(self):
        store = getattr(self.c, "components_store", None)
        if store is None:
            return []
        try:
            return [m for m in store.list() if m["kind"] == CS and m["enabled"]]
        except Exception as ex:  # noqa: BLE001
            log.debug("Monitored components unreadable: %s", ex)
            return []

    def poll_servers(self):
        """Connection Servers the app reads: config poller servers plus enabled CS components."""
        seen, out = set(), []
        for s in list(getattr(self.c.alarm_options.Poller, "Servers", None) or []) + [m["url"] for m in self._components()]:
            v = _norm(s)
            if v and v.lower() not in seen:
                seen.add(v.lower())
                out.append(v)
        return out

    def credential(self, server):
        """(AlarmCredential | None, note). Credential set on the matching CS component first, then the config poller account."""
        host = host_of(server) or server
        for m in self._components():
            if same_host(m["host"], host):
                got, note = self.c.directory_components.credential_for(m)
                if got:
                    d, u = split_account(got[0])
                    return AlarmCredential(d, u, got[1], got[2]), None
                if note:
                    return None, note
        cred, reason = self.c.alarm_credentials.resolve()
        return (cred, None) if cred is not None else (None, None)

    def _order(self):
        """Connection Servers in the order the app reads them: the one the poller read last first (per pod), the configured
        default server only as a tie-break, then the rest in list order."""
        d = _norm(self.c.default_server or "").lower()
        snap = getattr(self.c, "tree_snapshot", None)

        def state(srv):
            try:
                st = snap.cs_state(host_of(srv) or srv) if snap is not None else None
            except Exception:  # noqa: BLE001
                st = None
            return (st or {}).get("state")
        servers = self.poll_servers()
        if d and d not in [x.lower() for x in servers]:
            servers = [_norm(self.c.default_server)] + servers
        rank = {"polling": 0, None: 1, "standby": 1, "failed": 2}
        return sorted(servers, key=lambda srv: (rank.get(state(srv), 1), 0 if srv.lower() == d else 1, servers.index(srv)))

    def primary_server(self):
        return next((s for s in self._order() if self.credential(s)[0] is not None), None)

    def known_pod(self, server):
        """(pod_id, pod_name) already learned for a Connection Server, else None. No sign-in, no Horizon call."""
        pod = self._pods.get(str(server or "").lower())
        return pod if pod and pod[0] else None

    def identity(self):
        """'server|domain\\user' of the account views are read with, without signing in (cache keys on a cold start). Stable: the
        default server, else the first listed one (not the poll-state order)."""
        d = _norm(self.c.default_server or "")
        p = next((x for x in ([d] if d else []) + self.poll_servers() if x and self.credential(x)[0] is not None), None)
        if p is None:
            return None
        cred, _ = self.credential(p)
        return f"{p}|{cred.domain}\\{cred.username}".lower() if cred is not None else None

    @property
    def configured(self):
        return self.primary_server() is not None

    # ------------------------------------------------------------ tokens
    def _lock(self, server):
        return self._locks.setdefault(server.lower(), asyncio.Lock())

    def invalidate(self, server=None):
        if server is None:
            self._cache.clear()
            return
        self._cache.pop(_norm(server).lower(), None)

    async def token(self, server):
        """(HorizonBrokerSession | None, error)."""
        server = _norm(server)
        key = server.lower()
        hit = self._cache.get(key)
        if hit and hit[1] > self._now():
            return hit[0], None
        async with self._lock(server):
            hit = self._cache.get(key)
            if hit and hit[1] > self._now():
                return hit[0], None
            cred, note = self.credential(server)
            if cred is None:
                self._errors[key] = note or MISSING
                return None, note or MISSING
            try:
                good, tok, error = await self.c.horizon.login(server, cred.domain, cred.username, cred.password)
            except Exception as ex:  # noqa: BLE001
                good, tok, error = False, None, str(ex) or type(ex).__name__
            if not good or not (tok or "").strip():
                msg = f"The service account {cred.account} can't sign in to {host_of(server) or server}: {error or 'sign-in refused'}"
                self._errors[key] = msg
                return None, msg
            s = HorizonBrokerSession(server=server, access_token=tok, domain=cred.domain, username=cred.username,
                                     display_name=f"{cred.account} (service account)")
            self._cache[key] = (s, self._now() + self.TTL)
            self._errors.pop(key, None)
            self.__dict__.setdefault("last_ok", {})[key] = time.time()  # last successful sign-in from normal polling
            return s, None

    async def _pod_of(self, server, token):
        pod = self._pods.get(server.lower())
        if pod is None or not pod[0]:
            pod = await self.c.horizon.resolve_local_pod(server, token)
            if pod and pod[0]:
                self._pods[server.lower()] = pod
        return pod if pod and pod[0] else None

    async def session(self):
        """One broker session per pod across every onboarded Connection Server: separate CPA federations and standalone pods
        included. The first server that signs in is the primary; every other pod is read from its own Connection Server (pod_auth_map,
        direct). A pod already covered skips its other servers (standby); a server that can't sign in fails over to the next one in
        its pod. None if nothing is configured or nothing signs in."""
        order = [srv for srv in self._order() if self.credential(srv)[0] is not None]
        if not order:
            return None
        primary, covered, peers, roles = None, set(), {}, {}
        for srv in order:
            cached = self._pods.get(srv.lower())
            if cached and cached[0] and cached[0].lower() in covered:
                roles[srv.lower()] = "standby"
                continue
            try:
                t, error = await self.token(srv)
            except Exception as ex:  # noqa: BLE001
                t, error = None, str(ex)
            if t is None:
                roles[srv.lower()] = "failed"
                continue
            try:
                pod = await self._pod_of(srv, t.access_token)
            except Exception as ex:  # noqa: BLE001
                log.debug("Service account: pod of %s unknown: %s", srv, ex)
                pod = None
            if not pod:  # no Cloud Pod: the poll knows which Connection Servers belong together, so the pod is listed once
                h = (host_of(srv) or srv).lower()
                pod = getattr(getattr(self.c, "collectors", None), "host_pod", {}).get(h)
                pod = pod if pod and str(pod[0]).startswith("server:") else ("server:" + h, h)
            pid = pod[0].lower()
            if pid in covered:
                roles[srv.lower()] = "standby"
                continue
            covered.add(pid)
            roles[srv.lower()] = "active"
            if primary is None:
                primary = (t, pod)
                continue
            peers[pod[0]] = CpaPodAuthState(pod[0], pod[1], srv, t.access_token, "authed", None, time.time(), True)
        self.roles = roles
        if primary is None:
            return None
        base, pod = primary
        # a fresh object per call: the cached token session is shared, its peer map is not
        s = HorizonBrokerSession(server=base.server, access_token=base.access_token, domain=base.domain, username=base.username,
                                 display_name=base.display_name, refresh_token=base.refresh_token, session_id=base.session_id)
        s.pod_auth_map = peers
        s.primary_pod = pod
        return s

    def status(self):
        rows = []
        for s in self.poll_servers():
            cred, note = self.credential(s)
            rows.append({"server": s, "host": host_of(s) or s, "account": cred.account if cred else None,
                         "source": cred.source if cred else None, "note": note, "error": self._errors.get(s.lower())})
        p = self.primary_server()
        cred = self.credential(p)[0] if p else None
        return {"configured": p is not None, "server": p, "account": cred.account if cred else None,
                "source": cred.source if cred else None, "servers": rows, "hint": None if p else MISSING, "settingsHref": SETTINGS_HREF}


class ServiceCredentialSource:
    """Poller credential source: per server from the credential sets, config poller account as the fallback."""

    def __init__(self, account: ServiceAccount):
        self.a = account

    def resolve(self):
        for s in self.a.poll_servers():
            cred, _ = self.a.credential(s)
            if cred is not None:
                return cred, None
        cred, reason = self.a.c.alarm_credentials.resolve()
        return (cred, None) if cred is not None else (None, MISSING)

    def for_server(self, server):
        return self.a.credential(server)[0]

    def servers(self):
        return self.a.poll_servers()
