"""Horizon Connection Server REST client.

Reads are GETs. The only POSTs are sign-in/out and the help desk actions; the actions refuse to run unless
HelpDesk:Actions:Enabled is true on the server (off by default)."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
import urllib.parse
from typing import Any

import httpx

from . import models as M
from .helpers import ci, map_person
from .util import as_array, blank, extract_error, first, friendly_duration, horizon_time, ieq, ra, rb, rs
from ..paths import product_dir

log = logging.getLogger("hhd.horizon")
AUTH_FAIL = re.compile(r"\b401\b|\b403\b|Unauthorized|Forbidden|Authentication failed|Invalid User Credential|Invalid credentials|Access is denied", re.I)
APP_POOL_PATHS = [f"/rest/inventory/v{v}/application-pools" for v in (6, 5, 4, 3, 2, 1)]



def extra_pods(pods, pod_auth, local_id=None):
    """Pods signed in to directly (a separate federation or a standalone pod), not in this federation's pod list."""
    have = {str(p.get("id") or "").lower() for p in pods or []}
    if local_id:
        have.add(str(local_id).lower())
    out = []
    for k, a in (pod_auth or {}).items():
        if not getattr(a, "direct", False) or str(k).lower() in have:
            continue
        have.add(str(k).lower())
        out.append({"id": k, "name": a.pod_name or k, "siteId": None, "localPod": False, "description": None, "siteName": None, "direct": True})
    return out


def with_extra_pods(pods, pod_auth, local_id=None):
    return list(pods or []) + extra_pods(pods, pod_auth, local_id)


SERVER_PAGE_CAPS = (100, 200, 250, 500, 1000)  # page sizes a Connection Server may cap a list at

class HorizonError(Exception):
    pass


class ActionsDisabled(Exception):
    pass


def esc(s: str) -> str:
    return urllib.parse.quote(s, safe="-_.~")


def combine(server: str, path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return server.rstrip("/") + path


def transient(ex: Exception) -> bool:
    m = str(ex).lower()
    return any(s in m for s in ("underlying connection was closed", "unexpected error occurred on a send",
                                "connection was forcibly closed", "no connection could be made")) or isinstance(
        ex, (httpx.TransportError, OSError, asyncio.TimeoutError))


def fanout_limit():
    try:
        n = int(os.environ.get("HD_CpaFanoutConcurrency", "4"))
    except ValueError:
        n = 4
    return max(1, min(8, n))


class ClientBase:
    def __init__(self, bypass_cert: bool = True, timeout: float = 45.0, actions_enabled: bool = False, transport=None):
        self.verify = not bypass_cert
        self.timeout = timeout
        self.actions_enabled = actions_enabled
        self.transport = transport
        self.sid_names: dict[str, str] = {}
        self.ad_person_cache: dict[str, tuple] = {}
        self.ent_maps_cache: dict[str, tuple] = {}
        self.ent_result_cache: dict[str, tuple] = {}
        self._diag_cache: dict[str, tuple] = {}
        self._diag_history: dict[str, list] = {}
        self._warmed_disk = False
        self.sid_store = None

    def _client(self, server=None) -> httpx.AsyncClient:
        from ..tlstrust import verify_arg
        host = urllib.parse.urlparse(server).hostname if server else None
        kw: dict[str, Any] = {"verify": verify_arg(self.verify, host), "timeout": httpx.Timeout(self.timeout, connect=15.0), "follow_redirects": False}
        if self.transport is not None:
            kw["transport"] = self.transport
        return httpx.AsyncClient(**kw)

    @staticmethod
    def headers(token):
        h = {"Accept": "application/json", "Connection": "close"}
        if token:
            h["Authorization"] = "Bearer " + token
        return h

    def sid_get(self, sid):
        if sid is None:
            return None
        v = self.sid_names.get(sid.lower())
        if v is None and self.sid_store is not None:  # the persistent SID table (hub.db sid_users)
            v = self.sid_store.label(sid)
        return v

    def sid_add(self, sid, label):
        if sid and label and sid.lower() not in self.sid_names:
            self.sid_names[sid.lower()] = label

    async def get_json(self, server, token, path_and_query):
        last = None
        for attempt in range(1, 4):
            try:
                async with self._client(server) as c:
                    res = await asyncio.wait_for(c.get(combine(server, path_and_query), headers=self.headers(token)), 45)
                payload = res.text
                if res.status_code >= 300:
                    raise HorizonError(extract_error(payload) or f"Horizon GET failed ({res.status_code}) for {path_and_query}")
                if not payload.strip():
                    return []
                return json.loads(payload)
            except HorizonError:
                raise
            except Exception as ex:  # noqa: BLE001
                if transient(ex) and attempt < 3:
                    last = ex
                    log.warning("Horizon GET transient failure attempt %s for %s: %s", attempt, path_and_query, ex)
                    await asyncio.sleep(0.5)
                    continue
                raise HorizonError(str(ex) or type(ex).__name__) from ex
        raise HorizonError(str(last) if last else f"Horizon GET failed for {path_and_query}")

    async def get_paged(self, server, token, path, size, max_pages):
        """Horizon REST page/size until exhausted. A server that caps the page below the asked size (a round 100 / 200 /
        250 / 500 / 1000 page) is read on with that page size instead of stopping after its first page; a server that ignores
        the page number (the same first row again) stops the loop."""
        raw, cap, first = [], size, None
        for page in range(1, max_pages + 1):
            sep = "&" if "?" in path else "?"
            try:
                batch = await self.get_json(server, token, f"{path}{sep}page={page}&size={size}")
            except HorizonError as ex:
                m = str(ex).lower()
                if "no more records" in m or "paginate" in m:
                    break
                raise
            items = as_array(batch)
            if not items:
                break
            head = items[0].get("id") if isinstance(items[0], dict) else None
            if page > 1 and head is not None and head == first:
                break
            if page == 1:
                first = head
                if len(items) < size and len(items) in SERVER_PAGE_CAPS:
                    cap = len(items)
            raw.extend(items)
            if len(items) < cap:
                break
        return raw

    async def post_action(self, server, token, path, body, what, method="POST"):
        if not self.actions_enabled:
            raise ActionsDisabled("Help desk actions are turned off on this server (Settings › General).")
        async with self._client(server) as c:
            res = await c.request(method, combine(server, path), headers=self.headers(token), json=body)
        payload = res.text
        if res.status_code >= 300:
            raise HorizonError(extract_error(payload) or f"{what} failed ({res.status_code})")
        if not payload.strip():
            return {"ok": True}
        return json.loads(payload)

    async def _cert_cn(self, server):
        """Leaf certificate CN for server (cached), used as SNI / Host after HTTP 421."""
        from ..monitoring.tlscert import cert_cn_expiry
        u = urllib.parse.urlparse(server or "")
        key = (u.hostname or "").lower(), u.port or 443
        cache = self.__dict__.setdefault("_cn", {})
        if key not in cache:
            info = await cert_cn_expiry(key[0], key[1]) if key[0] else None
            cache[key] = (info or {}).get("cn")
        return cache[key]

    async def _login_post(self, server, domain, username, password, *, host=None, sni=None):
        headers = {"Accept": "application/json"}
        kw: dict[str, Any] = {}
        if host:
            headers["Host"] = host
        if sni:
            kw["extensions"] = {"sni_hostname": sni}
        async with self._client(server) as c:
            return await c.post(combine(server, "/rest/login"), headers=headers,
                                json={"domain": domain, "username": username, "password": password}, **kw)

    async def _login_misdirected(self, server, domain, username, password):
        """One retry with SNI / Host = certificate CN (same as Reach GET)."""
        cn = await self._cert_cn(server)
        u = urllib.parse.urlparse(server or "")
        if not cn or cn.startswith("*") or cn.lower() == (u.hostname or "").lower():
            return None
        host = cn + (f":{u.port}" if u.port and u.port != 443 else "")
        try:
            return await self._login_post(server, domain, username, password, host=host, sni=cn)
        except Exception as ex:  # noqa: BLE001
            log.warning("Horizon login retry with certificate name failed for %s: %s", server, ex)
            return None

    # ---------------------------------------------------------------- sign-in
    async def login(self, server, domain, username, password):
        good, doc, error = await self.login_tokens(server, domain, username, password)
        return good, (doc or {}).get("access_token"), error

    async def login_tokens(self, server, domain, username, password):
        """(ok, {access_token, refresh_token}, error). The refresh token keeps a signed-in admin's Help Desk login alive."""
        u = urllib.parse.urlparse(server or "")
        if u.scheme.lower() != "https" or not u.netloc:
            return False, None, "Connection Server URL must be HTTPS."
        last = None
        for attempt in range(1, 4):
            try:
                res = await self._login_post(server, domain, username, password)
                if res.status_code == 421:  # misdirected request
                    res = await self._login_misdirected(server, domain, username, password) or res
                    if res.status_code == 421:
                        return False, None, "Name doesn't match the server certificate; use the FQDN"
                payload = res.text
                if res.status_code >= 300:
                    return False, None, extract_error(payload) or f"Login failed ({res.status_code})."
                doc = json.loads(payload) if payload.strip() else {}
                tok = doc.get("access_token") if isinstance(doc, dict) else None
                if not isinstance(tok, str) or not tok.strip():
                    return False, None, "Login response did not include an access token."
                ref = doc.get("refresh_token")
                return True, {"access_token": tok, "refresh_token": ref if isinstance(ref, str) and ref.strip() else None}, None
            except Exception as ex:  # noqa: BLE001
                if transient(ex) and attempt < 3:
                    last = ex
                    await asyncio.sleep(0.75)
                    continue
                return False, None, str(ex) or type(ex).__name__
        return False, None, str(last) if last else "Login failed after retries."

    async def logout(self, server, token, refresh_token=None):
        body = json.dumps({"refresh_token": refresh_token}).encode() if refresh_token else b"{}"
        try:
            async with self._client(server) as c:
                await asyncio.wait_for(c.post(combine(server, "/rest/logout"), headers={**self.headers(token), "Content-Type": "application/json"}, content=body), 5)
        except Exception as ex:  # noqa: BLE001
            log.debug("Horizon logout best-effort failed: %s", type(ex).__name__)

    async def refresh(self, server, refresh_token):
        """New access token from a refresh token, or None (expired / revoked)."""
        try:
            async with self._client(server) as c:
                res = await asyncio.wait_for(c.post(combine(server, "/rest/refresh"), headers={"Accept": "application/json"},
                                                    json={"refresh_token": refresh_token}), 15)
            if res.status_code >= 300:
                return None
            doc = json.loads(res.text) if res.text.strip() else {}
            tok = doc.get("access_token") if isinstance(doc, dict) else None
            return tok if isinstance(tok, str) and tok.strip() else None
        except Exception as ex:  # noqa: BLE001
            log.debug("Horizon token refresh failed: %s", type(ex).__name__)
            return None

    # ---------------------------------------------------------------- SID names
    def warm_from_disk(self):
        if self.sid_names or self._warmed_disk:
            return
        self._warmed_disk = True
        try:
            base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), ".config")
            path = os.path.join(product_dir(base), "ad-cache.json")
            if not os.path.isfile(path):
                return
            with open(path, encoding="utf-8-sig") as f:
                doc = json.load(f)
            entries = doc.get("entries") if isinstance(doc, dict) else None

            def lab(u):
                return rs(u, "login_name") or rs(u, "name") or rs(u, "display_name")

            def ingest(u):
                if isinstance(u, dict) and not blank(lab(u)) and not blank(rs(u, "id")):
                    self.sid_add(rs(u, "id"), lab(u))
            if isinstance(entries, list):
                for e in entries:
                    if not isinstance(e, dict):
                        continue
                    ingest(e.get("user") or e.get("User"))
                    key = e.get("key")
                    if isinstance(key, str) and "||" in key and isinstance(e.get("user"), dict):
                        sid = key[key.rfind("||") + 2:]
                        if sid.strip() and not blank(lab(e["user"])):
                            self.sid_add(sid, lab(e["user"]))
            elif isinstance(entries, dict):
                for k, e in entries.items():
                    u = (e.get("user") or e.get("User")) if isinstance(e, dict) else None
                    ingest(u)
                    sid = k[k.rfind("||") + 2:] if "||" in k else k
                    if isinstance(u, dict) and not blank(lab(u)):
                        self.sid_add(sid, lab(u))
        except Exception as ex:  # noqa: BLE001
            log.debug("AD cache warm skipped: %s", ex)

    def cached_person(self, sid):
        e = self.ad_person_cache.get(sid.lower())
        if not e:
            return False, None
        if time.time() - e[1] > 24 * 3600:
            self.ad_person_cache.pop(sid.lower(), None)
            return False, None
        return True, e[0]

    def put_person(self, sid, p):
        self.ad_person_cache[sid.lower()] = (p, time.time())
        label = p["loginName"] or p["name"] or p["displayName"]
        if not blank(p["id"]) and not blank(label):
            self.sid_add(p["id"], label)
            if self.sid_store is not None and not p["group"]:  # a lookup the app already made is kept too
                self.sid_store.learn(p["id"], p["loginName"] or label, None, p["displayName"], p["domain"])

    async def resolve_ad_principal(self, server, token, sid):
        hit, cached = self.cached_person(sid)
        if hit and cached is not None:
            return cached
        try:
            item = await self.get_json(server, token, f"/rest/external/v1/ad-users-or-groups/{esc(sid)}")
            if isinstance(item, dict):
                p = map_person(item)
                self.put_person(sid, p)
                return p
        except Exception as ex:  # noqa: BLE001
            log.debug("AD principal GET by id failed %s: %s", sid, ex)
        try:
            f = json.dumps({"type": "Equals", "name": "id", "value": sid}, separators=(",", ":"))
            batch = await self.get_json(server, token, f"/rest/external/v1/ad-users-or-groups?filter={esc(f)}&page=1&size=5")
            for item in as_array(batch):
                p = map_person(item)
                if ieq(p["id"], sid):
                    self.put_person(sid, p)
                    return p
        except Exception as ex:  # noqa: BLE001
            log.debug("AD principal filter resolve failed %s: %s", sid, ex)
        return None

    async def warm_missing_sids(self, server, token, sids, max_resolve=100):
        self.warm_from_disk()
        seen, missing = set(), []
        for s in sids:
            if blank(s) or not s.upper().startswith("S-1-") or self.sid_get(s) is not None or s.lower() in seen:
                continue
            seen.add(s.lower())
            missing.append(s)
        missing = missing[:max(0, min(500, max_resolve))]
        if not missing:
            return
        gate = asyncio.Semaphore(12)

        async def one(sid):
            async with gate:
                try:
                    await self.resolve_ad_principal(server, token, sid)
                except Exception as ex:  # noqa: BLE001
                    log.debug("SID warm failed %s: %s", sid, ex)
        await asyncio.gather(*(one(s) for s in missing))

    # ---------------------------------------------------------------- sessions
    def map_session(self, item, name_by_sid, local_pod=True, pod_id=None, pod_name=None):
        user_id = rs(item, "user_id") or rs(item, "broker_user_id")
        user_name = name_by_sid.get(user_id.lower()) if user_id else None
        if user_name is None:
            user_name = first(rs(item, "user_name"), rs(item, "namespaced_user_name"), user_id)
        apps = ra(item, "application_names")
        desktop = ", ".join(apps) if apps else first(rs(item, "desktop_name"), rs(item, "name"))
        farm_id, rds_id, pool_id = rs(item, "farm_id"), rs(item, "rds_server_id"), rs(item, "desktop_pool_id")
        remote = (not local_pod) or rb(item, "brokered_remotely") is True or rb(item, "resourced_remotely") is True
        return M.Session(
            id=rs(item, "id") or "", userName=user_name, userId=user_id, desktopName=desktop,
            machineName=first(rs(item, "machine_name"), rs(item, "machine_or_rds_server_name"), rds_id),
            poolName=first(rs(item, "desktop_pool_name"), rs(item, "farm_name"), farm_id),
            sessionState=first(rs(item, "session_state"), rs(item, "state")),
            sessionType=first(rs(item, "session_type"), rs(item, "type")),
            clientName=first(rs(item, "client_data", "name"), rs(item, "client_name")),
            agentVersion=rs(item, "agent_version"),
            startTime=horizon_time(rs(item, "start_time")),
            disconnectTime=horizon_time(first(rs(item, "disconnect_time"), rs(item, "disconnected_time"))),
            brokeringTime=horizon_time(first(rs(item, "last_session_time"), rs(item, "brokered_time"))),
            podName=pod_name, podId=pod_id, isRemote=remote, farmId=farm_id, rdsServerId=rds_id, desktopPoolId=pool_id,
            globalEntitlement=None, protocol=first(rs(item, "session_protocol"), rs(item, "protocol")),
            duration=friendly_duration(rs(item, "last_session_duration_ms")), idle=friendly_duration(rs(item, "idle_duration")),
            clientAddress=first(rs(item, "client_data", "address"), rs(item, "client_address")),
            clientVersion=first(rs(item, "client_data", "version"), rs(item, "client_version")),
            clientOs=first(rs(item, "client_data", "type"), rs(item, "client_type")),
            # Horizon inventory often puts the UAG name only in domain_name (no host_name/name). Use it for gatewayHost so UAG Sessions match.
            gatewayHost=first(rs(item, "security_gateway_data", "host_name"), rs(item, "security_gateway_data", "name"),
                              rs(item, "gateway_name"), rs(item, "security_gateway_data", "domain_name")),
            gatewayAddress=first(rs(item, "security_gateway_data", "address"), rs(item, "security_gateway_data", "ip_address")),
            gatewayLocation=rs(item, "security_gateway_data", "location"), gatewayDomain=rs(item, "security_gateway_data", "domain_name"),
            machineId=rs(item, "machine_id"))

    async def get_sessions(self, server, token, include_cpa, pod_auth=None):
        raw = await self.get_paged(server, token, "/rest/inventory/v1/sessions", 500, 200)
        sids = [s for s in ((rs(i, "user_id") or rs(i, "broker_user_id")) for i in raw) if not blank(s)]
        self.warm_from_disk()
        await self.warm_missing_sids(server, token, sids, 300)
        name_by_sid = {s.lower(): self.sid_get(s) for s in sids if self.sid_get(s) is not None}
        results = [self.map_session(i, name_by_sid) for i in raw]
        results = await self.enrich_sessions(server, token, results)
        if include_cpa:
            remote = (await self.fan_out_prefer_direct(server, token, name_by_sid, pod_auth) if pod_auth
                      else await self.fan_out_global(server, token, name_by_sid))
            seen = {r["id"].lower() for r in results}
            for r in remote:
                if blank(r["id"]) or r["id"].lower() in seen:
                    continue
                seen.add(r["id"].lower())
                results.append(r)
        from .user_sessions import remember
        remember(results, "all" if include_cpa else "local")  # the user view answers from this at once, then reads live
        return results

    NAME_MAP_S = 300

    async def id_name_map(self, server, token, candidates):
        """Id -> name for farms / RDS hosts / pools. Kept NAME_MAP_S per server (names rarely change; sessions stay live)."""
        cache = self.__dict__.setdefault("name_maps_cache", {})
        key = ((server or "").lower(), tuple(candidates))
        hit = cache.get(key)
        if hit is not None and time.monotonic() - hit[0] < self.NAME_MAP_S:
            return hit[1]
        m = await self._id_name_map(server, token, candidates)
        if m:
            cache[key] = (time.monotonic(), m)
        return m

    async def _id_name_map(self, server, token, candidates):
        m = {}
        for path in candidates:
            try:
                for item in await self.get_paged(server, token, path, 500, 200):
                    i, n = rs(item, "id"), rs(item, "name") or rs(item, "display_name")
                    if not blank(i) and not blank(n):
                        m[i.lower()] = n
                if m:
                    return m
            except Exception as ex:  # noqa: BLE001
                log.debug("Name-map candidate failed %s: %s", path, ex)
        return m

    async def enrich_sessions(self, server, token, sessions):
        if not sessions:
            return sessions
        farm = await self.id_name_map(server, token, ["/rest/inventory/v3/farms", "/rest/inventory/v2/farms", "/rest/inventory/v1/farms"])
        rds = await self.id_name_map(server, token, ["/rest/inventory/v2/rds-servers", "/rest/inventory/v1/rds-servers"])
        pool = await self.id_name_map(server, token, ["/rest/inventory/v1/desktop-pools"])
        for s in sessions:
            if s["isRemote"]:
                continue
            if not blank(s["rdsServerId"]) and s["rdsServerId"].lower() in rds:
                s["machineName"] = rds[s["rdsServerId"].lower()]
            if not blank(s["farmId"]) and s["farmId"].lower() in farm:
                s["poolName"] = farm[s["farmId"].lower()]
            elif not blank(s["desktopPoolId"]) and s["desktopPoolId"].lower() in pool:
                s["poolName"] = pool[s["desktopPoolId"].lower()]
        return sessions

    async def remote_pods(self, server, token, pod_auth=None):
        try:
            cpa = await self.get_cpa_federation(server, token)
        except Exception as ex:  # noqa: BLE001
            if not pod_auth:
                raise
            log.debug("CPA federation unreadable on %s: %s", server, ex)
            cpa = {"localPodId": None, "pods": []}
        lid = cpa["localPodId"]
        pods = [p for p in cpa["pods"] if not p["localPod"] and (lid is None or not ieq(p["id"], lid))]
        local = next((p["id"] for p in cpa["pods"] if p["localPod"]), None) or lid
        return pods + extra_pods(cpa["pods"], pod_auth, local)

    async def fan_out_global(self, server, token, name_by_sid):
        out = []
        try:
            pods = await self.remote_pods(server, token)
            gate = asyncio.Semaphore(fanout_limit())

            async def one(p):
                async with gate:
                    return await self.global_sessions_for_pod(server, token, p, name_by_sid, 5000)
            for batch in await asyncio.gather(*(one(p) for p in pods)):
                for r in batch:
                    out.append(r)
                    if len(out) >= 5000:
                        return out
        except Exception as ex:  # noqa: BLE001
            log.warning("CPA fan-out failed; local sessions only: %s", ex)
        return out

    async def global_sessions_for_pod(self, server, token, pod, name_by_sid, max_rows):
        lst = []
        for page in range(1, 26):
            if len(lst) >= max_rows:
                break
            try:
                items = as_array(await self.get_json(server, token, f"/rest/inventory/v1/global-sessions?pod_id={esc(pod['id'])}&page={page}&size=200"))
                if not items:
                    break
                for item in items:
                    lst.append(self.map_session(item, name_by_sid, False, pod["id"], pod["name"] or pod["id"]))
                    if len(lst) >= max_rows:
                        break
                if len(items) < 200:
                    break
            except Exception as ex:  # noqa: BLE001
                log.debug("CPA global-sessions failed for pod %s: %s", pod["id"], ex)
                break
        return lst

    async def fan_out_prefer_direct(self, local_server, local_token, name_by_sid, pod_auth):
        out = []
        try:
            pods = await self.remote_pods(local_server, local_token, pod_auth)
            gate = asyncio.Semaphore(fanout_limit())

            async def one(p):
                async with gate:
                    a = ci(pod_auth, p["id"])
                    if a and ieq(a.auth_state, "authed") and not blank(a.access_token) and not blank(a.base_url):
                        try:
                            raw = await self.get_paged(a.base_url, a.access_token, "/rest/inventory/v1/sessions", 500, 200)
                            return [self.map_session(i, name_by_sid, False, p["id"], p["name"] or p["id"]) for i in raw][:5000]
                        except Exception as ex:  # noqa: BLE001
                            log.debug("OnPod direct failed for %s; falling back: %s", p["id"], ex)
                    if p.get("direct"):
                        return []
                    return await self.global_sessions_for_pod(local_server, local_token, p, name_by_sid, 5000)
            for batch in await asyncio.gather(*(one(p) for p in pods)):
                for r in batch:
                    out.append(r)
                    if len(out) >= 5000:
                        return out
        except Exception as ex:  # noqa: BLE001
            log.warning("CPA fan-out (prefer-direct) failed: %s", ex)
        return out

    # ---------------------------------------------------------------- CPA
    async def get_cpa_federation(self, server, token):
        guid = name = local_id = status = None
        try:
            cpa = await self.get_json(server, token, "/rest/federation/v1/cpa")
            guid, name, local_id, status = rs(cpa, "guid"), rs(cpa, "name"), rs(cpa, "local_pod_id"), rs(cpa, "local_connection_server_status")
        except Exception as ex:  # noqa: BLE001
            log.debug("CPA federation probe failed: %s", ex)
        pods = []
        try:
            for item in as_array(await self.get_json(server, token, "/rest/federation/v1/pods")):
                pid = rs(item, "id") or ""
                if blank(pid):
                    continue
                is_local = rb(item, "local_pod") is True
                pods.append(M.CpaPod(pid, rs(item, "name"), rs(item, "site_id"), is_local, rs(item, "description")))
                if is_local and blank(local_id):
                    local_id = pid
        except Exception as ex:  # noqa: BLE001
            log.debug("CPA pods probe failed: %s", ex)
        if pods:  # site names come from the federation, not from configuration
            try:
                names = {rs(x, "id"): rs(x, "name") for x in as_array(await self.get_json(server, token, "/rest/federation/v1/sites"))}
                for p in pods:
                    if p.get("siteId") in names:
                        p["siteName"] = names[p["siteId"]]
            except Exception as ex:  # noqa: BLE001
                log.debug("CPA sites probe failed: %s", ex)
        return M.CpaFederation(guid, name, local_id, status, pods)

    async def get_pod_endpoints(self, server, token, pod_id):
        """The Connection Servers (pod endpoints) of one federation pod. None when Horizon doesn't return them."""
        try:
            out = []
            for x in as_array(await self.get_json(server, token, f"/rest/federation/v1/pods/{pod_id}/endpoints")):
                n = rs(x, "name")
                if not blank(n):
                    out.append({"name": n, "address": rs(x, "server_address")})
            return out
        except Exception as ex:  # noqa: BLE001
            log.debug("Pod endpoints unreadable on %s: %s", server, ex)
            return None

    async def resolve_local_pod(self, server, token):
        try:
            for item in as_array(await self.get_json(server, token, "/rest/federation/v1/pods")):
                if rb(item, "local_pod") is True:
                    return rs(item, "id"), rs(item, "name") or rs(item, "display_name")
        except Exception as ex:  # noqa: BLE001
            log.debug("ResolveLocalPodOnBroker failed: %s", ex)
        return None, None

    async def login_cpa_pod(self, broker_url, domain, username, password, pod_id, pod_name):
        """Returns (CpaPodLoginResponse, access_token or None)."""
        ok, token, error = await self.login(broker_url, domain, username, password)
        base = broker_url.rstrip("/")
        if not ok or blank(token):
            kind = "unknown" if blank(error) else ("auth" if AUTH_FAIL.search(error) else "network")
            readable = ("Peer OnPod login failed." if blank(error) else
                        f"Peer OnPod authentication failed: {error}" if kind == "auth" else f"Peer OnPod login failed ({kind}): {error}")
            return M.CpaPodLoginResponse(False, pod_id, pod_name, base, "error", kind, 0, readable, None, None), None
        rid, rname = await self.resolve_local_pod(broker_url, token)
        return M.CpaPodLoginResponse(True, pod_id, pod_name or rname, base, "authed", None, 200, None, rid, rname), token

    async def get_cpa_federation_with_auth(self, server, token, pod_auth, url_overrides):
        fed = await self.get_cpa_federation(server, token)
        pods = []
        for p in with_extra_pods(fed["pods"], pod_auth, fed.get("localPodId")):
            state, err, url = ("local" if p["localPod"] else "delegated"), None, ci(url_overrides, p["id"])
            a = ci(pod_auth, p["id"])
            if a:
                state, err = a.auth_state, a.error_message
                url = url or a.base_url
            pods.append({**p, "authState": state, "brokerUrl": url, "authError": err})
        return {**fed, "pods": pods}
