"""People, entitlements, inventory, session detail and gated actions."""
from __future__ import annotations

import asyncio
import json
import logging
import time

from . import models as M
from .client import APP_POOL_PATHS, ClientBase, esc
from .helpers import extract_screenconnect_guid, maint, map_person
from .slow import build_slow_session_report
from .util import as_array, blank, ieq, ra, ri, rs

log = logging.getLogger("hhd.horizon")
AD_PATHS = ["/rest/external/v1/ad-users-or-groups", "/rest/inventory/v1/ad-users-or-groups"]


def _num(item, name, kind):
    if not isinstance(item, dict) or name not in item:
        return None
    v = item[name]
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if kind == "long":
        return int(v) if float(v).is_integer() else None
    return float(v)


# ScreenConnect host-page deep links: #Access/{group}/{filter}/{sessionID}/{command}/{argument}. An empty group lets
# ScreenConnect pick a group the signed-in host can see; commands need the session ID. There is no direct Backstage link,
# JoinWithOptions opens the dialog where [Backstage] is picked.
SC_TABS = ("General", "Timeline", "Messages", "Commands", "Notes")


def screenconnect_links(base_url, guid, machine_name, group="All Machines"):
    root = (base_url or "").rstrip("/")
    if blank(root):
        return None
    if not blank(guid):
        host = f"{root}/Host#Access///{guid}"
        links = {"join": f"{host}/Join", "backstage": f"{host}/JoinWithOptions", **{t.lower(): f"{host}/Select/{t}" for t in SC_TABS}}
        return M.ScreenConnectLaunch("guid", links["join"], guid, machine_name, links)
    if not blank(machine_name):
        url = f"{root}/Host#Access/{esc(group or 'All Machines')}/{esc(machine_name.strip())}"
        return M.ScreenConnectLaunch("search", url, None, machine_name, {"search": url})
    return None


def path_kind(h):
    """external / internal from security_gateway_data.location; a gateway with no location is 'gateway'; none is 'direct'."""
    loc = (h.get("gatewayLocation") or "").strip().upper()
    if loc.startswith("EXTERNAL"):
        return "external"
    if loc.startswith("INTERNAL"):
        return "internal"
    has_gw = any(not blank(h.get(k)) for k in ("gatewayHost", "gatewayAddress", "gatewayDomain"))
    return "gateway" if has_gw else "direct"


_PATH_LABEL = {"external": "External via UAG", "internal": "Internal via UAG", "gateway": "Via UAG", "direct": "Direct (no gateway)"}


def build_connectivity(h, server=None):
    """Connection path facts only (client, gateway, Connection Server, desktop); no guesses."""
    from urllib.parse import urlparse
    proto = h.get("protocol")
    kind = path_kind(h)
    gw = h.get("gatewayDomain") or h.get("gatewayHost") or h.get("gatewayAddress")
    cs = None
    if server:
        try:
            cs = urlparse(server if "://" in str(server) else "https://" + str(server)).hostname
        except ValueError:
            cs = None
    hops = [h.get("clientName") or h.get("clientAddress"), gw, cs, h.get("machineName") or h.get("desktopName")]
    summary = " → ".join(x for x in hops if not blank(x)) or None
    return M.SessionConnectivity(summary, h.get("clientName"), h.get("clientAddress"), h.get("clientOs"), h.get("clientVersion"), proto,
                                 h.get("gatewayHost"), h.get("gatewayAddress"), _PATH_LABEL[kind], pathKind=kind,
                                 gatewayLocation=h.get("gatewayLocation"), gatewayDomain=h.get("gatewayDomain"), connectionServer=cs,
                                 podName=h.get("podName"), agentVersion=h.get("agentVersion"), sessionType=h.get("sessionType"))


#: login, display name, first / last name and email (Horizon's AD users-or-groups filter fields).
PEOPLE_FIELDS = ("login_name", "name", "display_name", "first_name", "last_name", "email")


class PeopleMixin(ClientBase):
    async def _search(self, server, token, query, max_results, groups):
        q = (query or "").strip()
        if not q:
            return []
        size = max(1, min(200, max_results))
        # A DOMAIN\sam or UPN query searches the SAM part; cache per query for 10 minutes (read-only AD lookups).
        if "\\" in q:
            q = q.split("\\", 1)[1]
        key = (bool(groups), q.lower(), size)
        cache = self.__dict__.setdefault("_people_cache", {})
        hit = cache.get(key)
        if hit and time.monotonic() - hit[0] < 600:
            return [dict(p) for p in hit[1]][:max_results]
        seen, results = set(), []
        for field in PEOPLE_FIELDS:
            fj = json.dumps({"type": "Contains", "name": field, "value": q}, separators=(",", ":"))
            for path in AD_PATHS:
                try:
                    batch = await self.get_json(server, token, f"{path}?filter={esc(fj)}&page=1&size={size}&group_only={'true' if groups else 'false'}")
                    for item in as_array(batch):
                        p = map_person(item)
                        if groups:
                            p["group"] = True
                        if blank(p["id"]) or p["id"].lower() in seen:
                            continue
                        seen.add(p["id"].lower())
                        results.append(p)
                        if len(results) >= max_results:
                            cache[key] = (time.monotonic(), [dict(x) for x in results])
                            return results
                    break
                except Exception as ex:  # noqa: BLE001
                    log.debug("AD search failed path=%s field=%s: %s", path, field, ex)
        cache[key] = (time.monotonic(), [dict(x) for x in results])
        return results

    async def search_people(self, server, token, query, max_results):
        return await self._search(server, token, query, max_results, False)

    async def search_groups(self, server, token, query, max_results):
        return await self._search(server, token, query, max_results, True)

    # ------------------------------------------------------------ entitlements
    async def get_person_entitlements(self, server, token, person, group_sids):
        gl, gseen = [], set()
        for g in group_sids or []:
            if blank(g) or g.upper().startswith("DN:") or g.lower() in gseen:
                continue
            gseen.add(g.lower())
            gl.append(g)
        key = f"{server}|{person['id']}|{','.join(sorted(gl, key=str.lower))}"
        hit = self.ent_result_cache.get(key)
        if hit and time.time() - hit[1] <= 180:
            return hit[0]
        out, seen = [], set()
        pid = person["id"]
        await self._collect(server, token, pid, gl, "desktop", ["/rest/entitlements/v1/desktop-pools", "/rest/external/v1/desktop-entitlements", "/rest/inventory/v1/desktop-entitlements"], out, seen)
        await self._collect(server, token, pid, gl, "application", ["/rest/entitlements/v1/application-pools", "/rest/external/v1/application-entitlements", "/rest/inventory/v1/application-entitlements"], out, seen)
        if gl:
            await self._collect(server, token, pid, gl, "global-desktop", ["/rest/entitlements/v1/global-desktop-entitlements", "/rest/external/v1/global-desktop-entitlements", "/rest/inventory/v1/global-desktop-entitlements"], out, seen, True)
            await self._collect(server, token, pid, gl, "global-application", ["/rest/entitlements/v1/global-application-entitlements", "/rest/external/v1/global-application-entitlements", "/rest/inventory/v1/global-application-entitlements"], out, seen, True)
        await self._enrich_ent_names(server, token, out)
        self.ent_result_cache[key] = (out, time.time())
        return out

    async def _collect(self, server, token, pid, groups, kind, candidates, sink, seen, prefer_group=False):
        for path in candidates:
            try:
                items = as_array(await self.get_json(server, token, path + "?page=1&size=1000"))
                for item in items:
                    ids = ra(item, "ad_user_or_group_ids") or ra(item, "ad_users_or_groups")
                    if not ids:
                        continue
                    direct = not prefer_group and any(ieq(i, pid) for i in ids)
                    matched = None
                    if not direct:
                        matched = next((g for g in groups if any(ieq(i, g) for i in ids)), None)
                        if matched is None:
                            continue
                    eid = rs(item, "id") or ""
                    if blank(eid):
                        continue
                    k = (kind + "|" + eid + "|" + ("direct" if direct else matched)).lower()
                    if k in seen:
                        continue
                    seen.add(k)
                    rid = rs(item, "desktop_pool_id") or rs(item, "application_pool_id") or rs(item, "global_entitlement_id") or rs(item, "resource_id")
                    tail = rs(item, "desktop_pool_name") or rs(item, "application_pool_name") or rs(item, "global_entitlement_name")
                    nm = rs(item, "name") or rs(item, "display_name") or tail
                    dn = rs(item, "display_name") or rs(item, "name") or tail
                    sink.append(M.Entitlement(kind, rid if not blank(rid) else eid, nm, dn, direct, path, None if direct else matched))
                return
            except Exception as ex:  # noqa: BLE001
                log.debug("Entitlement candidate failed %s: %s", path, ex)

    async def _enrich_ent_names(self, server, token, rows):
        if not rows:
            return
        if not any(blank(s["displayName"]) or blank(s["name"]) or ieq(s["displayName"], s["id"]) or ieq(s["name"], s["id"]) for s in rows):
            return
        mk = server.rstrip("/")
        hit = self.ent_maps_cache.get(mk)
        if hit and time.time() - hit[3] <= 600:
            desk, app, ge = hit[0], hit[1], hit[2]
        else:
            desk, app, ge = {}, {}, {}
            try:
                for p in await self.get_desktop_pools(server, token):
                    lab = p["displayName"] or p["name"]
                    if not blank(p["id"]) and not blank(lab):
                        desk[p["id"].lower()] = lab
            except Exception as ex:  # noqa: BLE001
                log.debug("desk pool map failed: %s", ex)
            try:
                for p in await self.get_application_pools(server, token):
                    lab = p["displayName"] or p["name"]
                    if not blank(p["id"]) and not blank(lab):
                        app[p["id"].lower()] = lab
            except Exception as ex:  # noqa: BLE001
                log.debug("app pool map failed: %s", ex)
            for paths in (["/rest/config/v1/ge-desktop-entitlements", "/rest/inventory/v1/global-desktop-entitlements", "/rest/external/v1/global-desktop-entitlements"],
                          ["/rest/config/v1/ge-application-entitlements", "/rest/inventory/v1/global-application-entitlements", "/rest/external/v1/global-application-entitlements"]):
                for path in paths:
                    try:
                        for item in as_array(await self.get_json(server, token, path + "?page=1&size=1000")):
                            gid, lab = rs(item, "id"), rs(item, "display_name") or rs(item, "name")
                            if not blank(gid) and not blank(lab):
                                ge[gid.lower()] = lab
                        break
                    except Exception as ex:  # noqa: BLE001
                        log.debug("GE name candidate failed %s: %s", path, ex)
            self.ent_maps_cache[mk] = (desk, app, ge, time.time())
        for s in rows:
            empty = blank(s["displayName"]) and blank(s["name"])
            id_only = ieq(s["displayName"], s["id"]) or ieq(s["name"], s["id"])
            if not empty and not id_only:
                continue
            k = s["id"].lower()
            lab = None
            if s["kind"].lower().startswith("global-"):
                lab = ge.get(k)
            elif s["kind"].lower() == "desktop":
                lab = desk.get(k)
            elif s["kind"].lower() == "application":
                lab = app.get(k)
            if blank(lab):
                lab = ge.get(k) or desk.get(k) or app.get(k)
            if blank(lab):
                continue
            s["name"] = s["name"] if s["name"] is not None else lab
            s["displayName"] = lab

    # ------------------------------------------------------------ inventory
    async def get_desktop_pools(self, server, token):
        from .helpers import map_pool
        raw = await self.get_paged(server, token, "/rest/inventory/v1/desktop-pools", 500, 200)  # every page
        return [map_pool(i) for i in raw]

    async def get_application_pools(self, server, token):
        for path in APP_POOL_PATHS:
            try:
                raw = await self.get_paged(server, token, path, 500, 200)  # every page
                out = []
                for item in raw:
                    en = item.get("enabled") if isinstance(item.get("enabled"), bool) else None
                    out.append(M.AppPool(rs(item, "id") or "", rs(item, "name"), rs(item, "display_name") or rs(item, "name"), rs(item, "farm_id"), rs(item, "executable_path"), en))
                return out
            except Exception as ex:  # noqa: BLE001
                log.debug("Application pools candidate failed %s: %s", path, ex)
        return []

    async def get_farms(self, server, token):
        for path in ("/rest/inventory/v3/farms", "/rest/inventory/v2/farms", "/rest/inventory/v1/farms"):
            try:
                raw = await self.get_paged(server, token, path, 500, 200)  # every page
                out = []
                for item in raw:
                    rds = ri(item, "rds_server_count")
                    if rds is None:
                        rds = ri(item, "number_of_rds_servers")
                    mx = ri(item, "maximum_sessions")
                    if mx is None:
                        mx = ri(item, "max_sessions_count")
                    if mx is None and isinstance(item.get("session_settings"), dict):
                        mx = ri(item["session_settings"], "max_sessions")
                    en = item.get("enabled") if isinstance(item.get("enabled"), bool) else None
                    out.append(M.Farm(rs(item, "id") or "", rs(item, "name"), rs(item, "display_name") or rs(item, "name"), rs(item, "type"), rs(item, "source"), en, rds, mx, rs(item, "description")))
                return out
            except Exception as ex:  # noqa: BLE001
                log.debug("Farms candidate failed %s: %s", path, ex)
        return []

    async def get_machines(self, server, token):
        self.warm_from_disk()
        raw = await self.get_paged(server, token, "/rest/inventory/v1/machines", 1000, 200)  # every page
        sids = [u for i in raw for u in ra(i, "user_ids")]
        await self.warm_missing_sids(server, token, sids, 200)
        pools = {}
        try:
            for p in await self.get_desktop_pools(server, token):
                if not blank(p["id"]):
                    pools[p["id"].lower()] = p["displayName"] or p["name"] or p["id"]
        except Exception as ex:  # noqa: BLE001
            log.debug("pool map for machines failed: %s", ex)
        out = []
        for item in raw:
            uids = ra(item, "user_ids")
            uname = (self.sid_get(uids[0]) or uids[0]) if uids else None
            pid = rs(item, "desktop_pool_id")
            mmd = item.get("managed_machine_data") if isinstance(item.get("managed_machine_data"), dict) else None
            out.append(M.Machine(rs(item, "id") or "", rs(item, "name"), rs(item, "dns_name"), rs(item, "state") or rs(item, "status"),
                                 rs(item, "type"), rs(item, "operating_system"), pid, uname, rs(item, "agent_version"), None,
                                 pools.get(pid.lower()) if pid else None, maint(mmd),
                                 rs(mmd, "host_name") if mmd else None, rs(mmd, "virtual_machine_power_state") if mmd else None))
        return out

    # ------------------------------------------------------------ session detail / processes
    async def get_remote_processes(self, server, token, session_id):
        if blank(session_id):
            raise ValueError("sessionId required")
        batch = await self.get_json(server, token, f"/rest/helpdesk/v1/performance/process?session_id={esc(session_id)}")
        out = []
        for item in _process_items(batch):
            pid = _num(item, "process_id", "long") or _num(item, "pid", "long") or 0
            create = _num(item, "create_time", "long")
            if create is None:
                create = _num(item, "create_time_stamp", "long") or 0
            out.append(M.RemoteProcess(pid, rs(item, "process_name") or rs(item, "name") or rs(item, "processName"), create, _num(item, "cpu", "d"), _num(item, "memory", "d"), _num(item, "disk", "d"),
                                       rs(item, "command_line") or rs(item, "cmd_line") or rs(item, "path"),
                                       rs(item, "user_name") or rs(item, "username") or rs(item, "user")))
        return out

    async def get_slow_session_diagnostic(self, server, token, session_id):
        key = f"{server.rstrip('/').lower()}|{session_id}"
        now = time.time()
        hit = self._diag_cache.get(key)
        if hit and now - hit[0] < 60:
            return hit[1]
        lock = self.__dict__.setdefault("_diag_locks", {}).setdefault(key, asyncio.Lock())
        async with lock:
            now = time.time()
            hit = self._diag_cache.get(key)
            if hit and now - hit[0] < 60:
                return hit[1]
            return await self._read_slow_session_diagnostic(server, token, session_id, key, now)

    async def _read_slow_session_diagnostic(self, server, token, session_id, key, now):
        display = historical = None
        try:
            display = await self.get_json(server, token, f"/rest/helpdesk/v1/performance/display-protocol?session_id={esc(session_id)}")
        except Exception as ex:  # noqa: BLE001
            log.debug("display-protocol failed: %s", ex)
        try:
            historical = await self.get_json(server, token, f"/rest/helpdesk/v1/performance/historical-data?session_id={esc(session_id)}")
        except Exception as ex:  # noqa: BLE001
            log.debug("historical-data failed: %s", ex)
        report = build_slow_session_report(display, historical, int(now * 1000))
        captured = self._diag_history.setdefault(key, [])
        captured[:] = [x for x in captured if now - x[0] <= 15 * 60][-59:]
        captured.append((now, dict(report["values"] or {})))
        for metric in ("latencyMs", "jitterMs", "packetLossPct", "bandwidthKbps", "fps", "cpuPct", "memPct", "diskIops"):
            points = list((report["series"] or {}).get(metric) or [])
            points.extend([int(t * 1000), v.get(metric)] for t, v in captured if v.get(metric) is not None)
            if points:
                report["series"][metric] = [list(x) for x in sorted({(int(x[0]), float(x[1])) for x in points})[-60:]]
        self._diag_cache[key] = (now, report)
        # Bound abandoned sessions as well as samples per active session.
        if len(self._diag_history) > 500:
            keep = sorted(self._diag_history, key=lambda k: self._diag_history[k][-1][0] if self._diag_history[k] else 0, reverse=True)[:500]
            self._diag_history = {k: self._diag_history[k] for k in keep}
            self._diag_cache = {k: v for k, v in self._diag_cache.items() if k in self._diag_history}
        return report

    async def get_session_detail(self, server, token, session_id, hint=None):
        metrics = top = None
        try:
            metrics = await self.get_slow_session_diagnostic(server, token, session_id)
        except Exception as ex:  # noqa: BLE001
            log.debug("session detail metrics failed: %s", ex)
        try:
            procs = await self.get_remote_processes(server, token, session_id)
            top = sorted(procs, key=lambda p: p["cpu"] or 0, reverse=True)[:12]
        except Exception as ex:  # noqa: BLE001
            log.debug("session detail processes failed: %s", ex)
        h = hint or {}
        conn = build_connectivity(h, server)
        return M.SessionDetail(session_id, conn, metrics, top, None)

    def build_screenconnect_launch(self, processes, machine_name, base_url, enabled, group="All Machines"):
        if not enabled or blank(base_url):
            return None
        return screenconnect_links(base_url, extract_screenconnect_guid(processes or []), machine_name, group)

    # ------------------------------------------------------------ gated actions
    async def send_session_message(self, server, token, session_ids, message, severity):
        if not session_ids:
            raise ValueError("sessionIds required")
        if blank(message):
            raise ValueError("message required")
        sev = (severity or "").strip().upper()
        sev = sev if sev in ("WARNING", "ERROR") else "INFO"
        return await self.post_action(server, token, "/rest/inventory/v1/sessions/action/send-message",
                                      {"message": message.strip(), "message_type": sev, "session_ids": list(session_ids)}, "Send message")

    async def end_remote_process(self, server, token, session_id, process_id, create_ts, name):
        if blank(session_id):
            raise ValueError("sessionId required")
        if blank(name):
            raise ValueError("name required")
        await self.post_action(server, token, f"/rest/helpdesk/v1/performance/remote-process/action/end-remote-process?session_id={esc(session_id)}",
                               {"create_time_stamp": create_ts, "name": name, "process_id": process_id}, "End remote process")

    async def invoke_machine_action(self, server, token, verb, machine_ids):
        if (verb or "").lower() not in MACHINE_VERBS:
            raise ValueError("Unsupported machine action: " + str(verb))
        if not machine_ids:
            raise ValueError("machineIds required")
        return await self.post_action(server, token, f"/rest/inventory/v1/machines/action/{verb.lower()}", list(machine_ids), f"Machine {verb}")

    async def invoke_session_action(self, server, token, verb, session_ids, forced=False):
        """Disconnect / logoff / reset / restart on sessions (Horizon inventory v1, body = session id list)."""
        v = (verb or "").lower()
        if v not in SESSION_VERBS:
            raise ValueError("Unsupported session action: " + str(verb))
        if not session_ids:
            raise ValueError("sessionIds required")
        q = "?forced=true" if v == "logoff" and forced else ""
        return await self.post_action(server, token, f"/rest/inventory/v1/sessions/action/{v}{q}", list(session_ids), f"Session {v}")

    async def unassign_machine_users(self, server, token, machine_id, user_ids):
        if blank(machine_id) or not user_ids:
            raise ValueError("machineId and userIds required")
        return await self.post_action(server, token, f"/rest/inventory/v1/machines/{esc(machine_id)}/action/unassign-users", list(user_ids), "Unassign user")

    async def assign_machine_users(self, server, token, machine_id, user_ids):
        """Dedicated machine -> user (body = user SIDs)."""
        if blank(machine_id) or not user_ids:
            raise ValueError("machineId and userIds required")
        return await self.post_action(server, token, f"/rest/inventory/v1/machines/{esc(machine_id)}/action/assign-users", list(user_ids), "Assign user")

    async def change_entitlement(self, server, token, kind, add, resource_id, sids):
        """Add (POST) / remove (DELETE) AD users or groups on a desktop pool, application pool or global entitlement."""
        path = ENTITLEMENT_PATHS.get((kind or "").lower())
        if path is None:
            raise ValueError("kind: desktop, application, global-desktop or global-application")
        if blank(resource_id) or not sids:
            raise ValueError("resource id and user or group SIDs required")
        res = await self.post_action(server, token, path, [{"id": resource_id, "ad_user_or_group_ids": list(sids)}],
                                     "Add entitlement" if add else "Remove entitlement", "POST" if add else "DELETE")
        self.ent_result_cache.clear()
        return res

    async def set_rds_enabled(self, server, token, rds_id, enabled):
        """Enable / disable (drain) one RDS host. The update spec is rebuilt from the host's current settings."""
        if blank(rds_id):
            raise ValueError("rds host id required")
        cur = await self.get_json(server, token, f"/rest/inventory/v1/rds-servers/{esc(rds_id)}")
        spec = {k: cur[k] for k in ("description", "max_sessions_count", "max_sessions_type") if isinstance(cur, dict) and cur.get(k) is not None}
        spec["enabled"] = bool(enabled)
        await self.post_action(server, token, f"/rest/inventory/v1/rds-servers/{esc(rds_id)}", spec, "Enable RDS host" if enabled else "Disable RDS host", "PUT")
        return [{"id": rds_id, "status_code": 200}]


ENTITLEMENT_PATHS = {"desktop": "/rest/entitlements/v1/desktop-pools", "application": "/rest/entitlements/v1/application-pools",
                     "global-desktop": "/rest/entitlements/v1/global-desktop-entitlements",
                     "global-application": "/rest/entitlements/v1/global-application-entitlements"}
SESSION_VERBS = ("disconnect", "logoff", "reset", "restart")
MACHINE_VERBS = ("reset", "recover", "restart", "rebuild", "enter-maintenance-mode", "exit-maintenance-mode")


def action_failures(result):
    """Per-id failures in a Horizon bulk action answer ([{id, status_code, errors: [{error_message}]}]); [] when all passed."""
    out = []
    for r in result if isinstance(result, list) else []:
        if not isinstance(r, dict):
            continue
        code = r.get("status_code") or r.get("statusCode") or 200
        try:
            code = int(code)
        except (TypeError, ValueError):
            code = 200
        if code >= 300:
            msgs = [e.get("error_message") or e.get("errorMessage") or e.get("error_key") for e in (r.get("errors") or []) if isinstance(e, dict)]
            out.append({"id": r.get("id"), "status": code, "error": "; ".join(m for m in msgs if m) or f"HTTP {code}"})
    return out


PROCESS_ARRAYS = ("session_processes", "processes", "process_list", "items", "results")


def _process_items(batch):
    """Horizon's /performance/process shape differs across versions: unwrap the per-process array whichever way it comes."""
    if isinstance(batch, dict):
        for k in PROCESS_ARRAYS:
            v = batch.get(k)
            if isinstance(v, list):
                return v
        for v in batch.values():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                return v
    return as_array(batch)
