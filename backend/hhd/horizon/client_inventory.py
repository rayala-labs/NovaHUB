"""Pool/machine/app detail, audit, infrastructure and the GE group catalog."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from datetime import datetime, timezone

from . import models as M
from .client import APP_POOL_PATHS, ClientBase, HorizonError, esc
from .helpers import (fmt_double, fmt_num, maint, map_application, map_pool, mon_name, mon_status, mon_summary,
                      nested, read_display_protocol, read_int_loose, read_pool_session_policy)
from .util import as_array, blank, first, horizon_time, ieq, ra, rs

VC_MONITOR_PATHS = ["/rest/monitor/v2/virtual-centers", "/rest/monitor/v1/virtual-centers"]
VM_MOREF_KEYS = ("vm_moid", "virtual_machine_moid", "vm_mo_id", "virtual_machine_id", "moid", "mo_ref")

log = logging.getLogger("hhd.horizon")


def _ge_of(p):
    return first(rs(p, "global_entitlement_id"), rs(p, "global_desktop_entitlement_id"), rs(p, "global_desktop_entitlement"))


def _age_of(a):
    return first(rs(a, "global_application_entitlement_id"), rs(a, "global_entitlement_id"), rs(a, "application_global_entitlement_id"))


def _ge_info(ge, gid):
    return M.GeInfo(gid, rs(ge, "name"), first(rs(ge, "display_name"), rs(ge, "name")), rs(ge, "scope"), rs(ge, "default_display_protocol"), rs(ge, "description"))


class InventoryMixin(ClientBase):
    def map_machine(self, item, pool_label):
        uids = ra(item, "user_ids")
        uname = (self.sid_get(uids[0]) or uids[0]) if uids else None
        mmd = item.get("managed_machine_data") if isinstance(item.get("managed_machine_data"), dict) else None
        return M.Machine(rs(item, "id") or "", rs(item, "name"), rs(item, "dns_name"), first(rs(item, "state"), rs(item, "status")),
                         rs(item, "type"), rs(item, "operating_system"), rs(item, "desktop_pool_id"), uname, rs(item, "agent_version"), None,
                         pool_label, maint(mmd), rs(mmd, "host_name") if mmd else None, rs(mmd, "virtual_machine_power_state") if mmd else None,
                         first(rs(item, "operating_system_architecture"), rs(item, "os_architecture")), rs(item, "agent_build_number"),
                         first(rs(mmd, "path"), rs(mmd, "virtual_center_path"), rs(mmd, "vcenter_path")) if mmd else None,
                         rs(item, "pairing_state"), rs(item, "message_security_mode"))

    async def inventory_item(self, server, token, collection, iid):
        try:
            el = await self.get_json(server, token, f"{collection}/{esc(iid)}")
            if isinstance(el, dict):
                got = rs(el, "id")
                if blank(got) or ieq(got, iid):
                    return el
        except Exception as ex:  # noqa: BLE001
            log.debug("inventory item GET failed %s/%s: %s", collection, iid, ex)
        for item in await self.get_paged(server, token, collection, 500, 200):
            if ieq(rs(item, "id"), iid):
                return item
        return None

    async def load_principals(self, server, token, rid, prop, candidates):
        self.warm_from_disk()
        for path in candidates:
            try:
                for item in as_array(await self.get_json(server, token, path + "?page=1&size=1000")):
                    if not ieq(first(rs(item, prop), rs(item, "id"), rs(item, "resource_id")), rid):
                        continue
                    ids = ra(item, "ad_user_or_group_ids") or ra(item, "ad_users_or_groups")
                    if ids:
                        await self.warm_missing_sids(server, token, ids, min(len(ids), 200))
                    lst = [M.EntitlementPrincipal(s, self.sid_get(s), "sid" if s.upper().startswith("S-1-5-") else "principal") for s in ids if not blank(s)]
                    return lst, len(lst)
            except Exception as ex:  # noqa: BLE001
                log.debug("principals candidate failed %s: %s", path, ex)
        return [], 0

    async def pool_capacity(self, server, token, pool_id):
        c = dict(total=0, connected=0, available=0, disconnected=0, maint=0, err=0, prov=0, on=0, off=0, sess=0)
        sample = []
        try:
            for m in await self.get_paged(server, token, "/rest/inventory/v1/machines", 1000, 200):
                if not ieq(rs(m, "desktop_pool_id"), pool_id):
                    continue
                c["total"] += 1
                st = (rs(m, "state") or "").upper()
                if st == "CONNECTED":
                    c["connected"] += 1
                elif st == "AVAILABLE":
                    c["available"] += 1
                elif st == "DISCONNECTED":
                    c["disconnected"] += 1
                elif st.startswith("PROVISIONING") or st.startswith("CUSTOMIZING"):
                    c["prov"] += 1
                elif st.startswith("ERROR"):
                    c["err"] += 1
                power = None
                mmd = m.get("managed_machine_data")
                if isinstance(mmd, dict):
                    power = rs(mmd, "virtual_machine_power_state")
                    im = mmd.get("in_maintenance_mode")
                    if im is True or (isinstance(im, str) and im.lower() == "true"):
                        c["maint"] += 1
                pu = (power or "").upper()
                if pu == "POWERED_ON":
                    c["on"] += 1
                elif pu == "POWERED_OFF":
                    c["off"] += 1
                if len(sample) < 25:
                    u = ra(m, "user_ids")
                    sample.append({"id": rs(m, "id"), "name": first(rs(m, "dns_name"), rs(m, "name")), "state": rs(m, "state"),
                                   "powerState": power, "agentVersion": rs(m, "agent_version"), "userId": u[0] if u else None})
        except Exception as ex:  # noqa: BLE001
            log.debug("pool capacity machines failed: %s", ex)
        try:
            for s in await self.get_paged(server, token, "/rest/inventory/v1/sessions", 500, 200):
                if ieq(rs(s, "desktop_pool_id"), pool_id):
                    c["sess"] += 1
        except Exception as ex:  # noqa: BLE001
            log.debug("pool capacity sessions failed: %s", ex)
        cap = M.PoolCapacity(c["total"], c["connected"], c["available"], c["disconnected"], c["maint"], c["err"], c["prov"], c["on"], c["off"], c["sess"])
        return cap, sample

    async def desktop_ge_context(self, server, token, pool_id, ge_hint):
        gid = ge_hint
        raw = await self.get_paged(server, token, "/rest/inventory/v1/desktop-pools", 500, 200)
        for p in raw:
            if ieq(rs(p, "id"), pool_id):
                gid = gid if gid is not None else _ge_of(p)
                break
        if blank(gid):
            return None, [], "This pool is not linked to a desktop Global Entitlement (or GE id is not visible)."
        info = None
        for path in ("/rest/config/v2/ge-desktop-entitlements", "/rest/config/v1/ge-desktop-entitlements", "/rest/inventory/v1/global-desktop-entitlements",
                     "/rest/external/v1/global-desktop-entitlements", "/rest/entitlements/v1/global-desktop-entitlements"):
            try:
                for ge in as_array(await self.get_json(server, token, path + "?page=1&size=1000")):
                    if ieq(rs(ge, "id"), gid):
                        info = _ge_info(ge, gid)
                        break
                if info:
                    break
            except Exception as ex:  # noqa: BLE001
                log.debug("GE lookup failed %s: %s", path, ex)
        info = info or M.GeInfo(gid, None, None)
        sibs = []
        for p in raw:
            sid = rs(p, "id")
            if blank(sid) or ieq(sid, pool_id) or not ieq(_ge_of(p), gid):
                continue
            dp, _, _ = read_display_protocol(p)
            tm = p.get("total_machine_count")
            total = tm if isinstance(tm, int) and not isinstance(tm, bool) else None
            sibs.append(M.GeSiblingPool(sid, first(rs(p, "display_name"), rs(p, "name")), rs(p, "type"), rs(p, "source"), None, total, dp, rs(p, "description")))
        summary = f"{len(sibs)} other pool(s) share this Global Entitlement." if sibs else "No other pools are members of this Global Entitlement."
        return info, sibs, summary

    async def get_pool_detail(self, server, token, pool_id):
        if blank(pool_id):
            raise ValueError("poolId required")
        item = await self.inventory_item(server, token, "/rest/inventory/v1/desktop-pools", pool_id)
        if item is None:
            raise HorizonError("Pool not found: " + pool_id)
        pool = map_pool(item)
        dp, allowed, html = read_display_protocol(item)
        power, multi, disc, delafter, reset = read_pool_session_policy(item)
        cap, sample = await self.pool_capacity(server, token, pool_id)
        principals, count = await self.load_principals(server, token, pool_id, "desktop_pool_id",
                                                       ["/rest/entitlements/v1/desktop-pools", "/rest/inventory/v1/desktop-entitlements"])
        hint = first(rs(item, "global_entitlement_id"), rs(item, "global_desktop_entitlement_id"))
        ge, sibs, summ = await self.desktop_ge_context(server, token, pool_id, hint)
        return M.PoolDetail(pool, cap, count, dp, allowed, power, pool["sessionType"] or rs(item, "session_type"), multi, disc, delafter, reset, html,
                            (ge["id"] if ge else None) or hint, (first(ge["displayName"], ge["name"]) if ge else None), sample,
                            None,
                            principals, ge, sibs, summ)

    async def get_machine_detail(self, server, token, machine_id):
        if blank(machine_id):
            raise ValueError("machineId required")
        item = await self.inventory_item(server, token, "/rest/inventory/v1/machines", machine_id)
        if item is None:
            raise HorizonError("Machine not found: " + machine_id)
        self.warm_from_disk()
        uids = ra(item, "user_ids")
        if uids:
            await self.warm_missing_sids(server, token, uids, 8)
        label, pid = None, rs(item, "desktop_pool_id")
        if not blank(pid):
            try:
                for p in await self.get_desktop_pools(server, token):
                    if ieq(p["id"], pid):
                        label = p["displayName"] or p["name"]
                        break
            except Exception as ex:  # noqa: BLE001
                log.debug("pool label failed: %s", ex)
        m = self.map_machine(item, label)
        mem = disk = net = vc = vcid = cpus = None
        networks = []
        host, power, mm = m["hostName"], m["powerState"], m["inMaintenanceMode"]
        mmd = item.get("managed_machine_data")
        if isinstance(mmd, dict):
            vc = first(rs(mmd, "path"), rs(mmd, "virtual_center_path"), rs(mmd, "vcenter_path"))
            host = host if host is not None else rs(mmd, "host_name")
            power = power if power is not None else rs(mmd, "virtual_machine_power_state")
            mb = mmd.get("memory_mb")
            if isinstance(mb, (int, float)) and not isinstance(mb, bool) and float(mb).is_integer() and mb > 0:
                mem = f"{fmt_num(mb / 1024.0, '0.#')} GB"
            disk = first(rs(mmd, "disk_space"), rs(mmd, "virtual_disk_capacity"))
            if disk is None:
                # No direct disk size: total of virtual_disks[].capacity_mb.
                caps = [d.get("capacity_mb") for d in (mmd.get("virtual_disks") or []) if isinstance(d, dict)]
                total = sum(v for v in caps if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0)
                if total > 0:
                    disk = f"{fmt_num(total / 1024.0, '0.#')} GB" + (f" ({len(caps)} disks)" if len(caps) > 1 else "")
            raw_nets = mmd.get("network_labels") if isinstance(mmd.get("network_labels"), list) else mmd.get("networks")
            networks = [format_nic(n) for n in (raw_nets if isinstance(raw_nets, list) else [])]
            networks = [n for n in networks if n]
            net = ", ".join(networks) if networks else format_nic(mmd.get("network"))
            vcid = first(rs(mmd, "virtual_center_id"), rs(mmd, "vcenter_id"))
            cpus = next((mmd.get(k) for k in ("cpu_count", "num_cpus", "vcpu_count") if isinstance(mmd.get(k), int) and not isinstance(mmd.get(k), bool)), None)
            if mm is None:
                mm = maint(mmd)
        cs = ra(item, "connection_server_ids") or ra(item, "connection_servers")
        active, sessions = 0, []
        try:
            for s in await self.get_paged(server, token, "/rest/inventory/v1/sessions", 500, 200):
                if ieq(first(rs(s, "machine_id"), rs(s, "machine_or_rds_server_id")), machine_id):
                    active += 1
                    sessions.append(machine_session_row(s, self.sid_get))
        except Exception as ex:  # noqa: BLE001
            log.debug("machine active sessions failed: %s", ex)
        m.update(hostName=host if host is not None else m["hostName"], powerState=power if power is not None else m["powerState"],
                 inMaintenanceMode=mm if mm is not None else m["inMaintenanceMode"], vcenterPath=vc if vc is not None else m["vcenterPath"],
                 agentBuildNumber=first(m["agentBuildNumber"], rs(item, "agent_build_number")),
                 pairingState=first(m["pairingState"], rs(item, "pairing_state")),
                 messageSecurityMode=first(m["messageSecurityMode"], rs(item, "message_security_mode"), rs(item, "message_security_enhanced_mode")))
        moref = first(*(rs(mmd, k) for k in VM_MOREF_KEYS)) if isinstance(mmd, dict) else None
        vcn, vcu = await self.vcenter_identity(server, token, vcid) if vcid else (None, None)
        assigned = [{"id": u, "name": self.sid_get(u) or u} for u in uids if not blank(u)]
        return M.MachineDetail(m, mem, disk, net, cs, active, None, sessions, networks, vcid, cpus, vcn, moref, vcu, assigned)

    async def vcenter_identity(self, server, token, vcid):
        """(FQDN, instance UUID) of a machine's vCenter from Horizon's read-only monitor data; (None, None) when unknown."""
        for path in VC_MONITOR_PATHS:
            try:
                for vc in as_array(await self.get_json(server, token, path)):
                    if ieq(rs(vc, "id"), vcid):
                        d = vc.get("details") if isinstance(vc.get("details"), dict) else {}
                        name = first(rs(vc, "name"), rs(d, "name"), rs(vc, "server_name"), rs(d, "server_name"))
                        return name, first(rs(vc, "instance_uuid"), rs(d, "instance_uuid"), rs(d, "vcenter_instance_uuid"))
                return None, None
            except Exception as ex:  # noqa: BLE001
                log.debug("vCenter identity %s failed: %s", path, ex)
        return None, None

    async def app_age_context(self, server, token, app_id):
        raw = None
        for path in APP_POOL_PATHS:
            try:
                raw = await self.get_paged(server, token, path, 500, 200)
                break
            except Exception as ex:  # noqa: BLE001
                log.debug("app inventory failed %s: %s", path, ex)
        not_part = "This entry is not part of an application Global Entitlement (or sibling pools are not visible to this account)."
        if raw is None:
            return None, [], "Application inventory unavailable for AGE member lookup."
        aid_ge = next((_age_of(a) for a in raw if ieq(rs(a, "id"), app_id)), None)
        if blank(aid_ge):
            return None, [], not_part
        info = None
        for path in ("/rest/config/v1/ge-application-entitlements", "/rest/inventory/v1/global-application-entitlements",
                     "/rest/external/v1/global-application-entitlements", "/rest/entitlements/v1/global-application-entitlements"):
            try:
                for ge in as_array(await self.get_json(server, token, path + "?page=1&size=1000")):
                    if ieq(rs(ge, "id"), aid_ge):
                        info = _ge_info(ge, aid_ge)
                        break
                if info:
                    break
            except Exception as ex:  # noqa: BLE001
                log.debug("AGE lookup failed %s: %s", path, ex)
        info = info or M.GeInfo(aid_ge, None, None)
        members = []
        for a in raw:
            aid = rs(a, "id")
            if blank(aid) or not ieq(_age_of(a), aid_ge):
                continue
            en = a.get("enabled") if isinstance(a.get("enabled"), bool) else None
            members.append(M.AgeMemberPool(aid, rs(a, "display_name"), rs(a, "name"), rs(a, "publisher"), rs(a, "version"), en,
                                           rs(a, "farm_name"), rs(a, "farm_id"), rs(a, "executable_path"), ieq(aid, app_id)))
        if not members:
            return info, members, not_part
        others = max(0, len(members) - 1)
        return info, members, f"{len(members)} application pool{'s' if len(members) != 1 else ''} in this global entitlement ({others} other{'s' if others != 1 else ''})."

    async def get_application_detail(self, server, token, app_id):
        if blank(app_id):
            raise ValueError("applicationId required")
        item = used = None
        for path in APP_POOL_PATHS:
            item = await self.inventory_item_safe(server, token, path, app_id)
            if item is not None:
                used = path
                break
        if item is None:
            raise HorizonError("Application pool not found: " + app_id)
        app = map_application(item)
        dp, _, html = read_display_protocol(item)
        dps = nested(item, "display_protocol_settings") or nested(item, "settings", "display_protocol_settings")
        choose = None
        if dps is not None:
            for k in ("allow_users_to_choose_protocol", "allow_display_protocol_override"):
                if k in dps:
                    choose = dps[k] if isinstance(dps[k], bool) else None
                    break
        principals, count = await self.load_principals(server, token, app_id, "application_pool_id",
                                                       ["/rest/entitlements/v1/application-pools", "/rest/inventory/v1/application-entitlements"])
        cloud = item.get("cloud_managed") if isinstance(item.get("cloud_managed"), bool) else None
        age, members, summ = await self.app_age_context(server, token, app_id)
        return M.AppDetail(app, first(app["description"], rs(item, "description")), first(app["publisher"], rs(item, "publisher")),
                           first(app["version"], rs(item, "version")),
                           first(app["categoryFolderName"], rs(item, "category_folder_name"), rs(item, "category_folder")),
                           first(dp, app["defaultDisplayProtocol"]), choose, html, cloud, count if count > 0 else len(principals), used,
                           None,
                           age, members, summ, principals)

    async def inventory_item_safe(self, server, token, path, iid):
        try:
            return await self.inventory_item(server, token, path, iid)
        except Exception as ex:  # noqa: BLE001
            log.debug("inventory candidate failed %s: %s", path, ex)
            return None

    # ------------------------------------------------------------ audit
    async def get_audit_events(self, server, token, hours, user_sid=None, pod_auth=None, limit=None):
        hours = max(1, min(720, int(hours)))
        # A user's events (filtered by SID on the server) are read in full on every pod, not just the newest 500 overall.
        limit = int(limit or (5000 if not blank(user_sid) else 500))
        until = int(time.time() * 1000)
        since = until - hours * 3600 * 1000
        tc = {"type": "Between", "name": "time", "fromValue": since, "toValue": until}
        f = ({"type": "And", "filters": [tc, {"type": "Equals", "name": "user_id", "value": user_sid.strip()}]} if not blank(user_sid) else tc)
        fj = json.dumps(f, separators=(",", ":"))
        pods = [(server, token, "", "local")]
        if pod_auth:
            try:
                from .client import with_extra_pods
                try:
                    cpa = await self.get_cpa_federation(server, token)
                except Exception as ex:  # noqa: BLE001
                    log.debug("audit: no CPA federation on %s: %s", server, ex)
                    cpa = {"pods": [], "localPodId": None}
                for p in with_extra_pods(cpa["pods"], pod_auth, cpa["localPodId"] or next((x["id"] for x in cpa["pods"] if x["localPod"]), None)):
                    if p["localPod"] or (cpa["localPodId"] is not None and ieq(p["id"], cpa["localPodId"])):
                        continue
                    a = pod_auth.get(p["id"]) or next((v for k, v in pod_auth.items() if ieq(k, p["id"])), None)
                    if not a or not ieq(a.auth_state, "authed") or blank(a.access_token) or blank(a.base_url):
                        continue
                    pods.append((a.base_url, a.access_token, p["id"], a.pod_name or p["name"] or p["id"]))
            except Exception as ex:  # noqa: BLE001
                log.debug("audit CPA discovery failed: %s", ex)
        from ..perf import JOBS

        async def one_pod(srv, tok, pid, label):
            got = []
            try:
                with JOBS.track("Events " + str(label)):
                    for page in range(1, 21):
                        items = as_array(await self.get_json(srv, tok, f"/rest/external/v2/audit-events?page={page}&size=500&filter={esc(fj)}&sort_by=time&order_by=DESC"))
                        if not items:
                            break
                        for it in items:
                            raw_t = rs(it, "time")
                            try:
                                tms = int(raw_t) if raw_t is not None else None
                            except ValueError:
                                tms = None
                            t = horizon_time(raw_t)
                            if t is None and tms is not None:
                                from ..clock import default as _dclock; t = _dclock().format_ms(tms)
                            got.append(M.AuditEvent(rs(it, "id"), t, rs(it, "module"), first(rs(it, "event_type"), rs(it, "type")), rs(it, "severity"),
                                                    first(rs(it, "message"), rs(it, "event_message")),
                                                    first(rs(it, "user_display_name"), rs(it, "user_name"), rs(it, "login_name")),
                                                    first(rs(it, "user_id"), rs(it, "user_sid")), first(rs(it, "machine_name"), rs(it, "machine_dns_name")),
                                                    first(rs(it, "desktop_pool_name"), rs(it, "application_name"), rs(it, "application_pool_name")),
                                                    label, pid or None, tms))
                        if len(items) < 500 or len(got) >= limit:
                            break
            except Exception as ex:  # noqa: BLE001
                log.warning("Audit fan-out failed for pod %s: %s", label, ex)
            return got
        # Pods are read at the same time; the slowest pod sets the wait, not the sum
        merged = [e for part in await asyncio.gather(*(one_pod(*p) for p in pods)) for e in part]

        def unnamed(e):
            n = e["userName"]
            return blank(n) or ieq(n, e["userId"]) or n.upper().startswith("S-1-")
        sids = list({e["userId"].lower(): e["userId"] for e in merged if not blank(e["userId"]) and unnamed(e)}.values())
        if sids:
            with JOBS.track("Events user names"):
                await self.warm_missing_sids(server, token, sids, 250)
            for e in merged:
                if not blank(e["userId"]) and unnamed(e):
                    lab = self.sid_get(e["userId"])
                    if not blank(lab):
                        e["userName"] = lab
        seen, out = set(), []
        for r in merged:
            if not r["id"]:
                out.append(r)
                continue
            k = (r["id"] if not r["podId"] else r["podId"] + "|" + r["id"]).lower()
            if k not in seen:
                seen.add(k)
                out.append(r)
        out.sort(key=lambda r: r["timeMs"] if r["timeMs"] is not None else -(2 ** 63), reverse=True)
        return out[:limit]

    # ------------------------------------------------------------ infrastructure
    async def get_infrastructure(self, server, token):
        items = []
        for kind, paths in (("connection-server", [f"/rest/monitor/v{v}/connection-servers" for v in (6, 5, 4, 3, 2)] + ["/rest/monitor/connection-servers"]),
                            ("gateway", [f"/rest/monitor/v{v}/gateways" for v in (5, 4, 3, 2)] + ["/rest/monitor/gateways"]),
                            ("virtual-center", [f"/rest/monitor/v{v}/virtual-centers" for v in (5, 4, 3, 2, 1)]),
                            ("pod", ["/rest/monitor/v2/pods", "/rest/monitor/v1/pods"])):
            for path in paths:
                try:
                    for it in as_array(await self.get_json(server, token, path)):
                        items.append(M.MonitorItem(kind, rs(it, "id"), mon_name(it, kind), mon_status(it), mon_summary(it, kind)))
                    break
                except Exception as ex:  # noqa: BLE001
                    log.debug("monitor candidate failed %s: %s", path, ex)
        await self._pool_metrics(server, token, items)
        return items

    async def _pool_metrics(self, server, token, sink):
        for path in ("/rest/monitor/v2/desktop-pools", "/rest/monitor/v1/desktop-pools", "/rest/monitor/v1/desktop-pools/metrics", "/rest/monitor/desktop-pools"):
            try:
                arr = as_array(await self.get_json(server, token, path))
                if not arr:
                    continue
                for it in arr:
                    iid = first(rs(it, "id"), rs(it, "desktop_pool_id"))
                    name = first(rs(it, "name"), rs(it, "display_name"), iid)
                    nm = first(read_int_loose(it, "num_machines"), read_int_loose(it, "machine_count"), read_int_loose(it, "total_machines"))
                    ns = first(read_int_loose(it, "num_sessions"), read_int_loose(it, "session_count"))
                    nc = first(read_int_loose(it, "num_connected_sessions"), read_int_loose(it, "connected_sessions"))
                    cap = None
                    if nm is not None and nm > 0 and nc is not None and nc >= 0:
                        cap = float(fmt_num(100.0 * nc / nm, "0.0"))
                    elif isinstance(it.get("capacity_usage"), (int, float)) and not isinstance(it.get("capacity_usage"), bool):
                        cap = float(it["capacity_usage"])
                    bits = []
                    if nm is not None:
                        bits.append(f"machines={nm}")
                    if nc is not None:
                        bits.append(f"connected={nc}")
                    if ns is not None:
                        bits.append(f"sessions={ns}")
                    if cap is not None:
                        bits.append(f"capacity={fmt_double(cap)}%")
                    status = first(rs(it, "status"), rs(it, "state"), "OK" if cap is not None else None)
                    sink.append(M.MonitorItem("desktop-pool", iid, name, status, "; ".join(bits) if bits else mon_summary(it, "desktop-pool"), nm, ns, nc, cap))
                return
            except Exception as ex:  # noqa: BLE001
                log.debug("pool metrics candidate failed %s: %s", path, ex)
        try:
            for p in (await self.get_desktop_pools(server, token))[:80]:
                bits = []
                if p["maximumCount"] is not None:
                    bits.append(f"max={p['maximumCount']}")
                for k in ("type", "source", "enabled"):
                    if not blank(p[k]):
                        bits.append(f"{k}={p[k]}")
                bits.append("source=inventory")
                sink.append(M.MonitorItem("desktop-pool", p["id"], first(p["displayName"], p["name"]), first(p["provisioningStatus"], p["enabled"]),
                                          "; ".join(bits), p["maximumCount"], None, None, None))
        except Exception as ex:  # noqa: BLE001
            log.debug("pool inventory fallback failed: %s", ex)

    # ------------------------------------------------------------ GE group catalog
    async def _ent_rows(self, server, token, candidates, require_ad):
        diag = []
        for path in candidates:
            try:
                raw = await self.get_paged(server, token, path, 1000, 200)
                has_ad = any(ra(r, "ad_user_or_group_ids") or ra(r, "ad_users_or_groups") for r in raw)
                diag.append(f"{path}: rows={len(raw)} ad={'True' if has_ad else 'False'}")
                if not raw or (require_ad and not has_ad):
                    continue
                return raw, "; ".join(diag)
            except Exception as ex:  # noqa: BLE001
                diag.append(f"{path}: ERR {ex}")
        return [], "; ".join(diag)

    async def get_groups_catalog(self, server, token):
        desk_ad, dd = await self._ent_rows(server, token, ["/rest/entitlements/v1/global-desktop-entitlements", "/rest/external/v1/global-desktop-entitlements", "/rest/inventory/v1/global-desktop-entitlements"], True)
        app_ad, ad = await self._ent_rows(server, token, ["/rest/entitlements/v1/global-application-entitlements", "/rest/external/v1/global-application-entitlements", "/rest/inventory/v1/global-application-entitlements"], True)
        dges, _ = await self._ent_rows(server, token, ["/rest/config/v2/ge-desktop-entitlements", "/rest/config/v1/ge-desktop-entitlements", "/rest/inventory/v1/global-desktop-entitlements", "/rest/external/v1/global-desktop-entitlements"], False)
        ages, _ = await self._ent_rows(server, token, ["/rest/config/v1/ge-application-entitlements", "/rest/inventory/v1/global-application-entitlements", "/rest/external/v1/global-application-entitlements"], False)
        names = {}
        for ge in dges + ages:
            gid, lab = rs(ge, "id"), first(rs(ge, "display_name"), rs(ge, "name"))
            if not blank(gid) and not blank(lab):
                names[gid.lower()] = lab
        sid_ges: dict[str, tuple[str, dict]] = {}
        for ent in desk_ad + app_ad:
            gid = rs(ent, "id") or ""
            lab = names.get(gid.lower()) or first(rs(ent, "display_name"), rs(ent, "name"), gid)
            for sid in ra(ent, "ad_user_or_group_ids") or ra(ent, "ad_users_or_groups"):
                if blank(sid) or sid.upper().startswith("DN:"):
                    continue
                entry = sid_ges.setdefault(sid.lower(), (sid, {}))
                if not blank(lab):
                    entry[1].setdefault(lab.lower(), lab)
        try:
            par = int(os.environ.get("HD_AdResolveConcurrency", "8"))
        except ValueError:
            par = 8
        par = max(1, min(16, par))
        t0 = time.monotonic()
        gate = asyncio.Semaphore(par)
        resolved, hits = {}, [0]

        async def one(sid):
            async with gate:
                hit, cached = self.cached_person(sid)
                if hit:
                    hits[0] += 1
                    resolved[sid.lower()] = cached
                    return
                p = None
                try:
                    p = await self.resolve_ad_principal(server, token, sid)
                except Exception as ex:  # noqa: BLE001
                    log.debug("group resolve failed %s: %s", sid, ex)
                resolved[sid.lower()] = p
        await asyncio.gather(*(one(v[0]) for v in sid_ges.values()))
        fails = users = unknown = 0
        groups = []
        for key, (sid, ges) in sid_ges.items():
            p = resolved.get(key)
            if p is None:
                fails += 1
                continue
            if p["group"] is False:
                users += 1
                continue
            if p["group"] is not True:
                unknown += 1
                continue
            disp = first(p["displayName"], p["name"], p["loginName"], sid)
            ln = p["loginName"] or ""
            vdi = any(t in (disp or "").upper() or t in ln.upper() for t in ("VDI", "RDS"))
            groups.append(M.GroupCatalogEntry(sid, first(p["name"], disp), disp, p["domain"], p["loginName"], sorted(ges.values(), key=str.lower), vdi))
        groups.sort(key=lambda g: (first(g["displayName"], g["name"]) or "").lower())
        return M.GroupCatalogResult(groups, fails, users, unknown, f"GE AD groups-only catalog. Parallel={par}. deskAd=[{dd}] appAd=[{ad}]",
                                    int((time.monotonic() - t0) * 1000), len(sid_ges), hits[0], par)


def format_nic(n):
    """Horizon network_labels entries are dicts; show "network label · NIC" (never raw JSON)."""
    if n is None:
        return None
    if isinstance(n, str):
        return n.strip() or None
    if isinstance(n, dict):
        label = first(rs(n, "network_label_name"), rs(n, "network_label"), rs(n, "label"), rs(n, "name"))
        nic = first(rs(n, "nic_name"), rs(n, "nic"), rs(n, "adapter"))
        extra = first(rs(n, "ip_address"), rs(n, "vlan"))
        parts = [x for x in (label, nic) if x]
        out = " · ".join(parts)
        if extra:
            out = f"{out} ({extra})" if out else extra
        return out or None
    return str(n)


def machine_session_row(s, sid_get=None):
    import datetime as _dt
    cd = s.get("client_data") if isinstance(s.get("client_data"), dict) else {}
    uid = rs(s, "user_id")
    st = s.get("start_time")
    started = None
    if isinstance(st, (int, float)) and not isinstance(st, bool) and st > 0:
        started = _dt.datetime.fromtimestamp(st / 1000.0, _dt.timezone.utc).isoformat()
    return {"id": rs(s, "id"), "userId": uid, "userName": (sid_get(uid) if (sid_get and uid) else None) or rs(s, "user_name"),
            "clientName": first(rs(cd, "name"), rs(s, "client_name")), "clientType": first(rs(cd, "type"), rs(s, "client_type")),
            "protocol": first(rs(s, "session_protocol"), rs(s, "protocol")), "sessionState": first(rs(s, "session_state"), rs(s, "state")),
            "sessionType": rs(s, "session_type"), "startTime": started}
