"""Capacity view: problem machines, pools, farms, RDS hosts and datastores per Pod (GET-only)."""
from __future__ import annotations

import asyncio
import json
import time
from urllib.parse import quote, unquote

from .core import (is_restricted, env_of, AV_ERR, AV_NA, AV_NOPERM, AV_NOTCONN, AV_OK, DOWN, OK, UNKNOWN, WARN, DashboardLinks, items, jarr, jbool, jnum, jstr, jtime,
                   level_from_status, rank, thresholds_view, try_get, worst)
from .infra import NOT_AVAILABLE_NOTE, host_of, short_host
from .monitor_source import FORBIDDEN, HTTPERR, NOTFOUND, OKS, UNREACH, FetchResult

MACHINES_PATH = "/rest/inventory/v1/machines"
POOL_PATHS = [f"/rest/inventory/v{i}/desktop-pools" for i in range(8, 0, -1)]
FARM_PATHS = [f"/rest/inventory/v{i}/farms" for i in range(4, 0, -1)]
APP_POOL_PATHS = [f"/rest/inventory/v{v}/application-pools" for v in (6, 5, 4, 3, 2, 1)]  # local application pools (GAE members)
RDS_PATHS = ["/rest/inventory/v3/rds-servers", "/rest/inventory/v2/rds-servers", "/rest/inventory/v1/rds-servers"]
POOL_METRIC_PATHS = ["/rest/monitor/v2/desktop-pools", "/rest/monitor/v1/desktop-pools", "/rest/monitor/v1/desktop-pools/metrics"]
# Monitor rds-servers v4..v1 (load_index, load_preference, session_count, details_v3 agent / max sessions / state), newest first.
RDS_METRIC_PATHS = [f"/rest/monitor/v{v}/rds-servers" for v in (4, 3, 2, 1)] + ["/rest/monitor/v1/rds-servers/metrics", "/rest/monitor/rds-servers"]
VC_PATHS = [f"/rest/monitor/v{v}/virtual-centers" for v in (5, 4, 3, 2, 1)] + ["/rest/monitor/virtual-centers"]  # same ladder as infra (one GET per cycle via the memo)
BASE_VMS = "/rest/external/v1/base-vms"
BASE_SNAPS = "/rest/external/v1/base-snapshots"
DATASTORES = "/rest/external/v1/datastores"
IMAGE_NAME_TTL_S = 6 * 3600  # base VM / snapshot names rarely change; a pool using an unknown snapshot id re-reads its pair (at most every 15 min per id)
IMAGE_MISS_RETRY_S = 900

DEFAULT_DOWN = ["ERROR", "PROVISIONING_ERROR", "AGENT_UNREACHABLE", "AGENT_CONFIG_ERROR", "AGENT_ERROR_DISABLED", "AGENT_ERROR_INVALID_IP",
                "AGENT_ERROR_NEEDS_REBOOT", "AGENT_ERROR_PROTOCOL_FAILURE", "AGENT_ERROR_DOMAIN_FAILURE", "ALREADY_USED", "UNKNOWN"]
DEFAULT_WARN = ["AGENT_ERROR_STARTUP_IN_PROGRESS", "CUSTOMIZING", "WAITING_FOR_AGENT", "UNASSIGNED_USER_CONNECTED", "UNASSIGNED_USER_DISCONNECTED", "DELETING"]
DEFAULT_PREFIXES = ["AGENT_ERROR_", "AGENT_ERR_"]
# vCenter activity per poll, from Horizon machine states (no direct vCenter access needed). The same filtered machine read
# also returns these states, so the counts cost no extra REST call.
ACT_PROVISIONING = ("PROVISIONING", "CUSTOMIZING", "DELETING", "VALIDATING")
ACT_POWER = ("IN_PROGRESS", "WAITING_FOR_AGENT", "AGENT_ERROR_STARTUP_IN_PROGRESS")
ACT_IMAGE = ("MAINTENANCE",)
ACT_STATES = ACT_PROVISIONING + ACT_POWER + ACT_IMAGE
ACT_SOURCE = "Horizon REST: inventory machines (state, vCenter) and desktop pools (vCenter, push image)"


def _clean(configured, fallback):
    src = configured if configured else fallback
    out = []
    for s in src:
        if s and s.strip() and s.strip().upper() not in out:
            out.append(s.strip().upper())
    return out


def f1(v):
    s = f"{v:.1f}"
    return s[:-2] if s.endswith(".0") else s


def dbl(el, *paths):
    for p in paths:
        ok, v = try_get(el, p)
        if not ok or isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str):
            try:
                return float(v.strip())
            except ValueError:
                continue
    return None


def short_name(s):
    return None if s is None or not s.strip() else short_host(s)


def unverified(path):
    return path is None or not (path.lower().startswith("/rest/inventory/v1/") or path.lower().startswith("/rest/inventory/v2/"))


def rlist(av, note, level, source, verify, truncated, its):
    return {"availability": av, "note": note, "level": level, "sourcePath": source, "verify": verify, "truncated": truncated, "items": its}


def not_connected():
    return rlist(AV_NOTCONN, None, UNKNOWN, None, False, False, [])


def unavailable(r, verify):
    if r.status == NOTFOUND:
        av, note = AV_NA, NOT_AVAILABLE_NOTE
    elif r.status == FORBIDDEN:
        av, note = AV_NOPERM, "Your Horizon role can't read this."
    elif r.status == UNREACH:
        av, note = AV_ERR, "Couldn't reach the broker" + ("." if not (r.error or "").strip() else ": " + r.error)
    else:
        av, note = AV_ERR, r.error or "Horizon returned an error."
    return rlist(av, note, UNKNOWN, r.path, verify, False, [])


def listed(r, verify, truncated, its, note=None, levels=True):
    lv = [i["level"] for i in its] if levels else []
    if not its:
        note = note or "None configured."
    if truncated:
        note = ("" if note is None else note + " ") + "List stopped at the page cap."
    return rlist(AV_OK, note, OK if not lv else worst(lv), r.path, verify, truncated, its)


def flag(code, label, level):
    return {"code": code, "label": label, "level": level}


def _lvl(flags):
    return OK if not flags else worst([f["level"] for f in flags])


def image_ref(vm, snap, names):
    return None if vm is None and snap is None else {"parentVmId": vm, "parentVm": names.vm(vm), "snapshotId": snap, "snapshot": names.snapshot(snap)}


class ImageNames:
    def __init__(self):
        self.vms, self.snapshots, self.datastores = {}, {}, {}

    def vm(self, i):
        return None if i is None else self.vms.get(i.lower())

    def snapshot(self, i):
        return None if i is None else self.snapshots.get(i.lower())

    def datastore(self, i):
        return self.datastores.get(i.lower(), i)


def _display_name(e):
    return jstr(e, "display_name", "name") or jstr(e, "id") or "(unnamed)"


def read_core(top, s, kind):
    S = lambda *p: jstr(s, *p) or jstr(top, *p)  # noqa: E731
    B = lambda *p: jbool(s, *p) if jbool(s, *p) is not None else jbool(top, *p)  # noqa: E731
    ds, seen = [], set()
    for d in jarr(s, "storage_settings.datastores") + jarr(top, "storage_settings.datastores"):
        x = d if isinstance(d, str) else jstr(d, "datastore_id", "id")
        if x and x.strip() and x.lower() not in seen:
            seen.add(x.lower())
            ds.append(x)
    return {"raw": top, "id": jstr(top, "id"), "name": _display_name(top), "type": jstr(top, "type"),
            "source": jstr(top, "source", "provisioning_type") or jstr(s, "image_source", "provisioning_type"),
            "assignment": jstr(top, "user_assignment", "assignment_type"), "enabled": jbool(top, "enabled"),
            "provisioningEnabled": B("enable_provisioning", "provisioning_enabled"), "vcId": S("vcenter_id", "virtual_center_id"),
            "hostOrClusterId": S("provisioning_settings.host_or_cluster_id", "host_or_cluster_id"),
            "parentVmId": S("provisioning_settings.parent_vm_id", "parent_vm_id"), "snapshotId": S("provisioning_settings.base_snapshot_id", "base_snapshot_id"),
            "pendingParentVmId": S("provisioning_status_data.instant_clone_pending_image_parent_vm_id", "provisioning_status_data.pending_image_parent_vm_id"),
            "pendingSnapshotId": S("provisioning_status_data.instant_clone_pending_image_snapshot_id", "provisioning_status_data.pending_image_snapshot_id"),
            "pendingState": S("provisioning_status_data.instant_clone_pending_image_state", "provisioning_status_data.pending_image_state"),
            "operation": S("provisioning_status_data.instant_clone_operation", "provisioning_status_data.operation"),
            "pendingError": S("provisioning_status_data.instant_clone_pending_image_error", "provisioning_status_data.pending_image_error"),
            "lastError": S("provisioning_status_data.last_provisioning_error", "last_provisioning_error"),
            "lastErrorTime": jtime(s, "provisioning_status_data.last_provisioning_error_time") or jtime(top, "provisioning_status_data.last_provisioning_error_time", "last_provisioning_error_time"),
            "datastoreIds": ds, "kind": kind}


def read_pool(p):
    return read_core(p, p, "Pool")


def read_farm(f):
    ok, a = try_get(f, "automated_farm_settings")
    return read_core(f, a if ok and isinstance(a, dict) else f, "Farm")


def snapshot_variants(its):
    m = {}
    for i in its:
        if i["parentVmId"] is not None and i["snapshotId"] is not None:
            m.setdefault(i["parentVmId"].lower(), set()).add(i["snapshotId"].lower())
    return {k: len(v) for k, v in m.items()}


def _ci_map(pairs):
    return {k.lower(): v for k, v in pairs}


class ReachCapacityService:
    def __init__(self, source, reach, clock):
        self.source, self.reach, self.clock = source, reach, clock
        self.cap = reach.Capacity
        self.dashboards = DashboardLinks(reach.LinkedDashboard)
        self._resolved = {}
        self._img, self._img_miss = {}, {}  # (server, path) -> (monotonic s, {id: name}); (server, snapshot id) -> last forced re-read

    @property
    def down_states(self):
        return _clean(self.cap.DownStates, DEFAULT_DOWN)

    @property
    def warn_states(self):
        return _clean(self.cap.WarnStates, DEFAULT_WARN)

    @property
    def prefixes(self):
        return _clean(self.cap.DownStatePrefixes, DEFAULT_PREFIXES)

    async def build(self, targets):
        pods = list(await asyncio.gather(*(self.build_pod(t) for t in targets)))
        bad = lambda x: x["level"] in (WARN, DOWN)  # noqa: E731
        totals = {"problemMachines": sum(len(p["problemMachines"]["items"]) for p in pods),
                  "problemMachinesDown": sum(sum(1 for m in p["problemMachines"]["items"] if m["level"] == DOWN) for p in pods),
                  "poolsFlagged": sum(sum(1 for x in p["pools"]["items"] if bad(x)) for p in pods),
                  "farmsFlagged": sum(sum(1 for x in p["farms"]["items"] if bad(x)) for p in pods),
                  "rdsHostsHot": sum(sum(1 for x in p["rdsHosts"]["items"] if bad(x)) for p in pods),
                  "datastoresLow": len({(str(x.get("vCenter") or p["podId"]).lower(), x["id"]) for p in pods
                                        for x in p["datastores"]["items"] if bad(x)})}  # one shared by two pods counts once
        level = worst([p["level"] for p in pods if p["availability"] != AV_NOTCONN])
        return {"generatedAtCt": self.clock.format(self.clock.utc_now()), "timeZoneLabel": self.clock.label, "level": level,
                "thresholds": thresholds_view(self.reach), "totals": totals, "pods": pods}

    def _pod(self, t, av, broker, key, level, note, link, pm, pools, farms, rds, ds, app_pools=None):
        return {"podId": t.pod_id, "podName": t.pod_name, "local": t.local, "availability": av, "broker": broker, "siteKey": key, "dashboardKey": getattr(t, "dashboard_site_key", None), "level": level,
                "note": note, "linkedDashboardUrl": link, "siteName": t.site_fields()[1], "siteId": getattr(t, "site_id", None), "restricted": is_restricted(t.pod_name, t.server), "env": env_of(t.pod_name, t.server), "problemMachines": pm, "pools": pools, "farms": farms, "rdsHosts": rds, "datastores": ds, "appPools": app_pools or {"items": []}}

    async def build_pod(self, t):
        site = self.dashboards.match(t.pod_name, t.server)
        link = self.dashboards.for_site(site)
        t.dashboard_site_key = t.dashboard_key(site)
        broker = host_of(t.server)
        key, _site_name = t.site_fields(site)
        if not t.connected:
            return self._pod(t, AV_NOTCONN, broker, key, UNKNOWN, t.not_connected_reason or "Connect this Pod in Settings to read its capacity.", link,
                             not_connected(), not_connected(), not_connected(), not_connected(), not_connected())
        s, tok = t.server, t.token
        big = 2**31 - 1
        pools, farms, rds, vc, pmet, rmet, mach, apps = await asyncio.gather(
            self.paged_first(s, tok, "pools", POOL_PATHS, big), self.paged_first(s, tok, "farms", FARM_PATHS, big),
            self.paged_first(s, tok, "rds", RDS_PATHS, big), self.first(s, tok, "vc", VC_PATHS), self.first(s, tok, "pool-metrics", POOL_METRIC_PATHS),
            self.first(s, tok, "rds-metrics", RDS_METRIC_PATHS), self._machines_fetch(s, tok), self._app_pools_fetch(s, tok))
        vc_names = self._vc_names(vc)
        pool_names = {}
        for p in pools[1]:
            pid = jstr(p, "id")
            if pid is not None and pid.lower() not in pool_names:
                pool_names[pid.lower()] = _display_name(p)
        machines = self._problem_machines(mach, pool_names, vc_names, t.local)
        vc_activity = self._vc_activity(mach, pools, vc_names)
        problems = None
        if machines["availability"] == AV_OK and not machines["truncated"]:
            problems = {}
            for m in machines["items"]:
                if m["poolId"] is not None:
                    problems[m["poolId"].lower()] = problems.get(m["poolId"].lower(), 0) + 1
        pool_raw = [read_pool(p) for p in pools[1]] if pools[0].status == OKS else []
        farm_raw = [read_farm(f) for f in farms[1]] if farms[0].status == OKS else []
        farm_vc = {}
        for f in farm_raw:
            if f["id"] is not None and f["id"].lower() not in farm_vc:
                farm_vc[f["id"].lower()] = f["vcId"]
        hosts_raw = list(rds[1]) if rds[0].status == OKS else []
        names = await self._image_names(s, tok, pool_raw, farm_raw, hosts_raw, farm_vc)
        ds = await self._datastores(s, tok, pool_raw, farm_raw, vc, vc_names)
        for r in ds["items"]:
            names.datastores[r["id"].lower()] = r["name"]
        drift = snapshot_variants(pool_raw + farm_raw) if self.cap.FlagSnapshotDrift else {}
        pool_metrics = self._metrics(pmet)
        if not pool_metrics and pools[0].status == OKS and pool_raw:
            # No pool monitor endpoint on this broker -> count sessions per pool from the session inventory (GET-only).
            try:
                sf, sits, _ = await self.paged_first(s, tok, "sessions", ["/rest/inventory/v1/sessions"], 200000)
                if sf.status == OKS:
                    cnt, con, dis = {}, {}, {}
                    for x in sits:
                        pid = jstr(x, "desktop_pool_id")
                        if pid:
                            k = pid.lower()
                            cnt[k] = cnt.get(k, 0) + 1
                            st = (jstr(x, "session_state", "state") or "").upper()
                            if st == "CONNECTED":
                                con[k] = con.get(k, 0) + 1
                            elif st == "DISCONNECTED":
                                dis[k] = dis.get(k, 0) + 1
                    pool_metrics = {p["id"].lower(): {"num_sessions": cnt.get(p["id"].lower(), 0), "num_connected_sessions": con.get(p["id"].lower(), 0),
                                                      "num_disconnected_sessions": dis.get(p["id"].lower(), 0)} for p in pool_raw if p["id"]}
            except Exception:  # noqa: BLE001 - capacity keeps working without session counts
                pass
            # The session fallback carries no machine count, which % of seats needs.
            # Count machines per pool from the machine inventory (GET-only).
            if pool_metrics:
                try:
                    mf, mits, _ = await self.paged_first(s, tok, "machines-count", [MACHINES_PATH], 200000)
                    if mf.status == OKS:
                        mc = {}
                        for x in mits:
                            pid = jstr(x, "desktop_pool_id")
                            if pid:
                                mc[pid.lower()] = mc.get(pid.lower(), 0) + 1
                        for k, m in pool_metrics.items():
                            m.setdefault("num_machines", mc.get(k, 0))
                except Exception:  # noqa: BLE001
                    pass
        if pools[0].status == OKS:
            prs = sorted((self._pool(p, names, vc_names, drift, pool_metrics, problems) for p in pool_raw), key=lambda r: (-rank(r["level"]), r["name"].upper()))
            pool_list = listed(pools[0], unverified(pools[0].path), pools[2], prs)
        else:
            pool_list = unavailable(pools[0], True)
        rds_metrics = self._metrics(rmet)
        farms_by_id = {}
        for f in farm_raw:
            if f["id"] is not None and f["id"].lower() not in farms_by_id:
                farms_by_id[f["id"].lower()] = f
        host_rows = [self._rds_host(h, farms_by_id, names, rds_metrics) for h in hosts_raw]
        if farms[0].status == OKS:
            frs = sorted((self._farm(f, names, vc_names, drift, host_rows) for f in farm_raw), key=lambda r: (-rank(r["level"]), r["name"].upper()))
            farm_list = listed(farms[0], unverified(farms[0].path), farms[2], frs)
        else:
            farm_list = unavailable(farms[0], True)
        if rds[0].status == OKS:
            srt = sorted(host_rows, key=lambda h: (-rank(h["level"]), -(h["loadPercent"] if h["loadPercent"] is not None else -1), h["name"].lower()))
            note = None if rmet.status == OKS else "CPU and memory not available on this Horizon version."
            rds_list = listed(rds[0], unverified(rds[0].path), rds[2], srt, note)
        else:
            rds_list = unavailable(rds[0], True)
        level = worst(machines["level"], pool_list["level"], farm_list["level"], rds_list["level"], ds["level"])
        note = None
        if mach["status"] == UNREACH and pools[0].status == UNREACH:
            level, note = DOWN, "Broker did not answer: " + (machines["note"] or "unreachable")
        out = self._pod(t, "local" if t.local else "direct", broker, key, level, note, link, machines, pool_list, farm_list, rds_list, ds,
                        self._app_pools(apps, farms_by_id, host_rows))
        out["vcActivity"] = vc_activity
        return out

    def _vc_activity(self, mach, pools, vc_names):
        """Per vCenter, machines in provisioning, power, image (push image / recompose maintenance) and error states this poll.
        None when the machine read failed (the page then shows its unavailable state)."""
        if not mach or mach.get("status") != OKS:
            return None
        pool_vc = {}
        for p in pools[1] if pools[0].status == OKS else []:
            pid, vid = jstr(p, "id"), jstr(p, "vcenter_id", "virtual_center_id")
            if pid and vid:
                pool_vc[pid.lower()] = vid.lower()
        out = {n: {"prov": 0, "power": 0, "image": 0, "error": 0} for n in vc_names.values()}
        for m in mach.get("items") or []:
            st = (jstr(m, "state") or "").strip().upper()
            vid = jstr(m, "managed_machine_data.virtual_center_id", "virtual_center_id", "vcenter_id")
            pid = jstr(m, "desktop_pool_id", "pool_id")
            vid = (vid or "").lower() or pool_vc.get((pid or "").lower())
            name = vc_names.get(vid) if vid else None
            if name is None:
                continue
            k = ("prov" if st in ACT_PROVISIONING else "power" if st in ACT_POWER else "image" if st in ACT_IMAGE
                 else "error" if self.machine_level(st) == DOWN else None)
            if k:
                out.setdefault(name, {"prov": 0, "power": 0, "image": 0, "error": 0})[k] += 1
        return out

    async def _app_pools_fetch(self, server, token):
        """Local application pools, for the Local Pools tab of a Global Application Entitlement (GET-only; never fails the poll)."""
        try:
            return await self.paged_first(server, token, "app-pools", APP_POOL_PATHS, 20000)
        except Exception:  # noqa: BLE001
            return None

    @staticmethod
    def _app_pools(apps, farms_by_id, hosts):
        if not apps or apps[0].status != OKS:
            return {"items": [], "availability": "n/a"}
        out = []
        for a in apps[1]:
            aid = jstr(a, "id")
            if aid is None:
                continue
            fid = jstr(a, "farm_id")
            f = farms_by_id.get(fid.lower()) if fid else None
            fh = [h for h in hosts if fid and (h.get("farmId") or "").lower() == fid.lower()]
            out.append({"id": aid, "name": _display_name(a), "appName": jstr(a, "name"), "enabled": jbool(a, "enabled"), "farmId": fid, "farm": f["name"] if f else None,
                        "desktopPoolId": jstr(a, "desktop_pool_id"), "globalEntitlementId": jstr(a, "global_application_entitlement_id"),
                        "hosts": len(fh) if fid else None,
                        "availableHosts": sum(1 for h in fh if h.get("enabled") is not False and h.get("level") == OK) if fid else None,
                        "sessions": sum(h.get("sessions") or 0 for h in fh) if fh else None,
                        "maxSessions": sum(h.get("maxSessions") or 0 for h in fh) if fh and all(h.get("maxSessions") for h in fh) else None})
        return {"items": out, "availability": "ok"}

    # ------------------------------------------------------------------ fetching
    @staticmethod
    def page_path(base, page, size):
        return base + ("&" if "?" in base else "?") + f"page={page}&size={size}"

    def _ordered(self, server, kind, paths):
        hit = self._resolved.get((server + "|" + kind).lower())
        if hit is None or hit not in paths:
            return paths
        return [hit] + [p for p in paths if p != hit]

    def _remember(self, server, kind, path):
        self._resolved[(server + "|" + kind).lower()] = path

    async def first(self, server, token, kind, paths):
        forbidden = error = last = None
        for p in self._ordered(server, kind, paths):
            r = await self.source.get(server, token, p)
            last = r
            if r.status == OKS:
                self._remember(server, kind, p)
                return r
            if r.status == UNREACH:
                return r
            if r.status == FORBIDDEN and forbidden is None:
                forbidden = r
            if r.status == HTTPERR and error is None:
                error = r
        return forbidden or error or last or FetchResult(NOTFOUND, paths[0] if paths else "")

    async def paged_first(self, server, token, kind, bases, max_items):
        size = max(1, min(1000, self.cap.PageSize))
        forbidden = error = last = None
        for b in self._ordered(server, kind, bases):
            r = await self.source.get(server, token, self.page_path(b, 1, size))
            last = r
            if r.status == OKS:
                self._remember(server, kind, b)
                return await self._continue(server, token, b, r, size, max_items)
            if r.status == UNREACH:
                return r, [], False
            if r.status == FORBIDDEN and forbidden is None:
                forbidden = r
            if r.status == HTTPERR and error is None:
                error = r
        return forbidden or error or last or FetchResult(NOTFOUND, bases[0] if bases else ""), [], False

    async def _continue(self, server, token, base, first, size, max_items):
        allx = list(items(first.body))
        # Read until exhausted (MaxPages is a floor; 200 pages is the safety cap); a server that caps its page below the asked
        # size (a round 100 / 200 / 250 / 500 page) is read on at that size; the same first row again ends the loop.
        last_count, page, truncated = len(allx), 1, False
        max_pages = max(1, self.cap.MaxPages, 200)
        cap = len(allx) if 0 < len(allx) < size and len(allx) in (100, 200, 250, 500) else size
        head = allx[0].get("id") if allx and isinstance(allx[0], dict) else None
        while last_count >= cap and len(allx) < max_items:
            if page >= max_pages:
                truncated = True
                break
            page += 1
            r = await self.source.get(server, token, self.page_path(base, page, size))
            if r.status != OKS:
                break
            batch = list(items(r.body))
            if batch and head is not None and isinstance(batch[0], dict) and batch[0].get("id") == head:
                break
            allx.extend(batch)
            last_count = len(batch)
        if len(allx) > max_items:
            allx, truncated = allx[:max_items], True
        return first, allx, truncated

    @staticmethod
    def state_filter_json(states):
        return json.dumps({"type": "Or", "filters": [{"type": "Equals", "name": "state", "value": s} for s in states]}, separators=(",", ":"))

    def filtered_machines_path(self):
        st = []
        for s in self.warn_states + self.down_states + list(ACT_STATES):
            if s not in st:
                st.append(s)
        return MACHINES_PATH + "?filter=" + quote(self.state_filter_json(st), safe="")

    async def _machines_fetch(self, server, token):
        cap = max(1, self.cap.MaxProblemMachinesPerPod)
        if self.cap.ServerSideFilter:
            first, its, trunc = await self.paged_first(server, token, "machines-filtered", [self.filtered_machines_path()], cap + 1)
            if first.status == OKS:
                return {"status": OKS, "first": first, "items": its, "truncated": trunc, "scanned": False}
            if first.status != HTTPERR or not self.cap.ScanFallback:
                return {"status": first.status, "first": first, "items": its, "truncated": False, "scanned": False}
        first, its, trunc = await self.paged_first(server, token, "machines", [MACHINES_PATH], 2**31 - 1)
        return {"status": first.status, "first": first, "items": its, "truncated": trunc, "scanned": True}

    def machine_level(self, state):
        if state is None or not state.strip():
            return None
        s = state.strip().upper()
        if s in self.warn_states:
            return WARN
        if s in self.down_states:
            return DOWN
        if any(s.startswith(p) for p in self.prefixes):
            return DOWN
        return None

    def _problem_machines(self, f, pool_names, vc_names, local):
        if f["status"] != OKS:
            return unavailable(f["first"], False)
        cap = max(1, self.cap.MaxProblemMachinesPerPod)
        rows = []
        for m in f["items"]:
            state = jstr(m, "state")
            lv = self.machine_level(state)
            if lv is None:
                continue
            mid = jstr(m, "id") or ""
            pid = jstr(m, "desktop_pool_id", "pool_id")
            vcid = jstr(m, "managed_machine_data.virtual_center_id", "virtual_center_id", "vcenter_id")
            mm = jbool(m, "managed_machine_data.in_maintenance_mode", "in_maintenance_mode")
            rows.append({"id": mid, "name": jstr(m, "name", "dns_name") or mid, "state": state, "level": lv, "poolId": pid,
                         "pool": pool_names.get(pid.lower()) if pid else None, "host": short_name(jstr(m, "managed_machine_data.host_name", "host_name")),
                         "vCenter": vc_names.get(vcid.lower()) if vcid else None, "os": jstr(m, "operating_system"), "agentVersion": jstr(m, "agent_version"),
                         "maintenance": bool(mm), "canOpenDetail": local and len(mid) > 0})
        truncated = f["truncated"] or len(rows) > cap
        srt = sorted(rows, key=lambda r: (-rank(r["level"]), (r["pool"] or "~").lower(), r["name"].lower()))[:cap]
        note = "No machines in a problem state." if not srt else None
        if truncated:
            note = f"Showing the first {len(srt)} problem machines."
        if f["scanned"] and f["truncated"]:
            note = ("" if note is None else note + " ") + "Scan stopped at the page cap; some machines were not read."
        return rlist(AV_OK, note, OK if not srt else worst([r["level"] for r in srt]), f["first"].path, False, truncated, srt)

    # ------------------------------------------------------------------ rows
    def _prov_flags(self, p, drift):
        flags = []
        if p["enabled"] is False:
            flags.append(flag("disabled", p["kind"] + " disabled", WARN))
        automated = p["parentVmId"] is not None or (p["type"] or "").upper() == "AUTOMATED"
        if automated and p["provisioningEnabled"] is False:
            flags.append(flag("provisioning-disabled", "Provisioning disabled", WARN))
        if (p["lastError"] or "").strip():
            flags.append(flag("provisioning-error", "Provisioning error", DOWN))
        pending = p["pendingState"].upper() if p["pendingState"] is not None else None
        if (pending is not None and ("FAIL" in pending or "ERROR" in pending)) or (p["pendingError"] or "").strip():
            flags.append(flag("image-push-failed", "Image push failed", DOWN))
        elif (pending is not None and pending not in ("READY", "NONE", "COMPLETED", "SUCCESS")) or \
                (p["pendingSnapshotId"] is not None and (p["snapshotId"] or "").lower() != p["pendingSnapshotId"].lower()):
            flags.append(flag("image-pending", "Image push pending", WARN))
        if p["parentVmId"] is not None and drift.get(p["parentVmId"].lower(), 0) > 1:
            n = drift[p["parentVmId"].lower()]
            flags.append(flag("snapshot-drift", f"Snapshot differs from other Pools/Farms on this image ({n} snapshots)", WARN))
        return flags

    @staticmethod
    def _vcn(i, vc_names):
        return None if i is None else vc_names.get(i.lower())

    def _pool(self, p, names, vc_names, drift, metrics, problems):
        flags = self._prov_flags(p, drift)
        machines = sessions = free = None
        m = metrics.get(p["id"].lower()) if p["id"] is not None else None
        if m is not None:
            machines = jnum(m, "num_machines", "machine_count", "total_machines")
            sessions = jnum(m, "num_sessions", "session_count")
            available = jnum(m, "num_available_machines", "available_machines")
            pcount = problems.get(p["id"].lower(), 0) if problems is not None else None
            floating = p["assignment"] is None or p["assignment"].upper() == "FLOATING"
            if machines is not None and machines > 0:
                if available is not None:
                    free = round(100.0 * available / machines, 1)
                elif floating and sessions is not None:
                    free = round(100.0 * max(0, machines - sessions - (pcount or 0)) / machines, 1)
        probs = None if problems is None or p["id"] is None else problems.get(p["id"].lower(), 0)
        lim = self.reach.Thresholds.PoolAvailablePercentMin
        if free is not None and free < lim:
            flags.append(flag("low-capacity", f"Free capacity {f1(free)}% (below {f1(lim)}%)", WARN))
        if probs is not None and probs > 0:
            flags.append(flag("problem-machines", f"{probs} problem machine{'' if probs == 1 else 's'}", WARN))
        return {"id": p["id"] or p["name"], "name": p["name"], "type": p["type"], "source": p["source"], "assignment": p["assignment"],
                "enabled": p["enabled"], "provisioningEnabled": p["provisioningEnabled"], "level": _lvl(flags), "flags": flags,
                "image": image_ref(p["parentVmId"], p["snapshotId"], names), "pendingImage": image_ref(p["pendingParentVmId"], p["pendingSnapshotId"], names),
                "imageState": p["pendingState"] or p["operation"], "lastError": p["lastError"], "lastErrorCt": self.clock.format(p["lastErrorTime"]),
                "vCenter": self._vcn(p["vcId"], vc_names), "machines": machines, "sessions": sessions, "freePercent": free, "problemMachines": probs,
                "datastores": [names.datastore(d) for d in p["datastoreIds"]],
                # on-demand headroom for Monitoring (max machines vs. machines now; Horizon pattern naming settings, read-only)
                "maxMachines": jnum(p["raw"], "pattern_naming_settings.max_number_of_machines", "provisioning_settings.max_number_of_machines"),
                "provisioningTime": jstr(p["raw"], "pattern_naming_settings.provisioning_time", "provisioning_settings.provisioning_time"),
                "availableMachines": jnum(m, "num_available_machines", "available_machines") if m is not None else None,
                # GE membership, session split and sizing for the GE Local Pools tab
                "globalEntitlementId": jstr(p["raw"], "global_desktop_entitlement_id", "global_entitlement_id"),
                "connected": jnum(m, "num_connected_sessions", "connected_sessions") if m is not None else None,
                "disconnected": jnum(m, "num_disconnected_sessions", "disconnected_sessions") if m is not None else None,
                "spareMachines": jnum(p["raw"], "pattern_naming_settings.number_of_spare_machines", "provisioning_settings.number_of_spare_machines"),
                "minMachines": jnum(p["raw"], "pattern_naming_settings.min_number_of_machines", "provisioning_settings.min_number_of_machines")}

    def _farm(self, f, names, vc_names, drift, hosts):
        flags = self._prov_flags(f, drift)
        mine = [h for h in hosts if f["id"] is not None and (h["farmId"] or "").lower() == f["id"].lower() and h["farmId"] is not None]
        other = sum(1 for h in mine if h["snapshotDrift"])
        if other > 0:
            flags.append(flag("host-snapshot-drift", f"{other} RDS host{'' if other == 1 else 's'} not on the Farm snapshot", WARN))
        hot = sum(1 for h in mine if h["level"] != OK)
        if hot > 0:
            flags.append(flag("rds-hosts", f"{hot} RDS host{'' if hot == 1 else 's'} need attention", WARN))
        sessions = sum(h["sessions"] or 0 for h in mine) if any(h["sessions"] is not None for h in mine) else None
        return {"id": f["id"] or f["name"], "name": f["name"], "type": f["type"], "enabled": f["enabled"], "provisioningEnabled": f["provisioningEnabled"],
                "level": _lvl(flags), "flags": flags, "image": image_ref(f["parentVmId"], f["snapshotId"], names),
                "pendingImage": image_ref(f["pendingParentVmId"], f["pendingSnapshotId"], names), "imageState": f["pendingState"] or f["operation"],
                "lastError": f["lastError"], "lastErrorCt": self.clock.format(f["lastErrorTime"]), "vCenter": self._vcn(f["vcId"], vc_names),
                "hosts": len(mine), "hostsOnOtherSnapshot": other, "sessions": sessions, "datastores": [names.datastore(d) for d in f["datastoreIds"]]}

    def _rds_host(self, h, farms, names, metrics):
        hid = jstr(h, "id") or ""
        farm_id = jstr(h, "farm_id")
        farm = farms.get((farm_id or "").lower())
        state = jstr(h, "state", "status")
        enabled = jbool(h, "enabled")
        sessions = jnum(h, "session_count", "num_sessions", "sessions")
        mx = jnum(h, "max_sessions_count", "max_sessions_count_configured", "max_sessions")
        if mx is None and farm is not None:
            mx = jnum(farm["raw"], "session_settings.max_sessions", "max_sessions_count", "automated_farm_settings.rds_server_max_sessions_data.max_sessions")
        li = dbl(h, "load_index")
        load = src = None
        if li is not None:
            load, src = round(li, 1), "load index"
        elif sessions is not None and mx is not None and mx > 0:
            load, src = round(100.0 * sessions / mx, 1), "sessions"
        cpu = mem = None
        m = metrics.get(hid.lower())
        if m is not None:
            cpu = dbl(m, "cpu_usage_percentage", "cpu_usage_percent", "cpu_usage", "cpu_percent")
            mem = dbl(m, "memory_usage_percentage", "memory_usage_percent", "memory_usage", "memory_percent")
            if sessions is None:
                sessions = jnum(m, "session_count", "num_sessions")
            mli = dbl(m, "load_index")
            if load is None and mli is not None:
                load, src = round(mli, 1), "load index"
            # Monitor rds-servers v4 details_v3: state, agent, configured session limit, load preference (fill what inventory didn't give)
            if mx is None:
                mx = jnum(m, "details_v3.max_sessions_count", "details_v2.max_sessions_count", "details.max_sessions_count")
            if state is None:
                state = jstr(m, "details_v3.state", "details_v2.state", "details.state", "status")
            agent_m = jstr(m, "details_v3.agent_version", "details_v2.agent_version", "details.agent_version")
            pref_m = jstr(m, "load_preference")
        else:
            agent_m = pref_m = None
        snap = jstr(h, "base_vm_snapshot_id", "image_snapshot_id", "snapshot_id")
        drift = farm is not None and farm["snapshotId"] is not None and snap is not None and snap.lower() != farm["snapshotId"].lower()
        pref = jstr(h, "load_preference") or pref_m
        lim = self.reach.Thresholds.RdsHostLoadPercentMax
        flags = []
        sl = None if state is None else (self.machine_level(state) or (DOWN if level_from_status(state) == DOWN else None))
        if sl is not None:
            flags.append(flag("state", state.replace("_", " ").lower(), sl))
        if enabled is False:
            flags.append(flag("disabled", "Disabled", WARN))
        if load is not None and load >= lim:
            flags.append(flag("load", f"Load {f1(load)}% (at or above {f1(lim)}%)", WARN))
        if sessions is not None and mx is not None and mx > 0 and sessions >= mx:
            flags.append(flag("full", "Session limit reached", WARN))
        if (pref or "").upper() == "BLOCK":
            flags.append(flag("blocked", "Load preference BLOCK", WARN))
        cpu_lim = getattr(self.reach.Thresholds, "RdsHostCpuPercentMax", lim)
        mem_lim = getattr(self.reach.Thresholds, "RdsHostMemoryPercentMax", lim)
        if cpu is not None and cpu >= cpu_lim:
            flags.append(flag("cpu", f"CPU {f1(cpu)}% (at or above {f1(cpu_lim)}%)", WARN))
        if mem is not None and mem >= mem_lim:
            flags.append(flag("memory", f"Memory {f1(mem)}% (at or above {f1(mem_lim)}%)", WARN))
        if drift:
            flags.append(flag("snapshot-drift", "Not on the Farm snapshot", WARN))
        return {"id": hid, "name": short_name(jstr(h, "name", "dns_name")) or hid, "farmId": farm_id, "farm": farm["name"] if farm else None, "state": state,
                "enabled": enabled, "level": _lvl(flags), "flags": flags, "loadPercent": load, "loadSource": src, "loadPreference": pref,
                "sessions": sessions, "maxSessions": mx, "cpuPercent": cpu, "memoryPercent": mem, "snapshotId": snap, "snapshot": names.snapshot(snap),
                "snapshotDrift": drift, "agentVersion": jstr(h, "agent_version") or agent_m}

    async def _limited(self, paths, work):
        gate = asyncio.Semaphore(max(1, self.cap.LookupParallelism))

        async def one(p):
            async with gate:
                await work(p)
        await asyncio.gather(*(one(p) for p in paths))

    async def _image_names(self, server, token, pools, farms, hosts, farm_vc):
        names = ImageNames()
        if not self.cap.ResolveImageNames or self.cap.MaxImageLookups <= 0:
            return names
        pairs = set()
        for p in pools + farms:
            if p["vcId"] is None:
                continue
            if p["parentVmId"] is not None:
                pairs.add((p["vcId"], p["parentVmId"]))
            if p["pendingParentVmId"] is not None:
                pairs.add((p["vcId"], p["pendingParentVmId"]))
        for h in hosts:
            vm, fid = jstr(h, "base_vm_id"), jstr(h, "farm_id")
            if vm is not None and fid is not None and farm_vc.get(fid.lower()):
                pairs.add((farm_vc[fid.lower()], vm))
        if not pairs:
            return names
        calls, seen_vc = [], set()
        for vc, _ in pairs:
            if vc.lower() not in seen_vc:
                seen_vc.add(vc.lower())
                calls.append(BASE_VMS + "?vcenter_id=" + quote(vc, safe=""))
        for vc, vm in sorted(pairs, key=lambda x: x[1].lower()):
            calls.append(self._snap_path(vc, vm))
        calls = calls[: self.cap.MaxImageLookups]
        now = time.monotonic()
        need = []
        for path in calls:
            hit = self._img.get((server, path))
            if hit is not None and now - hit[0] < IMAGE_NAME_TTL_S:
                (names.vms if path.startswith(BASE_VMS) else names.snapshots).update(hit[1])
            else:
                need.append(path)
        # a pool / farm uses a snapshot id no cached answer names: its pair is re-read (new snapshot), but a deleted one only every 15 min
        unknown = set()
        for p in pools + farms:
            for sid, vm in ((p["snapshotId"], p["parentVmId"]), (p["pendingSnapshotId"], p["pendingParentVmId"])):
                if sid is None or vm is None or p["vcId"] is None or sid.lower() in names.snapshots:
                    continue
                last = self._img_miss.get((server, sid.lower()))
                if last is None or now - last > IMAGE_MISS_RETRY_S:
                    self._img_miss[(server, sid.lower())] = now
                    unknown.add(self._snap_path(p["vcId"], vm))
        for path in calls:
            if path in unknown and path not in need:
                need.append(path)

        async def work(path):
            r = await self.source.get(server, token, path)
            if r.status != OKS:
                return
            got = {}
            for it in items(r.body):
                i, n = jstr(it, "id"), jstr(it, "name", "path")
                if i is not None and n is not None:
                    got[i.lower()] = n
            (names.vms if path.startswith(BASE_VMS) else names.snapshots).update(got)
            self._img[(server, path)] = (time.monotonic(), got)
        await self._limited(need, work)
        return names

    @staticmethod
    def _snap_path(vc, vm):
        return BASE_SNAPS + "?vcenter_id=" + quote(vc, safe="") + "&base_vm_id=" + quote(vm, safe="")

    async def _datastores(self, server, token, pools, farms, vc_result, vc_names):
        allp = pools + farms
        used_by = {}
        for p in allp:
            for d in p["datastoreIds"]:
                used_by.setdefault(d.lower(), []).append(p["kind"] + " " + p["name"])
        uniq = []
        for p in allp:
            if p["vcId"] is not None and p["hostOrClusterId"] is not None and (p["vcId"], p["hostOrClusterId"]) not in uniq:
                uniq.append((p["vcId"], p["hostOrClusterId"]))
        lookups = uniq[: max(0, self.cap.MaxDatastoreLookups)]
        found, state = {}, {"fail": None, "ok": False}

        async def work(path):
            r = await self.source.get(server, token, path)
            if r.status != OKS:
                state["fail"] = state["fail"] or r
                return
            state["ok"] = True
            vc_id = unquote(path[path.rfind("vcenter_id=") + 11:])
            for d in items(r.body):
                i = jstr(d, "id")
                if i is None or i.lower() not in used_by:
                    continue
                found.setdefault(i.lower(), self._ds_row(d, i, self._vcn(vc_id, vc_names), used_by[i.lower()]))
        await self._limited([DATASTORES + "?host_or_cluster_id=" + quote(c, safe="") + "&vcenter_id=" + quote(v, safe="") for v, c in lookups], work)
        source = DATASTORES if state["ok"] else None
        rows = list(found.values())
        note = None
        if not state["ok"] and vc_result.status == OKS:
            for vc in items(vc_result.body):
                vcn = short_name(jstr(vc, "name", "details.name", "server_name", "details.server_name"))
                for d in jarr(vc, "datastores_v2", "datastores", "details.datastores"):
                    i = jstr(d, "id") or jstr(d, "name", "details.name") or ""
                    name = jstr(d, "name", "details.name") or i
                    users = used_by.get(i.lower()) or used_by.get(name.lower())
                    rows.append(self._ds_row(d, i, vcn, users or []))
            source = vc_result.path
            if rows and used_by and all(not r["usedBy"] for r in rows):
                note = "Pool/Farm datastore mapping not available here; showing every datastore vCenter reports."
            elif used_by:
                rows = [r for r in rows if r["usedBy"]]
        elif not state["ok"]:
            if not used_by and not lookups:
                return rlist(AV_OK, "No Pool or Farm datastores to show.", OK, None, True, False, [])
            return unavailable(state["fail"] or vc_result, True)
        truncated = len(uniq) > len(lookups)
        if truncated:
            note = ("" if note is None else note + " ") + "Datastore lookups hit the cap; some clusters were not read."
        srt = sorted(rows, key=lambda r: (-rank(r["level"]), r["freePercent"] if r["freePercent"] is not None else 101, r["name"].lower()))
        if not srt and note is None:
            note = "No datastores found for these Pools and Farms."
        return rlist(AV_OK, note, OK if not srt else worst([r["level"] for r in srt]), source, True, truncated, srt)

    def _ds_row(self, d, i, vc, users):
        cap_mb = dbl(d, "capacity_mb", "details.capacity_mb", "capacity_in_mb")
        free_mb = dbl(d, "free_space_mb", "details.free_space_mb", "free_space_in_mb")
        if cap_mb is None:
            cg = dbl(d, "capacity_gb", "details.capacity_gb")
            cap_mb = None if cg is None else cg * 1024
        if free_mb is None:
            fg = dbl(d, "free_space_gb", "details.free_space_gb")
            free_mb = None if fg is None else fg * 1024
        pct = round(100.0 * free_mb / cap_mb, 1) if cap_mb is not None and cap_mb > 0 and free_mb is not None else None
        accessible = jbool(d, "accessible", "details.accessible")
        status = jstr(d, "status", "details.status")
        maint = jbool(d, "maintenance_mode", "details.maintenance_mode") or False
        if accessible is False or (status is not None and level_from_status(status) == DOWN):
            level = DOWN
        elif pct is not None and pct < self.reach.Thresholds.DatastoreFreePercentMin:
            level = WARN
        elif maint:
            level = WARN
        elif pct is None:
            level = UNKNOWN
        else:
            level = OK
        if status is None and accessible is False:
            status = "Not accessible"
        if status is None and maint:
            status = "Maintenance mode"
        ub = sorted(set(users), key=str.lower)
        return {"id": i, "name": jstr(d, "name", "details.name") or i, "vCenter": vc, "type": jstr(d, "type", "datastore_type", "details.type"),
                "capacityGb": None if cap_mb is None else round(cap_mb / 1024, 1), "freeGb": None if free_mb is None else round(free_mb / 1024, 1),
                "freePercent": pct, "level": level, "status": status, "usedBy": ub}

    @staticmethod
    def _vc_names(r):
        m = {}
        if r.status != OKS:
            return m
        for vc in items(r.body):
            i = jstr(vc, "id")
            n = short_name(jstr(vc, "name", "details.name", "server_name", "details.server_name"))
            if i is not None and n is not None:
                m[i.lower()] = n
        return m

    @staticmethod
    def _metrics(r):
        m = {}
        if r.status != OKS:
            return m
        for x in items(r.body):
            i = jstr(x, "id", "desktop_pool_id", "rds_server_id")
            if i is not None:
                m[i.lower()] = x
        return m
