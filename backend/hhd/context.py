"""Builds every service once at start-up and holds them for the routes."""
from __future__ import annotations

import logging
import logging.handlers
import json
import os
import re
from dataclasses import dataclass

from . import backup as BK
from . import config as C
from .ad import AdHealthProbeService
from .clock import DisplayClock
from .db import Db
from .horizon.broker import HorizonBrokerClient
from .horizon.service_account import ServiceAccount, ServiceCredentialSource
from .monitoring.directory import ComponentDirectory
from .reach.components import ComponentService
from .monitoring.engine import ComponentHealthEngine, ComponentHealthPoller, ComponentMonitorStatus, ComponentProbe
from .monitoring.history import HistoryStore
from .monitoring.service import MonitoredComponentService
from .monitoring.store import MonitoredComponentStore
from .monitoring.uag import ConfiguredUagCredentialSource, UagHealthService, UagStatsSource
from .notify.monitoring import Notifier
from .options import bind, load_all, notifications_template
from .prefs import UserPrefsStore
from .dash.store import DashboardStore
from .reach.alarm_store import AlarmStore, resolve_path
from .reach.alarms import ConfiguredAlarmCredentialSource, ThresholdService
from .reach.capacity import ReachCapacityService
from .reach.engine import AlarmPollerStatus, HorizonAlarmBrokerAuth, ReachAlarmEngine, ReachAlarmPoller
from .reach.infra import ReachInfraService
from .reach.insights import ReachInsightsService
from .reach.expiry import ExpiryService
from .reach.forecast import ForecastService
from .perf import ViewCache
from .reach.checks import CheckService
from .reach.reports import ReportService
from .reach.monitor_source import HorizonMonitorSource
from .reach.tree import InfraTreeService, InfraTreeSnapshot
from .security import admin_seed
from .security.authz import RoleAuthorizer
from .security.directory import DirectoryOptions, DirectoryRegistry
from .security.identity_store import AppIdentityStore
from .security.oidc import EntraOidc
from .security.secrets import default_secret_protector
from .security.sessions import AppSessionStore, HorizonSessionStore
from .security.signin import AppAuthOptions, AppSignInService, LoginThrottle
from .paths import product_dir

log = logging.getLogger("hhd")
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = os.environ.get("HHD_VERSION") or "1.0.5"
RELAY_STALE_MS = 15 * 60 * 1000


def _build_commit() -> str:
    """Short git commit of this build: HHD_COMMIT, else hhd/build_info.json written by Build-NovaHubPackage.ps1."""
    if os.environ.get("HHD_COMMIT"):
        return os.environ["HHD_COMMIT"].strip()[:12]
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "build_info.json"), encoding="utf-8-sig") as f:
            return str(json.load(f).get("commit") or "").strip()[:12]
    except (OSError, ValueError, AttributeError):
        return ""


COMMIT = _build_commit()
# No environment names in code. Domain, UAG entry host, ScreenConnect URL and Connection Servers come from
# appsettings / appsettings.Local.json or the admin UI (see deploy/examples/appsettings.environment.example.json).
BUILTIN_DOMAIN = ""
BUILTIN_UAG_ENTRY = ""
BUILTIN_SCREENCONNECT = ""
DEFAULT_SERVERS: list = []


def resolve_folder(configured, is_service, program_data, leaf):
    if configured and str(configured).strip():
        return os.path.expandvars(str(configured).strip())
    if not is_service or not program_data:
        return None
    return os.path.join(product_dir(program_data), leaf)


def setup_file_logging(log_dir, retain_days):
    os.makedirs(log_dir, exist_ok=True)
    h = logging.handlers.TimedRotatingFileHandler(os.path.join(log_dir, "helpdesk.log"), when="midnight", backupCount=max(1, retain_days), encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    if not any(isinstance(x, logging.handlers.TimedRotatingFileHandler) for x in root.handlers):
        root.addHandler(h)
    root.setLevel(logging.INFO)
    if str(os.environ.get("HHD_LOG_HTTP", "")).strip().lower() not in ("1", "true", "yes"):
        for n in ("httpx", "httpcore"):  # one INFO line per REST call floods the log; HHD_LOG_HTTP=1 enables it for a trace
            logging.getLogger(n).setLevel(logging.WARNING)


def _servers(cfg):
    out = []
    for s in cfg.list("Horizon:Servers"):
        if not isinstance(s, dict):
            continue
        g = {k.lower(): v for k, v in s.items()}
        url = str(g.get("url") or "").strip()
        if not url:
            continue
        b = lambda v: v if isinstance(v, bool) else str(v or "").strip().lower() in ("1", "true", "yes")
        out.append({"url": url, "label": str(g.get("label") or url), "isRestricted": b(g.get("isrestricted")), "isUat": b(g.get("isuat")), "notes": g.get("notes")})
    return out or [dict(x) for x in DEFAULT_SERVERS]


@dataclass
class Hosting:
    is_service: bool
    local_config: str | None
    data_dir: str | None
    log_dir: str | None


class AppContext:
    def __init__(self, cfg: C.Config | None = None, local_config=None, env=os.environ, overrides=None):
        from_files = cfg is None
        if cfg is None:
            cfg, local_config = C.load(APP_DIR, env)
        is_service = str(env.get("HHD_SERVICE", "")).strip().lower() in ("1", "true", "yes")
        pd = env.get("ProgramData")
        o = overrides or {}
        hosting = lambda cf, lc: Hosting(is_service, lc, resolve_folder(cf.get("HelpDesk:DataDirectory"), is_service, pd, "data"),
                                         resolve_folder(cf.get("HelpDesk:LogDirectory"), is_service, pd, "logs"))
        self.hosting = hosting(cfg, local_config)
        for d in (self.hosting.data_dir, self.hosting.log_dir):
            if d:
                os.makedirs(d, exist_ok=True)
        # A restore staged by Settings > Backup & restore or Restore-NovaHub.ps1 is swapped in before any
        # store opens the database; the restored settings are then loaded.
        self.restore_result = None
        if not o.get("no_restore") and BK.has_pending(self.hosting.data_dir):
            from .reach.alarms import ALARM_ENTROPY
            from .monitoring.uag import UAG_ENTROPY
            prot0 = o.get("protector") or default_secret_protector()
            dbp = resolve_path(load_all(cfg)[1].DatabasePath, self.hosting.data_dir, pd)
            self.restore_result = BK.apply_pending(self.hosting.data_dir, dbp, o.get("local_config_path") or C.local_config_path(env), prot0,
                                                   transit=o.get("restore_transit"),
                                                   password_file_entropy={"alarmPoller": ALARM_ENTROPY, "uag": UAG_ENTROPY})
            if from_files and (self.restore_result or {}).get("settingsRestored"):
                cfg, local_config = C.load(APP_DIR, env)
                self.hosting = hosting(cfg, local_config)
        # Credentials handed over by Setup from a console-run Hub (restore\handoff), re-protected for this account.
        if not o.get("no_restore") and BK.has_handoff(self.hosting.data_dir):
            prot0 = o.get("protector") or default_secret_protector()
            dbp = resolve_path(load_all(cfg)[1].DatabasePath, self.hosting.data_dir, pd)
            self.restore_result = BK.apply_handoff(self.hosting.data_dir, dbp, prot0, o.get("restore_transit")) or self.restore_result
        # HA node state (DataDir\ha); a staged Promote finishes here, after the database swap and before any store opens.
        from .ha import HaNode
        self.ha = HaNode(self.hosting.data_dir, resolve_path(load_all(cfg)[1].DatabasePath, self.hosting.data_dir, pd), transit=o.get("ha_transit"))
        if not o.get("no_restore"):
            self.ha.apply_promote()
        self.cfg, self.env = cfg, env
        if self.hosting.log_dir and not (overrides or {}).get("no_file_log"):
            setup_file_logging(self.hosting.log_dir, cfg.int("HelpDesk:LogRetentionDays", 14))
        self.actions_enabled = cfg.bool("HelpDesk:Actions:Enabled", False)
        self.servers = _servers(cfg)
        self.reach, self.alarm_options, self.history_options, self.component_options = load_all(cfg)
        self.notify_options = bind(notifications_template(), cfg.section("Notifications"))
        self.clock = o.get("clock") or DisplayClock.from_options(self.reach)
        from . import clock as _clock_mod
        _clock_mod.set_default(self.clock)  # one display formatter
        bypass = cfg.bool("Horizon:BypassCertificateValidation", False)
        self.horizon_sessions = HorizonSessionStore()
        self.horizon = o.get("horizon") or HorizonBrokerClient(bypass_cert=bypass, timeout=max(5, cfg.int("Horizon:Http:TimeoutSeconds", 60)),
                                                              actions_enabled=self.actions_enabled, transport=o.get("horizon_transport"))
        self.ad = o.get("ad") or AdHealthProbeService(runner=o.get("ad_runner"))
        self.monitor_source = HorizonMonitorSource(self.reach, bypass, transport=o.get("monitor_transport"))
        self.infra = ReachInfraService(self.monitor_source, self.reach, self.clock)
        self.capacity = ReachCapacityService(self.monitor_source, self.reach, self.clock)
        self.insights = ReachInsightsService(self.monitor_source, self.capacity, self.reach, self.clock)
        self.insights.gw_components = lambda: self.components_store.list()  # gateway IP -> UAG / CS name
        self.db_path = resolve_path(self.alarm_options.DatabasePath, self.hosting.data_dir, pd)
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self.alarm_store = AlarmStore(self.db_path)
        from .helpdesk_log import SWITCH_SETTING
        saved = self.alarm_store.get_setting(SWITCH_SETTING)  # the local Administrator's switch wins over config
        if saved is not None:
            self.actions_enabled = saved[0] == "1"
        self.protector = o.get("protector") or default_secret_protector()
        self.components_store = MonitoredComponentStore(self.db_path, self.component_options)
        from .relay.store import RelayStore
        self.relays = RelayStore(self.db_path, self.protector)
        self.relay_package_dir = os.path.join(self.hosting.data_dir, "relay", "packages") if self.hosting.data_dir else None
        self.relay_builtin_package_dir = os.path.join(APP_DIR, "relay-packages")
        signer_file = os.path.join(self.relay_builtin_package_dir, "approved-signer.txt")
        signer = env.get("HHD_RELAY_SIGNER_THUMBPRINT") or ""
        if not signer and os.path.isfile(signer_file):
            try:
                with open(signer_file, encoding="ascii") as f:
                    signer = f.read(256)
            except OSError:
                signer = ""
        from .relay.signing import normalize_thumbprint, read_pinned_sha256, verify_authenticode
        self.relay_signer_thumbprint = normalize_thumbprint(signer)
        self.relay_signature_verifier = o.get("relay_signature_verifier") or verify_authenticode
        self.relay_pinned_sha256 = read_pinned_sha256(os.path.join(self.relay_builtin_package_dir, "approved-sha256.txt"))
        from .reach.collector import CollectorStore, PodCollectors
        self.collectors = PodCollectors(CollectorStore(self.db_path), on_event=self._collector_event)  # one primary collector per pod
        self.history = HistoryStore(self.db_path, self.history_options)
        self.directory_components = ComponentDirectory(self.reach, self.components_store, self.protector)
        # Read-only vCenter read (off by default: Reach:VCenterDirect:Enabled). Last good answer kept under DataDir\vcenter-direct.
        from .reach.vc_direct import VcDirectService
        vc_dir = os.path.join(self.hosting.data_dir, "vcenter-direct") if self.hosting.data_dir else None
        self.infra.vc_direct = VcDirectService(self.reach.VCenterDirect, self.components_store, self.directory_components, base_dir=vc_dir,
                                               transport=o.get("vcenter_transport"), settings=self.alarm_store)

        def _relay_vcenter_result(component):
            owner = self.relays.owner(int(component["id"]), "vcenter", component.get("env"))
            if owner is None:
                return None
            sample = self.relays.last_good(int(component["id"]), "vcenter")
            return {"relayName": owner.get("relay_name"), "payload": None, "error": "No Relay sample has been received."} if sample is None else {
                "relayName": owner.get("relay_name"), "payload": sample["payload"], "collectedUtc": sample["collected_utc"],
                "receivedUtc": sample["received_utc"],
                "stale": int(self.clock.utc_now().timestamp() * 1000) - int(sample["collected_utc"]) > RELAY_STALE_MS,
            }
        self.infra.vc_direct.relay_result = _relay_vcenter_result
        from .reach.nutanix import NutanixService
        ntnx_dir = os.path.join(self.hosting.data_dir, "nutanix") if self.hosting.data_dir else None
        self.nutanix = NutanixService(self.reach, self.components_store, self.directory_components, base_dir=ntnx_dir,
                                      transport=o.get("nutanix_transport"), settings=self.alarm_store, alarms=self.alarm_store, history=self.history)
        from .reach.dell_ome import DellOmeService
        ome_dir = os.path.join(self.hosting.data_dir, "dell-ome") if self.hosting.data_dir else None
        self.infra.dell_ome = DellOmeService(self.reach.DellOme, self.alarm_store, self.components_store, self.protector, base_dir=ome_dir,
                                            transport=o.get("ome_transport"))

        def _relay_ome_result(entry):
            key = "ome:" + entry["id"]
            owner = self.relays.owner(key, "dell-ome", entry.get("env"))
            if owner is None:
                return None
            sample = self.relays.last_good(key, "dell-ome")
            return {"relayName": owner.get("relay_name"), "payload": None, "error": "No Relay sample has been received."} if sample is None else {
                "relayName": owner.get("relay_name"), "payload": sample["payload"], "collectedUtc": sample["collected_utc"],
                "receivedUtc": sample["received_utc"],
                "stale": int(self.clock.utc_now().timestamp() * 1000) - int(sample["collected_utc"]) > RELAY_STALE_MS,
            }
        self.infra.dell_ome.relay_result = _relay_ome_result
        self.uag_source = UagStatsSource(self.reach, transport=o.get("uag_transport"))
        self.uag_credentials = ConfiguredUagCredentialSource(self.reach, env)
        self.uag = UagHealthService(self.uag_source, self.uag_credentials, self.reach, self.clock, self.directory_components)

        def _relay_uag_result(target):
            component_id = target.get("componentId")
            if component_id is None:
                return None
            owner = self.relays.owner(int(component_id), "uag", target.get("env"))
            if owner is None:
                return None
            sample = self.relays.last_good(int(component_id), "uag")
            if sample is None:
                return {"relayName": owner.get("relay_name"), "payload": None,
                        "error": "No Relay sample has been received."}
            age = max(0, int(self.clock.utc_now().timestamp() * 1000) - int(sample["collected_utc"]))
            return {"relayName": owner.get("relay_name"), "payload": sample["payload"],
                    "collectedUtc": sample["collected_utc"], "receivedUtc": sample["received_utc"],
                    "ageSeconds": age // 1000, "stale": age > RELAY_STALE_MS}
        self.uag.relay_result = _relay_uag_result
        self.alarm_credentials = ConfiguredAlarmCredentialSource(self.alarm_options, env)
        # Every AD lookup (account health, user search, group membership, service accounts, entitled groups) binds as the
        # domain's bind account, a credential saved in Hub; a domain without one gets "Bind account required" and no LDAP traffic.
        from .ad import PowerShellAdRunner
        from .security.bindaccount import BindAccounts, BoundAdRunner
        self.bind_accounts = BindAccounts(self.components_store, self.directory_components, self.alarm_credentials,
                                          lambda: self.identity.domains() if getattr(self, "identity", None) is not None else [])
        _bound = not (o.get("ad") or o.get("ad_runner"))
        if _bound:
            self.ad.run = BoundAdRunner(o.get("ad_runner_bound") or self._native_ad_runner(60) or self.ad.run, self.bind_accounts)
        from .security.groupmembers import MappedMembers
        self.group_members = MappedMembers(lambda req: self.ad.run(req))
        # One read-only service account per Connection Server (credential sets), used server-side by every page and poller.
        self.service_account = o.get("service_account") or ServiceAccount(self)
        from .horizon.user_broker import UserBrokers
        from .helpdesk_log import HelpdeskLog
        self.user_brokers = UserBrokers(self)  # actions use the signed-in admin's own Horizon login
        self.helpdesk_log = HelpdeskLog(self.db_path)
        from .ad import AD_UNLOCK, PowerShellAdRunner as _AdRunner
        from .fileserver import WinFileServer
        self.ad_write_runner = o.get("ad_write_runner") or _AdRunner(AD_UNLOCK, 30)  # AD unlock, bound as the admin
        self.file_server = o.get("file_server") or WinFileServer()  # FSLogix open files, as the admin
        self.alarm_status = AlarmPollerStatus()
        # Monitoring/Teams settings, payload log, maintenance and tiles live in the app database. All sending is off by default.
        from .notify.monitoring import TILES as _TILES, pool_map as _pool_map
        from .notify.hub import HttpTransport, MaintenanceStore, NotifySettings, PayloadLog, PollLog, TileStore
        self.notify_settings = NotifySettings(self.db_path, self.protector, {"statusPageUrl": ""},
                                              credentials=self.components_store)
        self.notify_log = PayloadLog(self.db_path)
        from .hubhealth import HubHealth
        self.hub_health = HubHealth(self.db_path)
        self.notify_maint = MaintenanceStore(self.db_path)
        self.notify_polls = PollLog(self.db_path)  # 24 h per-poll log (raw output + decision trace)
        self.notify_tiles = TileStore(self.db_path, _TILES, _pool_map(self.notify_options.Monitoring.PoolMap))
        from .notify.custom import CustomTileStore
        self.notify_custom = CustomTileStore(self.db_path)  # manual-status Monitoring tiles
        from .notify.rules import RuleStore
        self.notify_rules = RuleStore(self.db_path)  # monitoring_rules.json + UI edits
        from .monitoring.ignores import IgnoreStore
        self.ignores = IgnoreStore(self.db_path)  # Settings > Ignored items
        # Critical Pools defaults (appsettings CriticalPools); the page's own choices are kept in hub.db
        self.critical_defaults = {"names": [str(x) for x in cfg.list("CriticalPools:Default")],
                                  "warn": cfg.float("CriticalPools:WarnPercent", 70.0), "crit": cfg.float("CriticalPools:CriticalPercent", 85.0)}
        try:  # ignores shipped in appsettings (HealthIgnores:Seed), applied once on install / upgrade
            self.ignores.apply_seed(cfg.list("HealthIgnores:Seed"))
        except Exception as ex:  # noqa: BLE001
            log.warning("Seeded ignores not applied: %s", ex)
        self.notifier = Notifier(self.notify_options, self.clock, transport=o.get("notify_transport") or HttpTransport(), settings=self.notify_settings,
                                 plog=self.notify_log, maint=self.notify_maint, tiles=self.notify_tiles, rules=self.notify_rules,
                                 polls=self.notify_polls)
        self.notify_holds = None
        from .notify.teams_rules import TeamsRules
        self.teams_rules = TeamsRules(self.db_path, self.notify_tiles)  # Teams notification rules
        self.notifier.teams_rules = self.teams_rules
        from .notify.hub_url import hub_base_url
        self.notifier.hub_url_fn = lambda: hub_base_url(self.cfg_str("Notifications:HubUrl", ""))  # not a UI setting
        self.notifier.poll_seconds = max(60, int(getattr(self.alarm_options, "PollIntervalSeconds", 300) or 300))
        # Monitored service accounts (read-only AD), also the Monitoring 'Service accounts' tile's nodes.
        from .monitoring.svcaccounts import ServiceAccountMonitor, ServiceAccountStore, seed_from
        self.svc_accounts = ServiceAccountStore(self.db_path, seed=seed_from(self.cfg_str("HelpDesk:ServiceAccounts:Seed", "")) or None)
        self.svc_monitor = ServiceAccountMonitor(self.svc_accounts, self.ad, domain=lambda: self.default_domain or self._ad_default_dns(),
                                                 extra=lambda: [s["username"] for s in self.components_store.list_sets() if s.get("kind") != "apikey" and s.get("usedBy")])

        def _cred_rows():
            from .monitoring.credstatus import build
            from .notify.hub import HttpTransport
            return build(self.components_store, getattr(self, "service_account", None), self.svc_monitor.result.get("extra") or {}, HttpTransport.last_auth)
        self.svc_monitor.cred_rows = _cred_rows
        # Active Directory > Entitled Groups (Horizon entitlements + read-only LDAP member search, daily counts, membership diffs).
        from .monitoring.adgroups import EntitledGroupsCollector, EntitledGroupStore
        self.ad_groups = EntitledGroupStore(self.db_path, retention_days=lambda: getattr(getattr(self, "history", None), "retention_days", 0) or 0,
                                            zone=self.clock.zone)
        _grp_run = BoundAdRunner(o.get("ad_runner_bound") or self._native_ad_runner(900) or PowerShellAdRunner(timeout=900),
                                 self.bind_accounts) if _bound else self.ad.run
        async def _grp_targets():  # every monitored pod through its acting primary (one session per pod)
            sa = getattr(self, "service_account", None)
            if sa is None or not hasattr(sa, "session"):
                return None  # the onboarded poll servers are read instead
            from .routes.reach import resolve_targets
            return await resolve_targets(self, await sa.session())

        def _grp_domains():  # every enabled bind domain (default first is added by the collector)
            return [d.get("dnsDomain") or d.get("netbios") for d in self.bind_accounts.domains() if d.get("enabled", True)] if _bound else []
        self.ad_groups_collector = EntitledGroupsCollector(self.ad_groups, lambda: getattr(self, "service_account", None), self.horizon, _grp_run,
                                                           domain=lambda: self.default_domain or self._ad_default_dns(),
                                                           targets=_grp_targets, domains=_grp_domains)
        if getattr(self, "history", None) is not None:
            self.ad_groups.active = self.history.active_hashes  # Active 7d / 30d
        self.notifier.svc = self.svc_monitor
        try:
            self.thresholds = ThresholdService(self.reach, self.alarm_store, self.clock)
        except Exception as ex:  # noqa: BLE001
            log.warning("Alarm store could not be opened; saved thresholds are unavailable: %s", ex)
            self.thresholds = None
        cc = self.reach.Cache
        self.view_cache = ViewCache(self.db_path, cc.RefreshSeconds, cc.MaxStaleMinutes, cc.ActiveMinutes, serve_stale_hours=getattr(cc, "ServeStaleHours", 24)) if cc.Enabled else None
        self.checks = CheckService(self.alarm_store, self.alarm_options, self.clock)
        self.tree_snapshot = InfraTreeSnapshot()
        from .reach.podhealth import scorer_for
        self.tree_snapshot.scorer = scorer_for(self.notifier)  # pod Health from the Health rules
        self.uag.snapshot = self.tree_snapshot  # admin API failures vs what the Connection Servers report
        from .names import NameIndex
        self.names = NameIndex()
        from . import names as _nm
        _nm.ACTIVE = self.names
        self._init_sid_users(o)
        from .reach.experience_store import ExperienceStore
        self.experience = ExperienceStore(self.db_path)
        self.activity = None
        try:  # per-user session ledger in its own file (user_activity.db); Settings > Data retention turns it off or sets the days
            from .monitoring import activity as _act
            self.activity = _act.ActivityLedger(os.path.join(os.path.dirname(os.path.abspath(self.db_path)), "user_activity.db"))
            _act.ACTIVE = self.activity
        except Exception as ex:  # noqa: BLE001
            log.warning("User activity ledger unavailable: %s", ex)
        from .reach.global_search import GlobalSearch
        self.global_search = GlobalSearch(self.activity, self.tree_snapshot, self.components_store)
        self.tree = InfraTreeService(self.tree_snapshot, self.alarm_store, self.components_store, self.servers, self.clock)
        self.reports = ReportService(self.history, self.alarm_store, self.tree_snapshot, self.clock)
        from .reach.period_reports import PeriodReports
        self.period_reports = PeriodReports(self.history, self.alarm_store, self.tree_snapshot, self.clock, self.components_store)
        self.forecast = ForecastService(self.history, self.tree_snapshot, self.clock)
        from .reach.expiry_owners import ExpiryOwnerStore
        self.expiry_owners = ExpiryOwnerStore(self.db_path)
        self.expiry = ExpiryService(self.tree_snapshot, self.components_store, self.reach, self.clock, owners=self.expiry_owners)
        from .compliance.service import ComplianceService
        from .compliance.store import ComplianceStore
        self.compliance = ComplianceService(ComplianceStore(self.db_path), self.tree_snapshot, self.alarm_store, self.clock)
        self.compliance.after_loop = self.cve_teams_run
        from .reach.vipcert import VipCertCheck
        self.infra.vip_cert = VipCertCheck(self.reach.Expiry, fqdn=self.expiry._fqdn, settings=self.alarm_store)  # noqa: SLF001 - same short-name -> FQDN rule as the expiry reads
        self.component_pages = ComponentService(self.tree_snapshot, self.alarm_store, self.components_store, self.tree, self.clock,
                                                self.directory_components, self.history)
        self.component_pages.expiry = self.expiry
        self.component_status = ComponentMonitorStatus()
        self.probe = ComponentProbe(self.uag_source, self.uag_credentials, self.directory_components, self.reach, self.component_options)
        self.probe.nutanix_transport = o.get("nutanix_transport")
        self.prefs = UserPrefsStore(self.db_path)
        self.dash_store = DashboardStore(self.db_path)  # My dashboards
        self.auth_options = AppAuthOptions(cfg)
        self.dir_options = DirectoryOptions.from_config(cfg)
        self.identity = AppIdentityStore(Db(self.db_path), self.auth_options.audit_max_rows)
        try:
            seeded = admin_seed.apply(self.identity, self.auth_options.admin_seed_file)
            if seeded != "none":
                log.info("Admin seed: %s", seeded)
        except Exception as ex:  # noqa: BLE001
            log.warning("Admin seed failed: %s", type(ex).__name__)
        self._remove_reach_data()
        self.components = MonitoredComponentService(self.components_store, self.protector, self.probe, self.identity.audit,
                                                    self.component_options, self.component_status, self.clock)
        self._init_push(o)
        self._init_le(o)
        # The Monitoring API key credential can't be deleted while Monitoring points at it.
        self.components.set_users = lambda sid: ((["Monitoring"] if self.notify_settings.get().get("statusPageCredentialSetId") == sid else [])
                                                 + [f"AD domain {n} (bind account)" for n in self.bind_accounts.users_of(f"set:{sid}")]
                                                 + (self.events_db_sources.users_of_set(sid) if self.events_db_sources is not None else [])
                                                 + (self.push_targets.users_of_set(sid) if self.push_targets is not None else [])
                                                 + (self.le_store.users_of_set(sid) if self.le_store is not None else []))
        self.components.component_users = lambda cid: [f"AD domain {n} (bind account)" for n in self.bind_accounts.users_of(f"component:{cid}")]
        if self.notify_settings.migrated:
            try:
                self.identity.audit("system", "credentialset.create", f"Credential set {self.notify_settings.migrated}",
                                    "type=apikey; moved from Settings > Monitoring; selected for Monitoring")
            except Exception:  # noqa: BLE001
                pass
        # Verified TLS that trusts the Windows machine Root/Intermediate stores, plus optional CA bundles (never a global bypass).
        tls_cfg = cfg.section("Tls") or {}

        def _tls_refresh():
            from . import tlstrust
            per = {str(k): str(v) for k, v in (tls_cfg.get("CaBundles") or {}).items()} if isinstance(tls_cfg.get("CaBundles"), dict) else {}
            pins = {}
            for comp in self.components_store.list():
                if comp.get("caBundle"):
                    per[comp["host"]] = comp["caBundle"]
                if comp.get("pin"):
                    pins[comp["host"]] = comp["pin"]["sha256"]  # exactly this certificate, nothing else
            # A Dell OME trusted with View & trust pins its own host the same way (a component on that host wins).
            from urllib.parse import urlsplit
            dell = getattr(self.infra, "dell_ome", None)
            for ome in (dell.entries() if dell is not None else []):
                host = (urlsplit(ome.get("baseUrl") or "").hostname or "").lower()
                if ome.get("pin") and host:
                    pins.setdefault(host, ome["pin"]["sha256"])
            tlstrust.configure(tls_cfg.get("CaBundle"), per, pins)

        def _forget(comp):
            if comp.get("kind") == "nutanix":
                self.nutanix.forget(comp.get("host"))
                return
            self.tree_snapshot.forget_broker(comp.get("host"))
            try:  # a deleted server leaves no kept last-good row
                from .reach.keep_listed import keeper as _kl
                _kl(self).forget(comp.get("host"))
                _kl(self).forget(comp.get("name"))
            except Exception:  # noqa: BLE001
                pass
            if self.view_cache is not None:
                self.view_cache.invalidate()
        _tls_refresh()
        self.components.on_change = _tls_refresh
        if getattr(self.infra, "dell_ome", None) is not None:
            self.infra.dell_ome.on_change = _tls_refresh  # a Dell OME trust change re-applies the TLS pins
        self.components.on_delete = _forget
        self.components.polled_at = self.tree_snapshot.polled_at
        # Onboarded pods for the component dialogs' Pod dropdown = what polling sees now, plus what it saw before a restart.
        # Every pod has a stored Env (pod row / its Connection Server row); polling back-fills 'From this Connection Server' rows.
        from .reach import core as _core
        from .reach.envmap import EnvResolver
        from .reach.infra import host_of
        self.env_resolver = EnvResolver(self.components_store, self.servers)
        _core.set_env_resolver(self.env_resolver)
        self.tree.env_names = self.components_store.known_env_names
        _rec = self.tree_snapshot.record

        # Connection Server id + pod id per CS host (and address), from each pod's monitor connection-servers list, so the
        # duplicate check can tell "same server" from "another CS of the same federation".
        _cs_ids = {}

        def _note_cs_ids(infra):
            pid = infra.get("podId")
            if not pid or str(pid).startswith("server:"):
                return
            for sec in infra.get("sections") or []:
                if sec.get("kind") != "connection-server":
                    continue
                for row_ in sec.get("rows") or []:
                    if row_.get("id") and row_.get("name"):
                        _cs_ids[str(row_["name"]).split(".")[0].lower()] = (row_["id"], pid)
                        for ad in row_.get("addresses") or ():
                            _cs_ids["@" + str(ad)] = (row_["id"], pid)

        def _cs_identity(host):
            from .monitoring.service import resolved
            h = (host or "").strip().rstrip(".").lower()
            hit = _cs_ids.get(h.split(".")[0])
            if hit is None:
                hit = next((_cs_ids["@" + ad] for ad in sorted(resolved(h)) if "@" + ad in _cs_ids), None)
            return hit
        self.components.cs_identity = _cs_identity

        def _record(broker, infra, capacity, now, replaces=None):
            try:  # the side menu keeps every server a good read listed (background poller and list pages both record here)
                from .reach.keep_listed import keeper as _keeper
                infra, capacity = _keeper(self).apply_pod(infra, "infra"), _keeper(self).apply_pod(capacity, "capacity")
            except Exception as ex:  # noqa: BLE001
                log.debug("Last-good rows not applied: %s", ex)
            r = _rec(broker, infra, capacity, now, replaces)
            try:
                _note_cs_ids(infra)
            except Exception as ex:  # noqa: BLE001
                log.debug("CS ids not recorded: %s", ex)
            try:
                if infra.get("podName"):
                    self.components_store.record_pods([(infra["podName"], self.env_resolver.first_sight(infra["podName"], broker))])
                    self.env_resolver.invalidate()
                    if infra.get("local", True) and not str(infra.get("podId") or "").startswith("server:"):
                        self.components.backfill(host_of(broker) or broker, infra.get("podId"), infra["podName"])
                        self.env_resolver.invalidate()
            except Exception as ex:  # noqa: BLE001
                log.debug("Pod record/back-fill skipped: %s", ex)
            return r
        self.tree_snapshot.record = _record

        def _known_pods():
            out = {p["name"].lower(): p for p in self.components_store.known_pods()}
            for p in self.tree_snapshot.pods():
                if p.get("podName") and p["podName"].lower() not in out:
                    e = (p.get("env") or "").strip()
                    out[p["podName"].lower()] = {"name": p["podName"], "env": e, "restricted": e == "Restricted"}
            return sorted(out.values(), key=lambda p: p["name"].lower())
        self.components.known_pods = _known_pods
        self.components.poll_state = self.tree_snapshot.cs_state
        self.app_sessions = AppSessionStore(self.auth_options.session_idle_minutes, self.auth_options.session_max_hours)
        oidc_options = {"request": o.get("oidc_request")}
        if o.get("oidc_signer_factory"):
            oidc_options["signer_factory"] = o["oidc_signer_factory"]
        self.oidc = EntraOidc(self.identity, **oidc_options)
        # Several AD domains (Access control > Domains); HelpDesk:Directory seeds the default one once.
        self.directory = DirectoryRegistry(self.identity, o.get("ldap_connector"), o.get("dc_locator"), seed=self.dir_options)
        self.signin = AppSignInService(self.identity, self.directory, self.dir_options, self.auth_options, self.identity.clock)
        self.login_throttle = LoginThrottle(self.auth_options.login_source_per_minute, self.auth_options.login_global_per_minute)
        self.authz = RoleAuthorizer(self.app_sessions, self.identity, self.horizon_sessions, self.auth_options.cookie_name, "hd_sid")
        self.app_data_dir = os.path.expandvars(cfg.str("HelpDesk:SettingsDirectory", "")) or \
            product_dir(env.get("APPDATA") or self.hosting.data_dir or os.path.expanduser("~"))
        if self.identity.setup_required:
            from .security.admin_cli import setup_hint
            log.warning("App sign-in: the admin password isn't set. Finish setup at http://localhost:<port>/ on this server, "
                        "or run %s.", setup_hint())
        log.info("Hosting: service=%s config=%s data=%s logs=%s db=%s actions=%s", is_service, local_config or "-", self.hosting.data_dir or "-",
                 self.hosting.log_dir or "-", self.db_path, "enabled" if self.actions_enabled else "disabled")
        try:
            BK.stamp_schema(self.db_path)
        except Exception as ex:  # noqa: BLE001
            log.warning("schema stamp: %s", ex)
        r = self.restore_result
        if r and r.get("kind") == "handoff":
            self.identity.audit("setup", "service.credential-handoff", "Nova Hub", f"{r['state']}: {r.get('credentials', 0)} credentials")
        elif r:
            self.identity.audit(r.get("stagedBy") or "system", "backup.restore", "Nova Hub",
                                f"{r['state']}: from {r.get('sourceHost') or '?'} ({r.get('appVersion') or '?'}), schema {r.get('fromSchema')} to "
                                f"{r.get('toSchema')}, {r.get('credentials', 0)} credentials" + (f"; backup {r['backup']}" if r.get("backup") else ""))

    @property
    def actions_enabled(self) -> bool:
        return getattr(self, "_actions_enabled", False)

    @actions_enabled.setter
    def actions_enabled(self, on) -> None:
        """Also flips the broker client's own write gate, so a change takes effect without a restart."""
        self._actions_enabled = bool(on)
        h = getattr(self, "horizon", None)
        if h is not None and hasattr(h, "actions_enabled"):
            h.actions_enabled = bool(on)

    # --- site defaults (prefs.json "site" bag wins, then config, then built-in)
    @property
    def prefs_path(self):
        return os.path.join(self.app_data_dir, "prefs.json")

    def read_pref_string(self, bag, key):
        import json
        try:
            with open(self.prefs_path, encoding="utf-8-sig") as f:
                doc = json.load(f)
            prefs = doc.get("prefs", doc) if isinstance(doc, dict) else None
            v = prefs.get(bag, {}).get(key) if isinstance(prefs, dict) and isinstance(prefs.get(bag), dict) else None
            return v.strip() if isinstance(v, str) and v.strip() else None
        except (OSError, ValueError, AttributeError):
            return None

    def cfg_str(self, key, fallback):
        v = self.cfg.get(key)
        return fallback if v is None or not str(v).strip() else str(v).strip()

    def _remove_reach_data(self):
        """Once per database, imported Horizon Reach rows are removed (database copy first when there are any)."""
        from . import reach_tables as RT
        try:
            r = RT.cleanup_once(self.db_path)
        except Exception as ex:  # noqa: BLE001 - never blocks start-up; retried on the next start
            log.warning("Horizon Reach data cleanup skipped: %s", type(ex).__name__)
            return
        if r and any(r["rows"].values()):
            n = sum(r["rows"].values())
            log.info("Horizon Reach data removed: %s rows; database copy %s", f"{n:,}", os.path.basename(r["backup"] or ""))
            try:
                self.identity.audit("system", "reach.cleanup", "Nova Hub",
                                    f"{n} imported Horizon Reach rows removed ({', '.join(f'{t} {c}' for t, c in r['rows'].items() if c)}); backup {os.path.basename(r['backup'] or '')}")
            except Exception:  # noqa: BLE001
                pass

    def _init_sid_users(self, o):
        """Persistent SID -> name table (hub.db sid_users), filled in the background after each poll cycle."""
        from . import sid_users as SU
        from .horizon import user_sessions as _us
        store = SU.SidUsers(self.db_path)
        h = self.horizon

        def on_name(k, r):
            if hasattr(h, "sid_names") and r.get("sam"):
                h.sid_names[k] = r["sam"]
            try:
                _us.sid_put(r.get("sam"), r.get("domain"), r.get("sid") or k)
            except Exception:  # noqa: BLE001
                pass
        store.on_name = on_name
        if hasattr(h, "sid_store"):
            h.sid_store = store
        SU.ACTIVE = store
        self.sid_users = store
        run = o.get("sid_ad_run") or self.ad.run
        if "sid_translate" in o:
            translate = o["sid_translate"]
        elif os.name == "nt":
            translate = SU.windows_translate
        else:
            translate = SU.gc_translate(run, lambda: self.bind_accounts.domains())
        self.sid_resolver = SU.SidResolver(store, run, lambda: self.bind_accounts.domains(), translate)

        def extra():  # assigned users of the stored machine list (same poll data, no Horizon call)
            vc = getattr(self, "view_cache", None)
            got = vc.peek("/api/machines?|") if vc is not None else None
            for m in (got[0] if got and isinstance(got[0], list) else []):
                if isinstance(m, dict):
                    for k in ("userId", "userName"):
                        if SU.is_sid(m.get(k)):
                            yield m[k]
                    for x in m.get("userIds") or []:
                        if SU.is_sid(x):
                            yield x
        self.sid_service = SU.SidUserService(store, self.sid_resolver, h, extra)

    def _init_push(self, o):
        """Events DB connections (SELECT-only reads) and the push targets (hub.db push_targets). Caches only."""
        from .eventsdb.reader import EventsDbService
        from .eventsdb.sources import EventsDbSources
        from .push import config as PC
        from .push import serialize as PS
        from .push.service import PushService
        data_dir = os.path.dirname(os.path.abspath(self.db_path))
        self.events_db_sources = self.events_db = self.push = self.push_targets = None
        defaults = PC.Defaults.from_config(self.cfg.section("Push"))
        self.push_targets = PC.TargetStore(self.db_path, defaults, sets=self.components_store.get_set)

        def set_secret(sid):
            s = self.components_store.get_set(sid)
            if not s or s.get("kind") != "apikey":
                return None
            blob = self.components_store.get_set_secret(sid)
            return self.protector.unprotect(blob) if blob else None
        try:
            self.events_db_sources = EventsDbSources(self.db_path, sets=self.components_store.get_set, sites=defaults.sites,
                                                     seed=self.cfg.list("EventsDb:Seed"))
        except Exception as ex:  # noqa: BLE001
            log.warning("Events DB connections unavailable: %s", ex)

        def cred(src):
            if src.get("credentialSetId") is None:
                return None, None
            got, note = self.directory_components.credential_for({"credentialSetId": src["credentialSetId"]})
            return ((got[0], got[1]) if got else None), (note or (None if got else "The credential set has no password."))

        def inputs(taken, now):
            from .reach.alarm_store import OPEN
            manual = self.components_store.list()
            try:
                alarms = self.alarm_store.list(OPEN, None, None, 2000)
            except Exception:  # noqa: BLE001
                alarms = []
            crit = []
            try:
                from .reach import critical as CR
                from .reach.critical_watch import wanted_of
                cfg = self.critical_config()
                wanted = wanted_of(cfg, cfg.get("resolved"))
                if wanted:
                    crit = CR.build(self.tree_snapshot.pods(), None, wanted, float(cfg["warn"]), float(cfg["crit"]), 1,
                                    int(now.timestamp() * 1000), lambda ms: None)["rows"]
                    crit = [r for r in crit if r.get("level") in ("warn", "down")]
            except Exception as ex:  # noqa: BLE001
                log.debug("Critical pools not added to the push: %s", ex)
            return PS.Inputs(pods=self.tree_snapshot.pods(), env_of=lambda p: self.tree.env_of(p["podName"], p["broker"], manual), alarms=alarms,
                             activity=self.activity, ad_groups=getattr(self, "ad_groups", None), events=taken, critical=crit, now=now)
        self.push = PushService(data_dir, inputs, self.push_targets, transport=o.get("push_transport"),
                                sleep=o.get("push_sleep") or __import__("time").sleep, signer=o.get("push_signer"), defaults=defaults,
                                set_secret=set_secret)
        if self.events_db_sources is not None:
            def relay_events_result(src):
                if src.get("id") is None:
                    return None
                owner = self.relays.owner(src["id"], "events-db", src.get("environment"))
                if owner is None:
                    return None
                version = str(owner.get("relay_version") or "")
                match = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
                if not match or tuple(int(x) for x in match.groups()) < (1, 1, 0):
                    return {"relayName": owner.get("relay_name"), "payload": None,
                            "error": "Events DB routing requires Nova Hub Relay 1.1.0 or later."}
                sample = self.relays.last_good(src["id"], "events-db")
                if sample is None:
                    return {"relayName": owner.get("relay_name"), "payload": None,
                            "error": "No Relay sample has been received."}
                age = max(0, int(self.clock.utc_now().timestamp() * 1000) - int(sample["collected_utc"]))
                return {"relayName": owner.get("relay_name"), "payload": sample["payload"], "sampleId": sample["sample_id"],
                        "collectedUtc": sample["collected_utc"], "receivedUtc": sample["received_utc"],
                        "ageSeconds": age // 1000, "stale": age > RELAY_STALE_MS}
            self.events_db = EventsDbService(self.events_db_sources, os.path.join(data_dir, "eventsdb"), cred,
                                             active=lambda: any(t.enabled for t in self.push.config().targets), runner=o.get("events_db_runner"),
                                             relay_result=relay_events_result)
            self.push.events = self.events_db

    def _init_le(self, o):
        """LE continuous tests (hub.db le_*). Off until Settings turn it on; the token is an API key credential set."""
        from .le.service import LeService
        from .le.store import LeStore
        from .push.auth import secret_from_ref
        self.le_store = self.le = None

        def set_secret(sid):
            s = self.components_store.get_set(sid)
            if not s or s.get("kind") != "apikey":
                return None
            blob = self.components_store.get_set_secret(sid)
            return self.protector.unprotect(blob) if blob else None
        try:
            self.le_store = LeStore(self.db_path)
            self.le = LeService(self.le_store, lambda ref: secret_from_ref(ref, set_secret=set_secret), notifier=getattr(self, "notifier", None),
                                clock=self.clock, client_factory=o.get("le_client_factory"), audit=self.identity.audit)
        except Exception as ex:  # noqa: BLE001
            log.warning("LVSI continuous tests unavailable: %s", ex)

    def push_sink(self):
        """After each scheduled poll (never a dry run): queue the snapshot for every enabled target."""
        return self.push.on_poll() if self.push is not None else 0

    def _ad_default_dns(self):
        """The default AD domain under Access control › Domains, when Settings › General has no default domain."""
        d = self.bind_accounts.domain_for(None) if getattr(self, "bind_accounts", None) else None
        return (d.get("dnsDomain") or d.get("netbios") or "") if d else ""

    def _native_ad_runner(self, timeout, platform=None):
        """Off Windows, AdProbe requests go to ldap3 over LDAPS (the domain's configured servers); Windows keeps PowerShell."""
        if (platform or os.name) == "nt":
            return None
        from .ad_ldap import Ldap3AdRunner
        from .security.directory import options_from_domain

        def _options(hint):
            d = self.bind_accounts.domain_for(hint)
            return options_from_domain(d) if d else None
        return Ldap3AdRunner(_options, timeout=timeout)

    @property
    def default_domain(self):
        return self.read_pref_string("site", "defaultDomain") or self.cfg_str("Horizon:DefaultDomain", BUILTIN_DOMAIN)

    @property
    def uag_entry_host(self):
        return self.read_pref_string("site", "uagEntryHost") or self.cfg_str("Horizon:UagEntryHost", BUILTIN_UAG_ENTRY)

    @property
    def default_server(self):
        c = self.cfg.get("Horizon:DefaultServer")
        if c and str(c).strip():
            return str(c).strip()
        s = next((x for x in self.servers if not x["isRestricted"] and not x["isUat"]), None) or (self.servers[0] if self.servers else None)
        return s["url"] if s else None

    @property
    def screenconnect_base_url(self):
        return self.cfg_str("ScreenConnect:DefaultBaseUrl", BUILTIN_SCREENCONNECT).rstrip("/")

    @property
    def screenconnect_feature(self):
        """On unless Features:ScreenConnect is set false; still off until Settings has a real https ScreenConnect URL."""
        return self.cfg.bool("Features:ScreenConnect", True)

    @property
    def screenconnect_enabled(self):
        return self.cfg.bool("ScreenConnect:DefaultEnabled", False)  # dormant, off by default

    # --- background workers
    def alarm_engine(self):
        """A fresh read-only alarm engine (used by the Monitoring poll and the dry run)."""
        e = ReachAlarmEngine(self.alarm_options, ServiceCredentialSource(self.service_account), HorizonAlarmBrokerAuth(self.horizon), self.infra, self.capacity,
                             self.alarm_store, self.alarm_status, self.history, self.tree_snapshot, clock=self.clock, notifier=self.notifier,
                             collector=self.collectors)
        e.federation_sink = self.federation_sink
        e.relay_pod = self.relay_horizon_result
        return e

    def relay_owns_pod(self, pod_id):
        """True when a Relay collects this pod. Pages then show its samples instead of reading the pod a second time."""
        want = str(pod_id or "").lower()
        found = {}
        for row in self.components_store.list():
            if row.get("kind") == "cs" and row.get("enabled"):
                host = str(row["host"]).lower()
                known = self.collectors.host_pod.get(host)
                if want == str((known[0] if known else None) or row.get("podFoundId") or "server:" + host).lower():
                    found[host] = row
        if not found:
            return False
        row = found[next(iter(found)) if len(found) == 1 else self.collectors.primary(pod_id, list(found))]
        return self.relays.owner(int(row["id"]), "horizon", row.get("env")) is not None

    def relay_horizon_result(self, pod_id, members):
        """Resolve the pod's designated primary to one Relay owner and its normalized last-good snapshot."""
        from .monitoring.directory import same_host
        from .reach.infra import host_of
        hosts = [(host_of(m) or m).lower() for m in members]
        primary = self.collectors.primary(pod_id, hosts)
        component = next((row for row in self.components_store.list()
                          if row.get("kind") == "cs" and row.get("enabled") and same_host(row.get("host"), primary)), None)
        if component is None:
            return None
        owner = self.relays.owner(int(component["id"]), "horizon", component.get("env"))
        if owner is None:
            return None
        sample = self.relays.last_good(int(component["id"]), "horizon")
        if sample is None:
            return {"relayId": owner["relay_id"], "relayName": owner.get("relay_name"), "payload": None,
                    "error": "No Relay sample has been received."}
        age = max(0, int(self.clock.utc_now().timestamp() * 1000) - int(sample["collected_utc"]))
        return {"relayId": owner["relay_id"], "relayName": owner.get("relay_name"), "sampleRelayId": sample["relay_id"], "payload": sample["payload"],
                "collectedUtc": sample["collected_utc"], "receivedUtc": sample["received_utc"],
                "ageSeconds": age // 1000, "stale": age > RELAY_STALE_MS,
                "error": f"Relay sample is stale ({age // 60_000} min)." if age > RELAY_STALE_MS else None}

    def _collector_event(self, action, pod, detail, by):
        try:
            self.identity.audit(by or "system", action, pod, detail)
        except Exception:  # noqa: BLE001 - the audit log is best effort here
            pass

    def critical_config(self):
        """The Critical Pools list and thresholds (appsettings defaults, then the page's saved choices in hub.db)."""
        import json as _json
        from .reach.critical_watch import DEFAULT_ALERT_PCT
        d = dict(self.critical_defaults)
        d.setdefault("ids", [])
        d.setdefault("alertPct", DEFAULT_ALERT_PCT)
        try:
            v = self.alarm_store.get_setting("critical_pools")
            if v:
                saved = _json.loads(v[0])
                d.update({k: saved[k] for k in ("names", "ids", "warn", "crit", "alertPct", "alarmPct", "resolved") if k in saved})
        except Exception:  # noqa: BLE001
            pass
        return d

    @property
    def critical_watch(self):
        w = getattr(self, "_critical_watch", None)
        if w is None:
            from .reach.critical_watch import CriticalWatch
            w = self._critical_watch = CriticalWatch(self.alarm_store, self.notifier, audit=self._critical_audit,
                                                     hub_url=lambda: self.notifier.hub_base())
        return w

    @property
    def alarm_teams(self):
        """Teams alerts for Hub alarms, per Teams rule (scheduled polls only)."""
        a = getattr(self, "_alarm_teams", None)
        if a is None:
            from .notify.teams_rules import AlarmTeams
            a = self._alarm_teams = AlarmTeams(self.alarm_store, self.notifier, self.teams_rules)
        return a

    def cve_teams_run(self):
        """A Teams message for each CVE that newly hits a monitored component (Compliance loop, every 5 minutes)."""
        w = getattr(self, "_cve_teams", None)
        if w is None:
            from .notify.cve_teams import CveTeams
            w = self._cve_teams = CveTeams(self.compliance, self.alarm_store, self.notifier, self.teams_rules,
                                           lambda card, rule, cid, s, now: self.alarm_teams.post(card, rule, cid, "cve", s))
        return w.run()

    def alarm_sink(self, now):
        return self.alarm_teams.run(now)

    def _critical_audit(self, by, action, target, detail):
        self.identity.audit(by, action, target, detail)

    def critical_sink(self, polled):
        """After each scheduled poll, the Critical Pools items' available capacity against the alert threshold."""
        from .reach import critical as CR
        from .reach.critical_watch import wanted_of
        cfg = self.critical_config()
        wanted = wanted_of(cfg, cfg.get("resolved"))
        if not wanted:
            return [], set()
        pods = [{"podId": (x.get("infra") or {}).get("podId"), "podName": (x.get("infra") or {}).get("podName"), "broker": x.get("server"),
                 "capacity": x.get("capacity") or {}} for x in Notifier.dedupe(polled) if (x.get("infra") or {}).get("podId")]
        now = self.clock.utc_now()
        rows = CR.build(pods, None, wanted, float(cfg["warn"]), float(cfg["crit"]), 1, int(now.timestamp() * 1000), lambda ms: None)["rows"]
        obs_, cov, _ = self.critical_watch.run(rows, float(cfg.get("alertPct") or 5.0), now, self.clock.format(now))
        return obs_, cov

    def federation_sink(self, host, pods, local):
        """Store every pod of the polled CS's federation with that CS's Env and credential set."""
        from .monitoring.directory import same_host
        row = next((m for m in self.components_store.list() if m["kind"] == "cs" and same_host(m["host"], host)), None)
        from .reach import core
        env = (row or {}).get("env") or core.env_of(local[1] if local else None, host)
        self.components_store.record_federation(host, env, (row or {}).get("credentialSetId"), pods)

    def alarm_poller(self):
        def factory():
            e = ReachAlarmEngine(self.alarm_options, ServiceCredentialSource(self.service_account), HorizonAlarmBrokerAuth(self.horizon), self.infra, self.capacity,
                                 self.alarm_store, self.alarm_status, self.history, self.tree_snapshot,
                                 users=self.insights.session_users if self.history_options.TrackUniqueUsers else None, clock=self.clock,
                                 notifier=self.notifier, expiry=self.expiry, session_states=self.insights.session_states, collector=self.collectors)
            e.federation_sink = self.federation_sink
            e.relay_pod = self.relay_horizon_result
            e.critical_sink = self.critical_sink  # only the scheduled alarm poll alerts (never a dry run)
            e.alarm_sink = self.alarm_sink
            e.push_sink = self.push_sink
            return e
        return ReachAlarmPoller(factory, self.alarm_options, self.alarm_status)

    def component_poller(self):
        def factory():
            e = ComponentHealthEngine(self.uag, self.probe, self.components_store, self.alarm_store, self.component_status, self.history)
            e.alarm_sink = self.alarm_sink
            return e
        return ComponentHealthPoller(factory, self.component_options, self.component_status)
