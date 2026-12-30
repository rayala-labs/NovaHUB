"""Typed-ish option trees with the same defaults and PascalCase names as the config sections (Reach, Reach:Alarms, ...).

Access is by attribute: reach.Thresholds.CertWarnDays. Binding from config is case-insensitive."""
from __future__ import annotations

import copy


class Opt:
    def __init__(self, **kw):
        object.__setattr__(self, "_d", dict(kw))

    def __getattr__(self, k):
        d = object.__getattribute__(self, "_d")
        if k in d:
            return d[k]
        for kk in d:
            if kk.lower() == k.lower():
                return d[kk]
        raise AttributeError(k)

    def __setattr__(self, k, v):
        d = object.__getattribute__(self, "_d")
        for kk in d:
            if kk.lower() == k.lower():
                d[kk] = v
                return
        d[k] = v

    def keys(self):
        return list(self._d.keys())

    def get(self, k, default=None):
        try:
            return getattr(self, k)
        except AttributeError:
            return default

    def to_dict(self):
        def conv(v):
            if isinstance(v, Opt):
                return v.to_dict()
            if isinstance(v, list):
                return [conv(x) for x in v]
            if isinstance(v, dict):
                return {k: conv(x) for k, x in v.items()}
            return v
        return {k: conv(v) for k, v in self._d.items()}

    def __repr__(self):
        return f"Opt({self._d!r})"


def _coerce(default, value):
    if value is None:
        return default
    if isinstance(default, bool):
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        try:
            return int(str(value).strip())
        except ValueError:
            try:
                return int(float(str(value)))
            except ValueError:
                return default
    if isinstance(default, float):
        try:
            return float(str(value).strip())
        except ValueError:
            return default
    if isinstance(default, str):
        return str(value)
    return value


def _as_list(v):
    if isinstance(v, list):
        return v
    if isinstance(v, dict) and v and all(str(k).isdigit() for k in v):
        return [v[k] for k in sorted(v, key=int)]
    return None


def bind(template: Opt, src) -> Opt:
    """Returns a deep copy of template with values from src (a dict) applied case-insensitively."""
    out = copy.deepcopy(template)
    if not isinstance(src, dict):
        return out
    lower = {str(k).lower(): v for k, v in src.items()}
    for k in out.keys():
        if k.lower() not in lower:
            continue
        val = lower[k.lower()]
        cur = getattr(out, k)
        item = _ITEM.get(k)
        if isinstance(cur, Opt):
            setattr(out, k, bind(cur, val))
        elif item is not None:
            lst = _as_list(val) or []
            setattr(out, k, [bind(item(), x) for x in lst if isinstance(x, dict)])
        elif isinstance(cur, list) or cur is None and k in _LIST_NULLABLE:
            lst = _as_list(val)
            setattr(out, k, [str(x) for x in lst if x is not None] if lst is not None else cur)
        elif isinstance(cur, dict):
            setattr(out, k, {str(a): str(b) for a, b in val.items()} if isinstance(val, dict) else cur)
        else:
            setattr(out, k, _coerce(cur, val))
    return out


_LIST_NULLABLE = {"DownStates", "WarnStates", "DownStatePrefixes"}

# list-of-object item templates, by property name
_ITEM = {
    "Sites": lambda: Opt(Key="", Label="", Env="", Pod="", Match=[]),
    "Segments": lambda: Opt(Key="", Label="", Fields=[]),
    "Appliances": lambda: Opt(Name="", AdminUrl="", Site=""),
    "RestrictedConnectionServers": lambda: Opt(Name="", Url="", Site=""),
}


def reach_template() -> Opt:
    return Opt(
        DisplayTimeZone="America/Chicago", DisplayTimeZoneFallback="Central Standard Time", DisplayTimeZoneLabel="CT",
        RequestTimeoutSeconds=20,
        Thresholds=Opt(CertWarnDays=30, LicenseWarnDays=60, ExpiryCriticalDays=7, DatastoreFreePercentMin=10.0, PoolAvailablePercentMin=5.0, RdsHostLoadPercentMax=90.0,
                       RdsHostCpuPercentMax=90.0, RdsHostMemoryPercentMax=90.0,
                       # Connection Server / ESXi host CPU and memory: amber / red only when every one of the last N samples is at or above
                       ServerCpuWarnPercent=80.0, ServerCpuCriticalPercent=90.0, ServerMemoryWarnPercent=80.0, ServerMemoryCriticalPercent=90.0,
                       SustainSamples=3),
        Expiry=Opt(TlsProbe=True, Port=443, TimeoutSeconds=5, Concurrency=8, MaxHosts=200, CacheHours=12, VipNames=[]),
        HealthScore=Opt(DownPenalty=10, WarnPenalty=3, OkAtOrAbove=90, WarnAtOrAbove=70),
        Cache=Opt(Enabled=True, RefreshSeconds=60, MaxStaleMinutes=15, ActiveMinutes=10, ServeStaleHours=24),
        LinkedDashboard=Opt(Enabled=True, BaseUrl="", Path="/", Sites=[]),
        # Direct vCenter read (read-only) for ESXi CPU / memory / hardware sensors. Off by default.
        # IdracUrlTemplate: {short} = first label of the host name, {name} = FQDN; https only; empty = no iDRAC link.
        VCenterDirect=Opt(Enabled=False, ReadIntervalSeconds=240, TimeoutSeconds=20, IdracUrlTemplate=""),
        # Nutanix Prism Central (read-only). Nothing is read until a Prism Central is added in Settings.
        Nutanix=Opt(Enabled=True, ReadIntervalSeconds=240, TimeoutSeconds=20),
        # Dell OpenManage Enterprise (read-only). Off until a URL and credential set are saved. No password here.
        DellOme=Opt(Enabled=False, BaseUrl="", CredentialSetId=0, ReadIntervalSeconds=240, TimeoutSeconds=30),
        Capacity=Opt(PageSize=1000, MaxPages=10, MaxProblemMachinesPerPod=500, ServerSideFilter=True, ScanFallback=True,
                     DownStates=None, WarnStates=None, DownStatePrefixes=None, ResolveImageNames=True, MaxImageLookups=20,
                     MaxDatastoreLookups=20, LookupParallelism=4, FlagSnapshotDrift=True),
        Insights=Opt(MaxSessionsPerPod=5000, Clients=Opt(MinVersions={}),
                     Logon=Opt(TimingProfilerEnabled=False, Paths=[], LookbackHours=24, MaxRows=200, WarnSeconds=60.0, DownSeconds=120.0,
                               ValuesInMilliseconds=True, Segments=[]),
                     Uag=Opt(Appliances=[], Username="", PasswordFile="", PasswordEnvironmentVariable="", StatsPath="/rest/v1/monitor/stats",
                             SystemPath="/rest/v1/config/system", NicPath="/rest/v1/config/nic", EdgeServicePath="/rest/v1/config/edgeservice",
                             TimeoutSeconds=15, BypassCertificateValidation=False,
                             CheckQuiesce=True, CheckCertificate=True, CertificatePort=443),
                     GlobalEntitlements=Opt(RestrictedConnectionServers=[])),
    )


def alarm_template() -> Opt:
    return Opt(Enabled=True, DatabasePath="", PollIntervalSeconds=300, InitialDelaySeconds=30, RetentionDays=0, MaxRows=5000,
               MachineMinLevel="down", IgnoreFlags=[], DisabledChecks=[],
               Poller=Opt(Servers=[], Domain="", Username="", Password="", PasswordFile="", PasswordEnvironmentVariable="HHD_ALARM_POLLER_PASSWORD"))


def history_template() -> Opt:
    return Opt(Enabled=True, RawRetentionHours=48, RetentionDays=0, MaxPointsPerSeries=500, TrackUniqueUsers=True)  # TrackUniqueUsers feeds Peak Unique Users


def components_template() -> Opt:
    return Opt(Enabled=True, PollIntervalSeconds=300, InitialDelaySeconds=45, VCenterProbePath="/sdk/vimServiceVersions.xml",
               ConnectionServerProbePath="/", DefaultUagPort=9443, DefaultVCenterPort=443, DefaultNutanixPort=9440)


# Monitoring connection defaults ship empty; set them in the UI (Monitoring > Connection) or appsettings Notifications:Monitoring.
STATUS_PAGE_DEFAULTS = {"BaseUrl": "", "PageId": "", "PageName": "", "GroupId": "", "AssetPrefix": "", "Environment": ""}  # Environment empty = "production"


def notifications_template() -> Opt:
    return Opt(Enabled=False, Source="NovaHub", Mode="DryRun",
               Monitoring=Opt(**STATUS_PAGE_DEFAULTS, DebouncePolls=None, PoolMap={}, SiteRoles={}),
               Teams=Opt(Enabled=False, WebhookUrlLabel=""))


def load_all(cfg):
    reach_src = cfg.section("Reach")
    return (bind(reach_template(), reach_src), bind(alarm_template(), cfg.section("Reach:Alarms")),
            bind(history_template(), cfg.section("Reach:History")), bind(components_template(), cfg.section("Reach:Components")))
