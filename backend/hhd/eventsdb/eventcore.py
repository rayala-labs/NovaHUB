"""Horizon Events database: parsing, writer clocks, sessions. Stdlib only.

The event ids and session keys are a shared format: push targets de-duplicate
on them, so changing a key format breaks de-duplication on the receiver.
Works on one batch at a time with state carried between runs.

Time: event.[Time] is the writing connection server's local wall clock with
no offset. Broker events take the zone of their node (configured anchors).
Agent events are stamped in the zone of whichever connection server relayed
them, so each one gets its own offset from its EventID neighbours on the
anchor reference curve (EventID is assigned at insert, so it is monotonic in
true time). Every timestamp leaving this module is UTC.

Never log a SID, user name or machine name from here: counts only.
"""

from __future__ import annotations

import bisect
import re
import statistics
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

# ---------------------------------------------------------------- schema --

SESSION_AGENT = (
    "AGENT_PENDING",
    "AGENT_CONNECTED",
    "AGENT_DISCONNECTED",
    "AGENT_RECONNECTED",
    "AGENT_ENDED",
    "AGENT_PENDING_EXPIRED",
)
SESSION_BROKER = ("BROKER_USERLOGGEDIN", "BROKER_USERLOGGEDOUT")
LAUNCH = (
    "BROKER_DESKTOP_REQUEST",
    "BROKER_APPLICATION_REQUEST",
    "BROKER_APPLICATION_SESSION_REQUEST",
    "BROKER_MACHINE_ALLOCATED",
    "BROKER_LMV_REMOTE_POD_DESKTOP_LAUNCH",
    "BROKER_LMV_REMOTE_POD_APPLICATION_LAUNCH",
    "BROKER_LMV_REMOTE_POD_APPLICATION_RECONNECT",
)
SESSION_OTHER = (
    "BROKER_GATEWAY_CLIENT_INACTIVE",
    "BROKER_MACHINE_SESSION_TIMEDOUT",
    "BROKER_USER_LOCK_SSO",
    "BROKER_USER_UNLOCK_SSO",
    "ADMIN_DESKTOP_SESSION_LOGOFF",
    "ADMIN_DESKTOP_SESSION_RESTARTED",
    "BROKER_USERCHANGEDPASSWORD",
)
# The types the collector reads by default: sessions and launches. The
# high-volume noise types are never read row by row.
DEFAULT_TYPES = SESSION_AGENT + SESSION_BROKER + LAUNCH + SESSION_OTHER

_FAILURE_TYPES = frozenset(
    {
        "BROKER_USER_NOT_ENTITLED",
        "BROKER_MACHINE_NOT_READY",
        "BROKER_POOL_OVERLOADED",
        "BROKER_POOL_PROTOCOL_UNAVAILABLE",
        "BROKER_MACHINE_PROTOCOL_UNAVAILABLE",
        "BROKER_MACHINE_ASSIGNED_UNAVAILABLE",
        "BROKER_POOL_EMPTY",
        "BROKER_POOL_NO_MACHINE_ASSIGNED",
        "AGENT_APPLICATION_LAUNCH_FAILED",
        "REST_AUTH_LOGIN_FAILURE",
        "VLSI_USERLOGIN_REST_FAILED",
        "VLSI_LOGIN_FAIL",
        "VLSI_INSUFFICIENT_PERMISSION",
        "BROKER_DETECTED_UNRECOGNIZED_SESSIONS",
        "BROKER_SECURE_GATEWAY_CERT_NOTVALID",
    }
)
_MACHINE_TYPES = frozenset(
    {
        "AGENT_STARTUP",
        "AGENT_SHUTDOWN",
        "AGENT_RECONFIGURED",
        "BROKER_MACHINE_OPERATION_DELETED",
        "BROKER_MACHINE_CONFIGURED_PAGE_SHARING_SETTINGS",
        "BROKER_MACHINE_CONFIGURED_VIDEO_SETTINGS",
    }
)
_SESSION_TYPES = frozenset(SESSION_AGENT + SESSION_BROKER + SESSION_OTHER)


def category(event_type: str | None) -> str:
    """EventType -> push category."""
    t = event_type or ""
    if t in _SESSION_TYPES:
        return "session"
    if t in LAUNCH:
        return "launch"
    if (
        t.startswith("BROKER_USER_AUTHFAILED")
        or t in _FAILURE_TYPES
        or re.search(r"_FAILED$|_FAIL$", t)
    ) and not t.startswith(("BROKER_PROVISIONING", "ADMIN_", "BROKER_BACKUP")):
        return "failure"
    if t.startswith("BROKER_PROVISIONING") or t in _MACHINE_TYPES:
        return "machine"
    if t.startswith(
        (
            "BROKER_VC_",
            "APP_VOLUMES_",
            "BROKER_EVENT_HANDLING",
            "BROKER_BACKUP",
            "BROKER_SMALL_MEMORY",
            "BROKER_DAILY_MAX",
            "BROKER_LMV_POD_ENDPOINT",
        )
    ):
        return "infrastructure"
    if t.startswith(("ADMIN_", "VLSI_", "GSSAPI_")) and t not in (
        "VLSI_USERLOGGEDIN",
        "VLSI_USERLOGGEDIN_REST",
        "VLSI_USERLOGOFF_REST",
    ):
        return "admin"
    if t.startswith(("REST_AUTH", "VLSI_USERLOG")):
        return "api_auth"
    if "TRUESSO" in t or "CERT" in t:
        return "truesso_cert"
    return "other"


# event_data names the session builder uses (the rest are not read)
DATA_NAMES = (
    "BrokerSessionId",
    "StaticSessionGuid",
    "SessionId",
    "SessionType",
    "UserSID",
    "UserDisplayName",
    "Upn",
    "MachineId",
    "MachineName",
    "MachineDnsName",
    "DesktopId",
    "DesktopDisplayName",
    "PoolId",
    "FarmId",
    "FarmDisplayName",
    "ApplicationId",
    "ApplicationDisplayName",
    "TotalLoginLength",
    "CurrentSessionLength",
    "ProtocolName",
    "ClientIpAddress",
    "BrokerName",
)

# ---------------------------------------------------------------- events --


@dataclass
class Event:
    event_id: int
    event_type: str
    local_time: datetime  # naive: the writer's wall clock
    module: str | None = None
    severity: str | None = None
    node: str | None = None
    user_sid: str | None = None
    machine_id: str | None = None
    desktop_id: str | None = None
    session_id: str | None = None
    application_id: str | None = None
    data: dict[str, str] = field(default_factory=dict)
    # filled by Clock.apply
    utc: datetime | None = None
    writer_zone: str | None = None
    zone_method: str | None = None

    def d(self, name: str) -> str | None:
        v = self.data.get(name)
        return v if v not in (None, "") else None

    @property
    def sid(self) -> str | None:
        v = self.d("UserSID") or self.user_sid
        return v.strip().upper() if v else None

    @property
    def mid(self) -> str | None:
        return self.d("MachineId") or self.machine_id

    def filled(self) -> int:
        cols = (
            self.module,
            self.severity,
            self.node,
            self.user_sid,
            self.machine_id,
            self.desktop_id,
            self.session_id,
            self.application_id,
        )
        return sum(v is not None for v in cols) + sum(
            v not in (None, "") for v in self.data.values()
        )


_TIME = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,7}))?)?$"
)


def parse_local(value: Any) -> datetime | None:
    """'2026-10-22T15:52:44.123' or '2026-10-22 15:52:44' -> naive datetime.
    A value that carries an offset is refused: [Time] never has one."""
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo is None else None
    m = _TIME.match(str(value or "").strip())
    if not m:
        return None
    y, mo, d, h, mi, s, frac = m.groups()
    us = int((frac or "0").ljust(6, "0")[:6])
    return datetime(int(y), int(mo), int(d), int(h), int(mi), int(s or 0), us)


def _clean(v: Any) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s or None


def from_row(
    row: Mapping[str, Any], data: Mapping[str, Any] | None = None
) -> Event | None:
    """One event from an extract CSV row (event_data as d_<Name> columns) or
    a database row plus its event_data pairs. None when unusable."""
    try:
        eid = int(str(row.get("EventID")).strip())
    except (TypeError, ValueError):
        return None
    local = parse_local(row.get("LocalTime") or row.get("EventTime") or row.get("Time"))
    etype = _clean(row.get("EventType"))
    if local is None or not etype:
        return None
    d: dict[str, str] = {}
    for k, v in row.items():
        if k.startswith("d_") and _clean(v) is not None:
            d[k[2:]] = _clean(v)
    for k, v in (data or {}).items():
        if _clean(v) is not None:
            d[k] = _clean(v)
    return Event(
        event_id=eid,
        event_type=etype.upper(),
        local_time=local,
        module=_clean(row.get("Module")),
        severity=_clean(row.get("Severity")),
        node=_clean(row.get("Node")),
        user_sid=_clean(row.get("UserSID")),
        machine_id=_clean(row.get("MachineId")),
        desktop_id=_clean(row.get("DesktopId")),
        session_id=_clean(row.get("SessionId")),
        application_id=_clean(row.get("ApplicationId")),
        data=d,
    )


def dedup(events: Iterable[Event]) -> tuple[list[Event], int]:
    """One event per EventID (event and event_historical repeat them); the
    copy with more filled fields wins. Sorted by id."""
    best: dict[int, Event] = {}
    n = 0
    for e in events:
        n += 1
        have = best.get(e.event_id)
        if have is None or e.filled() > have.filled():
            best[e.event_id] = e
    out = [best[k] for k in sorted(best)]
    return out, n - len(out)


# ---------------------------------------------------------------- clocks --

UTC_ZONE = "UTC"
CANDIDATE_ZONES = (
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    UTC_ZONE,
)
MIN_EVENTS = 5
RESID_MIN = 20.0
REF_WINDOW = 51
REF_KEEP = 400  # reference points carried to the next run


def short(node: str | None) -> str:
    return (node or "").upper().split(".")[0]


def to_utc(local: datetime, zone: str) -> datetime:
    """Writer wall clock in `zone` -> aware UTC. An ambiguous hour (DST end)
    takes the first occurrence; a missing hour (DST start) is read with the
    pre-change offset."""
    return local.replace(tzinfo=ZoneInfo(zone), fold=0).astimezone(UTC)


def offset_hours(local: datetime, zone: str) -> float:
    off = ZoneInfo(zone).utcoffset(local)
    return off.total_seconds() / 3600 if off is not None else 0.0


def zone_for_offset(
    offset_h: int, local: datetime, prefer: tuple[str, ...] = ()
) -> str | None:
    """The zone whose offset at that wall time is offset_h (so -5 is Chicago
    in summer and New York in winter). prefer: the pod's own zones (writer
    anchors, default_zone), tried before the US/UTC fallbacks, so a pod
    outside the US resolves too."""
    for z in dict.fromkeys((*prefer, *CANDIDATE_ZONES)):
        if offset_hours(local, z) == offset_h:
            return z
    return None


def _naive_utc(t: datetime) -> datetime:
    return t.astimezone(UTC).replace(tzinfo=None)


@dataclass
class Clock:
    """Writer zone per event, for one pod's Events database.

    anchors: {short node name: IANA zone} for connection servers whose zone
    is known. node_offsets and ref carry over between runs (state)."""

    anchors: dict[str, str]
    default_zone: str = UTC_ZONE
    node_offsets: dict[str, int] = field(default_factory=dict)
    ref: list[tuple[int, str]] = field(default_factory=list)  # (EventID, UTC iso)

    def _zones(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.anchors.values(), self.default_zone)))

    def _reference(self, events: list[Event]) -> tuple[list[int], list[datetime]]:
        by_id = {i: datetime.fromisoformat(t) for i, t in self.ref}
        for e in events:
            z = self.anchors.get(short(e.node))
            if z:
                by_id[e.event_id] = to_utc(e.local_time, z)
        pts = sorted(by_id.items())
        if not pts:
            return [], []
        ids = [p[0] for p in pts]
        ts = [p[1].timestamp() for p in pts]
        half = REF_WINDOW // 2
        smooth, top = [], float("-inf")
        for k in range(len(ts)):
            m = statistics.median(ts[max(0, k - half) : k + half + 1])
            top = max(top, m)  # monotone: EventID never goes back in time
            smooth.append(datetime.fromtimestamp(top, UTC))
        tail = list(zip(ids, smooth, strict=True))[-REF_KEEP:]
        self.ref = [(i, t.isoformat()) for i, t in tail]
        return ids, smooth

    @staticmethod
    def _nearest(ids: list[int], ts: list[datetime], eid: int) -> datetime | None:
        if not ids:
            return None
        k = bisect.bisect_left(ids, eid)
        best = min(
            (j for j in (k - 1, k) if 0 <= j < len(ids)),
            key=lambda j: abs(ids[j] - eid),
        )
        return ts[best]

    # how each zone was chosen; stored as events.zone_method (at most 16 chars)
    METHODS = ("anchor", "per-event", "node", "node-earlier", "pod mode", "default")

    def apply(self, events: list[Event]) -> dict[str, int]:
        """Set utc, writer_zone and zone_method on every event. Returns
        counts per method (no names)."""
        ids, ts = self._reference(events)
        by_node: dict[str, list[Event]] = {}
        for e in events:
            by_node.setdefault(short(e.node), []).append(e)
        offsets: dict[int, int] = {}  # event_id -> offset, per-event agents
        node_mode: dict[str, int] = {}
        for node, evs in by_node.items():
            if node in self.anchors:
                continue
            agent = sum((e.module or "") == "Agent" for e in evs) > len(evs) / 2
            deltas = []
            for e in evs:
                ref = self._nearest(ids, ts, e.event_id)
                if ref is None:
                    continue
                dh = (e.local_time - _naive_utc(ref)).total_seconds() / 3600
                deltas.append(dh)
                off = round(dh)
                if (
                    agent
                    and abs(dh - off) * 60 <= RESID_MIN
                    and zone_for_offset(off, e.local_time, self._zones())
                ):
                    offsets[e.event_id] = off
            if agent:
                ok = [offsets[e.event_id] for e in evs if e.event_id in offsets]
                if ok:
                    node_mode[node] = Counter(ok).most_common(1)[0][0]
            elif len(deltas) >= MIN_EVENTS:
                off = round(statistics.median(deltas))
                share = sum(abs(d - off) <= 0.5 for d in deltas) / len(deltas)
                if share >= 0.5 and zone_for_offset(
                    off, evs[0].local_time, self._zones()
                ):
                    node_mode[node] = off
        pod = Counter(offsets.values()).most_common(1)
        pod_mode = pod[0][0] if pod else None
        counts: Counter[str] = Counter()
        for node, evs in by_node.items():
            for e in evs:
                if node in self.anchors:
                    zone, how = self.anchors[node], "anchor"
                elif e.event_id in offsets:
                    zone = zone_for_offset(
                        offsets[e.event_id], e.local_time, self._zones()
                    )
                    how = "per-event"
                elif node in node_mode:
                    zone = zone_for_offset(node_mode[node], e.local_time, self._zones())
                    how = "node"
                elif node in self.node_offsets:
                    zone = zone_for_offset(
                        self.node_offsets[node], e.local_time, self._zones()
                    )
                    how = "node-earlier"
                elif pod_mode is not None:
                    zone = zone_for_offset(pod_mode, e.local_time, self._zones())
                    how = "pod mode"
                else:
                    zone, how = None, "default"
                zone = zone or self.default_zone
                e.writer_zone, e.zone_method = zone, how
                e.utc = to_utc(e.local_time, zone)
                counts[how] += 1
        self.node_offsets.update(node_mode)
        return dict(counts)


# -------------------------------------------------------------- sessions --

MAX_SESSION_H = 24
# An open session is remembered until it ends, for up to OPEN_KEEP_DAYS since
# its last event: persistent desktops stay logged on for weeks with only a few
# events, and forgetting one early splits its session into two.
OPEN_KEEP_DAYS = 100
GROUP_KEEP_DAYS = OPEN_KEEP_DAYS
AFTER_END_KEEP_H = 96
START_SLACK = timedelta(minutes=5)
TLL_MAX_S = 400 * 86400
CONNECTED = ("AGENT_CONNECTED", "AGENT_RECONNECTED")


def _z(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def _from_z(v: str) -> datetime:
    return datetime.strptime(v, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)


def _iso(t: datetime | None) -> str | None:
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z") if t else None


def _dt(v: str | None) -> datetime | None:
    return datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None


def _num(v: str | None) -> float | None:
    try:
        return float(v) if v not in (None, "") else None
    except ValueError:
        return None


@dataclass
class SessionBook:
    """Agent sessions (a desktop or application session on a VM), built
    event by event and carried between runs, so a session opened in one
    batch is closed in a later one under the same key.

    Key:
      "<prefix>:ssg:<StaticSessionGuid>" when the agent sent one, else
      "<prefix>:sm:<SessionId>|<MachineId>|<start UTC>", where the start is
      that of the user+machine sequence, and a new sequence starts at the
      first event after an AGENT_ENDED for that user+machine.
    Broker logins (BROKER_USERLOGGEDIN/OUT, keyed by BrokerSessionId) are
    kept as events only, so a login and its desktop are not counted twice.
    """

    prefix: str
    open: dict[str, dict] = field(default_factory=dict)  # session key -> state
    # sid|mid -> {"start": %Y%m%dT%H%M%SZ, "after_end": last event was ENDED}
    groups: dict[str, dict] = field(default_factory=dict)
    seen: dict[str, str] = field(default_factory=dict)  # EventID -> key (overlap)

    def _new(self, key: str, source: str, e: Event) -> dict:
        s = {
            "key": key,
            "key_source": source,
            "sid": e.sid,
            "username": None,
            "upn": None,
            "machine_id": e.mid,
            "machine_name": None,
            "pool_id": None,
            "pool_name": None,
            "farm_id": None,
            "farm_name": None,
            "app_id": None,
            "app_name": None,
            "session_type": None,
            "protocol": None,
            "first_seen": _iso(e.utc),
            "pending": None,
            "connected": None,
            "ended": None,
            "pending_expired": None,
            "state_since": None,
            "connected_s": 0.0,
            "disconnects": 0,
            "ended_count": 0,
            "tll": None,
            "first_id": e.event_id,
            "last_id": e.event_id,
            "last_seen": _iso(e.utc),
        }
        self.open[key] = s
        return s

    def _session_for(self, e: Event) -> dict:
        ssg = e.d("StaticSessionGuid")
        if ssg:
            key = f"{self.prefix}:ssg:{ssg.lower()}"
            return self.open.get(key) or self._new(key, "StaticSessionGuid", e)
        group = f"{e.sid or '?'}|{e.mid or '?'}"
        g = self.groups.get(group)
        if g is None or g["after_end"]:
            g = self.groups[group] = {"start": _z(e.utc), "after_end": False}
        g["after_end"] = e.event_type == "AGENT_ENDED"
        sess = e.d("SessionId") or e.session_id or ""
        key = f"{self.prefix}:sm:{sess}|{e.mid or '?'}|{g['start']}"
        return self.open.get(key) or self._new(key, "SessionId+MachineId+start", e)

    def apply(self, events: Iterable[Event]) -> dict[int, str]:
        """Feed zoned events in EventID order. Returns {EventID: session key}
        for the agent events applied (a re-read event is applied once)."""
        keys: dict[int, str] = {}
        for e in events:
            if e.event_type not in SESSION_AGENT or e.utc is None:
                continue
            done = self.seen.get(str(e.event_id))
            if done is not None:
                keys[e.event_id] = done  # an overlap re-read: applied once
                continue
            s = self._session_for(e)
            keys[e.event_id] = s["key"]
            self.seen[str(e.event_id)] = s["key"]
            t = e.utc
            s["last_id"] = max(s["last_id"], e.event_id)
            s["first_id"] = min(s["first_id"], e.event_id)
            s["last_seen"] = _iso(max(t, _dt(s["last_seen"]) or t))
            if (_dt(s["first_seen"]) or t) > t:
                s["first_seen"] = _iso(t)
            for k, name in (
                ("sid", None),
                ("username", "UserDisplayName"),
                ("upn", "Upn"),
                ("machine_name", "MachineName"),
                ("pool_id", "DesktopId"),
                ("pool_name", "DesktopDisplayName"),
                ("farm_id", "FarmId"),
                ("farm_name", "FarmDisplayName"),
                ("app_id", "ApplicationId"),
                ("app_name", "ApplicationDisplayName"),
                ("session_type", "SessionType"),
                ("protocol", "ProtocolName"),
            ):
                v = e.sid if name is None else e.d(name)
                if k == "machine_name":
                    v = v or e.d("MachineDnsName")
                if k == "pool_id":
                    v = v or e.desktop_id
                if s.get(k) is None and v:
                    s[k] = v
            # connected-time walk: time from a CONNECTED/RECONNECTED to the
            # next event of the session counts as connected
            since = _dt(s["state_since"])
            if since is not None:
                s["connected_s"] += max(0.0, (t - since).total_seconds())
            s["state_since"] = _iso(t) if e.event_type in CONNECTED else None
            et = e.event_type
            if et == "AGENT_PENDING" and not s["pending"]:
                s["pending"] = _iso(t)
            elif et == "AGENT_CONNECTED" and not s["connected"]:
                s["connected"] = _iso(t)
            elif et == "AGENT_DISCONNECTED":
                s["disconnects"] += 1
            elif et == "AGENT_PENDING_EXPIRED" and not s["pending_expired"]:
                s["pending_expired"] = _iso(t)
            elif et == "AGENT_ENDED":
                s["ended_count"] += 1
                s["ended"] = _iso(max(t, _dt(s["ended"]) or t))
                tll = _num(e.d("TotalLoginLength"))
                if tll is not None:
                    s["tll"] = tll if s["tll"] is None else max(s["tll"], tll)
        return keys

    def row(self, key: str) -> dict[str, Any]:
        """The /ingest/sessions row for one session (UTC timestamps)."""
        s = self.open[key]
        first_seen = _dt(s["first_seen"])
        starts = [t for t in (_dt(s["pending"]), _dt(s["connected"])) if t]
        start = min(starts) if starts else first_seen
        ended = _dt(s["ended"])
        tll = s["tll"]
        tll_ok = tll is not None and 0 <= tll <= TLL_MAX_S
        if ended and tll_ok:
            derived = ended - timedelta(seconds=tll)
            if derived < start - START_SLACK:
                start = derived  # logged on before the first event we have
        if ended and tll_ok:
            total = tll / 60
        elif ended:
            total = (ended - start).total_seconds() / 60
        else:
            total = None
        username = s["username"] if s["username"] and "\\" in s["username"] else None
        return {
            "session_key": key,
            "user_sid": s["sid"],
            "username": username,
            "upn": s["upn"],
            "machine_id": s["machine_id"],
            "machine_name": s["machine_name"],
            "desktop_pool_id": s["pool_id"],
            "desktop_pool_name": s["pool_name"],
            "farm_id": s["farm_id"],
            "farm_name": s["farm_name"],
            "application_id": s["app_id"],
            "application_name": s["app_name"],
            "session_type": (s["session_type"] or "").upper()[:32] or None,
            "protocol": (s["protocol"] or "")[:16] or None,
            "started_at": _iso(start),
            "ended_at": _iso(ended),
            "connected_minutes": round(s["connected_s"] / 60, 2),
            "total_minutes": round(total, 2) if total is not None else None,
            "disconnect_count": s["disconnects"],
            "first_event_id": s["first_id"],
            "last_event_id": s["last_id"],
        }

    def flags(self, key: str) -> list[str]:
        r, s = self.row(key), self.open[key]
        out = []
        if r["total_minutes"] is not None and r["total_minutes"] < 0:
            out.append("negative")
        if r["total_minutes"] is not None and r["total_minutes"] > MAX_SESSION_H * 60:
            out.append("over_24h")
        if s["ended_count"] > 1:
            out.append("multi_ended")
        return out

    def expire(
        self,
        now: datetime,
        keep_ended_h: float = 48,
        keep_open_h: float = OPEN_KEEP_DAYS * 24,
    ) -> int:
        """Forget sessions nobody will touch again: ended ones after
        keep_ended_h (late events for a StaticSessionGuid still land), open
        ones with no event for keep_open_h (their row stays open)."""
        gone = []
        for k, s in self.open.items():
            last = _dt(s["last_seen"]) or now
            limit = keep_ended_h if s["ended"] else keep_open_h
            if now - last > timedelta(hours=limit):
                gone.append(k)
        for k in gone:
            del self.open[k]
        # a user+machine sequence is remembered while it can still continue
        ended_cut = now - timedelta(hours=AFTER_END_KEEP_H)
        open_cut = now - timedelta(days=GROUP_KEEP_DAYS)
        self.groups = {
            g: v
            for g, v in self.groups.items()
            if _from_z(v["start"]) > (ended_cut if v["after_end"] else open_cut)
        }
        return len(gone)

    def forget_before(self, event_id: int) -> None:
        """Keep the applied-EventID memory only for the overlap window."""
        self.seen = {k: v for k, v in self.seen.items() if int(k) > event_id}

    def to_state(self) -> dict:
        return {"open": self.open, "groups": self.groups, "seen": self.seen}

    @classmethod
    def from_state(cls, prefix: str, data: Mapping[str, Any] | None) -> SessionBook:
        data = data or {}
        return cls(
            prefix,
            dict(data.get("open") or {}),
            dict(data.get("groups") or {}),
            dict(data.get("seen") or {}),
        )


# ---------------------------------------------------------- event rows --


def event_row(e: Event, session_key: str | None = None) -> dict[str, Any]:
    """The /ingest/events row: ids and times only, no message text and no
    names (ModuleAndEventText carries user names)."""
    return {
        "event_id": e.event_id,
        "event_time": _iso(e.utc),
        "local_time": e.local_time.isoformat(timespec="seconds"),
        "writer_zone": e.writer_zone,
        "zone_method": e.zone_method,
        "event_type": e.event_type[:64],
        "category": category(e.event_type),
        "module": (e.module or "")[:32] or None,
        "severity": (e.severity or "")[:16] or None,
        "node": (e.node or "")[:256] or None,
        "user_sid": e.sid,
        "machine_id": e.mid,
        "desktop_id": e.d("DesktopId") or e.desktop_id,
        "broker_session_id": e.d("BrokerSessionId"),
        "session_key": session_key,
    }
