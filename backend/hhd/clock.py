"""Every displayed time is in the configured zone (CT by default): 'yyyy-MM-dd HH:mm CT'."""
from __future__ import annotations

import datetime as dt
import math
import time

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore

_WINDOWS_TO_IANA = {"central standard time": "America/Chicago", "eastern standard time": "America/New_York",
                    "pacific standard time": "America/Los_Angeles", "mountain standard time": "America/Denver", "utc": "UTC"}


def resolve_zone(zone_id: str | None, fallback: str | None):
    for cand in (zone_id, fallback, "America/Chicago", "Central Standard Time"):
        if not cand or not cand.strip():
            continue
        name = _WINDOWS_TO_IANA.get(cand.strip().lower(), cand.strip())
        try:
            return ZoneInfo(name)
        except Exception:
            continue
    return dt.timezone.utc


class DisplayClock:
    def __init__(self, zone_id: str | None = "America/Chicago", fallback: str | None = "Central Standard Time", label: str | None = "CT", now=None):
        self.zone = resolve_zone(zone_id, fallback)
        self.label = (label or "CT").strip() or "CT"
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))

    @staticmethod
    def from_options(reach: dict, now=None) -> "DisplayClock":
        return DisplayClock(reach.get("DisplayTimeZone"), reach.get("DisplayTimeZoneFallback"), reach.get("DisplayTimeZoneLabel"), now)

    @property
    def zone_id(self) -> str:
        return getattr(self.zone, "key", None) or str(self.zone)

    def utc_now(self) -> dt.datetime:
        return self._now()

    def format(self, value) -> str | None:
        if value is None:
            return None
        if isinstance(value, (int, float)):
            value = dt.datetime.fromtimestamp(value, dt.timezone.utc)
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(self.zone).strftime("%Y-%m-%d %H:%M") + " " + self.label

    def format_ms(self, ms) -> str | None:
        return None if ms is None else self.format(ms / 1000.0)

    def days_until(self, value: dt.datetime) -> int:
        return math.floor((value - self.utc_now()).total_seconds() / 86400)


def unix_ms() -> int:
    return int(time.time() * 1000)


# The one display formatter. The service context installs its configured clock here so helpers without a context
# (Horizon epoch-ms fields, imports) format through the same zone and label as everything else.
_DEFAULT: "DisplayClock | None" = None


def set_default(clock: "DisplayClock | None") -> None:
    global _DEFAULT
    _DEFAULT = clock


def default() -> "DisplayClock":
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = DisplayClock()
    return _DEFAULT


def parse_stamp(v, clock: "DisplayClock | None" = None):
    """'yyyy-MM-dd HH:mm[:ss] LBL' in the display zone -> epoch ms (None if it is not one of our stamps)."""
    import re as _re
    m = _re.match(r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))? ([A-Z]{2,4})$", str(v or "").strip())
    clk = clock or default()
    if not m or m.group(7) != clk.label:
        return None
    t = dt.datetime(int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), int(m[6] or 0), tzinfo=clk.zone)
    return int(t.timestamp() * 1000)
