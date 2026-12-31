"""JSON helpers for Horizon payloads (case-sensitive names, numbers as text)."""
from __future__ import annotations

import datetime as dt
import json


def rs(item, name, child=None):
    """ReadString: string, number (as text) or bool ('true'/'false'); otherwise None."""
    if child is not None:
        if not isinstance(item, dict):
            return None
        p = item.get(name)
        return rs(p, child) if isinstance(p, dict) else None
    if not isinstance(item, dict) or name not in item:
        return None
    v = item[name]
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return v
    if isinstance(v, (int, float)):
        return num_text(v)
    return None


def num_text(v) -> str:
    if isinstance(v, float) and v.is_integer() and abs(v) < 1e15:
        return str(v)  # keep '1.0'-style only when Horizon sent a float
    return str(v)


def rb(item, name):
    if not isinstance(item, dict):
        return None
    v = item.get(name)
    return v if isinstance(v, bool) else None


def ri(item, name):
    """TryGetInt32 on a number value."""
    if not isinstance(item, dict):
        return None
    v = item.get(name)
    if isinstance(v, bool):
        return None
    if isinstance(v, int) and -2**31 <= v < 2**31:
        return v
    if isinstance(v, float) and v.is_integer() and -2**31 <= v < 2**31:
        return int(v)
    return None


def rl(item, name):
    if not isinstance(item, dict):
        return None
    v = item.get(name)
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, str):
        try:
            return int(v.strip())
        except ValueError:
            return None
    return None


def rd(item, name):
    if not isinstance(item, dict):
        return None
    v = item.get(name)
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            return None
    return None


def ra(item, name) -> list[str]:
    if not isinstance(item, dict):
        return []
    v = item.get(name)
    if not isinstance(v, list):
        return []
    out = []
    for x in v:
        s = x if isinstance(x, str) else json_text(x)
        if s and s.strip():
            out.append(s)
    return out


def json_text(x) -> str:
    """JsonElement.ToString(): raw text for numbers/objects, 'True'/'False' for booleans."""
    if isinstance(x, bool):
        return "True" if x else "False"
    if isinstance(x, (int, float)):
        return num_text(x)
    if x is None:
        return ""
    if isinstance(x, str):
        return x
    return json.dumps(x, separators=(",", ":"))


def as_array(el) -> list:
    if isinstance(el, list):
        return list(el)
    if isinstance(el, dict) and "value" in el:
        return as_array(el["value"])
    if isinstance(el, dict):
        return [el]
    return []


def friendly_duration(raw) -> str | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        ms = int(str(raw).strip())
    except ValueError:
        return None
    if ms <= 0:
        return None
    secs = ms / 1000.0
    days = secs / 86400
    if days >= 1:
        return f"{int(days)}d {int((secs % 86400) // 3600)}h"
    hours = secs / 3600
    if hours >= 1:
        return f"{int(hours)}h {int((secs % 3600) // 60)}m"
    return f"{max(1, int(secs / 60))}m"


def horizon_time(raw) -> str | None:
    """Epoch-ms -> 'yyyy-MM-dd HH:mm LBL' in the Hub display zone (the value carries the zone)."""
    if raw is None or not str(raw).strip():
        return None
    try:
        ms = int(str(raw))
        if ms > 1_000_000_000_000:
            from ..clock import default
            return default().format_ms(ms)
    except (ValueError, OverflowError, OSError):
        pass
    return raw


def extract_error(payload: str | None) -> str | None:
    try:
        d = json.loads(payload if payload and payload.strip() else "{}")
        if isinstance(d, dict):
            if "error_message" in d:
                return d["error_message"] if isinstance(d["error_message"], str) else None
            if "message" in d:
                return d["message"] if isinstance(d["message"], str) else None
            errs = d.get("errors")
            if isinstance(errs, list) and errs:
                f = errs[0]
                if isinstance(f, dict) and "error_message" in f:
                    return f["error_message"]
                return json_text(f)
    except Exception:
        pass
    if not payload or not payload.strip():
        return None
    return payload[:300] if len(payload) > 300 else payload


def ieq(a, b) -> bool:
    return a is not None and b is not None and str(a).lower() == str(b).lower()


def blank(s) -> bool:
    return s is None or not str(s).strip()


def first(*vals):
    for v in vals:
        if v is not None:
            return v
    return None
