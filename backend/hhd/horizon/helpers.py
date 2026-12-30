"""Pure mapping helpers for Horizon payloads."""
from __future__ import annotations

import re
from decimal import ROUND_HALF_UP, Decimal

from . import models as M
from .util import blank, first, json_text, ra, rb, ri, rs

SC_GUID = re.compile(r"[?&]s=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", re.I)


def fmt_num(v: float, spec: str) -> str:
    """.NET custom numeric formats '0', '0.0', '0.#', '0.##' (midpoint away from zero)."""
    d = Decimal(repr(float(v)))
    if spec == "0":
        return str(d.quantize(Decimal("1"), ROUND_HALF_UP))
    if spec == "0.0":
        return str(d.quantize(Decimal("0.1"), ROUND_HALF_UP))
    places = spec.count("#")
    s = format(d.quantize(Decimal(1).scaleb(-places), ROUND_HALF_UP), "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s


def fmt_double(v) -> str:
    v = float(v)
    if v.is_integer() and abs(v) < 1e15:
        return str(int(v))
    return repr(v)


def ci(d, key):
    if not d or key is None:
        return None
    if key in d:
        return d[key]
    for k, v in d.items():
        if k.lower() == key.lower():
            return v
    return None


def maint(mmd):
    if not isinstance(mmd, dict) or "in_maintenance_mode" not in mmd:
        return None
    im = mmd["in_maintenance_mode"]
    if isinstance(im, bool):
        return im
    if isinstance(im, str):
        return im.lower() == "true"
    return None


def nested(item, a, b=None):
    if not isinstance(item, dict):
        return None
    c = item.get(a)
    if not isinstance(c, dict):
        return None
    return c if b is None else nested(c, b)


def read_int_loose(item, name):
    if not isinstance(item, dict) or name not in item:
        return None
    i = ri(item, name)
    if i is not None:
        return i
    v = item[name]
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError:
            return None
    return None


def map_person(item):
    return M.Person(rs(item, "id") or "", rs(item, "login_name"), rs(item, "name"), rs(item, "display_name"), rs(item, "domain"),
                    rs(item, "email"), rs(item, "phone"), rb(item, "group"), rs(item, "description"))


def bool_text(v):
    return ("True" if v else "False") if isinstance(v, bool) else json_text(v)


def map_pool(item):
    en = bool_text(item["enabled"]) if "enabled" in item else None
    mx = ri(item, "maximum_user_count")
    if mx is None:
        mx = ri(item, "total_machine_count")
    ps = nested(item, "provisioning_settings")
    return M.Pool(rs(item, "id") or "", rs(item, "name"), rs(item, "display_name") or rs(item, "name"), rs(item, "type"), rs(item, "source"), en, mx,
                  rs(item, "user_assignment"), rs(item, "session_type"), rs(item, "description"),
                  rs(item, "provisioning_status") or rs(item, "provisioning_state") or (rs(ps, "status") if ps else None),
                  rb(item, "delete_in_progress"), rb(item, "cloud_managed"))


def read_display_protocol(item):
    d = nested(item, "display_protocol_settings") or nested(item, "settings", "display_protocol_settings") or nested(item, "desktop_settings", "display_protocol_settings")
    if d is None:
        return None, None, None
    allowed = ra(d, "supported_display_protocols")
    html = None
    for k in ("enable_html_access", "html_access_enabled"):
        if k in d:
            html = d[k] if isinstance(d[k], bool) else None
            break
    return rs(d, "default_display_protocol"), (", ".join(allowed) if allowed else None), html


def map_application(item):
    dp, _, _ = read_display_protocol(item)
    return M.AppPool(rs(item, "id") or "", rs(item, "name"), rs(item, "display_name") or rs(item, "name"), rs(item, "farm_id"), rs(item, "executable_path"),
                     rb(item, "enabled"), rs(item, "farm_name"), rs(item, "description"), rs(item, "publisher"), rs(item, "version"),
                     rs(item, "category_folder_name") or rs(item, "category_folder"), dp)


def read_pool_session_policy(item):
    st = nested(item, "desktop_settings") or nested(item, "settings") or nested(item, "provisioning_settings")
    lo = nested(st, "logoff_settings") if st else None
    se = nested(st, "session_settings") if st else None
    power = multi = disc = delafter = reset = None
    if lo is not None:
        power = rs(lo, "power_policy")
        disc = rs(lo, "empty_session_timeout_policy") or rs(lo, "disconnected_session_timeout_policy")
        delafter = rs(lo, "automatic_logoff_policy") or rs(lo, "delete_or_refresh_machine_after_logoff")
    if se is not None:
        power = power if power is not None else rs(se, "power_policy")
        disc = disc if disc is not None else rs(se, "disconnected_session_timeout_policy")
        delafter = delafter if delafter is not None else rs(se, "delete_or_refresh_machine_after_logoff")
        if "allow_multiple_sessions_per_user" in se:
            multi = bool_text(se["allow_multiple_sessions_per_user"])
        if "allow_users_to_reset_machines" in se:
            reset = bool_text(se["allow_users_to_reset_machines"])
    if st is not None:
        if multi is None and "allow_multiple_sessions_per_user" in st:
            multi = bool_text(st["allow_multiple_sessions_per_user"])
        if reset is None and "allow_users_to_reset_machines" in st:
            reset = bool_text(st["allow_users_to_reset_machines"])
    return power, multi, disc, delafter, reset


def mon_name(item, kind):
    n = first(rs(item, "display_name"), rs(item, "name"), rs(item, "cluster_name"), rs(item, "site_name"), rs(item, "identifier"), rs(item, "host_name"), rs(item, "host"))
    if not blank(n):
        return n
    if kind == "pod":
        n2 = rs(item, "details", "name") or rs(item, "details", "display_name")
        if not blank(n2):
            return n2
    return n


def _nested_status(item):
    for c in ("connection_data", "details", "services_status", "status_info", "connection_server_status"):
        if not isinstance(item, dict) or c not in item:
            continue
        v = item[c]
        if isinstance(v, dict):
            s = rs(v, "status") or rs(v, "state") or rs(v, "overall_status")
            if not blank(s):
                return s
        elif isinstance(v, str) and v.strip():
            return v
    return None


def mon_status(item):
    s = first(rs(item, "status"), rs(item, "state"), rs(item, "connection_servers_status"), _nested_status(item))
    if not blank(s):
        return s
    svcs = item.get("services") if isinstance(item, dict) else None
    if isinstance(svcs, list):
        down = up = 0
        for svc in svcs:
            st = rs(svc, "status") or rs(svc, "state") or ""
            u = st.upper()
            if "DOWN" in u or "ERROR" in u or "UNKNOWN" in u:
                down += 1
            elif st.strip():
                up += 1
        if down + up > 0:
            return f"DEGRADED ({down} service issue(s))" if down > 0 else "OK"
    return None


def mon_summary(item, kind):
    bits = []

    def add(label, v):
        if not blank(v):
            bits.append(f"{label}={v}")
    add("version", rs(item, "version"))
    add("build", rs(item, "build"))
    add("type", rs(item, "type"))
    add("host", rs(item, "host") or rs(item, "host_name") or rs(item, "dns_name"))
    add("endpoint", rs(item, "endpoint") or rs(item, "url"))
    add("cluster", rs(item, "cluster_name"))
    add("site", rs(item, "site_name") or rs(item, "site"))
    add("ip", rs(item, "ip") or rs(item, "ip_address"))
    if kind == "connection-server":
        add("cert", rs(item, "certificate_status") or rs(item, "default_certificate"))
        if isinstance(item.get("services"), list):
            bits.append(f"services={len(item['services'])}")
    if kind == "gateway":
        add("gateway_type", rs(item, "gateway_type"))
        add("active", rs(item, "active_connection_count") or rs(item, "connection_count"))
    if kind == "virtual-center":
        add("datacenter", rs(item, "datacenter") or rs(item, "data_center"))
    if kind == "pod":
        add("local", rs(item, "local_pod") or rs(item, "local"))
        if isinstance(item.get("endpoints"), list):
            bits.append(f"endpoints={len(item['endpoints'])}")
        add("site_id", rs(item, "site_id"))
        add("detail_name", rs(item, "details", "name") or rs(item, "details", "display_name"))
    return "; ".join(bits) if bits else None


def extract_screenconnect_guid(processes):
    for p in processes:
        hay = f"{p.get('name') or ''} {p.get('commandLine') or ''}"
        if "screenconnect" not in hay.lower():
            continue
        m = SC_GUID.search(hay)
        if m:
            return m.group(1)
    return None
