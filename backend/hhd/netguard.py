"""Outbound URL guard for admin-entered targets (push, webhooks, Teams, Monitoring, LE).

Internal hosts are legitimate here (health dashboard, Dell OME, vCenter), so private ranges stay allowed. What no target should ever be is a
link-local / cloud-metadata address, the unspecified address, or a name that is only a metadata alias. Literal IPs only: no DNS lookup is
done at save time (a name that later resolves to one of these is not caught here)."""
from __future__ import annotations

import ipaddress

_NAMES = {"metadata.google.internal", "metadata", "instance-data"}


def blocked_host(host) -> bool:
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return True
    if h in _NAMES:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_link_local or ip.is_unspecified or ip.is_multicast
