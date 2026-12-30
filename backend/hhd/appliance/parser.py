"""Strict parsing for the non-secret Nova Hub OVF first-boot properties."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from collections.abc import Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


HOSTNAME = "guestinfo.novahub.hostname"
IPV4_ADDRESS = "guestinfo.novahub.ipv4.address"
IPV4_PREFIX = "guestinfo.novahub.ipv4.prefix"
IPV4_GATEWAY = "guestinfo.novahub.ipv4.gateway"
DNS = "guestinfo.novahub.dns"
NTP = "guestinfo.novahub.ntp"
TIMEZONE = "guestinfo.novahub.timezone"

ALLOWED_PROPERTIES = frozenset(
    {HOSTNAME, IPV4_ADDRESS, IPV4_PREFIX, IPV4_GATEWAY, DNS, NTP, TIMEZONE}
)

MAX_PROPERTY_VALUE_LENGTH = 1024
MAX_HOSTNAME_LENGTH = 253
MAX_TIMEZONE_LENGTH = 64
MAX_LIST_ITEMS = 8
MAX_LIST_ITEM_LENGTH = 253

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|passwd|token|secret|credential|private[._-]?key)",
    re.IGNORECASE,
)


class OvfPropertyError(ValueError):
    """Raised when an OVF property set is unsafe or invalid."""


@dataclass(frozen=True)
class ApplianceProperties:
    hostname: str | None
    ipv4_address: str | None
    ipv4_prefix: int | None
    ipv4_gateway: str | None
    dns: tuple[str, ...]
    ntp: tuple[str, ...]
    timezone: str | None

    @property
    def network_mode(self) -> str:
        return "static" if self.ipv4_address is not None else "dhcp"


def _hostname(value: str, label: str = "hostname") -> str:
    if not value or len(value) > MAX_HOSTNAME_LENGTH or value.endswith("."):
        raise OvfPropertyError(f"Invalid {label}.")
    parts = value.split(".")
    if any(not _LABEL_RE.fullmatch(part) for part in parts):
        raise OvfPropertyError(f"Invalid {label}.")
    return value.lower()


def _ipv4(value: str, label: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise OvfPropertyError(f"Invalid {label}.") from None
    if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved:
        raise OvfPropertyError(f"Invalid {label}.")
    return str(address)


def _list(value: str, label: str, validator) -> tuple[str, ...]:
    if not value:
        return ()
    items = [item.strip() for item in value.split(",")]
    if (
        len(items) > MAX_LIST_ITEMS
        or any(not item or len(item) > MAX_LIST_ITEM_LENGTH for item in items)
    ):
        raise OvfPropertyError(f"Invalid {label} list.")
    parsed = tuple(validator(item) for item in items)
    if len(set(parsed)) != len(parsed):
        raise OvfPropertyError(f"Duplicate {label} entry.")
    return parsed


def _ntp_server(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        if re.fullmatch(r"[0-9.]+", value):
            raise OvfPropertyError("Invalid NTP server.") from None
        return _hostname(value, "NTP server")


def _timezone(value: str) -> str:
    if not value or len(value) > MAX_TIMEZONE_LENGTH:
        raise OvfPropertyError("Invalid timezone.")
    try:
        ZoneInfo(value)
    except (ValueError, ZoneInfoNotFoundError):
        raise OvfPropertyError("Invalid timezone.") from None
    return value


def parse_ovf_properties(properties: Mapping[str, str]) -> ApplianceProperties:
    """Validate and normalize the safe OVF first-boot property allowlist."""
    if not isinstance(properties, Mapping):
        raise OvfPropertyError("OVF properties must be a mapping.")

    values: dict[str, str] = {}
    for key, raw_value in properties.items():
        if not isinstance(key, str):
            raise OvfPropertyError("OVF property names must be strings.")
        if _SENSITIVE_KEY_RE.search(key):
            raise OvfPropertyError("Secret-bearing OVF properties are forbidden.")
        if key not in ALLOWED_PROPERTIES:
            raise OvfPropertyError(f"Unknown OVF property: {key}.")
        if not isinstance(raw_value, str):
            raise OvfPropertyError(f"OVF property {key} must be a string.")
        if "\0" in raw_value or len(raw_value) > MAX_PROPERTY_VALUE_LENGTH:
            raise OvfPropertyError(f"OVF property {key} is too long or contains NUL.")
        values[key] = raw_value.strip()

    hostname = _hostname(values[HOSTNAME]) if values.get(HOSTNAME) else None
    address_raw = values.get(IPV4_ADDRESS, "")
    prefix_raw = values.get(IPV4_PREFIX, "")
    gateway_raw = values.get(IPV4_GATEWAY, "")
    static_values = (address_raw, prefix_raw, gateway_raw)
    if any(static_values) and not all(static_values):
        raise OvfPropertyError("IPv4 address, prefix, and gateway must be supplied together.")

    address: str | None = None
    prefix: int | None = None
    gateway: str | None = None
    if all(static_values):
        address = _ipv4(address_raw, "IPv4 address")
        gateway = _ipv4(gateway_raw, "IPv4 gateway")
        if not prefix_raw.isdecimal():
            raise OvfPropertyError("Invalid IPv4 prefix.")
        prefix = int(prefix_raw)
        if not 0 <= prefix <= 32:
            raise OvfPropertyError("Invalid IPv4 prefix.")
        interface = ipaddress.IPv4Interface(f"{address}/{prefix}")
        gateway_ip = ipaddress.IPv4Address(gateway)
        if gateway_ip not in interface.network or gateway == address:
            raise OvfPropertyError("IPv4 gateway must be a different address in the configured subnet.")
        if prefix <= 30:
            if interface.ip in (interface.network.network_address, interface.network.broadcast_address):
                raise OvfPropertyError("IPv4 address cannot be the subnet network or broadcast address.")
            if gateway_ip in (interface.network.network_address, interface.network.broadcast_address):
                raise OvfPropertyError("IPv4 gateway cannot be the subnet network or broadcast address.")

    dns = _list(values.get(DNS, ""), "DNS", lambda item: _ipv4(item, "DNS server"))
    ntp = _list(values.get(NTP, ""), "NTP", _ntp_server)
    timezone = _timezone(values[TIMEZONE]) if values.get(TIMEZONE) else None
    return ApplianceProperties(hostname, address, prefix, gateway, dns, ntp, timezone)
