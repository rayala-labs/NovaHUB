"""Pure rendering of validated appliance properties into first-boot plans."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
import unicodedata
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .parser import ApplianceProperties, MAX_LIST_ITEMS, MAX_LIST_ITEM_LENGTH


NETWORKMANAGER_KEYFILE_PATH = (
    "/etc/NetworkManager/system-connections/nova-hub.nmconnection"
)
NETWORKMANAGER_KEYFILE_MODE = 0o600

_HOST_LABEL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class ApplianceRenderError(ValueError):
    """Raised when properties cannot safely be rendered."""


@dataclass(frozen=True)
class TextFilePlan:
    """Immutable file content and installation metadata; performs no I/O."""

    path: str
    content: str
    mode: int
    owner: str
    group: str


@dataclass(frozen=True)
class FirstBootRenderPlan:
    """Immutable first-boot values for a caller to apply."""

    interface_name: str
    networkmanager_keyfile: TextFilePlan
    chrony_server_lines: tuple[str, ...]
    hostname: str | None
    timezone: str | None


def _safe_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ApplianceRenderError(f"Invalid {label}.")
    if any(unicodedata.category(character) == "Cc" for character in value):
        raise ApplianceRenderError(f"{label} contains a control character.")
    return value


def _safe_hostname(value: object, label: str) -> str:
    text = _safe_text(value, label)
    if len(text) > 253 or text.endswith("."):
        raise ApplianceRenderError(f"Invalid {label}.")
    if any(not _HOST_LABEL_RE.fullmatch(part) for part in text.split(".")):
        raise ApplianceRenderError(f"Invalid {label}.")
    return text


def _safe_interface_name(value: object) -> str:
    text = _safe_text(value, "network interface")
    if len(text) > 15 or not re.fullmatch(r"[A-Za-z0-9_.:-]+", text):
        raise ApplianceRenderError("Invalid network interface.")
    return text


def _safe_ipv4(value: object, label: str) -> str:
    text = _safe_text(value, label)
    try:
        address = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        raise ApplianceRenderError(f"Invalid {label}.") from None
    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
    ):
        raise ApplianceRenderError(f"Invalid {label}.")
    return str(address)


def _safe_ntp_server(value: object) -> str:
    text = _safe_text(value, "NTP server")
    try:
        return str(ipaddress.IPv4Address(text))
    except ipaddress.AddressValueError:
        if re.fullmatch(r"[0-9.]+", text):
            raise ApplianceRenderError("Invalid NTP server.") from None
        return _safe_hostname(text, "NTP server")


def _bounded_values(values: object, label: str) -> tuple[object, ...]:
    if not isinstance(values, tuple) or len(values) > MAX_LIST_ITEMS:
        raise ApplianceRenderError(f"Invalid {label} list.")
    if any(not isinstance(value, str) or len(value) > MAX_LIST_ITEM_LENGTH for value in values):
        raise ApplianceRenderError(f"Invalid {label} list.")
    return values


def _static_network(
    properties: ApplianceProperties,
) -> tuple[str, int, str] | None:
    values = (
        properties.ipv4_address,
        properties.ipv4_prefix,
        properties.ipv4_gateway,
    )
    if all(value is None for value in values):
        return None
    if any(value is None for value in values):
        raise ApplianceRenderError(
            "IPv4 address, prefix, and gateway must be supplied together."
        )

    address = _safe_ipv4(properties.ipv4_address, "IPv4 address")
    gateway = _safe_ipv4(properties.ipv4_gateway, "IPv4 gateway")
    prefix = properties.ipv4_prefix
    if isinstance(prefix, bool) or not isinstance(prefix, int) or not 0 <= prefix <= 32:
        raise ApplianceRenderError("Invalid IPv4 prefix.")

    interface = ipaddress.IPv4Interface(f"{address}/{prefix}")
    gateway_ip = ipaddress.IPv4Address(gateway)
    if gateway_ip not in interface.network or gateway == address:
        raise ApplianceRenderError(
            "IPv4 gateway must be a different address in the configured subnet."
        )
    if prefix <= 30:
        unusable = (interface.network.network_address, interface.network.broadcast_address)
        if interface.ip in unusable or gateway_ip in unusable:
            raise ApplianceRenderError(
                "IPv4 address and gateway cannot be network or broadcast addresses."
            )
    return address, prefix, gateway


def render_first_boot(properties: ApplianceProperties, *, interface_name: str) -> FirstBootRenderPlan:
    """Render properties without writing files or mutating the host."""
    if not isinstance(properties, ApplianceProperties):
        raise ApplianceRenderError("Expected ApplianceProperties.")

    interface_name = _safe_interface_name(interface_name)
    hostname = (
        _safe_hostname(properties.hostname, "hostname")
        if properties.hostname is not None
        else None
    )
    timezone = (
        _safe_text(properties.timezone, "timezone")
        if properties.timezone is not None
        else None
    )
    if timezone is not None:
        try:
            ZoneInfo(timezone)
        except (ValueError, ZoneInfoNotFoundError):
            raise ApplianceRenderError("Invalid timezone.") from None
    dns = tuple(_safe_ipv4(value, "DNS server") for value in _bounded_values(properties.dns, "DNS"))
    ntp = tuple(_safe_ntp_server(value) for value in _bounded_values(properties.ntp, "NTP"))
    network = _static_network(properties)

    lines = [
        "[connection]",
        "id=nova-hub",
        "type=ethernet",
        f"interface-name={interface_name}",
        "autoconnect=true",
        "autoconnect-priority=100",
        "",
        "[ipv4]",
    ]
    if network is None:
        lines.append("method=auto")
    else:
        address, prefix, gateway = network
        lines.extend(("method=manual", f"address1={address}/{prefix},{gateway}"))
    if dns:
        lines.extend((f"dns={';'.join(dns)};", "ignore-auto-dns=true"))
    lines.extend(("", "[ipv6]", "method=disabled", ""))

    keyfile = TextFilePlan(
        path=NETWORKMANAGER_KEYFILE_PATH,
        content="\n".join(lines),
        mode=NETWORKMANAGER_KEYFILE_MODE,
        owner="root",
        group="root",
    )
    return FirstBootRenderPlan(
        interface_name=interface_name,
        networkmanager_keyfile=keyfile,
        chrony_server_lines=tuple(f"server {server} iburst" for server in ntp),
        hostname=hostname,
        timezone=timezone,
    )
