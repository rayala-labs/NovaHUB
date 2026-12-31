"""Server-owned runtime capabilities used to keep Windows and appliance UX in parity."""
from __future__ import annotations

import sys
from typing import Any


WINDOWS_ONLY_REASON = "Available on the Windows Nova Hub host."
LINUX_SECRETS_REASON = "Secure credential storage is not configured for this appliance."


LINUX_CERT_REASON = "Certificate changes need the appliance certificate worker (nova-hub-tls.path)."
LINUX_SSO_REASON = "Sign-in certificate not installed (hhd.appliance.entra_cert)."


def _linux_certificate_ready(ctx: Any) -> bool:
    """The requests folder and the root worker unit are present (never raises)."""
    try:
        from .tlscert import paths
        from .tlslinux import ready
        return bool(ready(paths(ctx)))
    except Exception:  # noqa: BLE001
        return False


LINUX_SHARES_REASON = "Profile shares need read-only mounts under /mnt/nova-hub."


def _linux_shares_ready() -> bool:
    """At least one SMB share is mounted under the appliance mount root (bounded, never raises)."""
    try:
        from .shares import mounts_ready
        return bool(mounts_ready())
    except Exception:  # noqa: BLE001
        return False


def _linux_transit_ready() -> bool:
    """Transit AEAD key is loaded via systemd LoadCredential= (never raises)."""
    try:
        from .security.linux_secrets import linux_transit
        return bool(getattr(linux_transit(), "available", False))
    except Exception:  # noqa: BLE001
        return False


def _linux_sso_ready() -> bool:
    """Entra sign-in PEM pair installed under /etc/nova-hub/entra (never raises)."""
    try:
        from .security.sso_cert import ready
        return bool(ready(platform="linux"))
    except Exception:  # noqa: BLE001
        return False


def _capability(available: bool, reason: str) -> dict[str, Any]:
    result: dict[str, Any] = {"available": bool(available)}
    if not available:
        result["reason"] = reason
    return result


def runtime_capabilities(ctx: Any, *, platform: str | None = None) -> dict[str, Any]:
    """Return additive UI capability flags; route authorization remains authoritative."""
    is_windows = (platform or sys.platform) == "win32"
    protector = getattr(ctx, "protector", None)
    secrets_available = bool(getattr(protector, "available", False))
    secret_reason = (
        str(getattr(protector, "unavailable_reason", "") or "").strip()
        or LINUX_SECRETS_REASON
    )

    transit_ready = is_windows or _linux_transit_ready()
    transit_reason = secret_reason if not secrets_available else LINUX_SECRETS_REASON

    capabilities = {
        "credentials.persist": _capability(secrets_available, secret_reason),
        "relay.enroll": _capability(secrets_available, secret_reason),
        "certificate.change": _capability(is_windows or _linux_certificate_ready(ctx), LINUX_CERT_REASON),
        "helpdesk.adUnlock": _capability(is_windows, WINDOWS_ONLY_REASON),
        "helpdesk.fslogixProfile": _capability(is_windows, WINDOWS_ONLY_REASON),
        "helpdesk.smbCloseHandle": _capability(is_windows, WINDOWS_ONLY_REASON),
        "shares.smbBrowse": _capability(is_windows or _linux_shares_ready(), LINUX_SHARES_REASON),
        "shares.smbDiagnose": _capability(is_windows, WINDOWS_ONLY_REASON),
        "backup.credentials": _capability(secrets_available and transit_ready, transit_reason),
        "ha.configure": _capability(secrets_available and transit_ready, transit_reason),
        "updates.apply": _capability(is_windows, WINDOWS_ONLY_REASON),
        "oidc.signIn": _capability(is_windows or _linux_sso_ready(), LINUX_SSO_REASON),
    }
    return {"capabilities": capabilities}
