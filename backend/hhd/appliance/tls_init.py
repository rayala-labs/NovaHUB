"""Root-only CLI for placing the first TLS certificate on the Rocky Linux appliance over admin SSH.

The Hub unit has ConditionPathExists on /etc/nova-hub/tls/hub-cert.pem and hub-key.pem, so it does not start until
the first pair is placed. This CLI validates the PEM pair with the same rules as Settings > Certificate, installs it
atomically with exact permissions (0644 cert, 0640 key, root:nova-hub), starts nova-hub.service, and confirms the
new certificate is served on the HTTPS port. After that, Settings > Certificate handles every change."""
from __future__ import annotations

import argparse
import os
import sys
import time

from .. import tlscert as T
from .. import tlsvalidate as V
from . import tls_apply as A


def _is_root() -> bool:
    return True if not hasattr(os, "geteuid") else os.geteuid() == 0


def install_initial(
    cert_path: str,
    key_path: str,
    *,
    force: bool = False,
    start: bool = True,
    restart=A._restart,
    probe=A.served_thumbprint,
    sleep=time.sleep,
    clock=time.monotonic,
    is_root=_is_root,
) -> tuple[bool, str, list[dict]]:
    """Validate and install the initial PEM pair. Returns (ok, message, checks)."""
    if not is_root():
        return False, "Run this command as root (su -).", []
    existed = os.path.exists(A.LIVE_CERT) or os.path.exists(A.LIVE_KEY)
    if existed and not force:
        return False, "A live certificate already exists. Use Settings > Certificate, or pass --force for emergency recovery.", []
    try:
        cert_pem = A._read_regular(cert_path, T.MAX_PEM_CERT).decode("utf-8")
        key_pem = A._read_regular(key_path, T.MAX_PEM_KEY).decode("utf-8")
    except (OSError, ValueError):
        return False, "The certificate or key file is missing, not a regular file, not UTF-8, or too large.", []
    try:
        info, checks = V.check_pair(cert_pem, key_pem, T.host_names())
    except V.TlsError as ex:
        return False, str(ex), []
    if not T.can_apply(checks):
        bad = ", ".join(c["label"] for c in checks if c["level"] == "error")
        return False, f"The certificate didn't pass the checks ({bad}).", checks

    os.makedirs(A.LIVE_DIR, mode=0o750, exist_ok=True)
    gid = A._account()[1]
    try:
        A._write_file(A.LIVE_CERT, cert_pem.encode("utf-8"), 0o644, gid)
        A._write_file(A.LIVE_KEY, key_pem.encode("utf-8"), 0o640, gid)
    except OSError as ex:
        if not existed:
            _remove_live()
        return False, f"Could not install the certificate files ({type(ex).__name__}).", checks

    thumb = info["thumbprint"].upper()
    if not start:
        return True, f"Installed certificate {thumb} (service not started).", checks

    d = {"restart": restart, "probe": probe, "sleep": sleep, "clock": clock}
    reason = d["restart"]()
    if reason is None and A._wait_served(thumb, d):
        return True, f"Installed certificate {thumb} and confirmed it on port {A.PORT}.", checks

    reason = reason or f"The certificate wasn't served on port {A.PORT} within {A.HEALTH_SECONDS} seconds."
    if not existed:
        _remove_live()
    return False, reason, checks


def _remove_live() -> None:
    for path in (A.LIVE_CERT, A.LIVE_KEY):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m hhd.appliance.tls_init",
                                description="Install the initial Nova Hub TLS certificate and key on Rocky Linux.")
    p.add_argument("--cert", required=True, help="Path to the PEM certificate (leaf + optional chain).")
    p.add_argument("--key", required=True, help="Path to the unencrypted RSA private key PEM.")
    p.add_argument("--force", action="store_true", help="Overwrite an existing live certificate (emergency recovery).")
    p.add_argument("--no-start", action="store_true", help="Install the files without starting nova-hub.service.")
    args = p.parse_args(argv)

    ok, msg, checks = install_initial(args.cert, args.key, force=args.force, start=not args.no_start)
    for c in checks:
        if c["level"] in ("warn", "error"):
            print(f"[{c['level']}] {c['label']}: {c['detail']}", file=sys.stderr)
    print(msg, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
