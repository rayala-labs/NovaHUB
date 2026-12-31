"""Rocky Linux: Settings > Certificate, PEM only. The Hub runs as nova-hub and never writes the live certificate. It stages
the PEM pair and a request in <data>/tls/requests (the same request.json / status.json format as the Windows flow). The root
worker hhd.appliance.tls_apply, started by nova-hub-tls.path, re-checks the pair, swaps it in, restarts the service and
restores the previous pair if the new certificate is not served."""
from __future__ import annotations

import os
import uuid

from . import tlscert as T

UNIT_FILE = os.environ.get("HHD_TLS_UNIT", "/etc/systemd/system/nova-hub-tls.path")


def ready(p) -> bool:
    """Requests folder exists and the root worker is installed."""
    return os.path.isdir(p["requests"]) and os.path.isfile(UNIT_FILE)


def _write_private(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def submit_pem(p, choice, cert: dict, actor: str):
    """Stage the PEM pair and request the change. Returns (status, error, http status)."""
    if not ready(p):
        return None, "Certificate changes aren't set up on this server. Upgrade Nova Hub.", 409
    if T.busy(p):
        return None, "A certificate change is already running.", 409
    T._clean_staged(p)
    tp = str(cert.get("thumbprint") or "").upper()
    now = T._now().isoformat()
    req = {"id": uuid.uuid4().hex, "source": "pem", "thumbprint": tp, "subject": str(cert.get("subject") or ""),
           "requestedBy": actor, "requestedAt": now}
    st = {"id": req["id"], "state": "queued", "source": "pem", "thumbprint": tp, "requestedBy": actor,
          "requestedAt": now, "updatedAt": now, "message": ""}
    try:
        _write_private(os.path.join(p["requests"], "hub-cert.pem"), choice.pem_cert.encode("utf-8"))
        _write_private(os.path.join(p["requests"], "hub-key.pem"), choice.pem_key.encode("utf-8"))
        # status first, request last: the root worker starts on request.json and must not be overwritten by a late 'queued'
        T._write_json(os.path.join(p["requests"], "status.json"), st)
        T._write_json(os.path.join(p["requests"], "request.json"), req)
    except OSError:
        T._clean_staged(p)  # the staged key is removed on every failure path, including a failed status or request write
        return None, "The certificate couldn't be staged.", 500
    return st, None, 202
