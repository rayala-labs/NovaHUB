"""Platform-neutral Nova Hub uvicorn host used by Windows services and Linux systemd."""
from __future__ import annotations

import os
import sys


def build_server():
    import uvicorn

    from hhd.app import create_app
    from hhd.context import AppContext

    os.environ.setdefault("HHD_SERVICE", "1")
    tls = {}
    cert, key = os.environ.get("HHD_TLS_CERT"), os.environ.get("HHD_TLS_KEY")
    require_tls = os.environ.get("HHD_REQUIRE_TLS", "").strip().lower() in ("1", "true", "yes")
    require_tls = require_tls or sys.platform != "win32"
    if require_tls and (not cert or not key):
        raise RuntimeError("Nova Hub service hosting requires both HHD_TLS_CERT and HHD_TLS_KEY on this platform.")
    if cert:
        tls = {
            "ssl_certfile": cert,
            "ssl_keyfile": key,
        }
    ctx = AppContext()
    config = uvicorn.Config(
        create_app(ctx),
        host=os.environ.get("HHD_HOST", "0.0.0.0"),
        port=int(os.environ.get("HHD_PORT", "8080")),
        log_level="info",
        proxy_headers=False,
        server_header=False,
        log_config=None,
        timeout_graceful_shutdown=5,
        **tls,
    )
    return uvicorn.Server(config)


def main() -> int:
    build_server().run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
