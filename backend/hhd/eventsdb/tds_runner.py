"""Linux Events DB reader: native TDS (python-tds) with the same contract as collectors/EventsDbQuery.ps1.

TLS is always on with the server certificate and host name validated against the system trust store (pytds only
encrypts when given a CA file, so a missing bundle fails closed). SQL login only: Windows integrated sign-in needs the
Windows Hub. ApplicationIntent=ReadOnly, read-uncommitted transaction that is always rolled back, short timeouts. The
password is used for the login only and never logged."""
from __future__ import annotations

import datetime as dt
import decimal
import os
import re
import time
import uuid

CA_FILE = os.environ.get("HHD_EVENTSDB_CAFILE") or "/etc/pki/tls/certs/ca-bundle.crt"
APP_NAME = "Nova Hub (read-only)"
_SERVER_RE = re.compile(r"^(?:tcp:)?(?P<host>[A-Za-z0-9.\-]+)(?:\\(?P<inst>[A-Za-z0-9_$\-]{1,16}))?(?:,(?P<port>\d{1,5}))?$")
_SELECT_RE = re.compile(r"^\s*SELECT\s", re.I)


def parse_server(server: str) -> tuple[str, int | None, str | None]:
    """'host', 'host,port', 'host\\instance', 'tcp:host,port' (the Windows Data Source forms)."""
    m = _SERVER_RE.match((server or "").strip())
    if not m:
        raise ValueError("Server must be host, host,port or host\\instance.")
    port = int(m.group("port")) if m.group("port") else None
    if port is not None and not 0 < port < 65536:
        raise ValueError("Server port is out of range.")
    if port is not None and m.group("inst"):
        raise ValueError("Use host\\instance or host,port, not both.")
    return m.group("host"), port, m.group("inst")


def _value(v):
    if isinstance(v, (dt.datetime, dt.date)):
        return v.isoformat(timespec="milliseconds") if isinstance(v, dt.datetime) else v.isoformat()
    if isinstance(v, (uuid.UUID, decimal.Decimal)):
        return str(v)
    if isinstance(v, (bytes, bytearray)):
        return None
    return v


def run(request: dict, *, connect=None, ca_file: str | None = None) -> tuple[dict | None, str | None]:
    """Returns (obj, error) like pwsh.run: obj = {"rows": [...], "seconds": n} or {"error": "..."}."""
    started = time.monotonic()
    query = str(request.get("query") or "")
    if not _SELECT_RE.match(query) or ";" in query or "--" in query or "/*" in query:
        return {"error": "Blocked query: SELECT only"}, None
    user, password = str(request.get("username") or ""), str(request.get("password") or "")
    if not user:
        return {"error": "Windows integrated sign-in needs the Windows Hub. Use a SQL login credential set."}, None
    if "\\" in user:
        return {"error": "Domain accounts need the Windows Hub. Use a SQL login credential set."}, None
    ca = ca_file or CA_FILE
    if not os.path.isfile(ca):
        return {"error": "Events DB connect failed: the system CA bundle is missing on this appliance."}, None
    try:
        host, port, instance = parse_server(str(request.get("server") or ""))
    except ValueError as ex:
        return {"error": f"Events DB connect failed: {ex}"}, None
    if connect is None:
        import pytds
        connect = pytds.connect
    dsn = f"{host}\\{instance}" if instance else host
    kwargs = {"dsn": dsn, "database": str(request.get("database") or ""), "user": user, "password": password,
              "login_timeout": max(1, int(request.get("connect_timeout_s") or 10)),
              "timeout": max(1, int(request.get("command_timeout_s") or 30)), "appname": APP_NAME, "readonly": True,
              "autocommit": False, "cafile": ca, "validate_host": True, "enc_login_only": False, "as_dict": True,
              "disable_connect_retry": True}
    if port is not None:
        kwargs["port"] = port
    try:
        conn = connect(**kwargs)
    except Exception as ex:  # noqa: BLE001
        return {"error": _safe("Events DB connect failed", ex, user, password)}, None
    finally:
        kwargs["password"] = ""
    try:
        cur = conn.cursor()
        try:
            cur.execute("SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED")
            cur.execute(query)
            rows = [{str(k): _value(v) for k, v in dict(r).items()} for r in (cur.fetchall() or [])]
        finally:
            try:
                cur.close()
            except Exception:  # noqa: BLE001
                pass
    except Exception as ex:  # noqa: BLE001
        return {"error": _safe("Events DB query failed", ex, user, password)}, None
    finally:
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    return {"rows": rows, "seconds": round(time.monotonic() - started, 2)}, None


def _safe(prefix: str, ex: Exception, user: str, password: str) -> str:
    msg = re.sub(r"\s+", " ", str(ex) or type(ex).__name__)
    if len(password) >= 4:
        msg = msg.replace(password, "***")
    if user:
        msg = re.sub(rf"(?<![\w.\-]){re.escape(user)}(?![\w.\-])", "***", msg)
    return f"{prefix}: {msg}"[:300]
