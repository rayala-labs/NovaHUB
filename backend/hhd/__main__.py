"""python -m hhd [serve] [--port N] [--host H] [--cert PEM --key PEM] | --set-admin-password
   python -m hhd import-reach --source <Local.db> [--dry-run] [--zone UTC|auto|IANA] [--history-days N] [--alarms episodes|raw|off]
                                [--include-apps|--no-include-apps] [--full] [--db <hub.db>]
   python -m hhd backup --out <file.hubbackup>                 (passphrase on stdin)
   python -m hhd restore --file <file.hubbackup> [--dry-run] [--tls-dir <dir>]   (passphrase on stdin)
   python -m hhd purge --list | --set <key> (--before yyyy-mm-dd | --older-than-days N) [--apply]"""
from __future__ import annotations

import argparse
import os
import sys

from .branding import PRODUCT_NAME


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hhd", description=PRODUCT_NAME + " web server")
    ap.add_argument("command", nargs="?", default="serve", choices=["serve", "check", "import-reach", "backup", "restore", "handoff", "purge", "monitoring-export", "monitoring-import", "mon-export", "mon-import", "le-drop", "ha-setup"])
    ap.add_argument("--host", default=os.environ.get("HHD_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("HHD_PORT", "8080")))
    ap.add_argument("--cert", default=os.environ.get("HHD_TLS_CERT"), help="PEM certificate for HTTPS")
    ap.add_argument("--key", default=os.environ.get("HHD_TLS_KEY"), help="PEM private key for HTTPS")
    ap.add_argument("--set-admin-password", action="store_true", help="read a new admin password from stdin and exit")
    ap.add_argument("--source", help="import-reach: path to Horizon Reach's Local.db (opened read-only)")
    ap.add_argument("--dry-run", action="store_true", help="import-reach: count only, write nothing")
    ap.add_argument("--zone", default=None, help="import-reach: time zone of Reach's stored times: UTC (default), auto (UTC, checked against the file's change time) or an IANA name")
    ap.add_argument("--db", default=None, help="import-reach: Hub database (default: the configured one)")
    ap.add_argument("--history-days", type=int, default=None, help="import-reach: newest N days only (default: all within retention)")
    ap.add_argument("--alarm-days", type=int, default=None)
    ap.add_argument("--alarms", choices=["episodes", "raw", "off"], default="episodes",
                    help="import-reach: alarm history as raw rows plus daily episodes (default), raw rows only, or off")
    ap.add_argument("--include-apps", action=argparse.BooleanOptionalAction, default=True, help="import-reach: per-application history")
    ap.add_argument("--full", action="store_true", help="import-reach: re-read every Reach row, ignoring the last import's watermarks")
    ap.add_argument("--out", help="backup: package to write")
    ap.add_argument("--file", help="restore: package to read; monitoring-export / monitoring-import: JSON file")
    ap.add_argument("--tls-dir", help="restore: write the restored certificate pair here (elevated console)")
    ap.add_argument("--list", action="store_true", help="purge: rows, oldest and newest per data set")
    ap.add_argument("--set", dest="data_set", help="purge: data set key (see --list)")
    ap.add_argument("--before", help="purge: remove rows older than this date (yyyy-mm-dd, UTC)")
    ap.add_argument("--older-than-days", type=int, default=None, help="purge: remove rows older than N days")
    ap.add_argument("--apply", action="store_true", help="purge: really delete (default: dry-run count); snapshots the database first")
    ap.add_argument("--ha-role", choices=["active", "standby"], help="ha-setup: this node's role (pair key on stdin)")
    ap.add_argument("--node", help="ha-setup: node name (default: computer name)")
    ap.add_argument("--peer-url", help="ha-setup: the other node, https://server:port (required for standby)")
    ap.add_argument("--peer-thumbprint", help="ha-setup: SHA-256 thumbprint the peer certificate must match")
    a = ap.parse_args(argv)
    if a.command == "ha-setup":
        return ha_setup_cli(a, sys.stdin, sys.stdout, sys.stderr)
    if a.command == "import-reach":
        return import_reach(a)
    if a.command == "handoff":
        return handoff_cli()
    if a.command == "purge":
        return purge_cli(a, sys.stdout, sys.stderr)
    if a.command in ("monitoring-export", "monitoring-import", "mon-export", "mon-import"):
        cmd = a.command.replace("mon-", "monitoring-")
        return monitoring_config_cli(cmd, a.file, sys.stdout, sys.stderr)
    if a.command == "le-drop":
        return le_drop_cli(a, sys.stdout)
    if a.command in ("backup", "restore"):
        return backup_cli(a, sys.stdin, sys.stdout, sys.stderr)

    from .context import AppContext
    if a.set_admin_password:
        from .security.admin_cli import run
        ctx = AppContext(overrides={"no_file_log": True})
        return run(ctx, sys.stdin, sys.stdout, sys.stderr)
    ctx = AppContext()
    if a.command == "check":
        from .app import find_web_root
        print(f"config ok; data={ctx.hosting.data_dir} logs={ctx.hosting.log_dir} web={find_web_root(ctx.env)} actions={ctx.actions_enabled}")
        return 0
    import uvicorn
    from .app import create_app
    kw = {}
    if a.cert:
        kw = {"ssl_certfile": a.cert, "ssl_keyfile": a.key}
    # The Hub base URL for links in messages is derived from what the service is bound to
    os.environ["HHD_HOST"], os.environ["HHD_PORT"] = str(a.host), str(a.port)
    if a.cert:
        os.environ["HHD_TLS_CERT"] = a.cert
    uvicorn.run(create_app(ctx), host=a.host, port=a.port, log_level="info", proxy_headers=False, server_header=False, **kw)
    return 0


def ha_setup_cli(a, stdin, out, errs, ctx=None):
    """Installer step. Saves this node's HA role; a standby also pulls its first copy from the active node.
    Exit 0 ok, 2 bad input or certificate mismatch, 3 saved but the first sync failed (the service retries)."""
    from . import ha as HA
    key = (stdin.readline() or "").rstrip("\r\n")
    if ctx is None:
        from .context import AppContext
        ctx = AppContext(overrides={"no_file_log": True, "no_restore": True})
    node = ctx.ha
    try:
        if not a.ha_role:
            raise HA.HaError("--ha-role is required.")
        peer = HA.check_peer_url(a.peer_url) if a.peer_url else ""
        if a.ha_role == "standby" and not peer:
            raise HA.HaError("A standby needs --peer-url (the active node).")
        pem = ""
        if peer:
            try:
                got = HA.fetch_peer_cert(peer)
            except HA.HaError:
                if a.ha_role == "standby":
                    raise
                got = None                                   # active installed first: trust the standby later in Settings
            if got:
                want = "".join(ch for ch in (a.peer_thumbprint or "") if ch.isalnum()).upper()
                if want and want != got["thumbprint"]:
                    raise HA.HaError(f"Peer certificate {got['thumbprint'][:16]}... does not match the thumbprint given.")
                pem = got["pem"]
        node.set_pair_key(key)
        changes = {"enabled": True, "role": a.ha_role, "peerUrl": peer, "peerCertPem": pem, "removedPeer": None, "decommissioned": None}
        if (a.node or "").strip():
            changes["nodeName"] = a.node.strip()[:40]
        node.save(**changes)
    except HA.HaError as ex:
        print(f"error: {ex}", file=errs)
        return 2
    c = node.cfg()
    print(f"ha: role={c['role']} node={c['nodeName']} peer={c['peerUrl'] or '-'}", file=out)
    if a.ha_role != "standby":
        return 0
    try:
        with HA.PeerClient(node, transport=getattr(ctx, "ha_transport", None)) as p:
            st = node.sync_once(p)
    except HA.HaError as ex:
        print(f"first sync failed: {ex}", file=errs)
        return 3
    print(f"first sync: {int(st.get('bytes') or 0):,} bytes from {st.get('activeNode') or c['peerUrl']}", file=out)
    return 0


def import_reach(a):
    """CLI for the installer and admins. Exit 0 ok, 2 bad input, 1 failure."""
    import logging
    from . import reach_import as RI
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    hist, alarm_days, db = a.history_days, a.alarm_days, a.db
    if not db:
        from .context import AppContext
        ctx = AppContext(overrides={"no_file_log": True})
        db = ctx.db_path
        hist = hist or int(getattr(ctx.history_options, "RetentionDays", 0) or 0)
        alarm_days = alarm_days or int(getattr(ctx.alarm_options, "RetentionDays", 0) or 0)
    try:
        s = RI.run_import(a.source or "", db, zone=a.zone or RI.DEFAULT_ZONE, dry_run=a.dry_run, history_days=hist or None,
                          alarm_days=alarm_days or None, alarms=a.alarms, include_apps=a.include_apps, full=a.full, actor="cli",
                          progress=lambda ph, d, t: print(f"{ph} {d}/{t}" if t else ph, file=sys.stderr))
    except RI.ReachImportError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 2
    print(RI.format_summary(s))
    return 0


def purge_cli(a, out, errs, ctx=None):
    """Manual purge for Purge-NovaHubData.ps1. Dry run unless --apply. Exit 0 ok, 2 bad input."""
    import getpass
    import json
    from . import retention as R
    if ctx is None:
        from .context import AppContext
        ctx = AppContext(overrides={"no_file_log": True, "no_restore": True})
    try:
        if a.list or not a.data_set:
            print(json.dumps(R.stats(ctx.db_path), indent=1), file=out)
            return 0
        cut = R.cutoff(a.before, a.older_than_days)
        res = R.purge(ctx.db_path, a.data_set, cut, dry_run=not a.apply)
    except R.RetentionError as ex:
        print(f"error: {ex}", file=errs)
        return 2
    if a.apply:
        try:
            who = getpass.getuser()
        except Exception:  # noqa: BLE001
            who = "console"
        ctx.identity.audit(f"console:{who}", "data.purge", res["label"], R.audit_text(res))
    print(json.dumps(res, indent=1), file=out)
    return 0


def monitoring_config_cli(cmd, path, out, errs, ctx=None):
    """CLI export/import of monitoring tile configuration (legacy mon-export / mon-import aliases)."""
    import getpass
    import json
    from .notify.config_io import export_config, import_config
    if not path:
        print("error: --file is required", file=errs)
        return 2
    if ctx is None:
        from .context import AppContext
        ctx = AppContext(overrides={"no_file_log": True, "no_restore": True})
    try:
        who = "console:" + getpass.getuser()
    except Exception:  # noqa: BLE001
        who = "console"
    if cmd == "monitoring-export":
        data = export_config(ctx.notify_settings.get(), ctx.notify_tiles.list())
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        ctx.identity.audit(who, "monitoring.export", "monitoring", path)
        print(json.dumps({"components": len(data["components"]), "file": path}), file=out)
        return 0
    try:
        with open(path, encoding="utf-8-sig") as f:
            body = json.load(f)
    except (OSError, ValueError) as ex:
        print(f"error: {ex}", file=errs)
        return 2
    res, e = import_config(ctx, body)
    if e:
        print(f"error: {e}", file=errs)
        return 2
    ctx.identity.audit(who, "monitoring.import", "monitoring", res.pop("audit"))
    print(json.dumps(res, indent=1), file=out)
    return 0


def le_drop_cli(a, out, db=None):
    """Rollback for Remove-HubLeTables.ps1: row counts of the LE tables; --apply copies hub.db aside and drops them. Exit 0."""
    import json
    from .le.store import drop_tables
    if db is None:
        db = a.db
    if db is None:
        from .context import AppContext
        db = AppContext(overrides={"no_file_log": True, "no_restore": True}).db_path
    print(json.dumps(drop_tables(db, apply=a.apply), indent=1), file=out)
    return 0


def handoff_cli(ctx=None, protector=None, transit=None, out=None):
    """Setup runs this as the user who ran the Hub in a console, before the service starts (see backup.stage_handoff)."""
    import json
    from . import backup as BK
    if ctx is None:
        from .context import AppContext
        ctx = AppContext(overrides={"no_file_log": True, "no_restore": True})
    r = BK.stage_handoff(ctx.db_path, ctx.hosting.data_dir, protector or ctx.protector, transit)
    print(json.dumps({k: r.get(k) for k in ("state", "credentials", "unreadable", "reason") if r.get(k) is not None}), file=out or sys.stdout)
    return 0


def backup_cli(a, stdin, out, errs, ctx=None, transit=None):
    """Backup-NovaHub.ps1 / Restore-NovaHub.ps1. The passphrase is the first stdin line; never echoed.
    Exit 0 ok, 2 bad input, 1 failure."""
    import json
    from . import backup as BK
    pw = (stdin.readline() or "").rstrip("\r\n")
    if ctx is None:
        from .context import AppContext
        ctx = AppContext(overrides={"no_file_log": True, "no_restore": True})
    try:
        if a.command == "backup":
            if not a.out:
                raise BK.BackupError("--out is required.")
            info = BK.ctx_export(ctx, os.path.abspath(a.out), pw, actor="console")
            ctx.identity.audit("console", "backup.export", "Nova Hub", f"{info['credentials']} credentials; sha256 {info['sha256']}")
            print(json.dumps(dict(info, file=os.path.abspath(a.out)), indent=1), file=out)
            return 0
        cert, _ = BK.ctx_tls(ctx)
        if a.dry_run:
            print(json.dumps(BK.inspect(a.file or "", pw, ctx.db_path, BK.app_version(), cert), indent=1), file=out)
            return 0
        info = BK.stage(a.file or "", pw, ctx.hosting.data_dir, transit, "console", BK.app_version())
        if a.tls_dir and info.get("tls"):
            pair = BK.tls_pair(ctx.hosting.data_dir, transit)
            if pair:
                os.makedirs(a.tls_dir, exist_ok=True)
                with open(os.path.join(a.tls_dir, "hub-cert.pem"), "wb") as fh:
                    fh.write(pair[0])
                with open(os.path.join(a.tls_dir, "hub-key.pem"), "w", encoding="ascii") as fh:
                    fh.write(pair[1])
                info["tlsWritten"] = a.tls_dir
        ctx.identity.audit("console", "backup.restore.staged", "Nova Hub", f"from {info['sourceHost']} ({info['appVersion']})")
        print(json.dumps(info, indent=1), file=out)
        return 0
    except BK.BackupError as ex:
        print(f"error: {ex}", file=errs)
        return 2


if __name__ == "__main__":
    sys.exit(main())
