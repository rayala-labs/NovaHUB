"""Read-only process / service reads from a Horizon desktop VM over WinRM (CIM), with the configured read-only credential set.

Nothing here stops, kills or changes anything. The password is handed to the collector on stdin only and is never logged.
"""
from __future__ import annotations

import re

from . import pwsh

HOST = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*$")
DEFAULT_SET = ""  # no shipped account name; set HelpDesk:RemoteRead:CredentialSet
STATUS_TEXT = {
    "AccessDenied": "Access denied: the read-only account {acct} can't read {what} on {host}. It needs WinRM / remote WMI read rights on the desktop.",
    "Unreachable": "{host} can't be reached over WinRM (TCP 5985). The VM may be off, firewalled, or WinRM is disabled.",
    "NoSession": "No Windows session for this user is running on {host} right now.",
}


def find_set(sets, name):
    """Exact name first; then a set labelled '<name> (...)' (e.g. 'svc-horizon-ro (read-only)'); then one whose account is <name>."""
    n = (name or "").strip().lower()
    sets = list(sets or [])
    for test in (lambda x: (x.get("name") or "").strip().lower() == n,
                 lambda x: (x.get("name") or "").strip().lower().startswith(n + " "),
                 lambda x: (x.get("username") or "").split("\\")[-1].split("@")[0].strip().lower() == n):
        hit = [x for x in sets if test(x)]
        if len(hit) == 1:
            return hit[0]
    return None


def credential(ctx):
    """((username, password) | None, note|None) from the credential set named in HelpDesk:RemoteRead:CredentialSet."""
    name = (ctx.cfg_str("HelpDesk:RemoteRead:CredentialSet", DEFAULT_SET) or DEFAULT_SET).strip()
    if not name:
        return None, "No read-only credential set is configured (HelpDesk:RemoteRead:CredentialSet; see Settings > Monitored components > Credential sets)."
    store = ctx.components_store
    s = find_set(store.list_sets(), name)
    if s is None:
        return None, f"No credential set named {name} is configured (Settings > Monitored components > Credential sets)."
    if not s.get("hasPassword"):
        return None, f"Credential set {name} has no saved password."
    prot = ctx.protector
    if prot is None or not prot.available:
        return None, "Saved passwords can't be read on this server."
    blob = store.get_set_secret(s["id"])
    plain = None if blob is None else prot.unprotect(blob)
    if plain is None:
        return None, f"The password in credential set {name} can't be decrypted on this server."
    return (s["username"], plain), None


def clean_host(machine):
    m = (machine or "").strip()
    return m if m and HOST.match(m) else None


def read(ctx, op, machine, user=None, session_id=None, runner=None):
    """Returns a dict: {ok, status, message, computer, rows, source, account}. Never raises for remote failures."""
    run = runner or pwsh.run
    host = clean_host(machine)
    what = "processes" if op == "processes" else "services"
    base = {"ok": False, "rows": [], "computer": machine, "source": "winrm", "op": op}
    if host is None:
        return {**base, "status": "NoMachine", "message": "This session has no machine DNS name, so the VM can't be read."}
    cred, note = credential(ctx)
    if cred is None:
        return {**base, "status": "NoCredential", "message": note}
    req = {"op": op, "computer": host, "user": user or "", "sessionId": session_id, "username": cred[0], "password": cred[1]}
    try:
        obj, error = run(pwsh.collector("RemoteRead.ps1"), req, timeout=60)
    finally:
        req["password"] = None
    acct = cred[0]
    if obj is None:
        return {**base, "status": "Error", "message": error or "The read failed.", "account": acct}
    st = obj.get("status") or "Error"
    msg = obj.get("message")
    if st in STATUS_TEXT:
        friendly = STATUS_TEXT[st].format(acct=acct, what=what, host=host)
        msg = friendly if st == "NoSession" else f"{friendly} ({(msg or '').strip()[:300]})" if msg else friendly
    return {**base, "ok": bool(obj.get("ok")), "status": st, "message": msg, "rows": obj.get("rows") or [], "account": acct,
            "windowsSessionId": obj.get("windowsSessionId"), "owner": obj.get("owner")}
