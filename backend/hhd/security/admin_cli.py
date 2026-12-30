"""Sets the built-in admin password from stdin (used by deploy\\Set-NovaHubAdminPassword.ps1). Exit codes: 0 ok, 1 error, 2 weak, 3 store."""
from __future__ import annotations

import os

from . import passwords
from .identity_store import ADMIN_USER, local_principal_key

ACTOR = "install-script"


def setup_hint() -> str:
    """Console command that sets the admin password on this platform (the Linux appliance over admin SSH)."""
    if os.name == "nt":
        return "deploy\\Set-NovaHubAdminPassword.ps1"
    return "/opt/nova-hub/current/venv/bin/python -m hhd.appliance.admin_password (as root)"


def run(ctx, inp, out, errout) -> int:
    try:
        line = inp.readline()
        password = line.rstrip("\r\n") if line else None
        errors = passwords.validate(password, ADMIN_USER, ctx.auth_options.min_password_length)
        if errors:
            for e in errors:
                print(e, file=errout)
            return 2
        store = ctx.identity
        h = passwords.hash_password(password, ctx.auth_options.pbkdf2_iterations)
        if store.setup_required:
            store.complete_setup(h, ACTOR)
        else:
            admin = store.find_user(ADMIN_USER)
            if admin is None:
                print("The built-in admin account is missing.", file=errout)
                return 3
            r = store.set_password(admin["id"], h, False, ACTOR, False)
            if not r.ok:
                print(r.error, file=errout)
                return 3
            store.unlock(local_principal_key(ADMIN_USER), ACTOR)
        print(f"Admin password set. Database: {ctx.db_path}", file=out)
        print("Restart the Nova Hub service (or console) so existing admin sessions end.", file=out)
        return 0
    except Exception as ex:  # noqa: BLE001
        print("Could not set the admin password: " + str(ex), file=errout)
        return 1
