"""App users, roles, AD group mappings, lockouts and the audit log (app_* tables in hub.db)."""
from __future__ import annotations

import os
import re
import urllib.parse
from dataclasses import dataclass

from ..db import Db, now_utc
from . import permissions as P
from .bindaccount import clean_ref

ADMIN_ROLE = "administrator"
VIEWER_ROLE = "viewer"
SERVICE_DESK_ROLE = "service-desk"
ADMIN_USER = "admin"
VIEWER_USER = "viewer"
_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Regular Audit log hides these; Advanced includes them.
AUDIT_NOISE_ACTIONS = frozenset({
    "signin.failed", "signin.locked",
    "collector.failover", "collector.revert",
    "component.pod.found",
    "critical-pools.low", "critical-pools.recovered",
})


def _like_escape(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@dataclass
class StoreResult:
    value: object = None
    error: str | None = None
    status: int = 200

    @property
    def ok(self) -> bool:
        return self.error is None

    @staticmethod
    def fail(error: str, status: int = 400) -> "StoreResult":
        return StoreResult(None, error, status)


def role_json(r: dict) -> dict:
    return {"id": r["id"], "name": r["name"], "description": r["description"], "permissions": r["permissions"],
            "builtIn": r["builtIn"], "createdUtc": r["createdUtc"], "updatedUtc": r["updatedUtc"]}


def local_principal_key(username: str) -> str:
    return "local:" + username.strip().lower()


def normalize_group(group: str | None, netbios: str | None) -> str | None:
    g = (group or "").strip()
    if not g or len(g) > 512:
        return None
    if netbios and netbios.strip() and g.lower().startswith(netbios.strip().lower() + "\\"):
        g = g[len(netbios.strip()) + 1:].strip()
    if "\\" in g and not looks_like_dn(g):
        return None
    return g or None


def looks_like_dn(v: str) -> bool:
    return "=" in v and "," in v


def validate_username(username: str | None) -> str | None:
    u = (username or "").strip()
    if not u:
        return "User name is required."
    if "\\" in u or "@" in u:
        return "Local user names can't contain \\ or @. Domain accounts sign in through an AD group mapping."
    return None if _USERNAME.match(u) else "User name: up to 64 letters, digits, dot, dash, or underscore, starting with a letter or digit."


def _clean_display(display: str | None, fallback: str) -> str | None:
    d = (display or "").strip()
    if len(d) > 128:
        return None
    return d or fallback


def _describe(perms) -> str:
    perms = list(perms)
    return ", ".join(perms) if perms else "(none)"


class AppIdentityStore:
    def __init__(self, db: Db, audit_max_rows: int = 20000, clock=now_utc):
        self.db = db
        self.audit_max_rows = audit_max_rows
        self.clock = clock
        self.database_path = db.path
        self._init()

    # ------------------------------------------------------------------ schema
    def _init(self):
        self.db.script("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS app_roles(
                id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '',
                permissions TEXT NOT NULL DEFAULT '', builtin INTEGER NOT NULL DEFAULT 0,
                created_utc INTEGER NOT NULL, updated_utc INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS app_users(
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                display_name TEXT NOT NULL DEFAULT '', role_id TEXT NOT NULL REFERENCES app_roles(id),
                password_hash TEXT NULL, builtin INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
                must_change INTEGER NOT NULL DEFAULT 0, last_signin_utc INTEGER NULL, password_changed_utc INTEGER NULL,
                created_utc INTEGER NOT NULL, updated_utc INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS app_group_maps(
                id INTEGER PRIMARY KEY AUTOINCREMENT, group_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                role_id TEXT NOT NULL REFERENCES app_roles(id), created_utc INTEGER NOT NULL, created_by TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS app_lockouts(
                principal TEXT PRIMARY KEY COLLATE NOCASE, failed_count INTEGER NOT NULL,
                locked_until_utc INTEGER NULL, last_failed_utc INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS app_oidc_config(
                id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
                tenant_id TEXT NOT NULL DEFAULT '', client_id TEXT NOT NULL DEFAULT '',
                public_base_url TEXT NOT NULL DEFAULT '', cert_thumbprint TEXT NOT NULL DEFAULT '',
                updated_utc INTEGER NOT NULL DEFAULT 0, updated_by TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS app_oidc_role_maps(
                id INTEGER PRIMARY KEY AUTOINCREMENT, entra_role TEXT NOT NULL UNIQUE COLLATE NOCASE,
                role_id TEXT NOT NULL REFERENCES app_roles(id), created_utc INTEGER NOT NULL, created_by TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS app_audit(
                id INTEGER PRIMARY KEY AUTOINCREMENT, at_utc INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                target TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS ix_app_audit_at ON app_audit(at_utc);
            CREATE INDEX IF NOT EXISTS ix_app_audit_action ON app_audit(action);
            CREATE INDEX IF NOT EXISTS ix_app_audit_actor ON app_audit(actor);
        """)
        self._migrate_domains()
        now = self.clock()
        with self.db.lock:
            c = self.db.connect()
            try:
                q = "INSERT OR IGNORE INTO app_roles(id,name,description,permissions,builtin,created_utc,updated_utc) VALUES (?,?,?,'',1,?,?)"
                c.execute(q, (ADMIN_ROLE, "Administrator", "All permissions. Built in; cannot be changed.", now, now))
                c.execute(q, (VIEWER_ROLE, "Viewer", "Read-only. Built in; cannot be changed.", now, now))
                c.execute(q, (SERVICE_DESK_ROLE, "Service Desk", "Help desk pages and actions, with the environment status banner. Built in; cannot be changed.", now, now))
                c.execute("INSERT OR IGNORE INTO app_oidc_config(id) VALUES (1)")
                u = "INSERT OR IGNORE INTO app_users(username,display_name,role_id,password_hash,builtin,enabled,must_change,created_utc,updated_utc) VALUES (?,?,?,NULL,1,?,0,?,?)"
                c.execute(u, (ADMIN_USER, "Administrator", ADMIN_ROLE, 1, now, now))
                c.execute(u, (VIEWER_USER, "Viewer", VIEWER_ROLE, 0, now, now))
            finally:
                c.close()

    def _migrate_domains(self):
        """Several AD domains. app_domains holds each domain's LDAPS settings; app_group_maps gains a domain column and the
        unique key becomes (domain, group). Legacy rows keep domain '' and are claimed by the default domain when it is seeded."""
        with self.db.lock:
            c = self.db.connect()
            try:
                c.executescript("""
                    CREATE TABLE IF NOT EXISTS app_domains(
                        id INTEGER PRIMARY KEY AUTOINCREMENT, netbios TEXT NOT NULL UNIQUE COLLATE NOCASE, dns_domain TEXT NOT NULL DEFAULT '',
                        servers TEXT NOT NULL DEFAULT '', locate INTEGER NOT NULL DEFAULT 1, port INTEGER NOT NULL DEFAULT 636,
                        base_dn TEXT NOT NULL DEFAULT '', validate_cert INTEGER NOT NULL DEFAULT 1, timeout_s INTEGER NOT NULL DEFAULT 10,
                        enabled INTEGER NOT NULL DEFAULT 1, is_default INTEGER NOT NULL DEFAULT 0, source TEXT NOT NULL DEFAULT 'ui',
                        created_utc INTEGER NOT NULL, updated_utc INTEGER NOT NULL);
                    CREATE TABLE IF NOT EXISTS app_domains_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);""")
                # The domain's bind account, a reference to a credential saved in Hub ('set:<id>', 'component:<id>' or 'poller').
                # Existing domains get '' = "Bind account required"; AD polling for them stays off until one is picked.
                if "bind_ref" not in [r[1] for r in c.execute("PRAGMA table_info(app_domains)")]:
                    c.execute("ALTER TABLE app_domains ADD COLUMN bind_ref TEXT NOT NULL DEFAULT ''")
                cols = [r[1] for r in c.execute("PRAGMA table_info(app_group_maps)")]
                if "domain" not in cols:
                    c.execute("PRAGMA foreign_keys=OFF")
                    c.executescript("""
                        BEGIN;
                        CREATE TABLE app_group_maps_t181(
                            id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
                            group_name TEXT NOT NULL COLLATE NOCASE, role_id TEXT NOT NULL REFERENCES app_roles(id),
                            created_utc INTEGER NOT NULL, created_by TEXT NOT NULL, UNIQUE(domain, group_name));
                        INSERT INTO app_group_maps_t181(id, domain, group_name, role_id, created_utc, created_by)
                            SELECT id, '', group_name, role_id, created_utc, created_by FROM app_group_maps;
                        DROP TABLE app_group_maps;
                        ALTER TABLE app_group_maps_t181 RENAME TO app_group_maps;
                        COMMIT;""")
                    c.execute("PRAGMA foreign_keys=ON")
            finally:
                c.close()

    # ------------------------------------------------------------------ AD domains
    @staticmethod
    def _read_domain(r) -> dict:
        return {"id": r["id"], "netbios": r["netbios"], "dnsDomain": r["dns_domain"],
                "servers": [x for x in (r["servers"] or "").split(",") if x.strip()], "locate": bool(r["locate"]), "port": r["port"],
                "baseDn": r["base_dn"], "validateServerCertificate": bool(r["validate_cert"]), "timeoutSeconds": r["timeout_s"],
                "enabled": bool(r["enabled"]), "isDefault": bool(r["is_default"]), "source": r["source"],
                "createdUtc": r["created_utc"], "updatedUtc": r["updated_utc"],
                "bindRef": (r["bind_ref"] if "bind_ref" in r.keys() else "") or ""}

    def domains(self) -> list[dict]:
        return self._run(lambda c: [self._read_domain(r) for r in c.execute("SELECT * FROM app_domains ORDER BY is_default DESC, netbios COLLATE NOCASE")])

    def get_domain(self, did):
        return self._run(lambda c: next((self._read_domain(r) for r in c.execute("SELECT * FROM app_domains WHERE id=?", (did,))), None))

    def default_domain(self):
        d = self.domains()
        return next((x for x in d if x["isDefault"]), d[0] if d else None)

    def seed_domain(self, o) -> bool:
        """Once: the HelpDesk:Directory config becomes the default domain, and legacy group mappings ('' domain) move to it.
        Later edits happen in the UI. Returns True when it seeded."""
        dom = (getattr(o, "domain", "") or "").strip()

        def f(c):
            if c.execute("SELECT v FROM app_domains_meta WHERE k='seeded'").fetchone():
                if dom:
                    c.execute("UPDATE app_group_maps SET domain=? WHERE domain=''", (dom.upper(),))
                return False
            seeded = False
            if dom and not c.execute("SELECT COUNT(*) FROM app_domains").fetchone()[0]:
                now = self.clock()
                c.execute("INSERT INTO app_domains(netbios,dns_domain,servers,locate,port,base_dn,validate_cert,timeout_s,enabled,is_default,source,created_utc,updated_utc)"
                          " VALUES (?,?,?,?,?,?,?,?,?,1,'config',?,?)",
                          (dom.upper(), (o.dns_domain or "").strip(), ",".join(o.fixed_servers), 1 if o.locate else 0, int(o.port or 636),
                           (o.base_dn or "").strip(), 1 if o.validate_server_certificate else 0, int(o.timeout_seconds or 10),
                           1 if o.enabled else 0, now, now))
                c.execute("UPDATE app_group_maps SET domain=? WHERE domain=''", (dom.upper(),))
                self._audit(c, "system", "domain.migrate", dom.upper(), "HelpDesk:Directory config moved to Access control > Domains (default).")
                seeded = True
            if dom or seeded:
                c.execute("INSERT OR REPLACE INTO app_domains_meta(k,v) VALUES ('seeded','1')")
            return seeded
        return self._run(f)

    @staticmethod
    def _validate_domain(d: dict):
        nb = (d.get("netbios") or "").strip()
        if not nb or len(nb) > 15 or any(ch in '\\/:*?"<>|. ,@' for ch in nb):
            return None, "NetBIOS name: 1-15 characters, no dots, spaces or \\ / : * ? \" < > |."
        dns = (d.get("dnsDomain") or "").strip().strip(".")
        if dns and not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", dns):
            return None, "DNS domain looks wrong (e.g. corp.example.com)."
        servers = [str(x).strip() for x in (d.get("servers") or []) if str(x).strip()]
        if any(not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", x) for x in servers):
            return None, "Domain controllers: host names or IPs, one per line."
        locate = bool(d.get("locate", True))
        if not servers and not (locate and dns):
            return None, "Give the DNS domain (DC locator / SRV) or list the domain controllers."
        try:
            port = int(d.get("port") or 636)
        except (TypeError, ValueError):
            port = -1
        if not 1 <= port <= 65535:
            return None, "Port must be 1-65535 (LDAPS is 636)."
        base = (d.get("baseDn") or "").strip()
        if base and not looks_like_dn(base) and not base.upper().startswith("DC="):
            return None, "Base DN looks wrong (e.g. DC=corp,DC=example,DC=com)."
        try:
            tmo = max(2, min(60, int(d.get("timeoutSeconds") or 10)))
        except (TypeError, ValueError):
            tmo = 10
        return {"netbios": nb.upper(), "dns": dns, "servers": ",".join(servers), "locate": 1 if locate else 0, "port": port, "base": base,
                "validate": 0 if d.get("validateServerCertificate") is False else 1, "timeout": tmo,
                "enabled": 0 if d.get("enabled") is False else 1,
                "bind": None if "bindRef" not in d else clean_ref(d.get("bindRef"))}, None

    def save_domain(self, did, d: dict, actor: str) -> StoreResult:
        v, e = self._validate_domain(d or {})
        if e:
            return StoreResult.fail(e)

        def f(c):
            other = c.execute("SELECT id FROM app_domains WHERE netbios=? COLLATE NOCASE", (v["netbios"],)).fetchone()
            if other and other[0] != did:
                return StoreResult.fail(f"{v['netbios']} is already added.", 409)
            now = self.clock()
            if did is None:
                first = not c.execute("SELECT COUNT(*) FROM app_domains").fetchone()[0]
                cur = c.execute("INSERT INTO app_domains(netbios,dns_domain,servers,locate,port,base_dn,validate_cert,timeout_s,enabled,is_default,source,"
                                "created_utc,updated_utc,bind_ref) VALUES (?,?,?,?,?,?,?,?,?,?,'ui',?,?,?)",
                                (v["netbios"], v["dns"], v["servers"], v["locate"], v["port"], v["base"], v["validate"], v["timeout"], v["enabled"],
                                 1 if first else 0, now, now, v["bind"] or ""))
                did2 = cur.lastrowid
                self._audit(c, actor, "domain.add", v["netbios"], f"DNS {v['dns'] or '-'}; LDAPS {v['port']}; bind account {v['bind'] or 'not set'}.")
            else:
                old = c.execute("SELECT netbios FROM app_domains WHERE id=?", (did,)).fetchone()
                if old is None:
                    return StoreResult.fail("Domain not found.", 404)
                c.execute("UPDATE app_domains SET netbios=?,dns_domain=?,servers=?,locate=?,port=?,base_dn=?,validate_cert=?,timeout_s=?,enabled=?,updated_utc=? WHERE id=?",
                          (v["netbios"], v["dns"], v["servers"], v["locate"], v["port"], v["base"], v["validate"], v["timeout"], v["enabled"], now, did))
                if v["bind"] is not None:
                    c.execute("UPDATE app_domains SET bind_ref=? WHERE id=?", (v["bind"], did))
                if old[0].upper() != v["netbios"]:
                    c.execute("UPDATE app_group_maps SET domain=? WHERE domain=? COLLATE NOCASE", (v["netbios"], old[0]))
                did2 = did
                self._audit(c, actor, "domain.update", v["netbios"], f"DNS {v['dns'] or '-'}; LDAPS {v['port']}; {'enabled' if v['enabled'] else 'disabled'}"
                            f"{'' if v['bind'] is None else '; bind account ' + (v['bind'] or 'not set')}.")
            return StoreResult(self._read_domain(c.execute("SELECT * FROM app_domains WHERE id=?", (did2,)).fetchone()))
        return self._run(f)

    def set_default_domain(self, did, actor) -> StoreResult:
        def f(c):
            r = c.execute("SELECT netbios FROM app_domains WHERE id=?", (did,)).fetchone()
            if r is None:
                return StoreResult.fail("Domain not found.", 404)
            c.execute("UPDATE app_domains SET is_default = CASE WHEN id=? THEN 1 ELSE 0 END", (did,))
            self._audit(c, actor, "domain.default", r[0], "Bare user names sign in to this domain.")
            return StoreResult(True)
        return self._run(f)

    def delete_domain(self, did, actor) -> StoreResult:
        def f(c):
            r = c.execute("SELECT netbios, is_default FROM app_domains WHERE id=?", (did,)).fetchone()
            if r is None:
                return StoreResult.fail("Domain not found.", 404)
            n = c.execute("SELECT COUNT(*) FROM app_group_maps WHERE domain=? COLLATE NOCASE", (r[0],)).fetchone()[0]
            if n:
                return StoreResult.fail(f"Remove the {n} group mapping(s) for {r[0]} first.", 409)
            c.execute("DELETE FROM app_domains WHERE id=?", (did,))
            if r[1]:
                c.execute("UPDATE app_domains SET is_default=1 WHERE id=(SELECT id FROM app_domains ORDER BY id LIMIT 1)")
            c.execute("INSERT OR REPLACE INTO app_domains_meta(k,v) VALUES ('seeded','1')")
            self._audit(c, actor, "domain.delete", r[0], "")
            return StoreResult(True)
        return self._run(f)

    def _run(self, fn):
        with self.db.lock:
            c = self.db.connect()
            try:
                return fn(c)
            finally:
                c.close()

    # ------------------------------------------------------------------ setup
    @property
    def setup_required(self) -> bool:
        def f(c):
            r = c.execute("SELECT password_hash FROM app_users WHERE username=?", (ADMIN_USER,)).fetchone()
            return r is None or not r[0]
        return self._run(f)

    def complete_setup(self, admin_hash: str, actor: str, must_change: bool = False) -> bool:
        def f(c):
            now = self.clock()
            n = c.execute("UPDATE app_users SET password_hash=?, must_change=?, enabled=1, password_changed_utc=?, updated_utc=? "
                          "WHERE username=? AND (password_hash IS NULL OR password_hash='')",
                          (admin_hash, 1 if must_change else 0, now, now, ADMIN_USER)).rowcount
            if n != 1:
                return False
            self._audit(c, actor, "setup.complete", ADMIN_USER, "Built-in admin password set (first run)."
                        + (" Must change password at next sign-in." if must_change else ""))
            return True
        return self._run(f)

    # ------------------------------------------------------------------ roles
    @staticmethod
    def _read_role(r) -> dict:
        rid, builtin = r["id"], r["builtin"] == 1
        if builtin and rid == ADMIN_ROLE:
            perms = list(P.ALL)
        elif builtin and rid == VIEWER_ROLE:
            perms = list(P.READ_ONLY)
        elif builtin and rid == SERVICE_DESK_ROLE:
            perms = list(P.SERVICE_DESK)
        else:
            perms = P.normalize([x for x in (r["permissions"] or "").split(",") if x])
        return {"id": rid, "name": r["name"], "description": r["description"], "permissions": perms, "builtIn": builtin,
                "createdUtc": r["created_utc"], "updatedUtc": r["updated_utc"]}

    def roles(self) -> list[dict]:
        return self._run(lambda c: [self._read_role(r) for r in c.execute(
            "SELECT * FROM app_roles ORDER BY builtin DESC, name COLLATE NOCASE")])

    def _get_role(self, c, rid):
        r = c.execute("SELECT * FROM app_roles WHERE id=?", (rid,)).fetchone()
        return self._read_role(r) if r else None

    def get_role(self, rid: str | None):
        if not rid or not rid.strip():
            return None
        return self._run(lambda c: self._get_role(c, rid))

    @staticmethod
    def _validate_role(name, description, permissions):
        n = (name or "").strip()
        if not n:
            return None, "Role name is required."
        if len(n) > 64:
            return None, "Role name must be 64 characters or fewer."
        if n.lower() in ("administrator", "viewer", "service desk"):
            return None, f"'{n}' is reserved for a built-in role."
        d = (description or "").strip()
        if len(d) > 256:
            return None, "Description must be 256 characters or fewer."
        raw = list(permissions or [])
        unk = P.unknown(raw)
        if unk:
            return None, "Unknown permission(s): " + ", ".join(unk) + "."
        perms = P.normalize(raw)
        if not perms:
            return None, "Pick at least one permission."
        return (n, d, perms), None

    @staticmethod
    def _name_taken(c, name, except_id):
        return c.execute("SELECT COUNT(*) FROM app_roles WHERE name=? COLLATE NOCASE AND id<>?", (name, except_id or "")).fetchone()[0] > 0

    def create_role(self, name, description, permissions, actor) -> StoreResult:
        v, err = self._validate_role(name, description, permissions)
        if err:
            return StoreResult.fail(err)
        n, d, perms = v

        def f(c):
            if self._name_taken(c, n, None):
                return StoreResult.fail(f"A role named '{n}' already exists.", 409)
            rid = "r-" + os.urandom(5).hex()
            now = self.clock()
            c.execute("INSERT INTO app_roles(id,name,description,permissions,builtin,created_utc,updated_utc) VALUES (?,?,?,?,0,?,?)",
                      (rid, n, d, ",".join(perms), now, now))
            self._audit(c, actor, "role.create", n, "Permissions: " + _describe(perms))
            return StoreResult(self._get_role(c, rid))
        return self._run(f)

    def update_role(self, rid, name, description, permissions, actor) -> StoreResult:
        v, err = self._validate_role(name, description, permissions)
        if err:
            return StoreResult.fail(err)
        n, d, perms = v

        def f(c):
            before = self._get_role(c, rid)
            if before is None:
                return StoreResult.fail("Role not found.", 404)
            if before["builtIn"]:
                return StoreResult.fail(f"{before['name']} is a built-in role and cannot be changed.", 409)
            if self._name_taken(c, n, rid):
                return StoreResult.fail(f"A role named '{n}' already exists.", 409)
            c.execute("UPDATE app_roles SET name=?, description=?, permissions=?, updated_utc=? WHERE id=? AND builtin=0",
                      (n, d, ",".join(perms), self.clock(), rid))
            added = [p for p in perms if p not in before["permissions"]]
            removed = [p for p in before["permissions"] if p not in perms]
            detail = []
            if before["name"] != n:
                detail.append(f"Renamed from '{before['name']}'.")
            if added:
                detail.append("Added: " + _describe(added) + ".")
            if removed:
                detail.append("Removed: " + _describe(removed) + ".")
            if before["description"] != d:
                detail.append("Description changed.")
            self._audit(c, actor, "role.update", n, " ".join(detail) if detail else "No change.")
            return StoreResult(self._get_role(c, rid))
        return self._run(f)

    def delete_role(self, rid, actor) -> StoreResult:
        def f(c):
            role = self._get_role(c, rid)
            if role is None:
                return StoreResult.fail("Role not found.", 404)
            if role["builtIn"]:
                return StoreResult.fail(f"{role['name']} is a built-in role and cannot be deleted.", 409)
            users = c.execute("SELECT COUNT(*) FROM app_users WHERE role_id=?", (rid,)).fetchone()[0]
            maps = c.execute("SELECT COUNT(*) FROM app_group_maps WHERE role_id=?", (rid,)).fetchone()[0]
            oidc_maps = c.execute("SELECT COUNT(*) FROM app_oidc_role_maps WHERE role_id=?", (rid,)).fetchone()[0]
            if users or maps or oidc_maps:
                return StoreResult.fail(
                    f"{role['name']} is still used by {users} user(s), {maps} AD group mapping(s) and "
                    f"{oidc_maps} Entra app-role mapping(s). Move them to another role first.", 409)
            c.execute("DELETE FROM app_roles WHERE id=? AND builtin=0", (rid,))
            self._audit(c, actor, "role.delete", role["name"], "Permissions were: " + _describe(role["permissions"]))
            return StoreResult(True)
        return self._run(f)

    # ------------------------------------------------------------------ users
    _USER_SELECT = ("SELECT id,username,display_name,role_id,builtin,enabled,"
                    "(password_hash IS NOT NULL AND password_hash<>'') AS has_pw,must_change,last_signin_utc,created_utc,updated_utc FROM app_users")

    @staticmethod
    def _read_user(r) -> dict:
        return {"id": r["id"], "username": r["username"], "displayName": r["display_name"], "roleId": r["role_id"],
                "builtIn": r["builtin"] == 1, "enabled": r["enabled"] == 1, "hasPassword": r["has_pw"] == 1,
                "mustChangePassword": r["must_change"] == 1, "lastSignInUtc": r["last_signin_utc"],
                "createdUtc": r["created_utc"], "updatedUtc": r["updated_utc"]}

    def users(self) -> list[dict]:
        return self._run(lambda c: [self._read_user(r) for r in c.execute(self._USER_SELECT + " ORDER BY builtin DESC, username COLLATE NOCASE")])

    def _get_user(self, c, uid):
        r = c.execute(self._USER_SELECT + " WHERE id=?", (uid,)).fetchone()
        return self._read_user(r) if r else None

    def get_user(self, uid: int):
        return self._run(lambda c: self._get_user(c, uid))

    def find_user(self, username: str | None):
        if not username or not username.strip():
            return None
        def f(c):
            r = c.execute(self._USER_SELECT + " WHERE username=? COLLATE NOCASE", (username.strip(),)).fetchone()
            return self._read_user(r) if r else None
        return self._run(f)

    def password_hash_of(self, uid: int):
        return self._run(lambda c: (c.execute("SELECT password_hash FROM app_users WHERE id=?", (uid,)).fetchone() or [None])[0])

    def _role_name(self, c, rid):
        r = self._get_role(c, rid)
        return r["name"] if r else rid

    def create_user(self, username, display_name, role_id, password_hash, must_change, actor) -> StoreResult:
        err = validate_username(username)
        if err:
            return StoreResult.fail(err)
        u = username.strip()
        dn = _clean_display(display_name, u)
        if dn is None:
            return StoreResult.fail("Display name must be 128 characters or fewer.")

        def f(c):
            role = self._get_role(c, role_id or "")
            if role is None:
                return StoreResult.fail("Pick a role.")
            if c.execute("SELECT COUNT(*) FROM app_users WHERE username=? COLLATE NOCASE", (u,)).fetchone()[0]:
                return StoreResult.fail(f"A user named '{u}' already exists.", 409)
            now = self.clock()
            cur = c.execute("INSERT INTO app_users(username,display_name,role_id,password_hash,builtin,enabled,must_change,password_changed_utc,created_utc,updated_utc) "
                            "VALUES (?,?,?,?,0,1,?,?,?,?)", (u, dn, role["id"], password_hash, 1 if must_change else 0, now, now, now))
            self._audit(c, actor, "user.create", u, f"Role {role['name']}." + (" Must change password at next sign-in." if must_change else ""))
            return StoreResult(self._get_user(c, cur.lastrowid))
        return self._run(f)

    def update_user(self, uid, display_name, role_id, enabled, actor) -> StoreResult:
        def f(c):
            before = self._get_user(c, uid)
            if before is None:
                return StoreResult.fail("User not found.", 404)
            dn = before["displayName"] if display_name is None else _clean_display(display_name, before["username"])
            if dn is None:
                return StoreResult.fail("Display name must be 128 characters or fewer.")
            new_role = before["roleId"]
            if role_id and role_id.strip() and role_id != before["roleId"]:
                if before["builtIn"]:
                    return StoreResult.fail(f"{before['username']} is a built-in account; its role can't be changed.", 409)
                role = self._get_role(c, role_id)
                if role is None:
                    return StoreResult.fail("Role not found.")
                new_role = role["id"]
            en = before["enabled"] if enabled is None else bool(enabled)
            if not en and before["username"].lower() == ADMIN_USER:
                return StoreResult.fail("The built-in admin account can't be disabled.", 409)
            if en and not before["hasPassword"]:
                return StoreResult.fail("Set a password before enabling this account.", 409)
            c.execute("UPDATE app_users SET display_name=?, role_id=?, enabled=?, updated_utc=? WHERE id=?", (dn, new_role, 1 if en else 0, self.clock(), uid))
            detail = []
            if new_role != before["roleId"]:
                detail.append(f"Role {self._role_name(c, before['roleId'])} -> {self._role_name(c, new_role)}.")
            if en != before["enabled"]:
                detail.append("Enabled." if en else "Disabled.")
            if dn != before["displayName"]:
                detail.append("Display name changed.")
            if detail:
                self._audit(c, actor, "user.update", before["username"], " ".join(detail))
            return StoreResult(self._get_user(c, uid))
        return self._run(f)

    def set_password(self, uid, password_hash, must_change, actor, self_service) -> StoreResult:
        def f(c):
            before = self._get_user(c, uid)
            if before is None:
                return StoreResult.fail("User not found.", 404)
            now = self.clock()
            c.execute("UPDATE app_users SET password_hash=?, must_change=?, enabled=CASE WHEN builtin=1 AND password_hash IS NULL THEN 1 ELSE enabled END, "
                      "password_changed_utc=?, updated_utc=? WHERE id=?", (password_hash, 1 if must_change else 0, now, now, uid))
            c.execute("DELETE FROM app_lockouts WHERE principal=?", (local_principal_key(before["username"]),))
            self._audit(c, actor, "user.password.change" if self_service else "user.password.reset", before["username"],
                        "Changed own password." if self_service else "Password reset" + ("; must change at next sign-in." if must_change else "."))
            return StoreResult(self._get_user(c, uid))
        return self._run(f)

    def upgrade_hash(self, uid, password_hash):
        self._run(lambda c: c.execute("UPDATE app_users SET password_hash=? WHERE id=?", (password_hash, uid)))

    def delete_user(self, uid, actor, actor_user_id) -> StoreResult:
        def f(c):
            u = self._get_user(c, uid)
            if u is None:
                return StoreResult.fail("User not found.", 404)
            if u["builtIn"]:
                return StoreResult.fail(f"{u['username']} is a built-in account and can't be deleted.", 409)
            if actor_user_id == uid:
                return StoreResult.fail("You can't delete your own account.", 409)
            c.execute("DELETE FROM app_users WHERE id=? AND builtin=0", (uid,))
            c.execute("DELETE FROM app_lockouts WHERE principal=?", (local_principal_key(u["username"]),))
            self._audit(c, actor, "user.delete", u["username"], f"Role was {self._role_name(c, u['roleId'])}.")
            return StoreResult(True)
        return self._run(f)

    def record_sign_in(self, uid):
        self._run(lambda c: c.execute("UPDATE app_users SET last_signin_utc=? WHERE id=?", (self.clock(), uid)))

    # ------------------------------------------------------------------ group maps
    def group_mappings(self) -> list[dict]:
        return self._run(lambda c: [{"id": r[0], "group": r[1], "roleId": r[2], "createdUtc": r[3], "createdBy": r[4], "domain": r[5] or ""} for r in c.execute(
            "SELECT id,group_name,role_id,created_utc,created_by,domain FROM app_group_maps ORDER BY domain COLLATE NOCASE, group_name COLLATE NOCASE")])

    def add_group_mapping(self, group, role_id, netbios, actor, domain=None) -> StoreResult:
        """A mapping is (domain, group) -> role. `domain` is the NetBIOS name it applies to (default: `netbios`)."""
        dom = (domain or netbios or "").strip().upper()
        g = normalize_group(group, dom or netbios)
        if g is None:
            return StoreResult.fail("Enter an AD group name (sAMAccountName) or its distinguished name.")

        def f(c):
            role = self._get_role(c, role_id or "")
            if role is None:
                return StoreResult.fail("Pick a role.")
            if c.execute("SELECT COUNT(*) FROM app_group_maps WHERE group_name=? COLLATE NOCASE AND domain=? COLLATE NOCASE", (g, dom)).fetchone()[0]:
                return StoreResult.fail(f"'{g}' is already mapped{' in ' + dom if dom else ''}. Delete that mapping first.", 409)
            now = self.clock()
            cur = c.execute("INSERT INTO app_group_maps(domain,group_name,role_id,created_utc,created_by) VALUES (?,?,?,?,?)", (dom, g, role["id"], now, actor))
            self._audit(c, actor, "group.map.add", (dom + "\\" if dom else "") + g, f"Role {role['name']}.")
            return StoreResult({"id": cur.lastrowid, "group": g, "domain": dom, "roleId": role["id"], "createdUtc": now, "createdBy": actor})
        return self._run(f)

    def delete_group_mapping(self, mid, actor) -> StoreResult:
        def f(c):
            r = c.execute("SELECT group_name, role_id FROM app_group_maps WHERE id=?", (mid,)).fetchone()
            if r is None:
                return StoreResult.fail("Mapping not found.", 404)
            c.execute("DELETE FROM app_group_maps WHERE id=?", (mid,))
            self._audit(c, actor, "group.map.delete", r[0], f"Role was {self._role_name(c, r[1])}.")
            return StoreResult(True)
        return self._run(f)

    # ------------------------------------------------------------------ Microsoft Entra OIDC
    @staticmethod
    def _oidc_config_row(r) -> dict:
        return {
            "enabled": bool(r[0]), "tenantId": r[1], "clientId": r[2], "publicBaseUrl": r[3],
            "certThumbprint": r[4], "updatedUtc": r[5], "updatedBy": r[6],
        }

    def oidc_config(self) -> dict:
        return self._run(lambda c: self._oidc_config_row(c.execute(
            "SELECT enabled,tenant_id,client_id,public_base_url,cert_thumbprint,updated_utc,updated_by "
            "FROM app_oidc_config WHERE id=1").fetchone()))

    @staticmethod
    def validate_oidc_config(data: dict, mapping_count: int = 0):
        tenant = str(data.get("tenantId") or "").strip().lower()
        client = str(data.get("clientId") or "").strip().lower()
        base = str(data.get("publicBaseUrl") or "").strip().rstrip("/")
        thumb = re.sub(r"\s+", "", str(data.get("certThumbprint") or "")).upper()
        uuid_re = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
        if tenant and not re.fullmatch(uuid_re, tenant):
            return None, "Tenant ID must be a UUID."
        if client and not re.fullmatch(uuid_re, client):
            return None, "Client ID must be a UUID."
        if base:
            try:
                u = urllib.parse.urlsplit(base)
                port = u.port
            except ValueError:
                return None, "Application URL port is invalid."
            if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
                return None, "Application URL must be an HTTPS origin with no path, query, credentials or fragment."
            if port not in (None, 443) and not 1 <= port <= 65535:
                return None, "Application URL port is invalid."
        if thumb and not re.fullmatch(r"[0-9A-F]{40}", thumb):
            return None, "Certificate thumbprint must be 40 hexadecimal characters."
        enabled = bool(data.get("enabled"))
        if enabled and not all((tenant, client, base, thumb)):
            return None, "Directory ID, application ID, application URL and certificate thumbprint are required before enabling Microsoft Entra sign-in."
        if enabled and mapping_count <= 0:
            return None, "Map at least one app role before enabling Microsoft Entra sign-in."
        return {"enabled": enabled, "tenantId": tenant, "clientId": client, "publicBaseUrl": base, "certThumbprint": thumb}, None

    def save_oidc_config(self, data: dict, actor: str) -> StoreResult:
        def f(c):
            count = c.execute("SELECT COUNT(*) FROM app_oidc_role_maps").fetchone()[0]
            v, error = self.validate_oidc_config(data, count)
            if error:
                return StoreResult.fail(error)
            before = self._oidc_config_row(c.execute(
                "SELECT enabled,tenant_id,client_id,public_base_url,cert_thumbprint,updated_utc,updated_by "
                "FROM app_oidc_config WHERE id=1").fetchone())
            now = self.clock()
            c.execute("UPDATE app_oidc_config SET enabled=?,tenant_id=?,client_id=?,public_base_url=?,cert_thumbprint=?,"
                      "updated_utc=?,updated_by=? WHERE id=1",
                      (1 if v["enabled"] else 0, v["tenantId"], v["clientId"], v["publicBaseUrl"], v["certThumbprint"], now, actor))
            changed = [k for k in ("enabled", "tenantId", "clientId", "publicBaseUrl", "certThumbprint") if before[k] != v[k]]
            self._audit(c, actor, "oidc.config", "Microsoft Entra", "Changed: " + ", ".join(changed or ["none"]) + ".")
            return StoreResult({**v, "updatedUtc": now, "updatedBy": actor})
        return self._run(f)

    def oidc_role_mappings(self) -> list[dict]:
        return self._run(lambda c: [
            {"id": r[0], "entraRole": r[1], "roleId": r[2], "createdUtc": r[3], "createdBy": r[4]}
            for r in c.execute("SELECT id,entra_role,role_id,created_utc,created_by FROM app_oidc_role_maps ORDER BY entra_role COLLATE NOCASE")
        ])

    def add_oidc_role_mapping(self, entra_role, role_id, actor) -> StoreResult:
        claim = str(entra_role or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,119}", claim):
            return StoreResult.fail("App role value: 1–120 letters, digits, dot, underscore, colon or dash.")

        def f(c):
            role = self._get_role(c, role_id or "")
            if role is None:
                return StoreResult.fail("Pick a Hub role.")
            if c.execute("SELECT COUNT(*) FROM app_oidc_role_maps WHERE entra_role=? COLLATE NOCASE", (claim,)).fetchone()[0]:
                return StoreResult.fail(f"'{claim}' is already mapped.", 409)
            now = self.clock()
            cur = c.execute("INSERT INTO app_oidc_role_maps(entra_role,role_id,created_utc,created_by) VALUES (?,?,?,?)",
                            (claim, role["id"], now, actor))
            self._audit(c, actor, "oidc.role.add", claim, f"Hub role {role['name']}.")
            return StoreResult({"id": cur.lastrowid, "entraRole": claim, "roleId": role["id"], "createdUtc": now, "createdBy": actor})
        return self._run(f)

    def delete_oidc_role_mapping(self, mid, actor) -> StoreResult:
        def f(c):
            r = c.execute("SELECT entra_role,role_id FROM app_oidc_role_maps WHERE id=?", (mid,)).fetchone()
            if r is None:
                return StoreResult.fail("Mapping not found.", 404)
            cfg = c.execute("SELECT enabled FROM app_oidc_config WHERE id=1").fetchone()
            if cfg and cfg[0] and c.execute("SELECT COUNT(*) FROM app_oidc_role_maps").fetchone()[0] <= 1:
                return StoreResult.fail("Disable OIDC before removing its last app-role mapping.", 409)
            c.execute("DELETE FROM app_oidc_role_maps WHERE id=?", (mid,))
            self._audit(c, actor, "oidc.role.delete", r[0], f"Hub role was {self._role_name(c, r[1])}.")
            return StoreResult(True)
        return self._run(f)

    # ------------------------------------------------------------------ lockouts
    @staticmethod
    def _lock_row(r):
        return {"principal": r[0], "failedCount": r[1], "lockedUntilUtc": r[2], "lastFailedUtc": r[3]} if r else None

    @staticmethod
    def is_locked(state, now) -> bool:
        return bool(state and state.get("lockedUntilUtc") and state["lockedUntilUtc"] > now)

    def get_lockout(self, principal):
        return self._run(lambda c: self._lock_row(c.execute(
            "SELECT principal,failed_count,locked_until_utc,last_failed_utc FROM app_lockouts WHERE principal=?", (principal,)).fetchone()))

    def record_failure(self, principal, max_attempts, lockout_minutes):
        """Returns (state, just_locked)."""
        def f(c):
            now = self.clock()
            cur = self._lock_row(c.execute("SELECT principal,failed_count,locked_until_utc,last_failed_utc FROM app_lockouts WHERE principal=?", (principal,)).fetchone())
            window = lockout_minutes * 60
            count = 1 if cur is None or now - cur["lastFailedUtc"] > window else cur["failedCount"] + 1
            locked_until = cur["lockedUntilUtc"] if self.is_locked(cur, now) else None
            just = False
            if locked_until is None and count >= max_attempts:
                locked_until, count, just = now + window, 0, True
            c.execute("INSERT INTO app_lockouts(principal,failed_count,locked_until_utc,last_failed_utc) VALUES (?,?,?,?) "
                      "ON CONFLICT(principal) DO UPDATE SET failed_count=excluded.failed_count, locked_until_utc=excluded.locked_until_utc, last_failed_utc=excluded.last_failed_utc",
                      (principal, count, locked_until, now))
            if just:
                self._audit(c, "system", "signin.locked", principal, f"Locked for {lockout_minutes} min after {max_attempts} failed sign-ins.")
            return {"principal": principal, "failedCount": count, "lockedUntilUtc": locked_until, "lastFailedUtc": now}, just
        return self._run(f)

    def clear_failures(self, principal):
        self._run(lambda c: c.execute("DELETE FROM app_lockouts WHERE principal=?", (principal,)))

    def active_lockouts(self):
        return self._run(lambda c: [self._lock_row(r) for r in c.execute(
            "SELECT principal,failed_count,locked_until_utc,last_failed_utc FROM app_lockouts WHERE locked_until_utc > ? ORDER BY locked_until_utc DESC", (self.clock(),))])

    def unlock(self, principal, actor) -> bool:
        def f(c):
            n = c.execute("DELETE FROM app_lockouts WHERE principal=?", (principal,)).rowcount
            if n:
                self._audit(c, actor, "signin.unlock", principal, "Unlocked by an administrator.")
            return n > 0
        return self._run(f)

    # ------------------------------------------------------------------ audit
    def audit(self, actor, action, target, detail=""):
        self._run(lambda c: self._audit(c, actor, action, target, detail))

    def _audit(self, c, actor, action, target, detail):
        t = lambda s, m: (s or "")[:m]
        c.execute("INSERT INTO app_audit(at_utc,actor,action,target,detail) VALUES (?,?,?,?,?)",
                  (self.clock(), t(actor, 200), t(action, 64), t(target, 512), t(detail, 2000)))
        if self.audit_max_rows and self.audit_max_rows > 0:
            c.execute("DELETE FROM app_audit WHERE id <= (SELECT MAX(id) FROM app_audit) - ?", (self.audit_max_rows,))

    def audit_entries(self, limit=200, before_id=None, q=None, actor=None, action=None, advanced=True):
        """Newest-first audit rows. advanced=False omits AUDIT_NOISE_ACTIONS. action ending with '.' is a prefix."""
        limit = max(1, min(1000, limit))
        where, args = ["(? IS NULL OR id < ?)"], [before_id, before_id]
        if not advanced:
            noise = sorted(AUDIT_NOISE_ACTIONS)
            where.append(f"action NOT IN ({','.join('?' for _ in noise)})")
            args.extend(noise)
        q = (q or "").strip()
        if q:
            pat = f"%{_like_escape(q[:200])}%"
            where.append("(actor LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')")
            args.extend([pat, pat, pat, pat])
        actor = (actor or "").strip()
        if actor:
            where.append("actor LIKE ? ESCAPE '\\'")
            args.append(f"%{_like_escape(actor[:200])}%")
        action = (action or "").strip()
        if action:
            if action.endswith("."):
                where.append("action LIKE ? ESCAPE '\\'")
                args.append(f"{_like_escape(action[:64])}%")
            else:
                where.append("action = ?")
                args.append(action[:64])
        args.append(limit)
        sql = ("SELECT id,at_utc,actor,action,target,detail FROM app_audit WHERE "
               + " AND ".join(where) + " ORDER BY id DESC LIMIT ?")
        return self._run(lambda c: [{"id": r[0], "atUtc": r[1], "actor": r[2], "action": r[3], "target": r[4], "detail": r[5]}
                                    for r in c.execute(sql, args)])
