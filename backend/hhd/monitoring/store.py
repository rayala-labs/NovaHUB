"""Monitored components (UAG / vCenter / Connection Server) and credential sets. Secrets are DPAPI blobs and never returned."""
from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from urllib.parse import urlsplit

UAG, VCENTER, CS, NUTANIX = "uag", "vcenter", "cs", "nutanix"
ALL_KINDS = [UAG, VCENTER, CS, NUTANIX]
POD_OPTIONAL = (CS, NUTANIX)  # a Connection Server reports its pod; a Prism Central can serve several
# Rows that store these names are matched against them.
STANDARD, RESTRICTED = "Standard", "Restricted"


def kind_label(k):
    return {VCENTER: "vCenter", CS: "Connection Server", NUTANIX: "Prism Central"}.get(k, "UAG")


def normalize_kind(kind):
    k = (kind or "").strip().lower().replace(" ", "").replace("-", "")
    if k in ("uag", "unifiedaccessgateway", "gateway"):
        return UAG
    if k in ("vcenter", "vc", "vcenterserver"):
        return VCENTER
    if k in ("cs", "connectionserver", "pod", "broker"):
        return CS
    if k in ("nutanix", "prismcentral", "prism", "ahv"):
        return NUTANIX
    return None


def normalize_env(env, custom=None, *, allow_new=False):
    """Match a user-chosen environment name (canonical spelling from `custom`). There are no built-in environments."""
    raw = " ".join(str(env or "").split())
    if not raw or raw.lower() == "all" or len(raw) > 40:
        return None
    hit = next((n for n in (custom or []) if n.lower() == raw.lower()), None)
    if hit:
        return hit
    if allow_new:
        return raw
    return None


def env_from_name(pod_name):
    """No name-based environment guessing — environments are user-defined. Returns empty until assigned."""
    return ""


def parse_url(raw, default_port):
    s = (raw or "").strip()
    if not s:
        return None, None, 0, "Enter the address, for example https://uag01.example.com:9443."
    if "://" not in s:
        s = "https://" + s
    try:
        u = urlsplit(s)
        host = u.hostname
        port = u.port
    except ValueError:
        return None, None, 0, "The address isn't valid. Use https://host:port."
    if not host or not host.strip():
        return None, None, 0, "The address isn't valid. Use https://host:port."
    if u.scheme.lower() != "https":
        return None, None, 0, "Use an https address."
    if u.username is not None or "@" in u.netloc:
        return None, None, 0, "Don't put an account in the address; use the account fields."
    if u.path.strip("/") or u.query or u.fragment:
        return None, None, 0, "Enter only the host and port, without a path."
    if port is None:
        port = default_port
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        host = host.lower()
    return f"https://{host}:{port}", host, port, None


_COLS = ("id,kind,name,url,host,port,pod,env,username,secret IS NOT NULL AND length(secret)>0,enabled,created_utc,updated_utc,updated_by,"
         "last_test_utc,last_test_ok,last_test_note,credential_set_id,ca_bundle,pin_sha256,pin_by,pin_utc,pin_subject,pod_found,pod_found_id,env_src")
_SET_COLS = ("s.id,s.name,s.username,s.secret IS NOT NULL AND length(s.secret)>0,s.updated_utc,s.updated_by,"
             "(SELECT COUNT(*) FROM monitored_components m WHERE m.credential_set_id=s.id),s.kind")
# A credential set is either an account (username + password) or an API key / token (secret only, e.g. the Monitoring API key).
SET_ACCOUNT, SET_APIKEY = "account", "apikey"
SET_KINDS = (SET_ACCOUNT, SET_APIKEY)


def _read(r):
    return {"id": r[0], "kind": r[1], "name": r[2], "url": r[3], "host": r[4], "port": r[5], "pod": r[6], "env": r[7], "username": r[8],
            "hasPassword": bool(r[9]), "enabled": bool(r[10]), "createdUtc": r[11], "updatedUtc": r[12], "updatedBy": r[13], "lastTestUtc": r[14],
            "lastTestOk": None if r[15] is None else bool(r[15]), "lastTestNote": r[16], "credentialSetId": r[17],
            "caBundle": r[18] if len(r) > 18 else None,
            "pin": ({"sha256": r[19], "by": r[20], "atUtc": r[21], "subject": r[22]} if len(r) > 22 and r[19] else None),
            "podFound": r[23] if len(r) > 23 else None, "podFoundId": r[24] if len(r) > 24 else None,
            "envSource": (r[25] if len(r) > 25 and r[25] else "auto")}


def pod_key(name):
    """Pod names compared without case, spaces, hyphens or underscores."""
    return "".join(ch for ch in str(name or "").lower() if ch.isalnum())


def _read_set(r):
    return {"id": r[0], "name": r[1], "username": r[2], "hasPassword": bool(r[3]), "updatedUtc": r[4], "updatedBy": r[5], "usedBy": int(r[6]),
            "kind": (r[7] if len(r) > 7 and r[7] else SET_ACCOUNT)}


def _fail(msg):
    return None, msg, []



def _standard(name):
    k = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    return "standard" in k

class MonitoredComponentStore:
    def __init__(self, path, options=None, now=None):
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.o = options
        self._now = now or (lambda: int(time.time() * 1000))
        self._lock = threading.RLock()
        with self._lock:
            c = self._open()
            try:
                c.executescript("""
                CREATE TABLE IF NOT EXISTS monitored_components(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL,
                    port INTEGER NOT NULL, pod TEXT NULL, env TEXT NOT NULL, username TEXT NULL, secret BLOB NULL, enabled INTEGER NOT NULL DEFAULT 1,
                    created_utc INTEGER NOT NULL, updated_utc INTEGER NOT NULL, updated_by TEXT NULL, last_test_utc INTEGER NULL,
                    last_test_ok INTEGER NULL, last_test_note TEXT NULL);
                CREATE UNIQUE INDEX IF NOT EXISTS ux_monitored_components_host ON monitored_components(kind, host COLLATE NOCASE);
                CREATE TABLE IF NOT EXISTS credential_sets(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, username TEXT NOT NULL, secret BLOB NULL,
                    created_utc INTEGER NOT NULL, updated_utc INTEGER NOT NULL, updated_by TEXT NULL);
                CREATE UNIQUE INDEX IF NOT EXISTS ux_credential_sets_name ON credential_sets(name COLLATE NOCASE);""")
                if c.execute("SELECT COUNT(*) FROM pragma_table_info('monitored_components') WHERE name='credential_set_id'").fetchone()[0] == 0:
                    c.execute("ALTER TABLE monitored_components ADD COLUMN credential_set_id INTEGER NULL")
                if c.execute("SELECT COUNT(*) FROM pragma_table_info('monitored_components') WHERE name='ca_bundle'").fetchone()[0] == 0:
                    c.execute("ALTER TABLE monitored_components ADD COLUMN ca_bundle TEXT NULL")
                for col, typ in (("pin_sha256", "TEXT"), ("pin_by", "TEXT"), ("pin_utc", "INTEGER"), ("pin_subject", "TEXT")):
                    if c.execute("SELECT COUNT(*) FROM pragma_table_info('monitored_components') WHERE name=?", (col,)).fetchone()[0] == 0:
                        c.execute(f"ALTER TABLE monitored_components ADD COLUMN {col} {typ} NULL")
                c.execute("CREATE TABLE IF NOT EXISTS known_pods(name TEXT PRIMARY KEY COLLATE NOCASE, restricted INTEGER NOT NULL DEFAULT 0, seen_utc INTEGER NOT NULL)")
                if c.execute("SELECT COUNT(*) FROM pragma_table_info('credential_sets') WHERE name='kind'").fetchone()[0] == 0:
                    c.execute("ALTER TABLE credential_sets ADD COLUMN kind TEXT NOT NULL DEFAULT 'account'")
                self._migrate_envs(c)
                c.commit()
            finally:
                c.close()

    @staticmethod
    def _migrate_envs(c):
        """Stored Env per pod and per component, custom environments, and the pod found on a 'From this Connection Server' row.
        Rows without an Env get one once; after that the stored value rules."""
        c.execute("CREATE TABLE IF NOT EXISTS environments(name TEXT PRIMARY KEY COLLATE NOCASE, created_utc INTEGER NOT NULL, created_by TEXT NULL)")
        has = lambda t, col: c.execute(f"SELECT COUNT(*) FROM pragma_table_info('{t}') WHERE name=?", (col,)).fetchone()[0] > 0  # noqa: E731
        if not has("known_pods", "env"):
            c.execute("ALTER TABLE known_pods ADD COLUMN env TEXT NULL")
            for (n,) in c.execute("SELECT name FROM known_pods").fetchall():
                c.execute("UPDATE known_pods SET env=? WHERE name=?", (env_from_name(n), n))
        for col in ("pod_found", "pod_found_id"):
            if not has("monitored_components", col):
                c.execute(f"ALTER TABLE monitored_components ADD COLUMN {col} TEXT NULL")
        # every pod (and its Connection Servers) of each polled CS's CPA federation, with the Env of the CS that reported it
        c.execute("CREATE TABLE IF NOT EXISTS federation_pods(pod_id TEXT PRIMARY KEY COLLATE NOCASE, name TEXT NOT NULL, site_id TEXT NULL, "
                  "site_name TEXT NULL, env TEXT NULL, via_host TEXT NULL, credential_set_id INTEGER NULL, seen_utc INTEGER NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS federation_cs(pod_id TEXT NOT NULL COLLATE NOCASE, name TEXT NOT NULL COLLATE NOCASE, "
                  "address TEXT NULL, seen_utc INTEGER NOT NULL, PRIMARY KEY(pod_id, name))")
        if not has("monitored_components", "env_src"):
            c.execute("ALTER TABLE monitored_components ADD COLUMN env_src TEXT NULL")
            for cid, pod in c.execute("SELECT id,pod FROM monitored_components WHERE pod IS NOT NULL AND trim(pod)<>''").fetchall():
                c.execute("UPDATE monitored_components SET env=? WHERE id=?", (env_from_name(pod), cid))
        MonitoredComponentStore._backfill_federation(c)

    @staticmethod
    def _backfill_federation(c):
        """A Connection Server row with no pod (picked or found) takes the pod its federation says it belongs to, matched on the
        host or name without case (FQDN or short host). Runs on upgrade and after each federation read; never overwrites a pod."""
        short = lambda v: str(v or "").strip().lower().split("://")[-1].split("/")[0].split(":")[0].rstrip(".").split(".")[0]  # noqa: E731
        fed = {}
        for pid, pname, n, a in c.execute("SELECT f.pod_id,f.name,x.name,x.address FROM federation_cs x JOIN federation_pods f ON f.pod_id=x.pod_id"):
            for v in (n, a):
                if v and not str(v).replace(".", "").isdigit():
                    fed.setdefault(short(v), (pname, pid))
        n = 0
        for cid, host, name in c.execute("SELECT id,host,name FROM monitored_components WHERE kind='cs' AND (pod IS NULL OR trim(pod)='') "
                                         "AND (pod_found IS NULL OR trim(pod_found)='')").fetchall():
            hit = fed.get(short(host)) or fed.get(short(name))
            if hit:
                c.execute("UPDATE monitored_components SET pod_found=?,pod_found_id=? WHERE id=?", (hit[0], hit[1], cid))
                n += 1
        return n

    def _open(self):
        c = sqlite3.connect(self.path, timeout=5)
        c.execute("PRAGMA busy_timeout=5000")
        return c

    def _q(self, fn):
        with self._lock:
            c = self._open()
            try:
                out = fn(c)
                c.commit()
                return out
            finally:
                c.close()

    def _opt(self, name, default):
        return getattr(self.o, name, default) if self.o is not None else default

    def list(self):
        return self._q(lambda c: [_read(r) for r in c.execute(f"SELECT {_COLS} FROM monitored_components ORDER BY kind, name COLLATE NOCASE")])

    def get(self, cid):
        return next((x for x in self.list() if x["id"] == cid), None)

    def get_secret(self, cid):
        r = self._q(lambda c: c.execute("SELECT secret FROM monitored_components WHERE id=?", (cid,)).fetchone())
        return bytes(r[0]) if r and r[0] else None

    @staticmethod
    def _get(c, cid):
        r = c.execute(f"SELECT {_COLS} FROM monitored_components WHERE id=?", (cid,)).fetchone()
        return _read(r) if r else None

    @staticmethod
    def _get_set(c, sid):
        r = c.execute(f"SELECT {_SET_COLS} FROM credential_sets s WHERE s.id=?", (sid,)).fetchone()
        return _read_set(r) if r else None

    @staticmethod
    def _host_taken(c, kind, host, except_id):
        return c.execute("SELECT COUNT(*) FROM monitored_components WHERE kind=? AND host=? COLLATE NOCASE AND id<>?",
                         (kind, host, except_id if except_id is not None else -1)).fetchone()[0] > 0

    def _validate(self, inp, existing):
        g = lambda k: inp.get(k) if inp.get(k) is not None else (existing or {}).get(k)  # noqa: E731
        kind = normalize_kind(g("kind")) or ""
        if not kind:
            return None, "Choose UAG, vCenter, Connection Server or Prism Central."
        name = (g("name") or "").strip()
        if not name or len(name) > 100:
            return None, "Enter a name (up to 100 characters)."
        dport = self._opt("DefaultUagPort", 9443) if kind == UAG else 443 if kind == CS else \
            self._opt("DefaultNutanixPort", 9440) if kind == NUTANIX else self._opt("DefaultVCenterPort", 443)
        url, host, port, err = parse_url(g("url"), dport)
        if err:
            return None, err
        pod = (g("pod") or "").strip()
        if len(pod) > 100:
            return None, "The Pod name is too long (up to 100 characters)."
        env = normalize_env(g("env"), self.known_env_names(), allow_new=True)
        if env is None:
            return None, "Pick or enter an environment name."
        user = (g("username") or "").strip()
        if len(user) > 200:
            return None, "The account name is too long."
        ca = (g("caBundle") or "").strip()
        if len(ca) > 400:
            return None, "The CA bundle path is too long."
        return {"kind": kind, "name": name, "url": url, "host": host, "port": port, "pod": pod or None, "env": env, "username": user or None,
                "caBundle": ca or None}, None

    def create(self, inp, secret, actor):
        x, err = self._validate(inp, None)
        if x is None:
            return _fail(err)
        self.ensure_env(x["env"], actor)

        def go(c):
            if self._host_taken(c, x["kind"], x["host"], None):
                return _fail(f"A {kind_label(x['kind'])} with host {x['host']} is already in the list.")
            sid = inp.get("credentialSetId")
            sid = sid if isinstance(sid, int) and sid > 0 else None
            if sid is not None and self._get_set(c, sid) is None:
                return _fail("That credential set no longer exists.")
            if sid is not None and self._get_set(c, sid)["kind"] != SET_ACCOUNT:
                return _fail("Pick an account credential set (API keys can't sign in to a component).")
            en = inp.get("enabled")
            en = True if en is None else bool(en)
            now = self._now()
            cur = c.execute("""INSERT INTO monitored_components(kind,name,url,host,port,pod,env,username,secret,enabled,created_utc,updated_utc,updated_by,credential_set_id)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (x["kind"], x["name"], x["url"], x["host"], x["port"], x["pod"], x["env"], x["username"],
                                                         secret, 1 if en else 0, now, now, actor, sid))
            cid = cur.lastrowid
            if x["caBundle"]:
                c.execute("UPDATE monitored_components SET ca_bundle=? WHERE id=?", (x["caBundle"], cid))
            c.execute("UPDATE monitored_components SET env_src=? WHERE id=?", ("user" if inp.get("envSource") == "user" else "auto", cid))
            changes = [f"name={x['name']}", f"url={x['url']}", f"pod={x['pod'] or '-'}", f"env={x['env']}", f"account={x['username'] or '-'}",
                       "password not set" if secret is None else "password set", "enabled" if en else "disabled"]
            if sid is not None:
                changes.append(f"credential set={self._get_set(c, sid)['name']}")
            return self._get(c, cid), None, changes
        return self._q(go)

    def update(self, cid, inp, new_secret, actor):
        def go(c):
            ex = self._get(c, cid)
            if ex is None:
                return _fail("That component no longer exists.")
            from ..web import CI  # keep the keys case-insensitive (a plain dict loses caBundle)
            x, err = self._validate(CI(dict(inp, kind=ex["kind"])), ex)
            if x is None:
                return _fail(err)
            if self._host_taken(c, x["kind"], x["host"], cid):
                return _fail(f"A {kind_label(x['kind'])} with host {x['host']} is already in the list.")
            enabled = ex["enabled"] if inp.get("enabled") is None else bool(inp.get("enabled"))
            ch = []
            if x["name"] != ex["name"]:
                ch.append(f"name={x['name']}")
            if x["url"] != ex["url"]:
                ch.append(f"url={x['url']}")
            if x["pod"] != ex["pod"]:
                ch.append(f"pod={x['pod'] or '-'}")
            if x["env"] != ex["env"]:
                ch.append(f"env={x['env']}")
            if x["username"] != ex["username"]:
                ch.append(f"account={x['username'] or '-'}")
            if enabled != ex["enabled"]:
                ch.append("enabled" if enabled else "disabled")
            if x["caBundle"] != ex.get("caBundle"):
                ch.append(f"CA bundle={x['caBundle'] or '-'}")
            pick = inp.get("credentialSetId")
            sid = ex["credentialSetId"] if pick is None else (None if pick == 0 else pick)
            if sid is not None and sid != ex["credentialSetId"]:
                s = self._get_set(c, sid)
                if s is None:
                    return _fail("That credential set no longer exists.")
                if s["kind"] != SET_ACCOUNT:
                    return _fail("Pick an account credential set (API keys can't sign in to a component).")
                ch.append(f"credential set={s['name']}")
            elif sid is None and ex["credentialSetId"] is not None:
                ch.append("credential set removed")
            clear = inp.get("clearPassword") is True and new_secret is None
            if new_secret is not None:
                ch.append("password changed")
            elif clear and ex["hasPassword"]:
                ch.append("password removed")
            reset = x["url"] != ex["url"]
            sql = "UPDATE monitored_components SET name=?,url=?,host=?,port=?,pod=?,env=?,username=?,enabled=?,updated_utc=?,updated_by=?,credential_set_id=?,ca_bundle=?"
            args = [x["name"], x["url"], x["host"], x["port"], x["pod"], x["env"], x["username"], 1 if enabled else 0, self._now(), actor, sid,
                    x["caBundle"]]
            if new_secret is not None:
                sql += ",secret=?"
                args.append(new_secret)
            elif clear:
                sql += ",secret=NULL"
            if reset:
                sql += ",last_test_utc=NULL,last_test_ok=NULL,last_test_note=NULL,pin_sha256=NULL,pin_by=NULL,pin_utc=NULL,pin_subject=NULL"  # a pin is per address
                if ex.get("pin"):
                    ch.append("trusted certificate removed (address changed)")
            if inp.get("envSource") in ("user", "auto"):
                sql += ",env_src=?"
                args.append(inp["envSource"])
            c.execute(sql + " WHERE id=?", args + [cid])
            return self._get(c, cid), None, ch
        return self._q(go)

    def delete(self, cid):
        def go(c):
            ex = self._get(c, cid)
            if ex is not None:
                c.execute("DELETE FROM monitored_components WHERE id=?", (cid,))
            return ex
        return self._q(go)

    # Onboarded pods (as Horizon names them), remembered across restarts so the Pod dropdown works before the first poll
    def record_pods(self, pods):
        """(name, env or bool) pairs. A pod's stored Env is set the first time it is seen and then only changed by a user."""
        rows = []
        for n, e in pods:
            if not n or not str(n).strip():
                continue
            if isinstance(e, str) and e.strip():
                env = " ".join(e.split())
            elif e is True:
                env = RESTRICTED  # boolean payload
            elif e is False:
                env = STANDARD  # boolean payload
            else:
                env = ""
            rows.append((str(n).strip(), 1 if env == RESTRICTED else 0, self._now(), env or None))
        if rows:
            self._q(lambda c: c.executemany("INSERT INTO known_pods(name,restricted,seen_utc,env) VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                                            "name=excluded.name,seen_utc=excluded.seen_utc,"
                                            "env=COALESCE(known_pods.env,excluded.env),"
                                            "restricted=CASE WHEN COALESCE(known_pods.env,excluded.env)='Restricted' THEN 1 ELSE 0 END", rows))

    def record_federation(self, via_host, env, credential_set_id, pods):
        """pods = [{id, name, siteId, siteName, connectionServers: [{name, address}]}] read from via_host this poll. A pod's Env is
        the polling CS's Env the first time it is seen; after that only a user (Settings > Pods) changes it. Pods of the federation that
        are gone are kept until another poll of the same CS stops listing them."""
        now = self._now()
        def go(c):
            seen = []
            for p in pods or []:
                pid, name = (p.get("id") or "").strip(), (p.get("name") or "").strip()
                if not pid or not name:
                    continue
                seen.append(pid)
                c.execute("INSERT INTO federation_pods(pod_id,name,site_id,site_name,env,via_host,credential_set_id,seen_utc) VALUES(?,?,?,?,?,?,?,?) "
                          "ON CONFLICT(pod_id) DO UPDATE SET name=excluded.name,site_id=excluded.site_id,site_name=COALESCE(excluded.site_name,"
                          "federation_pods.site_name),env=COALESCE(federation_pods.env,excluded.env),via_host=excluded.via_host,"
                          "credential_set_id=excluded.credential_set_id,seen_utc=excluded.seen_utc",
                          (pid, name, p.get("siteId"), p.get("siteName"), env, via_host, credential_set_id, now))
                if p.get("connectionServers") is not None:
                    c.execute("DELETE FROM federation_cs WHERE pod_id=?", (pid,))
                    c.executemany("INSERT OR REPLACE INTO federation_cs(pod_id,name,address,seen_utc) VALUES(?,?,?,?)",
                                  [(pid, str(x["name"]).strip(), x.get("address"), now) for x in p["connectionServers"] if (x.get("name") or "").strip()])
            if seen:
                q = ",".join("?" * len(seen))
                for (gone,) in c.execute(f"SELECT pod_id FROM federation_pods WHERE via_host=? COLLATE NOCASE AND pod_id NOT IN ({q})",
                                         [via_host] + seen).fetchall():
                    c.execute("DELETE FROM federation_pods WHERE pod_id=?", (gone,))
                    c.execute("DELETE FROM federation_cs WHERE pod_id=?", (gone,))
            MonitoredComponentStore._backfill_federation(c)
            return len(seen)
        n = self._q(go)
        self.record_pods([(p["name"], env) for p in pods or [] if p.get("id") and (p.get("name") or "").strip()])
        return n

    def federation_pods(self):
        def go(c):
            cs = {}
            for pid, n, a in c.execute("SELECT pod_id,name,address FROM federation_cs ORDER BY name COLLATE NOCASE"):
                cs.setdefault(pid.lower(), []).append({"name": n, "address": a})
            envs = {r[0].lower(): r[1] for r in c.execute("SELECT name,env FROM known_pods")}
            return [{"id": r[0], "name": r[1], "siteId": r[2], "siteName": r[3], "env": envs.get(r[1].lower()) or r[4] or "",
                     "viaHost": r[5], "credentialSetId": r[6], "seenUtc": r[7], "connectionServers": cs.get(r[0].lower(), [])}
                    for r in c.execute("SELECT pod_id,name,site_id,site_name,env,via_host,credential_set_id,seen_utc FROM federation_pods "
                                       "ORDER BY name COLLATE NOCASE")]
        return self._q(go)

    def known_pods(self):
        return self._q(lambda c: [{"name": r[0], "env": r[3] or "", "restricted": (r[3] or "") == RESTRICTED, "seenUtc": r[2]}
                                  for r in c.execute("SELECT name,restricted,seen_utc,env FROM known_pods ORDER BY name COLLATE NOCASE")])

    def set_pod_env(self, name, env):
        """Pod edit. Returns the stored pod or None."""
        def go(c):
            r = c.execute("SELECT name FROM known_pods WHERE name=?", (name,)).fetchone()
            if r is None:
                c.execute("INSERT INTO known_pods(name,restricted,seen_utc,env) VALUES(?,?,?,?)", (name, 1 if env == RESTRICTED else 0, self._now(), env))
            else:
                c.execute("UPDATE known_pods SET env=?,restricted=? WHERE name=?", (env, 1 if env == RESTRICTED else 0, name))
            # components on that pod (and CS rows that found it) follow, unless a user picked their Env
            c.execute("UPDATE monitored_components SET env=? WHERE (pod=? COLLATE NOCASE OR (pod IS NULL AND pod_found=? COLLATE NOCASE)) "
                      "AND COALESCE(env_src,'auto')<>'user'", (env, name, name))
            return name
        return self._q(go)

    def backfill_pod(self, cid, pod_name, pod_id, env):
        """A 'From this Connection Server' row learns its pod (and Env, unless a user picked one) from polling. True if it changed."""
        def go(c):
            r = c.execute("SELECT pod_found,pod_found_id,env,COALESCE(env_src,'auto') FROM monitored_components WHERE id=?", (cid,)).fetchone()
            if r is None:
                return False
            new_env = r[2] if r[3] == "user" or not env else env
            if (r[0], r[1], r[2]) == (pod_name, pod_id, new_env):
                return False
            c.execute("UPDATE monitored_components SET pod_found=?,pod_found_id=?,env=? WHERE id=?", (pod_name, pod_id, new_env, cid))
            return True
        return self._q(go)

    # ---- environments (user-defined only)
    def env_names(self):
        try:
            return self._q(lambda c: [r[0] for r in c.execute("SELECT name FROM environments ORDER BY name COLLATE NOCASE")])
        except sqlite3.Error:
            return []

    def _used_env_names(self):
        try:
            return self._q(lambda c: [r[0] for r in c.execute(
                "SELECT DISTINCT env FROM ("
                " SELECT env FROM monitored_components WHERE env IS NOT NULL AND trim(env)<>''"
                " UNION SELECT env FROM known_pods WHERE env IS NOT NULL AND trim(env)<>''"
                ") ORDER BY env COLLATE NOCASE")])
        except sqlite3.Error:
            return []

    def known_env_names(self):
        out = []
        for n in self.env_names() + self._used_env_names():
            if n and not any(x.lower() == n.lower() for x in out):
                out.append(n)
        return out

    def ensure_env(self, name, actor=None):
        """Register a user-chosen environment name if it isn't listed yet."""
        n = normalize_env(name, self.known_env_names(), allow_new=True)
        if not n:
            return None
        if any(x.lower() == n.lower() for x in self.env_names()):
            return next(x for x in self.env_names() if x.lower() == n.lower())
        self._q(lambda c: c.execute("INSERT INTO environments(name,created_utc,created_by) VALUES(?,?,?)",
                                    (n, self._now(), actor or "system")))
        return n

    def env_usage(self, name):
        return self._q(lambda c: c.execute("SELECT (SELECT COUNT(*) FROM monitored_components WHERE env=? COLLATE NOCASE)"
                                           " + (SELECT COUNT(*) FROM known_pods WHERE env=? COLLATE NOCASE)", (name, name)).fetchone()[0])

    def list_envs(self):
        return [{"name": n, "builtin": False, "used": self.env_usage(n)} for n in self.known_env_names()]

    def add_env(self, name, actor):
        n = " ".join(str(name or "").split())
        if not n or len(n) > 40:
            return None, "Enter a name (up to 40 characters)."
        if n.lower() == "all":
            return None, "Choose a different name."
        if n.lower() in [x.lower() for x in self.known_env_names()]:
            return None, f"{n} already exists."
        self._q(lambda c: c.execute("INSERT INTO environments(name,created_utc,created_by) VALUES(?,?,?)", (n, self._now(), actor)))
        return n, None

    def rename_env(self, old, new, actor):
        cur = next((x for x in self.known_env_names() if x.lower() == str(old or "").lower()), None)
        if cur is None:
            return None, "That environment can't be renamed."
        if self.env_usage(cur):
            return None, f"{cur} is in use."
        n = " ".join(str(new or "").split())
        if not n or len(n) > 40:
            return None, "Enter a name (up to 40 characters)."
        if n.lower() == "all":
            return None, "Choose a different name."
        if n.lower() != cur.lower() and n.lower() in [x.lower() for x in self.known_env_names()]:
            return None, f"{n} already exists."
        def go(c):
            if c.execute("SELECT 1 FROM environments WHERE name=? COLLATE NOCASE", (cur,)).fetchone():
                c.execute("UPDATE environments SET name=? WHERE name=? COLLATE NOCASE", (n, cur))
            else:
                c.execute("INSERT INTO environments(name,created_utc,created_by) VALUES(?,?,?)", (n, self._now(), actor))
                c.execute("DELETE FROM environments WHERE name=? COLLATE NOCASE AND name<>?", (cur, n))
        self._q(go)
        return n, None

    def delete_env(self, name):
        cur = next((x for x in self.known_env_names() if x.lower() == str(name or "").lower()), None)
        if cur is None:
            return None, "That environment can't be deleted."
        if self.env_usage(cur):
            return None, f"{cur} is in use."
        self._q(lambda c: c.execute("DELETE FROM environments WHERE name=? COLLATE NOCASE", (cur,)))
        return cur, None

    def repair_pods(self, known, actor):
        """Rewrites component pod names that are a near-miss of an onboarded pod (case/spacing, or a small typo)."""
        import difflib
        by = {pod_key(k): k for k in known}
        out = []

        def go(c):
            for cid, pod in c.execute("SELECT id,pod FROM monitored_components WHERE pod IS NOT NULL").fetchall():
                if pod in known:
                    continue
                tgt = by.get(pod_key(pod))
                if tgt is None:
                    m = difflib.get_close_matches(pod_key(pod), list(by), n=1, cutoff=0.85)
                    tgt = by[m[0]] if m else None
                    # Never fold a pod into a pod of the other class: names that differ only by a "NON-" part pass the similarity cutoff.
                    if tgt is not None and _standard(pod) != _standard(tgt):
                        tgt = None
                if tgt is None:
                    out.append({"id": cid, "from": pod, "to": None})
                    continue
                c.execute("UPDATE monitored_components SET pod=?,updated_utc=?,updated_by=? WHERE id=?", (tgt, self._now(), actor, cid))
                out.append({"id": cid, "from": pod, "to": tgt})
            return out
        return self._q(go)

    # pinned certificate per component
    def set_pin(self, cid, sha256, subject, actor):
        self._q(lambda c: c.execute("UPDATE monitored_components SET pin_sha256=?,pin_by=?,pin_utc=?,pin_subject=?,last_test_utc=NULL,last_test_ok=NULL,"
                                    "last_test_note=NULL WHERE id=?", (sha256, actor, self._now(), (subject or "")[:300], cid)))
        return self.get(cid)

    def clear_pin(self, cid):
        self._q(lambda c: c.execute("UPDATE monitored_components SET pin_sha256=NULL,pin_by=NULL,pin_utc=NULL,pin_subject=NULL WHERE id=?", (cid,)))
        return self.get(cid)

    def record_test(self, cid, ok, note):
        self._q(lambda c: c.execute("UPDATE monitored_components SET last_test_utc=?,last_test_ok=?,last_test_note=? WHERE id=?",
                                    (self._now(), 1 if ok else 0, note[:500], cid)))

    # credential sets
    def list_sets(self):
        return self._q(lambda c: [_read_set(r) for r in c.execute(f"SELECT {_SET_COLS} FROM credential_sets s ORDER BY s.name COLLATE NOCASE")])

    def get_set(self, sid):
        return self._q(lambda c: self._get_set(c, sid))

    def get_set_secret(self, sid):
        r = self._q(lambda c: c.execute("SELECT secret FROM credential_sets WHERE id=?", (sid,)).fetchone())
        return bytes(r[0]) if r and r[0] else None

    def save_set(self, sid, inp, secret, actor):
        name = (inp.get("name") or "").strip()
        user = (inp.get("username") or "").strip()
        kind_in = str(inp.get("kind") or "").strip().lower() or None

        def go(c):
            nonlocal name, user
            ex = None if sid is None else self._get_set(c, sid)
            if sid is not None and ex is None:
                return None, "That credential set no longer exists.", None
            kind = kind_in or (ex or {}).get("kind") or SET_ACCOUNT
            if kind not in SET_KINDS:
                return None, "Type must be an account or an API key / token.", None
            if ex is not None and kind != ex["kind"] and ex["usedBy"] > 0:
                return None, f"{ex['name']} is in use; its type can't change.", None
            if not name:
                name = (ex or {}).get("name") or ""
            if not user and kind == SET_ACCOUNT:
                user = (ex or {}).get("username") or ""
            if not name or len(name) > 100:
                return None, "Enter a name for the credential set (up to 100 characters).", None
            if kind == SET_ACCOUNT and (not user or len(user) > 200):
                return None, "Enter the account name (up to 200 characters).", None
            if len(user) > 200:
                return None, "The account name is too long (up to 200 characters).", None
            if kind == SET_APIKEY and secret is None and not (ex or {}).get("hasPassword"):
                return None, "Enter the API key or token.", None
            if c.execute("SELECT COUNT(*) FROM credential_sets WHERE name=? COLLATE NOCASE AND id<>?", (name, sid if sid is not None else -1)).fetchone()[0] > 0:
                return None, f"A credential set named {name} already exists.", None
            now = self._now()
            word = "key" if kind == SET_APIKEY else "password"
            if ex is None:
                new_id = c.execute("INSERT INTO credential_sets(name,username,secret,created_utc,updated_utc,updated_by,kind) VALUES(?,?,?,?,?,?,?)",
                                   (name, user, secret, now, now, actor, kind)).lastrowid
                change = f"name={name}; type={kind}; " + (f"account={user}; " if user else "") + f"{word} {'not set' if secret is None else 'set'}"
            else:
                if secret is not None:
                    c.execute("UPDATE credential_sets SET name=?,username=?,updated_utc=?,updated_by=?,secret=?,kind=? WHERE id=?",
                              (name, user, now, actor, secret, kind, ex["id"]))
                else:
                    c.execute("UPDATE credential_sets SET name=?,username=?,updated_utc=?,updated_by=?,kind=? WHERE id=?", (name, user, now, actor, kind, ex["id"]))
                new_id = ex["id"]
                change = "; ".join(p for p in [f"name={name}" if name != ex["name"] else None, f"account={user}" if user != ex["username"] else None,
                                               f"type={kind}" if kind != ex["kind"] else None, f"{word} changed" if secret is not None else None] if p)
            return self._get_set(c, new_id), None, change or "no change"
        return self._q(go)

    def import_secret_set(self, name, kind, blob, actor):
        """Stores an already-protected blob as a new credential set (never decrypts it). Picks a free name."""
        def go(c):
            n, i = name, 2
            while c.execute("SELECT COUNT(*) FROM credential_sets WHERE name=? COLLATE NOCASE", (n,)).fetchone()[0] > 0:
                n, i = f"{name} ({i})", i + 1
            now = self._now()
            sid = c.execute("INSERT INTO credential_sets(name,username,secret,created_utc,updated_utc,updated_by,kind) VALUES(?,?,?,?,?,?,?)",
                            (n, "", bytes(blob), now, now, actor, kind)).lastrowid
            return self._get_set(c, sid)
        return self._q(go)

    def delete_set(self, sid):
        def go(c):
            ex = self._get_set(c, sid)
            if ex is None:
                return None, "That credential set no longer exists."
            if ex["usedBy"] > 0:
                n = ex["usedBy"]
                return None, f"{ex['name']} is used by {n} component{'' if n == 1 else 's'}. Point them at another account first."
            c.execute("DELETE FROM credential_sets WHERE id=?", (sid,))
            return ex, None
        return self._q(go)
