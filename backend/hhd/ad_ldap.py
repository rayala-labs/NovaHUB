"""Read-only Active Directory lookups over LDAPS with ldap3, for hosts without Windows PowerShell (the Rocky appliance).
Same requests and JSON as collectors/AdProbe.ps1, so hhd/ad.py and its callers work with either. Simple bind over
certificate-checked LDAPS as the domain's bind account, to the domain's configured servers only. Never writes to AD."""
from __future__ import annotations

import logging
import re
import ssl
from typing import Any, Callable

from .security.directory import DirectoryOptions, escape_filter

log = logging.getLogger("hhd.ad_ldap")
IN_CHAIN = "1.2.840.113556.1.4.1941"
PAGED_OID = "1.2.840.113556.1.4.319"
SID_RE = re.compile(r"^S-1-\d{1,15}(-\d{1,10}){0,15}$", re.I)
BINARY_SIDS = {"objectsid", "tokengroups"}
PAGE = 1000
MAX_SERVERS = 3
GC_PORT = 3269  # Global Catalog over TLS
GC_OPS = frozenset({"gcsidnames"})
USER_ATTRS = ("sAMAccountName", "userAccountControl", "msDS-User-Account-Control-Computed", "lockoutTime", "pwdLastSet", "accountExpires",
              "primaryGroupID", "memberOf", "tokenGroups", "objectSid", "distinguishedName")
COMPUTER_ATTRS = ("sAMAccountName", "dNSHostName", "operatingSystem", "userAccountControl", "pwdLastSet")
LOOKUP_ATTRS = ("sAMAccountName", "userAccountControl", "whenChanged")
NAME_ATTRS = ("sAMAccountName", "displayName", "userPrincipalName", "objectSid")
ACCOUNT_ATTRS = ("sAMAccountName", "displayName", "userAccountControl", "lockoutTime", "pwdLastSet", "lastLogonTimestamp", "badPwdCount",
                 "badPasswordTime", "accountExpires", "objectSid", "mail", "distinguishedName", "userPrincipalName")
SVC_ATTRS = ("sAMAccountName", "userPrincipalName", "displayName", "userAccountControl", "lockoutTime", "pwdLastSet", "lastLogonTimestamp",
             "badPwdCount", "badPasswordTime", "accountExpires", "distinguishedName", "mail", "objectSid")
CALC_ATTRS = ("msDS-User-Account-Control-Computed", "msDS-UserPasswordExpiryTimeComputed")
MEMBER_ATTRS = ("sAMAccountName", "displayName", "userPrincipalName", "userAccountControl")


class LdapOpError(Exception):
    pass


def sid_to_str(raw) -> str | None:
    b = bytes(raw or b"")
    if len(b) < 8 or len(b) != 8 + 4 * b[1]:
        return None
    subs = [int.from_bytes(b[8 + 4 * i:12 + 4 * i], "little") for i in range(b[1])]
    return "S-" + "-".join([str(b[0]), str(int.from_bytes(b[2:8], "big"))] + [str(s) for s in subs])


def sid_filter(sid) -> str | None:
    """objectSid filter value (\\xx bytes) for a string SID; None when it is not a SID."""
    s = str(sid or "").strip()
    if not SID_RE.match(s):
        return None
    parts = s.split("-")
    rev, auth, subs = int(parts[1]), int(parts[2]), [int(p) for p in parts[3:]]
    if rev > 255 or auth >= 2 ** 48 or any(x >= 2 ** 32 for x in subs):
        return None
    b = bytes([rev, len(subs)]) + auth.to_bytes(6, "big") + b"".join(x.to_bytes(4, "little") for x in subs)
    return "".join(f"\\{x:02x}" for x in b)


def attrs(entry: dict, names) -> dict:
    raw = {str(k).lower(): v for k, v in (entry.get("raw_attributes") or {}).items()}
    out: dict[str, list] = {}
    for n in names:
        vals = raw.get(n.lower())
        if not vals:
            continue
        if n.lower() in BINARY_SIDS:
            out[n] = [s for s in (sid_to_str(v) for v in vals) if s]
        else:
            out[n] = [bytes(v).decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v) for v in vals]
    return out


def _one(a: dict, name: str) -> str:
    v = a.get(name) or []
    return str(v[0]) if v else ""


def label(entry: dict) -> str | None:
    a = attrs(entry, ("cn", "displayName", "sAMAccountName"))
    return next((a[n][0] for n in ("cn", "displayName", "sAMAccountName") if a.get(n)), None)


def _strs(v, limit: int) -> list[str]:
    return [str(x) for x in (v if isinstance(v, list) else []) if x and str(x).strip()][:limit]


def _chunks(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i:i + size]


class _Session:
    def __init__(self, conn):
        self.conn = conn
        self._root: dict = {}

    def search(self, base: str, flt: str, base_scope: bool, names, *, paged_size=None, cookie=None) -> list[dict]:
        import ldap3
        kw: dict[str, Any] = {"paged_size": paged_size, "paged_cookie": cookie} if paged_size else {}
        self.conn.search(base, flt, search_scope=ldap3.BASE if base_scope else ldap3.SUBTREE, attributes=list(names), **kw)
        res = self.conn.result or {}
        if res.get("result") not in (0, 4):
            raise LdapOpError(f"LDAP error {res.get('result')} ({res.get('description')})")
        return [e for e in (self.conn.response or []) if e.get("type") == "searchResEntry"]

    def paged(self, base: str, flt: str, names, limit: int) -> list[dict]:
        out: list[dict] = []
        cookie = None
        while True:
            for e in self.search(base, flt, False, names, paged_size=PAGE, cookie=cookie):
                out.append(e)
                if len(out) >= limit:
                    return out
            cookie = (((self.conn.result or {}).get("controls") or {}).get(PAGED_OID) or {}).get("value", {}).get("cookie")
            if not cookie:
                return out

    def root(self, name: str) -> str | None:
        if name not in self._root:
            e = self.search("", "(objectClass=*)", True, (name,))
            a = attrs(e[0], (name,)) if e else {}
            self._root[name] = _one(a, name) or None
        return self._root[name]

    def close(self):
        try:
            self.conn.unbind()
        except Exception:  # noqa: BLE001
            pass


class Ldap3Opener:
    """LDAPS (TLS 1.2+), certificate checked as the domain is configured, simple bind, v3, read-only, no referrals."""

    def __init__(self, receive_timeout: int = 60):
        self.receive_timeout = receive_timeout

    def __call__(self, server: str, o: DirectoryOptions, bind_name: str, password: str, port: int | None = None) -> _Session:
        import ldap3
        from ldap3.core import exceptions as lx
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if o.validate_server_certificate else ssl.CERT_NONE,
                        ssl_options=[ssl.OP_NO_TLSv1, ssl.OP_NO_TLSv1_1])
        srv = ldap3.Server(server, port=port or (o.port if o.port > 0 else 636), use_ssl=True, tls=tls,
                           connect_timeout=max(2, min(60, o.timeout_seconds)), get_info=ldap3.NONE)
        conn = ldap3.Connection(srv, user=bind_name, password=password, authentication=ldap3.SIMPLE, version=3, auto_referrals=False,
                                receive_timeout=self.receive_timeout, raise_exceptions=False, read_only=True)
        try:
            ok = conn.bind()
        except (lx.LDAPSocketOpenError, lx.LDAPSocketReceiveError, lx.LDAPSessionTerminatedByServerError) as e:
            raise ConnectionError(str(e)[:300]) from None
        if not ok:
            code = (conn.result or {}).get("result")
            try:
                conn.unbind()
            except Exception:  # noqa: BLE001
                pass
            if code in (81, 85, 91):
                raise ConnectionError(f"LDAP error {code}")
            raise LdapOpError("The bind account's name or password was rejected (LDAP 49)." if code == 49 else f"Bind failed (LDAP error {code}).")
        return _Session(conn)


class Ldap3AdRunner:
    """Callable like PowerShellAdRunner: request dict in (with "credential" added by BoundAdRunner), AdProbe JSON out."""

    def __init__(self, options_for: Callable[[str], DirectoryOptions | None], opener=None, timeout: int = 60):
        self.options_for, self.timeout = options_for, timeout
        self.opener = opener or Ldap3Opener(timeout)

    def __call__(self, request: dict) -> dict:
        req = dict(request or {})
        cred = req.pop("credential", None) or {}
        user, dom, password = str(cred.get("user") or ""), str(cred.get("domain") or ""), str(cred.get("password") or "")
        who = (f"{dom}\\{user}" if dom else user) or None
        domain = str(req.get("domain") or "").strip()
        if not user or not password:
            return {"ok": False, "errorType": "BindAccountRequired", "error": "AD lookups on this server need the domain's bind account.",
                    "identity": who}
        o = self.options_for(domain)
        servers = o.fixed_servers[:MAX_SERVERS] if o else []
        if not servers:
            return {"ok": False, "errorType": "NoServers", "identity": who,
                    "error": f"Add LDAPS servers for {domain or 'the domain'} under Settings › Access control › Domains."}
        s, last = None, "No domain controller answered over LDAPS."
        gc = {"port": GC_PORT} if str(req.get("op") or "") in GC_OPS else {}
        try:
            for server in servers:
                try:
                    s = self.opener(server, o, who, password, **gc)
                    break
                except ConnectionError as e:
                    last = f"{server}: {e}"
            if s is None:
                return {"ok": False, "errorType": "Unavailable", "error": last, "identity": who}
            out = {"ok": True, "identity": who}
            out.update(self._op(s, req, o))
            return out
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "identity": who, "errorType": type(e).__name__, "error": str(e)[:500]}
        finally:
            if s is not None:
                s.close()

    # ------------------------------------------------------------------ operations (AdProbe.ps1 parity)
    def _op(self, s: _Session, req: dict, o: DirectoryOptions) -> dict:
        op = str(req.get("op") or "")
        fn = getattr(self, "_op_" + op, None) if re.fullmatch(r"[a-z]{2,16}", op) else None
        if fn is None:
            raise LdapOpError(f"Unknown op '{op[:40]}'.")
        return fn(s, req, o)

    @staticmethod
    def _nc(s: _Session, o: DirectoryOptions) -> str:
        nc = s.root("defaultNamingContext") or o.effective_base_dn
        if not nc:
            raise LdapOpError("The domain controller returned no naming context.")
        return nc

    @staticmethod
    def _dc(s: _Session) -> str | None:
        try:
            return s.root("dnsHostName")
        except Exception:  # noqa: BLE001
            return None

    def _user_dn(self, s, o, sid) -> str | None:
        f = sid_filter(sid)
        if not f:
            return None
        e = s.search(self._nc(s, o), f"(&(objectClass=user)(objectSid={f}))", False, ("distinguishedName",))
        return e[0].get("dn") if e else None

    def _with_calc(self, s, e) -> dict:
        a = attrs(e, ACCOUNT_ATTRS + SVC_ATTRS)
        try:
            be = s.search(e.get("dn"), "(objectClass=user)", True, CALC_ATTRS)
            if be:
                a.update(attrs(be[0], CALC_ATTRS))
        except Exception:  # noqa: BLE001
            pass
        return a

    def _op_connectivity(self, s, req, o):
        return {"dc": s.root("dnsHostName"), "namingContext": s.root("defaultNamingContext")}

    def _op_user(self, s, req, o):
        out: dict[str, Any] = {"dc": self._dc(s)}
        dn = str(req.get("dn") or "") or self._user_dn(s, o, req.get("sid"))
        out["dn"] = dn
        if dn:
            e = s.search(dn, "(objectClass=user)", True, USER_ATTRS)
            if e:
                out["user"] = attrs(e[0], USER_ATTRS)
            comps: dict[str, Any] = {}
            nc = self._nc(s, o)
            for m in _strs(req.get("machines"), 5):
                try:
                    ce = s.search(nc, f"(&(objectClass=computer)(sAMAccountName={escape_filter(m)}$))", False, COMPUTER_ATTRS)
                    comps[m] = attrs(ce[0], COMPUTER_ATTRS) if ce else None
                except Exception as ex:  # noqa: BLE001
                    comps[m] = {"error": str(ex)[:300]}
            out["computers"] = comps
        return out

    def _op_groups(self, s, req, o):
        dn = self._user_dn(s, o, req.get("sid"))
        groups: list[dict] = []
        tokens: list[str] = []
        if dn:
            e = s.search(dn, "(objectClass=user)", True, USER_ATTRS)
            if e:
                u = attrs(e[0], USER_ATTRS)
                for g in u.get("memberOf") or []:
                    try:
                        ge = s.search(g, "(objectClass=group)", True, ("objectSid", "cn", "displayName", "sAMAccountName"))
                        if not ge:
                            continue
                        gs = _one(attrs(ge[0], ("objectSid",)), "objectSid") or "DN:" + g
                        lb = label(ge[0]) or (g.split(",")[0][3:] if g.upper().startswith("CN=") else None)
                        groups.append({"sid": gs, "name": lb})
                    except Exception:  # noqa: BLE001
                        pass
                tokens = u.get("tokenGroups") or []
            known = {g["sid"] for g in groups if g.get("name")}
            nc, n = self._nc(s, o), 0
            for t in tokens:
                if t in known or n >= 120:
                    continue
                n += 1
                try:
                    f = sid_filter(t)
                    ge = s.search(nc, f"(&(objectClass=group)(objectSid={f}))", False, ("cn", "displayName", "sAMAccountName")) if f else []
                    if ge:
                        groups.append({"sid": t, "name": label(ge[0])})
                except Exception:  # noqa: BLE001
                    pass
        return {"dn": dn, "memberOf": groups, "tokenGroups": list(tokens)}

    def _op_sams(self, s, req, o):
        nc, found = self._nc(s, o), {}
        for chunk in _chunks(_strs(req.get("sams"), 5000), 40):
            flt = "(|" + "".join(f"(sAMAccountName={escape_filter(x)})" for x in chunk) + ")"
            for e in s.search(nc, flt, False, LOOKUP_ATTRS):
                a = attrs(e, LOOKUP_ATTRS)
                if _one(a, "sAMAccountName"):
                    found[_one(a, "sAMAccountName")] = a
        return {"found": found}

    def _op_sid(self, s, req, o):
        f = sid_filter(req.get("sid"))
        if not f:
            return {"found": None}
        e = s.search(self._nc(s, o), f"(&(objectClass=user)(objectSid={f}))", False, LOOKUP_ATTRS)
        return {"found": attrs(e[0], LOOKUP_ATTRS) if e else None}

    def _op_sidnames(self, s, req, o):
        nc, dc = self._nc(s, o), self._dc(s)
        try:
            size = min(500, int(req.get("batch") or 0)) or 200
        except (TypeError, ValueError):
            size = 200
        found, queries = {}, 0
        for chunk in _chunks(_strs(req.get("sids"), 5000), max(1, size)):
            parts = [f"(objectSid={f})" for f in (sid_filter(x) for x in chunk) if f]
            if not parts:
                continue
            queries += 1
            try:
                for e in s.search(nc, "(|" + "".join(parts) + ")", False, NAME_ATTRS):
                    a = attrs(e, NAME_ATTRS)
                    if _one(a, "objectSid"):
                        found[_one(a, "objectSid")] = {"sam": _one(a, "sAMAccountName"), "displayName": _one(a, "displayName"),
                                                       "upn": _one(a, "userPrincipalName")}
            except Exception:  # noqa: BLE001
                pass
        return {"dc": dc, "found": found, "queries": queries}

    @staticmethod
    def _netbios_names(s) -> list[tuple[str, str]]:
        """(naming context, NetBIOS name) for every domain in the forest, longest first (crossRef objects)."""
        config = s.root("configurationNamingContext")
        if not config:
            return []
        out = []
        for e in s.search(f"CN=Partitions,{config}", "(&(objectClass=crossRef)(nETBIOSName=*))", False, ("nCName", "nETBIOSName")):
            a = attrs(e, ("nCName", "nETBIOSName"))
            if _one(a, "nCName") and _one(a, "nETBIOSName"):
                out.append((_one(a, "nCName").lower(), _one(a, "nETBIOSName")))
        return sorted(out, key=lambda x: -len(x[0]))

    def _op_gcsidnames(self, s, req, o):
        """SIDs of users in any domain of the bind account's forest (Global Catalog), as DOMAIN\\sam. Replaces the Windows
        SID lookup (SidNames.ps1) on hosts without a domain identity. Other forests are not in the Global Catalog."""
        dc, names = self._dc(s), self._netbios_names(s)
        found, queries = {}, 0
        for chunk in _chunks(_strs(req.get("sids"), 2000), 200):
            parts = [f"(objectSid={f})" for f in (sid_filter(x) for x in chunk) if f]
            if not parts:
                continue
            queries += 1
            try:
                for e in s.search("", "(|" + "".join(parts) + ")", False, NAME_ATTRS):
                    a = attrs(e, NAME_ATTRS)
                    dn = str(e.get("dn") or "").lower()
                    dom = next((nb for nc, nb in names if dn == nc or dn.endswith("," + nc)), None)
                    if _one(a, "objectSid") and _one(a, "sAMAccountName") and dom:
                        found[_one(a, "objectSid")] = {"sam": _one(a, "sAMAccountName"), "domain": dom,
                                                       "displayName": _one(a, "displayName"), "upn": _one(a, "userPrincipalName")}
            except Exception:  # noqa: BLE001
                pass
        return {"dc": dc, "found": found, "queries": queries}

    def _op_accounts(self, s, req, o):
        nc, dc, found = self._nc(s, o), self._dc(s), {}
        for chunk in _chunks(_strs(req.get("sids"), 2000), 40):
            parts = [f"(objectSid={f})" for f in (sid_filter(x) for x in chunk) if f]
            if not parts:
                continue
            try:
                for e in s.search(nc, "(&(objectClass=user)(|" + "".join(parts) + "))", False, ACCOUNT_ATTRS):
                    a = {k: v for k, v in self._with_calc(s, e).items() if k in ACCOUNT_ATTRS or k in CALC_ATTRS}
                    if _one(a, "objectSid"):
                        found[_one(a, "objectSid")] = a
            except Exception:  # noqa: BLE001
                pass
        return {"dc": dc, "found": found}

    def _op_svcaccounts(self, s, req, o):
        nc, dc, found = self._nc(s, o), self._dc(s), {}
        for chunk in _chunks(_strs(req.get("accounts"), 200), 40):
            flt = "(&(objectClass=user)(|" + "".join(
                f"(userPrincipalName={escape_filter(x)})" if "@" in x else f"(sAMAccountName={escape_filter(x)})" for x in chunk) + "))"
            for e in s.search(nc, flt, False, SVC_ATTRS):
                a = {k: v for k, v in self._with_calc(s, e).items() if k in SVC_ATTRS or k in CALC_ATTRS}
                sam, upn = _one(a, "sAMAccountName").lower(), _one(a, "userPrincipalName").lower()
                for want in chunk:
                    if want.lower() == sam or (upn and want.lower() == upn):
                        found[want] = a
        return {"dc": dc, "found": found}

    def _op_groupmembers(self, s, req, o):
        nc, dc, found = self._nc(s, o), self._dc(s), {}
        try:
            limit = max(1, int(req.get("max") or 50000))
        except (TypeError, ValueError):
            limit = 50000
        for sid in _strs(req.get("sids"), 2000):
            f = sid_filter(sid)
            if not f:
                continue
            try:
                ge = s.search(nc, f"(&(objectClass=group)(objectSid={f}))", False, ("cn", "sAMAccountName", "distinguishedName"))
                if not ge:
                    ue = s.search(nc, f"(&(objectCategory=person)(objectClass=user)(objectSid={f}))", False, ("sAMAccountName",))
                    if ue:
                        found[sid] = {"user": True, "sam": _one(attrs(ue[0], ("sAMAccountName",)), "sAMAccountName")}
                    continue
                g = ge[0]
                edn = escape_filter(g.get("dn") or "")
                direct = [v for v in (_one(attrs(e, ("sAMAccountName",)), "sAMAccountName") for e in
                                      s.paged(nc, f"(&(objectCategory=person)(objectClass=user)(memberOf={edn}))", ("sAMAccountName",), limit)) if v]
                chain = s.paged(nc, f"(&(objectCategory=person)(objectClass=user)(memberOf:{IN_CHAIN}:={edn}))", ("sAMAccountName", "objectSid"), limit)
                trans, tsids = [], []
                for e in chain:
                    a = attrs(e, ("sAMAccountName", "objectSid"))
                    if _one(a, "sAMAccountName"):
                        trans.append(_one(a, "sAMAccountName"))
                    if _one(a, "objectSid"):
                        tsids.append(_one(a, "objectSid"))
                foreign = [v for v in (_one(attrs(e, ("cn",)), "cn") for e in
                                       s.paged(nc, f"(&(objectClass=foreignSecurityPrincipal)(memberOf:{IN_CHAIN}:={edn}))", ("cn",), 5000))
                           if v.startswith("S-1-5-21-")]
                nested = s.paged(nc, f"(&(objectClass=group)(memberOf:{IN_CHAIN}:={edn}))", ("cn",), 5000)
                found[sid] = {"name": label(g), "sam": _one(attrs(g, ("sAMAccountName",)), "sAMAccountName"), "dn": g.get("dn"),
                              "direct": direct, "transitive": trans, "transitiveSids": tsids, "foreign": foreign,
                              "nestedGroups": len(nested), "truncated": len(chain) >= limit}
            except Exception as ex:  # noqa: BLE001
                found[sid] = {"error": str(ex)[:300]}
        return {"dc": dc, "found": found}

    def _op_mappedmembers(self, s, req, o):
        nc, dc = self._nc(s, o), self._dc(s)
        try:
            limit = min(20000, max(1, int(req.get("max") or 5000)))
        except (TypeError, ValueError):
            limit = 5000
        g = str(req.get("group") or "").strip()
        dn = None
        if g and "=" in g and "," in g:
            ge = s.search(g, "(objectClass=group)", True, ("distinguishedName",))
            dn = ge[0].get("dn") if ge else None
        elif g:
            ge = s.search(nc, f"(&(objectClass=group)(sAMAccountName={escape_filter(g)}))", False, ("distinguishedName",))
            dn = ge[0].get("dn") if ge else None
        out: dict[str, Any] = {"dc": dc, "dn": dn, "members": [], "truncated": False}
        if dn:
            edn = escape_filter(dn)
            direct = {v.lower() for v in (_one(attrs(e, ("sAMAccountName",)), "sAMAccountName") for e in
                                          s.paged(nc, f"(&(objectCategory=person)(objectClass=user)(memberOf={edn}))", ("sAMAccountName",), limit)) if v}
            chain = s.paged(nc, f"(&(objectCategory=person)(objectClass=user)(memberOf:{IN_CHAIN}:={edn}))", MEMBER_ATTRS, limit)
            rows = []
            for e in chain:
                a = attrs(e, MEMBER_ATTRS)
                sam = _one(a, "sAMAccountName")
                if not sam:
                    continue
                try:
                    uac = int(_one(a, "userAccountControl") or 0)
                except ValueError:
                    uac = 0
                rows.append({"sam": sam, "displayName": _one(a, "displayName"), "upn": _one(a, "userPrincipalName"),
                             "direct": sam.lower() in direct, "disabled": bool(uac & 2)})
            out["members"], out["truncated"] = rows, len(chain) >= limit
        return out
