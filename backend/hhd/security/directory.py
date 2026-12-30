"""Directory (Active Directory) sign-in over LDAPS: simple bind as DOMAIN\\user with the typed password (no service account), then read-only
searches as that user. Nested group membership uses LDAP_MATCHING_RULE_IN_CHAIN. Nothing writes to AD."""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field

from .identity_store import looks_like_dn

log = logging.getLogger("hhd.directory")
IN_CHAIN = "1.2.840.113556.1.4.1941"
_BAD = set('\\/@"[]:;|=,+*?<>')


class LdapAuthError(Exception):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind  # invalid | unavailable | other


@dataclass
class DirectoryOptions:
    enabled: bool = False
    domain: str = ""
    dns_domain: str = ""
    servers: list = field(default_factory=list)
    port: int = 636
    base_dn: str = ""
    validate_server_certificate: bool = True
    timeout_seconds: int = 10
    locate: bool = True  # no fixed Servers -> DC locator + DNS SRV (_ldap._tcp.dc._msdcs.<DnsDomain>)

    @property
    def fixed_servers(self) -> list[str]:
        return [str(s).strip() for s in self.servers if s and str(s).strip()]

    @property
    def effective_base_dn(self) -> str:
        """BaseDn, else DC=a,DC=b from DnsDomain."""
        b = (self.base_dn or "").strip()
        if b:
            return b
        d = (self.dns_domain or "").strip().strip(".")
        return ",".join("DC=" + p for p in d.split(".") if p) if d else ""

    @property
    def server_source(self) -> str:
        return "config" if self.fixed_servers else ("locator" if self.locate and (self.dns_domain or "").strip() else "none")

    @property
    def is_configured(self) -> bool:
        return (self.enabled and self.server_source != "none" and bool(self.effective_base_dn) and bool(self.domain.strip()))

    @staticmethod
    def from_config(cfg) -> "DirectoryOptions":
        s = "HelpDesk:Directory:"
        return DirectoryOptions(cfg.bool(s + "Enabled"), cfg.str(s + "Domain", ""), cfg.str(s + "DnsDomain"),
                                [str(x) for x in cfg.list(s + "Servers")], cfg.int(s + "Port", 636), cfg.str(s + "BaseDn"),
                                cfg.bool(s + "ValidateServerCertificate", True), cfg.int(s + "TimeoutSeconds", 10),
                                cfg.bool(s + "LocateDomainControllers", True))


def escape_filter(v: str) -> str:
    out = []
    for ch in v:
        out.append({"\\": r"\5c", "*": r"\2a", "(": r"\28", ")": r"\29", "\0": r"\00"}.get(ch, ch))
    return "".join(out)


def locate_windows(o: DirectoryOptions) -> dict:
    """DC locator (nltest /dsgetdc /ldaponly) first, then site and domain DNS SRV records. Read-only."""
    from .. import pwsh
    obj, err = pwsh.run(pwsh.collector("Find-DomainControllers.ps1"), {"domain": o.domain, "dnsDomain": o.dns_domain}, timeout=30)
    if not obj:
        return {"servers": [], "error": err or "No answer from the DC locator."}
    return {"servers": [str(x) for x in obj.get("servers") or []], "locatorDc": obj.get("locatorDc"), "site": obj.get("site"),
            "error": obj.get("error")}


DC_SRV_LIMIT = 8
_DC_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])*){1,}")


def locate_linux(o: DirectoryOptions) -> dict:
    """DC locator without PowerShell. DNS SRV `_ldap._tcp.dc._msdcs.<DnsDomain>` through the system resolver
    (dnspython), lowest priority first, then highest weight, equal weights shuffled. Read-only. Every candidate still needs
    LDAPS with the configured certificate check, and the bind account, before any read."""
    import random

    domain = (o.dns_domain or "").strip().strip(".")
    if not domain:
        return {"servers": [], "error": "Set HelpDesk:Directory:DnsDomain to locate domain controllers."}
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return {"servers": [], "error": "The DNS resolver library (dnspython) is not installed."}
    name = f"_ldap._tcp.dc._msdcs.{domain}"
    timeout = float(max(2, min(30, o.timeout_seconds)))
    try:
        answers = list(dns.resolver.Resolver(configure=True).resolve(name, "SRV", lifetime=timeout))
    except dns.exception.DNSException as ex:
        return {"servers": [], "error": f"DNS lookup for {name} failed ({type(ex).__name__})."}
    answers.sort(key=lambda r: (int(r.priority), -int(r.weight), random.random()))
    servers: list[str] = []
    dom = domain.lower()
    for r in answers:
        host = str(r.target).rstrip(".").lower()
        # SRV answers are not trusted: a DC must be a hostname inside the configured domain, or the LDAPS bind (which sends
        # the password) could be pointed at an outside host with a publicly trusted certificate.
        if not _DC_HOST_RE.fullmatch(host) or not (host == dom or host.endswith("." + dom)) or host in servers:
            continue
        servers.append(host)
        if len(servers) >= DC_SRV_LIMIT:
            break
    return {"servers": servers, "locatorDc": None, "site": None,
            "error": None if servers else f"No domain controllers in {domain} are published in DNS."}


def default_locator(platform: str | None = None):
    """Windows: the nltest/PowerShell locator. Everywhere else (Linux appliance): DNS SRV."""
    return locate_windows if (platform or os.name) == "nt" else locate_linux


ROOT_DSE = ("defaultNamingContext", "dnsHostName", "supportedLDAPVersion", "domainControllerFunctionality")


class Ldap3Connector:
    """ldap3: LDAPS on the configured port, simple bind, v3, no referral chasing."""

    def probe(self, server: str, o: DirectoryOptions) -> dict:
        """Test connection: LDAPS handshake (certificate checked as configured) + anonymous rootDSE read. No credentials."""
        import ssl
        import ldap3
        from ldap3.core import exceptions as lx
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if o.validate_server_certificate else ssl.CERT_NONE)
        timeout = max(2, min(60, o.timeout_seconds))
        srv = ldap3.Server(server, port=o.port if o.port > 0 else 636, use_ssl=True, tls=tls, connect_timeout=timeout, get_info=ldap3.NONE)
        conn = ldap3.Connection(srv, authentication=ldap3.ANONYMOUS, version=3, auto_referrals=False, receive_timeout=timeout,
                                raise_exceptions=False, read_only=True)
        resp, res = [], {}
        try:
            conn.open()
            conn.search("", "(objectClass=*)", search_scope=ldap3.BASE, attributes=list(ROOT_DSE))
            resp, res = list(conn.response or []), dict(conn.result or {})  # read before unbind: unbind clears the response
        except lx.LDAPException as e:
            return {"ok": False, "tls": False, "error": str(e)[:300]}
        finally:
            try:
                conn.unbind()
            except Exception:  # noqa: BLE001
                pass
        ent = next((e for e in resp if e.get("type") == "searchResEntry"), None)
        if ent is None:
            return {"ok": False, "tls": True, "error": f"rootDSE read failed ({res.get('description')})"}
        a = ent.get("attributes") or {}
        one = lambda k: (a.get(k)[0] if isinstance(a.get(k), list) and a.get(k) else a.get(k))
        return {"ok": True, "tls": True, "dnsHostName": one("dnsHostName"), "namingContext": one("defaultNamingContext"),
                "ldapVersions": [str(x) for x in (a.get("supportedLDAPVersion") or [])]}

    def bind(self, server: str, o: DirectoryOptions, bind_name: str, password: str):
        import ssl
        import ldap3
        from ldap3.core import exceptions as lx
        if not password:
            raise LdapAuthError("invalid", "Empty password.")
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if o.validate_server_certificate else ssl.CERT_NONE)
        timeout = max(2, min(60, o.timeout_seconds))
        srv = ldap3.Server(server, port=o.port if o.port > 0 else 636, use_ssl=True, tls=tls, connect_timeout=timeout, get_info=ldap3.NONE)
        conn = ldap3.Connection(srv, user=bind_name, password=password, authentication=ldap3.SIMPLE, version=3,
                                auto_referrals=False, receive_timeout=timeout, raise_exceptions=False, read_only=True)
        try:
            ok = conn.bind()
        except (lx.LDAPSocketOpenError, lx.LDAPSocketReceiveError, lx.LDAPSessionTerminatedByServerError) as e:
            raise LdapAuthError("unavailable", str(e))
        except lx.LDAPException as e:
            raise LdapAuthError("other", str(e))
        if not ok:
            code = (conn.result or {}).get("result")
            conn.unbind()
            if code == 49:
                raise LdapAuthError("invalid", "LDAP error 49")
            if code in (81, 85, 91):
                raise LdapAuthError("unavailable", f"LDAP error {code}")
            raise LdapAuthError("other", f"LDAP error {code}")
        return _Ldap3Session(conn)


class _Ldap3Session:
    def __init__(self, conn):
        self.conn = conn

    def search(self, base_dn: str, flt: str, base_scope: bool, *attrs: str) -> list[dict]:
        import ldap3
        self.conn.search(base_dn, flt, search_scope=ldap3.BASE if base_scope else ldap3.SUBTREE, attributes=list(attrs), size_limit=50)
        out = []
        for e in self.conn.response or []:
            if e.get("type") != "searchResEntry":
                continue
            attrs_ = {k: (v if isinstance(v, list) else [v]) for k, v in (e.get("attributes") or {}).items()}
            out.append({"dn": e.get("dn"), "attrs": {k: [str(x) for x in v] for k, v in attrs_.items()}})
        return out

    def close(self):
        try:
            self.conn.unbind()
        except Exception:
            pass


def _first(entry, name):
    for k, v in entry["attrs"].items():
        if k.lower() == name.lower() and v:
            return v[0]
    return None


class DirectoryAuthenticator:
    LOCATE_TTL = 900

    def __init__(self, options: DirectoryOptions, connector=None, locator=None):
        self.o = options
        self.connector = connector or Ldap3Connector()
        self.locator = locator or default_locator()
        self._loc: dict | None = None
        self._loc_at = 0.0
        self._lock = threading.Lock()

    def located(self, refresh: bool = False) -> dict:
        """Fixed Servers win; otherwise the DC locator result, cached 15 min. {servers, source, locatorDc?, site?, error?}."""
        if self.o.fixed_servers:
            return {"servers": self.o.fixed_servers, "source": "config"}
        if self.o.server_source != "locator":
            return {"servers": [], "source": "none", "error": "Set HelpDesk:Directory:Servers or DnsDomain."}
        with self._lock:
            if refresh or self._loc is None or time.time() - self._loc_at > self.LOCATE_TTL or not self._loc.get("servers"):
                try:
                    r = self.locator(self.o)
                except Exception as e:  # noqa: BLE001
                    r = {"servers": [], "error": str(e)[:300]}
                self._loc = {**r, "source": "locator"}
                self._loc_at = time.time()
            return dict(self._loc)

    def servers(self) -> list[str]:
        return list(self.located().get("servers") or [])

    def test_connection(self, limit: int = 3, bind=None) -> dict:
        """Locate DCs, then LDAPS + anonymous rootDSE on up to `limit` of them. With `bind` = (account, password) it then binds
        over LDAPS as the domain's bind account and reads that account's own user object, per DC; a string `bind` is the reason
        there is no bind account. The password is never logged or returned."""
        loc = self.located(refresh=True)
        out = []
        for s in (loc.get("servers") or [])[:limit]:
            try:
                r = self.connector.probe(s, self.o)
            except Exception as e:  # noqa: BLE001
                r = {"ok": False, "tls": False, "error": str(e)[:300]}
            if isinstance(bind, tuple):
                r["bind"] = self._bind_check(s, *bind) if r.get("ok") else {"ok": False, "error": "Skipped: the LDAPS check failed."}
            elif isinstance(bind, str):
                r["bind"] = {"ok": False, "error": bind}
            out.append({"server": s, **r})
        ok = any(r.get("ok") and (bind is None or (r.get("bind") or {}).get("ok")) for r in out)
        return {"ok": ok, "configured": self.enabled, "domain": self.domain, "dnsDomain": self.o.dns_domain, "baseDn": self.o.effective_base_dn,
                "port": self.o.port, "validateServerCertificate": self.o.validate_server_certificate, "source": loc.get("source"),
                "locatorDc": loc.get("locatorDc"), "site": loc.get("site"), "located": loc.get("servers") or [], "locateError": loc.get("error"),
                "results": out}

    def _bind_check(self, server: str, account: str, password: str) -> dict:
        from .bindaccount import bind_name as _bn, split_user
        name = _bn(account, self.domain)
        _, user = split_user(account, self.domain)
        flt = (f"(&(objectCategory=person)(objectClass=user)(userPrincipalName={escape_filter(user)}))" if "@" in user else
               f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={escape_filter(user)}))")
        try:
            session = self.connector.bind(server, self.o, name, password)
        except LdapAuthError as e:
            why = {"invalid": "The bind account's name or password was rejected (LDAP 49)."}.get(e.kind) or f"Bind failed: {str(e)[:200]}"
            return {"ok": False, "account": name, "error": why}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "account": name, "error": f"Bind failed: {type(e).__name__}"}
        try:
            hits = session.search(self.o.effective_base_dn, flt, False, "distinguishedName", "sAMAccountName")
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "account": name, "error": f"Bound, but the search failed: {type(e).__name__}"}
        finally:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass
        if not hits:
            return {"ok": False, "account": name, "error": "Bound, but the account's own user object wasn't found under the base DN."}
        return {"ok": True, "account": name, "found": hits[0].get("dn")}

    @property
    def enabled(self) -> bool:
        return self.o.is_configured

    @property
    def domain(self) -> str:
        return (self.o.domain or "").strip()

    def authenticate(self, sam: str, password: str, mapped_groups: list[str]) -> dict:
        """Returns {outcome: success|invalid|nomapped|unavailable|notconfigured, username, displayName, matchedGroups, message}."""
        if not self.enabled:
            return {"outcome": "notconfigured", "message": "Domain sign-in is not set up on this server."}
        sam = (sam or "").strip()
        if not sam or len(sam) > 104 or any(c in _BAD for c in sam) or not password:
            return {"outcome": "invalid", "message": "Sign-in failed."}
        bind_name = f"{self.domain}\\{sam}"
        for server in self.servers()[:4]:
            try:
                session = self.connector.bind(server, self.o, bind_name, password)
            except LdapAuthError as e:
                if e.kind == "invalid":
                    return {"outcome": "invalid", "message": "Sign-in failed."}
                if e.kind == "unavailable":
                    log.warning("LDAPS server %s unavailable: %s", server, e)
                    continue
                log.warning("LDAPS bind to %s failed: %s", server, e)
                return {"outcome": "unavailable", "message": "Domain sign-in failed on the directory server. Try again or use a local account."}
            except Exception as e:  # noqa: BLE001
                log.warning("LDAPS bind to %s failed: %s", server, e)
                return {"outcome": "unavailable", "message": "Domain sign-in failed on the directory server. Try again or use a local account."}
            try:
                return self._resolve(session, sam, mapped_groups)
            except Exception as e:  # noqa: BLE001
                log.warning("LDAPS search on %s failed for %s: %s", server, bind_name, e)
                return {"outcome": "unavailable", "message": "Signed in to the domain, but group lookup failed. Try again."}
            finally:
                session.close()
        return {"outcome": "unavailable", "message": "No domain controller answered over LDAPS. Try again or use a local account."}

    def _resolve(self, s, sam, groups):
        base = self.o.effective_base_dn
        users = s.search(base, f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={escape_filter(sam)}))", False,
                         "distinguishedName", "displayName", "sAMAccountName")
        if not users:
            return {"outcome": "invalid", "message": "Sign-in failed."}
        u = users[0]
        username = f"{self.domain}\\{_first(u, 'sAMAccountName') or sam}"
        display = _first(u, "displayName") or username
        matched = []
        for g in groups:
            if looks_like_dn(g):
                gdn = g
            else:
                hits = s.search(base, f"(&(objectCategory=group)(sAMAccountName={escape_filter(g)}))", False, "distinguishedName")
                gdn = hits[0]["dn"] if hits else None
            if not gdn:
                continue
            if s.search(u["dn"], f"(memberOf:{IN_CHAIN}:={escape_filter(gdn)})", True, "distinguishedName"):
                matched.append(g)
        if not matched:
            return {"outcome": "nomapped", "username": username, "displayName": display, "matchedGroups": [],
                    "message": "Your domain account isn't in an AD group mapped to a Nova Hub role. Ask an administrator."}
        return {"outcome": "success", "username": username, "displayName": display, "matchedGroups": matched}


def options_from_domain(d: dict) -> DirectoryOptions:
    """One app_domains row -> DirectoryOptions."""
    return DirectoryOptions(bool(d.get("enabled")), d.get("netbios") or "", d.get("dnsDomain") or "", list(d.get("servers") or []),
                            int(d.get("port") or 636), d.get("baseDn") or "", bool(d.get("validateServerCertificate", True)),
                            int(d.get("timeoutSeconds") or 10), bool(d.get("locate", True)))


class DirectoryRegistry:
    """Several AD domains, one DirectoryAuthenticator each (built from Access control > Domains).
    The default domain answers the single-domain calls (enabled/domain/located/test_connection)."""

    def __init__(self, store, connector=None, locator=None, seed: DirectoryOptions | None = None):
        self.store, self.connector, self.locator = store, connector, locator
        self._auth: dict[int, tuple[int, DirectoryAuthenticator]] = {}
        self._lock = threading.Lock()
        if seed is not None:
            store.seed_domain(seed)

    def entries(self) -> list[tuple[dict, DirectoryAuthenticator]]:
        out = []
        with self._lock:
            rows = self.store.domains()
            live = set()
            for d in rows:
                live.add(d["id"])
                cached = self._auth.get(d["id"])
                if cached is None or cached[0] != d["updatedUtc"]:
                    cached = (d["updatedUtc"], DirectoryAuthenticator(options_from_domain(d), self.connector, self.locator))
                    self._auth[d["id"]] = cached
                out.append((d, cached[1]))
            for k in [k for k in self._auth if k not in live]:
                self._auth.pop(k, None)
        return out

    def get(self, did):
        return next(((d, a) for d, a in self.entries() if d["id"] == did), None)

    def default(self):
        e = self.entries()
        return next(((d, a) for d, a in e if d["isDefault"]), e[0] if e else None)

    def _d(self):
        return self.default()

    @property
    def enabled(self) -> bool:
        return any(a.enabled for _, a in self.entries())

    @property
    def domain(self) -> str:
        e = self._d()
        return e[0]["netbios"] if e else ""

    @property
    def o(self) -> DirectoryOptions:
        e = self._d()
        return e[1].o if e else DirectoryOptions()

    def located(self, refresh: bool = False) -> dict:
        e = self._d()
        return e[1].located(refresh) if e else {"servers": [], "source": "none", "error": "No AD domain is added."}

    def test_connection(self, limit: int = 3) -> dict:
        e = self._d()
        return e[1].test_connection(limit) if e else {"ok": False, "configured": False, "domain": "", "results": [], "located": [],
                                                       "locateError": "No AD domain is added."}
