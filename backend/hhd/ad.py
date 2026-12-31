"""Read-only Active Directory health checks. LDAP work is done by collectors/AdProbe.ps1 (Negotiate bind as the
service identity); this module turns its raw attributes into checks and display text."""
from __future__ import annotations
import re

import datetime as dt
import json
import logging
import os
import subprocess
import threading
import time

log = logging.getLogger("hhd.ad")

UF_DISABLE, UF_LOCKOUT, UF_DONT_EXPIRE, UF_PWD_EXPIRED = 0x2, 0x10, 0x10000, 0x800000
UF_WORKSTATION, UF_SERVER = 0x1000, 0x2000
TOKEN_WARN, TOKEN_CRIT = 120, 250
PWD_WARN_DAYS, PWD_CRIT_DAYS, MACHINE_PWD_DAYS = 75, 90, 45
SEV_RANK = {"ok": 0, "info": 1, "unknown": 2, "warning": 3, "critical": 4}
COLLECTOR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors", "AdProbe.ps1")
AD_UNLOCK = os.path.join(os.path.dirname(COLLECTOR), "AdUnlock.ps1")  # the only AD write; bound as the Help Desk admin
GROUPS_TTL = 1800


def _iso(d):
    return d.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z") if d else None


class PowerShellAdRunner:
    """Runs AdProbe.ps1 with the request on stdin. Returns the parsed JSON object."""

    def __init__(self, script=COLLECTOR, timeout=45):
        self.script, self.timeout = script, timeout

    def __call__(self, request: dict) -> dict:
        if os.name != "nt":
            return {"ok": False, "errorType": "PlatformNotSupported", "error": "AD lookups need Windows (PowerShell + System.DirectoryServices.Protocols).", "identity": None}
        try:
            p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", self.script],
                               input=json.dumps(request), capture_output=True, text=True, timeout=self.timeout,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired:
            return {"ok": False, "errorType": "Timeout", "error": "The AD lookup timed out.", "identity": None}
        out = (p.stdout or "").strip()
        if not out:
            return {"ok": False, "errorType": "NoOutput", "error": (p.stderr or "No output from the AD collector.").strip()[:500], "identity": None}
        try:
            return json.loads(out.splitlines()[-1])
        except ValueError:
            return {"ok": False, "errorType": "BadOutput", "error": "The AD collector returned unreadable output.", "identity": None}


def _first(attrs, name):
    v = (attrs or {}).get(name)
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _int(attrs, name):
    v = _first(attrs, name)
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _count(attrs, name):
    v = (attrs or {}).get(name)
    return len(v) if isinstance(v, list) else (1 if v else 0)


def filetime(raw):
    if raw is None or raw == 0 or raw == 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        return dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=raw // 10)
    except (OverflowError, ValueError):
        return None


def _local(d, fmt):
    return d.astimezone().strftime(fmt)


def check(name, severity, detail, status=None):
    return {"name": name, "severity": severity, "detail": detail, "status": status if status and str(status).strip() else None}


def user_checks(u, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    uac = (_int(u, "userAccountControl") or 0) | (_int(u, "msDS-User-Account-Control-Computed") or 0)
    out = []
    if uac & UF_DISABLE:
        out.append(check("Account enabled", "Critical", "AD account is disabled. The user cannot authenticate until an admin re-enables it.", "Disabled"))
    else:
        out.append(check("Account enabled", "Ok", "Account is enabled.", "Enabled"))
    lt = filetime(_int(u, "lockoutTime"))
    if uac & UF_LOCKOUT:
        when = f" Last locked at {_local(lt, '%Y-%m-%d %H:%M')}." if lt else ""
        out.append(check("Lockout state", "Critical", "Account is currently locked out (too many bad password attempts)." + when, "Locked out"))
    else:
        msg = f"Not locked. Last lockout cleared {_local(lt, '%Y-%m-%d %H:%M')}." if lt else "Not locked. No previous lockout on record."
        out.append(check("Lockout state", "Ok", msg, "Not locked"))
    pls_raw = _int(u, "pwdLastSet")
    pls = filetime(pls_raw)
    no_expire = bool(uac & UF_DONT_EXPIRE)
    if pls_raw == 0:
        out.append(check("Password reset required", "Critical",
                         "pwdLastSet is 0 - user must change password at next logon. Most Horizon clients cannot perform this prompt; reset the password or have the user sign in to a Windows workstation first.",
                         "Required"))
    elif uac & UF_PWD_EXPIRED:
        out.append(check("Password reset required", "Critical",
                         "Password has expired (msDS-User-Account-Control-Computed reports PASSWORD_EXPIRED). User cannot authenticate until they change it.", "Expired"))
    else:
        out.append(check("Password reset required", "Ok", "Password is not flagged as expired and no \"must change at next logon\" is set.", "Not required"))
    if pls:
        age = (now - pls).total_seconds() / 86400
        days = int(age)
        label = "1 day" if days == 1 else f"{days} days"
        on = _local(pls, "%Y-%m-%d %H:%M")
        if no_expire:
            out.append(check("Last password changed", "Info",
                             f"Set {days} day(s) ago, on {on}. PASSWD_DOES_NOT_EXPIRE is set so this account never forces a change.", f"{label} (no expiry)"))
        else:
            sev = "Critical" if age >= PWD_CRIT_DAYS else "Warning" if age >= PWD_WARN_DAYS else "Ok"
            out.append(check("Last password changed", sev, f"Set {days} day(s) ago, on {on}.", label))
    elif no_expire:
        out.append(check("Last password changed", "Info",
                         "PASSWD_DOES_NOT_EXPIRE set and pwdLastSet is empty on the responding DC. Common for service accounts; not appropriate for interactive users.",
                         "Doesn't expire"))
    else:
        out.append(check("Last password changed", "Unknown",
                         "pwdLastSet is empty on the responding DC. Either a brand-new account or operator credentials lack read on the attribute.", "No record"))
    exp = _int(u, "accountExpires")
    if exp is not None and exp != 0 and exp != 0x7FFFFFFFFFFFFFFF:
        when = filetime(exp)
        if when is None:
            out.append(check("Account expiration", "Info", "accountExpires value is unusual; treating as 'never'.", "Never expires"))
        else:
            wl = _local(when, "%Y-%m-%d")
            if when < now:
                out.append(check("Account expiration", "Critical", f"Account expired on {wl}. Renewal required before next logon.", "Expired"))
            elif (when - now).total_seconds() / 86400 < 14:
                d = int((when - now).total_seconds() / 86400)
                out.append(check("Account expiration", "Warning", f"Expires {wl} (in {d} day(s)).", f"Expires in {d} days"))
            else:
                out.append(check("Account expiration", "Ok", f"Expires {wl}.", f"Expires {wl}"))
    else:
        out.append(check("Account expiration", "Ok", "Account does not expire.", "Never expires"))
    tg, mo = _count(u, "tokenGroups"), _count(u, "memberOf")
    if tg > 0:
        sev = "Critical" if tg >= TOKEN_CRIT else "Warning" if tg >= TOKEN_WARN else "Ok"
        out.append(check("Kerberos token size", sev,
                         f"User is a transitive member of {tg} group(s). Kerberos PAC issues commonly start at {TOKEN_WARN}; ticket-too-big logon failures appear by {TOKEN_CRIT}.",
                         f"{tg} groups"))
    elif mo > 0:
        out.append(check("Kerberos token size", "Info", f"Direct group membership count: {mo}. Transitive (tokenGroups) not available, exact PAC size unknown.", f"{mo} groups"))
    else:
        out.append(check("Kerberos token size", "Unknown", "Couldn't read tokenGroups or memberOf. Operator account may not have read access on the user object.", "Unknown"))
    rid = _int(u, "primaryGroupID")
    if rid is not None:
        if rid == 513:
            sev, note, st = "Ok", " (Domain Users - standard).", "Domain Users"
        elif rid == 512:
            sev, note, st = "Critical", " (Domain Admins as primary group - unusual and dangerous).", "Domain Admins"
        else:
            sev, note, st = "Info", " (non-standard primary group).", f"RID {rid}"
        out.append(check("Primary group RID", sev, f"primaryGroupID = {rid}{note}", st))
    return out


def computer_checks(machine, c, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    name = f"Computer object - {machine}"
    uac = _int(c, "userAccountControl") or 0
    dns, os_ = _first(c, "dNSHostName") or "", _first(c, "operatingSystem") or ""
    if uac & UF_DISABLE:
        return [check(name, "Critical", f"Machine account is DISABLED in AD ({dns}). Horizon agent on this host cannot authenticate. {os_}".strip())]
    if uac & (UF_WORKSTATION | UF_SERVER) == 0:
        return [check(name, "Warning", f"Machine account does not have the workstation/server trust flag set (UAC = 0x{uac:X}). {dns} {os_}".strip())]
    p = filetime(_int(c, "pwdLastSet"))
    if p:
        age = (now - p).total_seconds() / 86400
        u = p.strftime("%Y-%m-%d %H:%M:%SZ")
        if age > MACHINE_PWD_DAYS:
            return [check(name, "Warning", f"Secure-channel password is {int(age)} day(s) old (last set {u}). Stale machine passwords cause \"trust relationship\" / agent-unreachable failures.")]
        return [check(name, "Ok", f"Computer account healthy. Secure-channel password last set {u}. {dns} {os_}".strip())]
    return [check(name, "Info", f"{dns} {os_} - pwdLastSet not readable from operator credentials.".strip())]


def worst_severity(checks):
    best, name = 0, "Ok"
    for c in checks:
        r = SEV_RANK.get((c.get("severity") or "").lower())
        if r is not None and r > best:
            best, name = r, c["severity"]
    return name


def summary_line(checks):
    n = {k: 0 for k in ("Ok", "Warning", "Critical", "Unknown", "Info")}
    for c in checks:
        if c["severity"] in n:
            n[c["severity"]] += 1
    parts = [f"{n['Critical']} critical"] * (n["Critical"] > 0) + [f"{n['Warning']} warning"] * (n["Warning"] > 0) + \
            [f"{n['Unknown']} unknown"] * (n["Unknown"] > 0) + [f"{n['Info']} info"] * (n["Info"] > 0) + [f"{n['Ok']} OK"] * (n["Ok"] > 0)
    return " | ".join(parts) if parts else "no checks"


def dns_domain_from_dn(dn):
    if not dn or not dn.strip():
        return None
    parts = [p.strip()[3:] for p in dn.split(",") if len(p.strip()) >= 3 and p.strip().upper().startswith("DC=")]
    return ".".join(parts) if parts else None


def resolve_domain_target(dn, hint):
    return dns_domain_from_dn(dn) or (hint.strip() if hint and hint.strip() else None)


def report(probed, dc, dn, error, checks, at, worst, summary):
    return {"probed": probed, "domainController": dc, "userDn": dn, "error": error, "checks": checks, "probedAtUtc": _iso(at), "worstSeverity": worst, "summary": summary}


class AdHealthProbeService:
    def __init__(self, runner=None, now=None):
        self.run = runner or PowerShellAdRunner()
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))
        self._cache, self._lock = {}, threading.Lock()

    @staticmethod
    def _ldap_error(r, target):
        """One line, the real reason only: 'AD read failed: <LDAP error>' (the domain and bind identity are on Settings › Domains)."""
        e = " ".join(str(r.get("error") or r.get("errorType") or "unknown error").split())
        return f"AD read failed: {e[:300]}"

    def probe_connectivity(self, domain_hint):
        at = self._now()
        domain = resolve_domain_target(None, domain_hint)
        if not domain:
            return {"healthy": False, "domain": None, "domainController": None, "defaultNamingContext": None,
                    "error": "No AD domain is configured.", "probedAtUtc": _iso(at),
                    "severity": "Unknown", "detail": None, "operatorIdentity": None}
        r = self.run({"op": "connectivity", "domain": domain})
        if not r.get("ok"):
            log.warning("AD connectivity probe failed for %s: %s", domain, r.get("error"))
            return {"healthy": False, "domain": domain, "domainController": None, "defaultNamingContext": None, "error": self._ldap_error(r, domain),
                    "probedAtUtc": _iso(at), "severity": "Critical", "detail": r.get("error"), "operatorIdentity": None}
        who = r.get("identity")
        return {"healthy": True, "domain": domain, "domainController": r.get("dc"), "defaultNamingContext": r.get("namingContext"), "error": None,
                "probedAtUtc": _iso(at), "severity": "Ok", "detail": f"LDAP bind OK to {r.get('dc') or domain} as {who or 'unknown'}.", "operatorIdentity": who}

    def probe_user(self, sid, dn=None, domain_hint=None, machines=None):
        at = self._now()
        sid = (sid or "").strip()
        if not sid:
            return report(True, None, dn, "SID is required.", [], at, "Unknown", "no probe")
        target = resolve_domain_target(dn, domain_hint)
        if not target:
            return report(False, None, dn, "No domain hint available. AD lookups need either a DN or a DNS domain.", [], at, "Unknown", "no probe")
        seen, ms = set(), []
        for m in machines or []:
            if m and m.strip() and m.lower() not in seen and len(seen) < 5:
                seen.add(m.lower())
                ms.append(m)
        r = self.run({"op": "user", "domain": target, "sid": sid, "dn": (dn or "").strip() or None, "machines": ms})
        if not r.get("ok"):
            log.warning("AD health probe failed for SID %s domain %s: %s", sid, target, r.get("error"))
            return report(True, None, dn, self._ldap_error(r, target), [], at, "Unknown", "bind failed")
        dc, udn = r.get("dc"), r.get("dn")
        if not udn:
            return report(True, dc, None, f"User SID {sid} not found in {target}.", [], at, "Unknown", "not found")
        if not r.get("user"):
            return report(True, dc, udn, f"Could not read user attributes from {udn}.", [], at, "Unknown", "unreadable")
        checks = user_checks(r["user"], at)
        comps = r.get("computers") or {}
        for m in ms:
            c = comps.get(m)
            if c is None:
                checks.append(check(f"Computer object - {m}", "Warning", f"No computer object found in {target} for {m}."))
            elif c.get("error"):
                checks.append(check(f"Computer object - {m}", "Unknown", "LDAP error reading computer object: " + c["error"]))
            else:
                checks.extend(computer_checks(m, c, at))
        return report(True, dc, udn, None, checks, at, worst_severity(checks), summary_line(checks))

    def resolve_user_groups(self, user_sid, domain_hint):
        sid = (user_sid or "").strip()
        empty = {"sids": [], "names": [], "vdiRdsGroups": []}
        if not sid:
            return empty
        domain = (domain_hint or "").strip()
        if not domain:
            return empty
        key = (sid + "|" + domain).lower()
        with self._lock:
            hit = self._cache.get(key)
            if hit and time.monotonic() - hit[1] <= GROUPS_TTL:
                return hit[0]
        r = self.run({"op": "groups", "domain": domain, "sid": sid})
        if not r.get("ok") or not r.get("dn"):
            if not r.get("ok"):
                log.warning("ResolveUserGroups failed for %s: %s", sid, r.get("error"))
            return empty
        sids, names = [], {}
        for g in r.get("memberOf") or []:
            gs = g.get("sid")
            if not gs:
                continue
            if gs.lower() not in (s.lower() for s in sids):
                sids.append(gs)
            if g.get("name") and gs.lower() not in (k.lower() for k in names):
                names[gs] = g["name"]
        for t in r.get("tokenGroups") or []:
            if t and t.lower() not in (s.lower() for s in sids):
                sids.append(t)
        vdi = sorted({n for n in names.values() if "vdi" in n.lower() or "rds" in n.lower()}, key=str.lower)
        res = {"sids": sids, "names": [{"sid": k, "name": v} for k, v in names.items()], "vdiRdsGroups": vdi}
        with self._lock:
            self._cache[key] = (res, time.monotonic())
        return res

    def lookup_sams(self, sams, domain):
        r = self.run({"op": "sams", "domain": domain, "sams": list(sams)})
        if not r.get("ok"):
            raise RuntimeError(r.get("error") or "AD lookup failed")
        return r.get("found") or {}

    def lookup_sid(self, sid, domain):
        r = self.run({"op": "sid", "domain": domain, "sid": sid})
        if not r.get("ok"):
            raise RuntimeError(r.get("error") or "AD lookup failed")
        return r.get("found")


# ------------------------------------------------------------------ account health for many users (read-only)
EXPIRING_DAYS = 14
UF_ACCOUNTDISABLE, UF_LOCKOUT_FLAG, UF_DONT_EXPIRE, UF_PASSWORD_EXPIRED_FLAG = 0x2, 0x10, 0x10000, 0x800000


def account_row(sid, a, now):
    """One user's account state from the 'accounts' op attributes. Never invents values."""
    if not a:
        return {"sid": sid, "found": False, "status": "unknown"}
    uac = _int(a, "userAccountControl") or 0
    calc = _int(a, "msDS-User-Account-Control-Computed")
    lock = _int(a, "lockoutTime") or 0
    locked = bool(calc & UF_LOCKOUT_FLAG) if calc is not None else lock > 0
    disabled = bool(uac & UF_ACCOUNTDISABLE)
    never = bool(uac & UF_DONT_EXPIRE)
    expired = bool((calc or 0) & UF_PASSWORD_EXPIRED_FLAG)
    exp = None if never else filetime(_int(a, "msDS-UserPasswordExpiryTimeComputed"))
    days = None if exp is None else int((exp - now).total_seconds() // 86400)
    if exp is not None and exp < now:
        expired = True
    last = filetime(_int(a, "lastLogonTimestamp"))
    status = "locked" if locked else "disabled" if disabled else "expired" if expired else \
        "expiring" if days is not None and 0 <= days <= EXPIRING_DAYS else "ok"
    return {"sid": sid, "found": True, "sam": _first(a, "sAMAccountName"), "displayName": _first(a, "displayName"), "mail": _first(a, "mail"),
            "upn": _first(a, "userPrincipalName"), "enabled": not disabled, "lockoutTimeUtc": _iso(filetime(lock)) if lock else None,
            "locked": locked, "disabled": disabled, "passwordExpired": expired, "passwordNeverExpires": never,
            "passwordExpiresUtc": _iso(exp), "passwordDaysLeft": days, "pwdLastSetUtc": _iso(filetime(_int(a, "pwdLastSet"))),
            "lastLogonUtc": _iso(last), "badPwdCount": _int(a, "badPwdCount"), "badPasswordTimeUtc": _iso(filetime(_int(a, "badPasswordTime"))),
            "accountExpiresUtc": _iso(filetime(_int(a, "accountExpires"))), "status": status}


def _accounts(self, sids, domain):
    """{"ok", "error", "dc", "rows": {sid: row}}. ok=False carries the reason (platform, bind, permissions)."""
    at = self._now()
    domain = (domain or "").strip()
    if not domain:
        return {"ok": False, "error": "No AD domain is configured.", "dc": None, "rows": {}}
    r = self.run({"op": "accounts", "domain": domain, "sids": list(sids)})
    if not r.get("ok"):
        return {"ok": False, "error": self._ldap_error(r, domain), "errorType": r.get("errorType"), "dc": None, "rows": {}}
    found = {str(k).lower(): v for k, v in (r.get("found") or {}).items()}
    return {"ok": True, "error": None, "dc": r.get("dc"), "domain": domain,
            "rows": {s: account_row(s, found.get(s.lower()), at) for s in sids}}


AdHealthProbeService.accounts = _accounts


def _account_by_name(self, user, domain):
    """One user's account health by DOMAIN\\sam, sam or UPN (read-only). {"ok","error","dc","row"}."""
    at = self._now()
    name = (user or "").strip()
    if "\\" in name:
        name = name.split("\\")[-1]
    if not name or not re.match(r"^[A-Za-z0-9._@$ -]{1,104}$", name):
        return {"ok": False, "error": "Not a valid account name.", "dc": None, "row": None}
    domain = (domain or "").strip()
    if not domain:
        return {"ok": False, "error": "No AD domain is configured.", "dc": None, "row": None}
    r = self.run({"op": "svcaccounts", "domain": domain, "accounts": [name]})
    if not r.get("ok"):
        return {"ok": False, "error": self._ldap_error(r, domain), "dc": None, "row": None}
    found = {str(k).lower(): v for k, v in (r.get("found") or {}).items()}
    a = found.get(name.lower())
    sid = _first(a, "objectSid") if a else None
    return {"ok": True, "error": None, "dc": r.get("dc"), "domain": domain, "row": account_row(sid, a, at)}


AdHealthProbeService.account_by_name = _account_by_name
