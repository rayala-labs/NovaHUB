"""One row per saved credential that something uses (Horizon CS, vCenter, UAG, AD/LDAP, Monitoring key).

State comes only from what normal polling already did (no extra sign-ins): the Horizon service-account sign-in results, each component's
last recorded test, and the last Monitoring HTTP status. AD attributes (pwdLastSet, msDS-UserPasswordExpiryTimeComputed, lockoutTime,
userAccountControl) come from the read-only service-account AD search. Secrets are never read here."""
from __future__ import annotations

import datetime as dt
import re
import time

TARGET = {"cs": "Horizon CS", "vcenter": "vCenter", "vc": "vCenter", "uag": "UAG", "nutanix": "Prism Central", "ad": "AD/LDAP", "ldap": "AD/LDAP"}
OK, FAILED, UNKNOWN = "OK", "FAILED", "UNKNOWN"
# Kinds whose usernames live on the appliance / Hub, not in AD.
LOCAL_KINDS = frozenset({"uag"})
DOMAIN_KINDS = frozenset({"cs", "vcenter", "vc", "ad", "ldap"})


def account_kind(kind, used_kinds):
    """apikey | local | domain — only domain accounts get AD health / Directory Services listing."""
    if kind == "apikey":
        return "apikey"
    kinds = [k for k in (used_kinds or []) if k]
    if not kinds:
        return "domain"
    if all(k in LOCAL_KINDS for k in kinds):
        return "local"
    if any(k in DOMAIN_KINDS for k in kinds):
        return "domain"
    # Other component kinds (OME, etc.): treat as local — not an AD principal.
    return "local"


def error_class(msg):
    m = (msg or "").lower()
    if not m:
        return None
    if re.search(r"lock", m):
        return "locked"
    if re.search(r"expir", m):
        return "expired"
    if re.search(r"disabled", m):
        return "disabled"
    if re.search(r"401|403|refused|invalid|denied|unauthori|credential|password|sign-in|logon fail", m):
        return "auth"
    if re.search(r"certificate|ssl|tls", m):
        return "tls"
    if re.search(r"timeout|timed out|unreachable|connect|resolve|dns|name or service", m):
        return "network"
    return "other"


def _age(sec):
    if sec is None:
        return "never"
    s = max(0, int(sec))
    return f"{s // 60} min ago" if s < 3600 else f"{s // 3600} h ago" if s < 172800 else f"{s // 86400} d ago"


def _norm_url(u):
    return (u or "").strip().rstrip("/").lower()


def build(store, service_account=None, ad_extra=None, status_page_last=None, now=None):
    now = now or time.time()
    sets = store.list_sets()
    comps = store.list()
    errors = {k.lower(): v for k, v in (getattr(service_account, "_errors", None) or {}).items()}
    last_ok = {k.lower(): v for k, v in (getattr(service_account, "__dict__", {}).get("last_ok") or {}).items()}
    rows = []
    for s in sets:
        used = [m for m in comps if m.get("credentialSetId") == s["id"] and m.get("enabled", True)]
        if s.get("kind") == "apikey":
            if not used and not re.search(r"monitoring", s.get("name") or "", re.I):
                continue
            c = status_page_last or {}
            st = c.get("status")
            state = UNKNOWN if not c.get("atUnix") else OK if st and 200 <= int(st) < 300 else FAILED
            cls = None if state != FAILED else "auth" if st in (401, 403) else f"http {st}" if st else error_class(c.get("error")) or "network"
            detail = f"Monitoring key · last HTTP {st or (c.get('error') or 'none yet')}" + (f" · {_age(now - c['atUnix'])}" if c.get("atUnix") else "")
            rows.append({"id": s["id"], "name": s["name"], "account": None, "targets": ["Monitoring key"], "pods": [], "state": state, "errorClass": cls,
                         "level": "ok" if state == OK else "down" if state == FAILED else "unknown", "detail": detail,
                         "accountKind": "apikey"})
            continue
        if not used:
            continue
        results, oks, fails, failed_on = [], [], [], []
        for m in used:
            if m["kind"] == "cs":
                k = _norm_url(m.get("url"))
                err = next((v for kk, v in errors.items() if _norm_url(kk) == k), None)
                ok_at = next((v for kk, v in last_ok.items() if _norm_url(kk) == k), None)
                if err:
                    fails.append(err)
                elif ok_at:
                    oks.append(ok_at)
                else:
                    results.append(None)
            elif m.get("lastTestOk") is True:
                t = _ts(m.get("lastTestUtc"))
                oks.append(t or 0)
            elif m.get("lastTestOk") is False:
                fails.append(m.get("lastTestNote") or "failed")
                failed_on.append(m.get("name") or m.get("url") or "")
        state = FAILED if fails else OK if oks else UNKNOWN
        cls = error_class(fails[0]) if fails else None
        targets = sorted({TARGET.get(m["kind"], m["kind"]) for m in used})
        pods = sorted({m.get("pod") for m in used if m.get("pod")})
        sam = (s.get("username") or "").split("\\")[-1].split("@")[0].lower()
        ad = (ad_extra or {}).get(sam) or {}
        found = bool(ad.get("found"))
        last = max(oks) if oks else None
        ak = account_kind(s.get("kind"), [m["kind"] for m in used])
        local = ak == "local"
        if not found and local:
            pwd = "local account"
        elif not found:
            pwd = "password expires unknown"
        elif ad.get("passwordNeverExpires"):
            pwd = "password expires never"
        elif ad.get("passwordExpiresUtc"):
            pwd = "password expires " + str(ad["passwordExpiresUtc"])[:10]
        else:
            pwd = "password expires unknown"
        lock = "" if not found or local else "locked" if ad.get("locked") else "not locked"
        # Local / API-key principals are not AD — never flag Down for "not in domain".
        red = state == FAILED or (found and not local and (ad.get("locked") or ad.get("passwordExpired") or ad.get("enabled") is False))
        days = ad.get("passwordDaysLeft") if found and not local and not ad.get("passwordNeverExpires") else None
        level = "down" if red else "warn" if days is not None and days < 30 else "ok" if state == OK else "unknown"
        where = ("failed on " + ", ".join(sorted({x for x in failed_on if x}))) if failed_on else ""
        detail = " · ".join(x for x in [", ".join(targets), f"last success {_age(now - last) if last else 'never'}", where, pwd, lock] if x)
        rows.append({"id": s["id"], "name": s["name"], "account": s.get("username"), "targets": targets, "pods": pods, "state": state,
                     "errorClass": cls, "level": level, "detail": detail, "passwordDaysLeft": days,
                     "locked": ad.get("locked") if found and not local else None, "enabled": ad.get("enabled") if found and not local else None,
                     "lastOkUnix": last or None, "accountKind": ak})
    return rows


def _ts(iso):
    if not iso:
        return None
    try:
        d = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.timestamp()
    except ValueError:
        return None
