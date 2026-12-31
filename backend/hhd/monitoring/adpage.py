"""Active Directory > Service Accounts. One row per AD account Hub depends on: the watched service accounts
(Settings) and every credential-set username in use. AD attributes come from the existing read-only poll
(ServiceAccountMonitor); the last successful bind / sign-in test comes from the credential status (credstatus.build).
API keys and appliance-local accounts (UAG, etc.) are not AD principals — never show them as Down / Not found."""
from __future__ import annotations

import datetime as dt

DOMAIN_TARGETS = frozenset({"Horizon CS", "vCenter", "AD/LDAP"})


def _dt(v):
    if not v:
        return None
    try:
        d = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def _sam(u):
    return (u or "").split("\\")[-1].split("@")[0].strip()


def _kind_of(creds, ad):
    """domain | local | apikey — AD health applies only to domain."""
    kinds = {(c.get("accountKind") or "").lower() for c in (creds or []) if c.get("accountKind")}
    if "apikey" in kinds and not (kinds - {"apikey"}):
        return "apikey"
    if "local" in kinds and "domain" not in kinds:
        return "local"
    if any((c.get("accountKind") or "domain") == "domain" for c in (creds or [])):
        return "domain"
    if any(DOMAIN_TARGETS.intersection(c.get("targets") or []) for c in (creds or [])):
        return "domain"
    if ad and ad.get("found"):
        return "domain"
    # Not in AD and no domain-oriented use → local (UAG / Hub / appliance), not Down.
    if creds and not any(DOMAIN_TARGETS.intersection(c.get("targets") or []) for c in creds):
        return "local"
    if creds and ad.get("found") is False:
        return "local"
    return "domain"


def health(ad, cred_state=None, account_kind="domain"):
    """(health, level, status). Domain only: Disabled / Down / Up. Local / API key: never Down for missing AD."""
    if account_kind == "apikey":
        return "API key", "ok", "API key"
    if account_kind == "local":
        if ad and ad.get("found"):
            # Rare: local-classified but present in AD — still show AD status without inventing Down.
            status = "Locked" if ad.get("locked") else "Disabled" if ad.get("enabled") is False else "Enabled"
            if ad.get("enabled") is False:
                return "Disabled", "disabled", status
            if ad.get("locked") or ad.get("passwordExpired"):
                return "Down", "down", status
            return "Up", ("warn" if ad.get("level") == "warn" else "ok"), status
        return "Local", "ok", "Not in domain"
    if not ad or ad.get("found") is None:
        return ("Down" if cred_state == "FAILED" else "Unknown"), ("down" if cred_state == "FAILED" else "unknown"), "Unknown"
    if not ad.get("found"):
        return "Down", "down", "Not found"
    status = "Locked" if ad.get("locked") else "Disabled" if ad.get("enabled") is False else "Enabled"
    if ad.get("enabled") is False:
        return "Disabled", "disabled", status
    acc = ad.get("accountDaysLeft")
    if ad.get("locked") or ad.get("passwordExpired") or (acc is not None and acc < 0) or cred_state == "FAILED":
        return "Down", "down", status
    return "Up", ("warn" if ad.get("level") == "warn" else "ok"), status


def rows(view, extra, cred_rows, fmt):
    """view: ServiceAccountMonitor.view(); extra: monitor.result['extra'] (sam_lower -> evaluated); cred_rows: credstatus.build()."""
    out = {}
    for r in view.get("rows") or []:
        k = _sam(r.get("account")).lower()
        out[k] = {"ad": r, "names": [r.get("name")] if r.get("name") else [], "sources": ["Watched"], "purpose": r.get("purpose") or "",
                  "owner": r.get("owner") or "", "uses": set(), "pods": set(), "creds": []}
    for c in cred_rows or []:
        if (c.get("accountKind") or "") == "apikey" or not c.get("account"):
            continue  # API keys stay on credential status / Monitoring config — not Directory Service accounts
        k = _sam(c["account"]).lower()
        e = out.setdefault(k, {"ad": (extra or {}).get(k), "names": [], "sources": [], "purpose": "", "owner": "", "uses": set(), "pods": set(), "creds": []})
        if e["ad"] is None or e["ad"].get("found") is None:
            e["ad"] = (extra or {}).get(k) or e["ad"]
        e["names"].append(c.get("name"))
        e["sources"].append("Credential set")
        e["uses"].update(c.get("targets") or [])
        e["pods"].update(c.get("pods") or [])
        e["creds"].append(c)
    res = []
    for k, e in out.items():
        ad = e["ad"] or {}
        creds = e["creds"]
        ak = _kind_of(creds, ad)
        # Watched + explicitly not in AD + no domain credential use → Local (do not Down).
        # found is None = not polled yet → keep domain / Unknown.
        if ak == "domain" and ad.get("found") is False and "Watched" in e["sources"] and not any(
            DOMAIN_TARGETS.intersection(c.get("targets") or []) for c in creds
        ):
            if not creds or all((c.get("accountKind") or "local") == "local" for c in creds):
                ak = "local"
        state = "FAILED" if any(c.get("state") == "FAILED" for c in creds) else "OK" if any(c.get("state") == "OK" for c in creds) else None
        h, level, status = health(ad if ad else None, state, ak)
        last_ok = max([c["lastOkUnix"] for c in creds if c.get("lastOkUnix")] or [0]) or None
        show_ad = ak == "domain" and bool(ad.get("found"))
        exp = None
        if show_ad:
            exp = "Never expires" if ad.get("passwordNeverExpires") else fmt(_dt(ad.get("passwordExpiresUtc"))) if ad.get("passwordExpiresUtc") else None
        reasons = list(ad.get("reasons") or []) if show_ad else []
        if ak == "local" and not ad.get("found"):
            reasons = ["Local / appliance account — not checked in Active Directory."]
        for c in creds:
            if c.get("state") == "FAILED":
                reasons.append(f"Sign-in failed ({c.get('errorClass') or 'error'}) via {c.get('name')}.")
        res.append({"key": k, "account": ad.get("sam") or _sam((creds[0]["account"] if creds else None) or ad.get("account")) or k,
                    "displayName": ad.get("displayName") or "", "name": " · ".join(dict.fromkeys(n for n in e["names"] if n)) or ad.get("displayName") or k,
                    "source": " + ".join(dict.fromkeys(e["sources"])), "status": status, "health": h, "level": level,
                    "accountKind": ak,
                    "pwdLastSetCt": fmt(_dt(ad.get("pwdLastSetUtc"))) if show_ad else None,
                    "passwordExpires": exp, "passwordDaysLeft": ad.get("passwordDaysLeft") if show_ad else None,
                    "neverExpires": bool(ad.get("passwordNeverExpires")) if show_ad else False,
                    "lastLogonCt": fmt(_dt(ad.get("lastLogonUtc"))) if show_ad else None,
                    "lastBindCt": fmt(last_ok) if last_ok else None, "bindState": state, "usedBy": sorted(e["uses"]), "pods": sorted(e["pods"]),
                    "purpose": e["purpose"], "owner": e["owner"], "upn": (ad.get("upn") or "") if show_ad else "",
                    "badPwdCount": ad.get("badPwdCount") if show_ad else None,
                    "lockoutCt": fmt(_dt(ad.get("lockoutTimeUtc"))) if show_ad else None,
                    "accountExpiresCt": fmt(_dt(ad.get("accountExpiresUtc"))) if show_ad else None,
                    "accountDaysLeft": ad.get("accountDaysLeft") if show_ad else None, "reasons": reasons,
                    "credentialSets": [{"name": c.get("name"), "targets": c.get("targets") or [], "pods": c.get("pods") or [], "state": c.get("state"),
                                        "lastOkCt": fmt(c["lastOkUnix"]) if c.get("lastOkUnix") else None} for c in creds]})
    order = {"down": 0, "warn": 1, "unknown": 2, "disabled": 3, "ok": 4}
    res.sort(key=lambda r: (0 if r.get("accountKind") == "domain" else 1, order.get(r["level"], 5), r["account"].lower()))
    return res
