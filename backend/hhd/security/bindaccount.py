"""Each AD domain names a bind account: a reference to a credential already saved in Hub (a credential set, a monitored
component's own account, or the configured Horizon poller account). Only the reference is stored; the password is read when an AD
lookup runs and is handed to AdProbe.ps1 on stdin. Nothing here logs or returns a password."""
from __future__ import annotations

import logging
import re

log = logging.getLogger("hhd.bindaccount")
REF_RE = re.compile(r"^(set:\d+|component:\d+|poller)$")
REQUIRED = "Bind account required"


def clean_ref(v) -> str:
    s = str(v or "").strip().lower()
    return s if REF_RE.match(s) else ""


def split_user(account: str, netbios: str = "") -> tuple[str, str]:
    """('DOMAIN', 'user') for DOMAIN\\user or a bare name; ('', 'user@dns') for a UPN."""
    a = (account or "").strip()
    if "\\" in a:
        d, u = a.split("\\", 1)
        return d.strip(), u.strip()
    if "@" in a:
        return "", a
    return (netbios or "").strip(), a


def bind_name(account: str, netbios: str = "") -> str:
    d, u = split_user(account, netbios)
    return f"{d}\\{u}" if d else u


def _norm_domain(v) -> str:
    """'Corp.example.' -> 'corp.example'; 'CORP\\user' -> 'corp'; 'user@corp.example' -> 'corp.example';
    'DC=corp,DC=example' -> 'corp.example'."""
    s = str(v or "").strip()
    if "\\" in s:
        s = s.split("\\", 1)[0]
    elif "@" in s:
        s = s.split("@", 1)[1]
    if "dc=" in s.lower():
        s = ".".join(p.split("=", 1)[1].strip() for p in s.split(",") if p.strip().lower().startswith("dc="))
    return s.strip().strip(".").lower()


def _names(d) -> set:
    return {n for n in (_norm_domain(d.get(k)) for k in ("netbios", "dnsDomain", "name", "baseDn")) if n}


class BindAccounts:
    def __init__(self, components_store, component_dir, alarm_credentials, domains):
        self.store, self.dir, self.poller, self._domains = components_store, component_dir, alarm_credentials, domains

    # ---------------------------------------------------------------- choices (no secrets)
    def options(self) -> list[dict]:
        out = []
        try:
            for s in self.store.list_sets() if self.store is not None else []:
                if s.get("kind", "account") == "account":
                    out.append({"ref": f"set:{s['id']}", "label": f"{s['name']} ({s['username']})", "account": s["username"],
                                "source": "Credential set", "hasPassword": s["hasPassword"]})
            for m in self.store.list() if self.store is not None else []:
                if (m.get("username") or "").strip() and m.get("credentialSetId") is None:
                    out.append({"ref": f"component:{m['id']}", "label": f"{m['username']} ({m['name']})", "account": m["username"],
                                "source": "Monitored component", "hasPassword": m["hasPassword"]})
        except Exception as e:  # noqa: BLE001
            log.debug("Saved credentials unreadable: %s", e)
        try:
            cred, _ = self.poller.resolve() if self.poller is not None else (None, None)
        except Exception:  # noqa: BLE001
            cred = None
        if cred is not None:
            out.append({"ref": "poller", "label": f"{cred.account} (Horizon poller account)", "account": cred.account, "source": "Configuration",
                        "hasPassword": True})
        return out

    def describe(self, ref) -> dict | None:
        r = clean_ref(ref)
        return next((o for o in self.options() if o["ref"] == r), None) if r else None

    # ---------------------------------------------------------------- secrets (server side only)
    def resolve(self, ref):
        """((account, password, label), None) or (None, why). The password is never logged."""
        r = clean_ref(ref)
        if not r:
            return None, REQUIRED
        try:
            if r == "poller":
                cred, why = self.poller.resolve()
                return ((cred.account, cred.password, "Horizon poller account"), None) if cred is not None else (None, why)
            kind, num = r.split(":", 1)
            if kind == "set":
                s = self.store.get_set(int(num))
                if s is None:
                    return None, "The bind account's credential set was removed. Pick another bind account."
                got, note = self.dir.credential_for({"credentialSetId": s["id"]})
            else:
                m = self.store.get(int(num))
                if m is None:
                    return None, "The bind account's monitored component was removed. Pick another bind account."
                got, note = self.dir.credential_for({**m, "credentialSetId": None})
        except Exception as e:  # noqa: BLE001
            return None, f"The bind account can't be read ({type(e).__name__})."
        return (got, None) if got else (None, note or "No password is saved for the bind account.")

    # ---------------------------------------------------------------- domains
    def domains(self) -> list[dict]:
        try:
            return list(self._domains() or [])
        except Exception:  # noqa: BLE001
            return []

    def domain_for(self, hint) -> dict | None:
        """The AD domain for a DNS name, NetBIOS name, base DN or a DOMAIN\\user / user@dns hint. Case-insensitive, trailing dot
        ignored; 'Corp.example.', 'CORP' and 'DC=corp,DC=example' all find the CORP / corp.example domain. Falls back to the default domain (or the only one) when nothing matches."""
        ds = self.domains()
        default = next((d for d in ds if d.get("isDefault")), ds[0] if len(ds) == 1 else (ds[0] if ds else None))
        h = _norm_domain(hint)
        if not h:
            return default
        for d in ds:
            if h in _names(d):
                return d
        first = h.split(".")[0]
        for d in ds:
            if first and first in {n.split(".")[0] for n in _names(d)}:
                return d
        return default

    def for_domain(self, hint):
        """(cred, domain, None) or (None, domain|None, why) for an AD lookup against `hint` (DNS or NetBIOS name)."""
        d = self.domain_for(hint)
        if d is None:
            return None, None, f"{REQUIRED}: add {hint or 'the domain'} under Settings › Access control › Domains and pick its bind account."
        if not d.get("enabled", True):
            return None, d, f"AD domain {d['netbios']} is turned off."
        if not clean_ref(d.get("bindRef")):
            return None, d, f"{REQUIRED} for {d['netbios']}. AD polling for it is off until one is set."
        cred, why = self.resolve(d["bindRef"])
        return (cred, d, None) if cred else (None, d, f"{d['netbios']} bind account: {why}")

    def users_of(self, ref) -> list[str]:
        r = clean_ref(ref)
        return [d["netbios"] for d in self.domains() if r and clean_ref(d.get("bindRef")) == r]


class BoundAdRunner:
    """Wraps the AdProbe runner: adds the domain's bind account to the stdin request, or refuses when the domain has none."""

    def __init__(self, inner, binds: BindAccounts):
        self.inner, self.binds = inner, binds

    @property
    def timeout(self):
        return getattr(self.inner, "timeout", None)

    def __call__(self, request: dict) -> dict:
        cred, d, why = self.binds.for_domain(request.get("domain"))
        if cred is None:
            return {"ok": False, "errorType": "BindAccountRequired", "error": why, "identity": None}
        dom, user = split_user(cred[0], (d or {}).get("netbios") or "")
        req = dict(request)
        if d and (not req.get("domain") or _norm_domain(req["domain"]) not in _names(d)):
            req["domain"] = d.get("dnsDomain") or d.get("netbios")  # the bind account only ever goes to its own domain's DCs
        req["credential"] = {"user": user, "domain": dom, "password": cred[1]}
        r = self.inner(req)
        if isinstance(r, dict) and not r.get("identity"):
            r = {**r, "identity": bind_name(cred[0], (d or {}).get("netbios") or "")}
        return r
