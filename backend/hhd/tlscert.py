"""Change the Hub's TLS certificate after deployment (Settings > Certificate, local administrators only).

The service account can't write <DataDir>\\tls, read LocalMachine\\My private keys or restart its own service, so:
  1. The Hub checks the chosen certificate (PowerShell collector TlsCertificate.ps1; a PFX is opened in memory only).
  2. It writes a request to <DataDir>\\tls\\requests (service: Modify, set up by the installer). For a PFX it also stages
     hub-cert.pem / hub-key.pem there (private ACL). The PFX password is used once, in memory; never stored or logged.
  3. It starts the "<service> Certificate" scheduled task (SYSTEM; the installer lets only the service SID run it), which
     runs deploy\\Set-NovaHubCertificate.ps1 -FromRequest: re-checks, swaps the PEM pair, restarts the service, waits up
     to 60 s for a healthy HTTPS answer and restores the previous certificate if there is none. It writes status.json.
  4. The Hub reads status.json and audits the outcome once.
"""
from __future__ import annotations

import hashlib
import base64
import binascii
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import subprocess
import uuid

from . import pwsh, x509

WARN_DAYS = 30
MAX_PFX = 100 * 1024
MAX_PEM_CERT = 64 * 1024
MAX_PEM_KEY = 16 * 1024
TERMINAL = ("applied", "rolledBack", "failed")
_HEX40 = re.compile(r"^[0-9A-F]{40}$")


def _now():
    return dt.datetime.now(dt.timezone.utc)


# --- paths ---------------------------------------------------------------------------------------------------------
def paths(ctx, env=None):
    env = os.environ if env is None else env
    data_root = os.path.dirname(os.path.normpath(ctx.hosting.data_dir or "")) or "."
    tls = os.path.join(data_root, "tls")
    return {"cert": env.get("HHD_TLS_CERT") or "", "key": env.get("HHD_TLS_KEY") or "", "dir": tls,
            "requests": os.path.join(tls, "requests"), "service": env.get("HHD_SERVICE_NAME") or "NovaHub"}


def task_name(service):
    return f"{service} Certificate"


# --- current certificate -------------------------------------------------------------------------------------------
def view(i: dict) -> dict:
    na = i["notAfter"]
    return {"subject": i["subject"], "issuer": i["issuer"], "sans": list(i.get("sans") or []),
            "notBefore": i["notBefore"].isoformat(), "notAfter": na.isoformat(), "thumbprint": i["thumbprint"],
            "selfSigned": bool(i["selfSigned"]), "daysLeft": int((na - _now()).total_seconds() // 86400)}


def current(p) -> dict:
    if not p["cert"]:
        return {"https": False, "certificate": None}
    try:
        certs = x509.read_pem_file(p["cert"])
    except (OSError, ValueError):
        return {"https": True, "certificate": None, "error": "The certificate file can't be read."}
    if not certs:
        return {"https": True, "certificate": None, "error": "No certificate in the file."}
    return {"https": True, "certificate": view(certs[0]), "chainLength": len(certs)}


def self_signed_sha256() -> str | None:
    """SHA-256 of the Hub's own certificate when it is self-signed, so a Relay can be told to accept exactly that one."""
    path = os.environ.get("HHD_TLS_CERT")
    if not path:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            ders = x509.pem_certs(f.read())
        return hashlib.sha256(ders[0]).hexdigest() if ders and x509.cert_info(ders[0])["selfSigned"] else None
    except (OSError, ValueError, IndexError, KeyError):
        return None


# --- checks ----------------------------------------------------------------------------------------------------------
def host_names(request=None) -> dict:
    h = socket.gethostname()
    try:
        f = socket.getfqdn() or h
    except OSError:
        f = h
    a = ""
    if request is not None:
        a = (request.url.hostname or "").strip().lower()
        if a in ("localhost",) or _is_ip(a):
            a = ""
    return {"host": h, "fqdn": f, "address": a}


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def san_match(sans, name) -> bool:
    """name in the SANs; '*.corp.example' covers exactly one extra label."""
    n = (name or "").strip().rstrip(".").lower()
    if not n:
        return False
    for s in sans or []:
        s = str(s)
        if s.upper().startswith("IP:"):
            if s[3:].strip().lower() == n:
                return True
            continue
        d = s[4:] if s.upper().startswith("DNS:") else s
        d = d.strip().rstrip(".").lower()
        if d == n:
            return True
        if d.startswith("*.") and "." in n and n.split(".", 1)[1] == d[2:] and n.split(".", 1)[0]:
            return True
    return False


def _parse_time(v):
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)
    s = str(v).strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)                # .NET "o" has 7 fraction digits
    t = dt.datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def evaluate(info: dict, names: dict, now=None) -> list[dict]:
    """[{id,label,level,detail}], level ok|warn|error. Any error blocks the change; warnings don't.
    Same rules as Get-HubCertChecks in deploy\\NovaHub.Tls.ps1 (plus the browser address)."""
    now = now or _now()
    sans = info.get("sans") or []
    out = []

    def add(i, label, level, detail):
        out.append({"id": i, "label": label, "level": level, "detail": detail})

    host, fqdn, addr = names.get("host") or "", names.get("fqdn") or "", names.get("address") or ""
    fq, hn = san_match(sans, fqdn), san_match(sans, host)
    ad = san_match(sans, addr) if addr else False
    add("fqdn", "FQDN", "ok" if fq else ("warn" if (hn or ad) else "error"), fqdn)
    if host and host.lower() != fqdn.lower():
        add("host", "Host name", "ok" if hn else "warn", host)
    if addr and addr not in (fqdn.lower(), host.lower()):
        add("address", "Browser address", "ok" if ad else "warn", addr)
    nb, na = _parse_time(info["notBefore"]), _parse_time(info["notAfter"])
    days = int((na - now).total_seconds() // 86400)
    add("expiry", "Expires", "error" if (na <= now or nb > now) else ("warn" if days <= WARN_DAYS else "ok"),
        f"{na:%Y-%m-%d} ({days} d)")
    has_key, alg = bool(info.get("hasPrivateKey")), info.get("keyAlgorithm") or ""
    matches = info.get("keyMatches", True)
    if not has_key:
        add("key", "Private key", "error", "missing")
    elif alg != "RSA":
        add("key", "Private key", "error", f"{alg or 'unknown'} (RSA required)")
    elif not matches:
        add("key", "Private key", "error", "does not match")
    else:
        add("key", "Private key", "ok", "RSA")
    sa = bool(info.get("serverAuth"))
    add("eku", "Server Authentication", "ok" if sa else "error", "yes" if sa else "missing")
    if "chainTrusted" in info:
        tr = bool(info.get("chainTrusted"))
        add("chain", "Chain", "ok" if tr else "warn",
            "trusted" if tr else "untrusted: " + ", ".join(str(s) for s in (info.get("chainStatus") or [])))
    return out


def can_apply(checks) -> bool:
    return not any(c["level"] == "error" for c in checks)


def public_cert(info: dict) -> dict:
    keep = ("subject", "issuer", "sans", "notBefore", "notAfter", "thumbprint", "friendlyName", "selfSigned",
            "hasPrivateKey", "keyAlgorithm", "serverAuth", "chainTrusted", "chainStatus")
    return {k: info.get(k) for k in keep if k in info}


# --- input -----------------------------------------------------------------------------------------------------------
class Choice:
    __slots__ = ("source", "thumbprint", "pfx_b64", "password", "pem_cert", "pem_key")

    def __init__(self, source, thumbprint=None, pfx_b64=None, password=None, pem_cert=None, pem_key=None):
        self.source, self.thumbprint, self.pfx_b64, self.password = source, thumbprint, pfx_b64, password
        self.pem_cert, self.pem_key = pem_cert, pem_key

    def __repr__(self):                                  # never show the PFX or its password
        return f"Choice(source={self.source!r}, thumbprint={self.thumbprint!r})"


def parse_choice(b) -> tuple[Choice | None, str | None]:
    src = (b.str("source") or "").lower()
    if src == "pem":  # Rocky: PEM certificate chain + unencrypted RSA key, checked in tlsvalidate
        cert, key = b.str("certificate") or "", b.str("key") or ""
        if not cert.strip() or not key.strip():
            return None, "Choose a PEM certificate and key."
        if len(cert.encode("utf-8")) > MAX_PEM_CERT or len(key.encode("utf-8")) > MAX_PEM_KEY:
            return None, "The certificate or key file is too large."
        return Choice("pem", pem_cert=cert, pem_key=key), None
    if src == "store":
        t = re.sub(r"[^0-9A-Fa-f]", "", b.str("thumbprint") or "").upper()
        if not _HEX40.match(t):
            return None, "Pick a certificate."
        return Choice("store", thumbprint=t), None
    if src == "pfx":
        raw = b.str("pfx") or ""
        if "," in raw[:100] and raw.startswith("data:"):
            raw = raw.split(",", 1)[1]
        try:
            data = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            return None, "Not a PFX file."
        if not data:
            return None, "Choose a PFX file."
        if len(data) > MAX_PFX:
            return None, "The PFX file is too large."
        pw = b.get("password")
        if pw is not None and not isinstance(pw, str):
            return None, "Invalid password."
        if pw and len(pw) > 512:
            return None, "Invalid password."
        return Choice("pfx", pfx_b64=base64.b64encode(data).decode("ascii"), password=pw or ""), None
    return None, "Choose a source."


def scrub(msg, choice: Choice | None) -> str:
    m = str(msg or "")
    if choice is not None and choice.password and choice.password in m:
        m = m.replace(choice.password, "***")
    return m[:500]


# --- PowerShell side (patched in tests) ------------------------------------------------------------------------------
def _ps(request: dict, timeout=60):
    return pwsh.run(pwsh.collector("TlsCertificate.ps1"), request, timeout=timeout)


def store_list():
    obj, e = _ps({"action": "list"})
    if e or (obj or {}).get("error"):
        return None, e or obj["error"]
    return [public_cert(c) for c in (obj.get("certificates") or [])], None


def inspect(choice: Choice):
    req = {"action": "inspect", "source": choice.source}
    if choice.source == "store":
        req["thumbprint"] = choice.thumbprint
    else:
        req.update(pfx=choice.pfx_b64, password=choice.password)
    obj, e = _ps(req)
    if e or (obj or {}).get("error"):
        return None, scrub(e or obj["error"], choice)
    return obj.get("certificate"), None


def stage(choice: Choice, thumbprint, out_dir):
    obj, e = _ps({"action": "stage", "pfx": choice.pfx_b64, "password": choice.password, "thumbprint": thumbprint,
                  "outDir": out_dir})
    if e or (obj or {}).get("error"):
        return scrub(e or obj["error"], choice)
    return None


def _schtasks(args, timeout=30):
    if os.name != "nt":
        return 1, "Needs Windows."
    try:
        p = subprocess.run(["schtasks.exe", *args], capture_output=True, text=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode, (p.stdout or p.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as ex:
        return 1, str(ex)


def task_exists(service) -> bool:
    return _schtasks(["/Query", "/TN", task_name(service)])[0] == 0


def run_task(service):
    code, out = _schtasks(["/Run", "/TN", task_name(service)])
    return None if code == 0 else (out or f"schtasks exit {code}")[:300]


# --- request / status files -------------------------------------------------------------------------------------------
def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            v = json.load(fh)
        return v if isinstance(v, dict) else None
    except (OSError, ValueError):
        return None


def _write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    os.replace(tmp, path)


def read_status(p):
    return _read_json(os.path.join(p["requests"], "status.json"))


def busy(p, now=None) -> bool:
    s = read_status(p)
    if not s or s.get("state") in TERMINAL:
        return False
    try:
        at = _parse_time(s.get("updatedAt") or s.get("requestedAt"))
    except (TypeError, ValueError):
        return False
    return ((now or _now()) - at).total_seconds() < 300


def _clean_staged(p):
    for f in ("hub-cert.pem", "hub-key.pem", "request.json"):
        try:
            os.remove(os.path.join(p["requests"], f))
        except FileNotFoundError:
            pass


def submit(p, choice: Choice, cert: dict, actor: str):
    """Stage + request + start the task. Returns (status dict, error, http status)."""
    if not os.path.isdir(p["requests"]):
        return None, "Certificate changes aren't set up on this server. Upgrade Nova Hub.", 409
    if not task_exists(p["service"]):
        return None, f"The scheduled task '{task_name(p['service'])}' is missing. Upgrade Nova Hub.", 409
    if busy(p):
        return None, "A certificate change is already running.", 409
    _clean_staged(p)
    tp = cert["thumbprint"].upper()
    if choice.source == "pfx":
        e = stage(choice, tp, p["requests"])
        if e:
            _clean_staged(p)
            return None, e, 400
    now = _now().isoformat()
    req = {"id": uuid.uuid4().hex, "source": choice.source, "thumbprint": tp, "subject": cert.get("subject", ""),
           "requestedBy": actor, "requestedAt": now}
    _write_json(os.path.join(p["requests"], "request.json"), req)
    st = {"id": req["id"], "state": "queued", "source": choice.source, "thumbprint": tp, "requestedBy": actor,
          "requestedAt": now, "updatedAt": now, "message": ""}
    _write_json(os.path.join(p["requests"], "status.json"), st)
    e = run_task(p["service"])
    if e:
        _clean_staged(p)
        st.update(state="failed", message="The certificate task didn't start.", updatedAt=_now().isoformat())
        _write_json(os.path.join(p["requests"], "status.json"), st)
        return None, f"The certificate task didn't start: {e}", 500
    return st, None, 202


def audit_outcome(p, identity):
    """Audit a finished change once (also one made from the console). Returns the status."""
    s = read_status(p)
    if not s or s.get("state") not in TERMINAL or s.get("audited"):
        return s
    action = {"applied": "tls.changed", "rolledBack": "tls.rolledback"}.get(s["state"], "tls.failed")
    detail = (f"{s.get('source', '')} {s.get('thumbprint', '')}"
              + (f" (previous {s['previousThumbprint']})" if s.get("previousThumbprint") else "")
              + (f": {s['message']}" if s.get("message") else ""))
    identity.audit(s.get("requestedBy") or "console", action, s.get("subject") or "TLS certificate", detail.strip()[:1500])
    s["audited"] = True
    try:
        _write_json(os.path.join(p["requests"], "status.json"), s)
    except OSError:
        pass
    return s


def status_view(s):
    if not s:
        return None
    keep = ("id", "state", "source", "thumbprint", "previousThumbprint", "subject", "requestedBy", "requestedAt",
            "updatedAt", "message")
    return {k: s.get(k) for k in keep if k in s}
