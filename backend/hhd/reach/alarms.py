"""Alarm evaluation (infra + capacity -> observations), editable thresholds, poller credential."""
from __future__ import annotations

import json
import os
import sys

from ..security.secrets import dpapi_unprotect
from .alarm_store import obs as _obs
from .core import AV_ERR, AV_NOTCONN, AV_OK, DOWN, WARN, level_from_status, rank, worst
from .infra import K_ESX, K_VC

KIND_POD, KIND_LICENSE, KIND_MACHINE, KIND_POOL, KIND_FARM = "pod", "license", "machine", "pool", "farm"
KIND_RDS, KIND_DATASTORE, KIND_POLLER = "rds-host", "datastore", "poller"


def scope_of(pod_id, kind):
    return pod_id + "|" + kind


def alarming(level):
    return level in (WARN, DOWN)


def new_obs(pod_id, pod_name, category, kind, object_id, object_name, code, level, message):
    return _obs("|".join([pod_id, kind, object_id, code]), scope_of(pod_id, kind), pod_id, pod_name, category, kind, object_id, object_name, code, level, message)


def _word(status, level):
    return status.replace("_", " ").lower() if status and status.strip() else ("down" if level == DOWN else "warning")


def _state(s):
    return "problem" if not s or not s.strip() else s.replace("_", " ").lower()


def singular(label: str) -> str:
    if label.endswith("ies"):
        return label[:-3] + "y"
    if label.endswith("ses"):
        return label[:-2]
    if label.endswith("s") and not label.endswith("ss"):
        return label[:-1]
    return label


def _days(d):
    return f"expired {-d} day{'' if d == -1 else 's'} ago" if d < 0 else f"expires in {d} day{'' if d == 1 else 's'}"


def _pct(v):
    s = f"{v:.1f}"
    return s[:-2] if s.endswith(".0") else s


def evaluate(infra, capacity, options):
    out, covered = [], set()
    if infra is not None:
        _infra(infra, out, covered)
    if capacity is not None:
        _capacity(capacity, options, out, covered)
    merged, order = {}, []
    for o in out:
        k = o["key"]
        if k not in merged:
            merged[k] = o
            order.append(k)
        elif rank(o["level"]) > rank(merged[k]["level"]):
            merged[k] = o
    return [merged[k] for k in order], covered


def _infra(pod, out, covered):
    pid, name = pod["podId"], pod["podName"]
    covered.add(scope_of(pid, KIND_POD))
    secs = pod["sections"]
    if secs and all(s["availability"] == AV_ERR for s in secs):
        out.append(new_obs(pid, name, "Pod", KIND_POD, pid, name, "unreachable", DOWN,
                           f"Pod {name} not reachable: {secs[0]['note'] or 'no monitor endpoint answered'}"))
    for s in secs:
        if s["availability"] != AV_OK:
            continue
        covered.add(scope_of(pid, s["kind"]))
        for r in s["rows"]:
            oid = r["id"] or r["name"]
            cert_bad = alarming(r.get("certLevel"))
            lvl = worst(level_from_status(r["status"]), worst([x["level"] for x in (r.get("subs") or [])])) if cert_bad else r["level"]
            if alarming(lvl):
                detail = "" if not r.get("detail") or not r["detail"].strip() else " - " + r["detail"]
                out.append(new_obs(pid, name, s["label"], s["kind"], oid, r["name"], "status", lvl,
                                   f"{singular(s['label'])} {r['name']}: {_word(r['status'], lvl)}{detail}"))
            for metric, ld in (r.get("load") or {}).items():
                if ld and alarming(ld.get("level")):
                    word = "CPU" if metric == "cpu" else "Memory"
                    out.append(new_obs(pid, name, s["label"], s["kind"], oid, r["name"], metric, ld["level"],
                                       f"{singular(s['label'])} {r['name']}: {word} {ld['value']:g}% "
                                       f"(at or above {ld['limit']:g}% for {ld['samples']} samples in a row)"))
            hw = r.get("hardware")  # hardware sensors from the vCenter read (ESXi only); one alarm per host, worst sensor
            if hw and s["kind"] == K_ESX and alarming(hw.get("level")):
                bad = [x for x in hw.get("sensors") or [] if alarming(x.get("level"))]
                names = ", ".join(f"{x['name']} {x['state']}" for x in bad[:6]) + (f" and {len(bad) - 6} more" if len(bad) > 6 else "")
                out.append(new_obs(pid, name, s["label"], s["kind"], oid, r["name"], "hardware", hw["level"],
                                   f"ESXi host {r['name']}: hardware {names} (vCenter read)"))
            if s["kind"] == K_VC and (r.get("direct") or {}).get("stopped"):  # one alarm per vCenter while its sign-in stays refused
                out.append(new_obs(pid, name, s["label"], s["kind"], oid, r["name"], "vc-direct", WARN,
                                   f"vCenter {r['name']}: read-only sign-in refused, hardware reads stopped after 10 attempts. Fix the credential set, then Read now"))
            ome = r.get("ome")  # Dell OME health for this host (one alarm, the OME status)
            if ome and ome.get("state") == "ok" and s["kind"] == K_ESX and alarming(ome.get("level")):
                tag = "" if not ome.get("serviceTag") else f", service tag {ome['serviceTag']}"
                out.append(new_obs(pid, name, s["label"], s["kind"], oid, r["name"], "ome", ome["level"],
                                   f"ESXi host {r['name']}: Dell OME {ome.get('status') or 'problem'}{tag}"))
            if cert_bad:
                when = _days(r["certDaysLeft"]) if r.get("certDaysLeft") is not None else (r.get("certNote") or "certificate problem")
                cn = r.get("certNote") or ""
                if r.get("certDaysLeft") is not None and "not valid" in cn.lower():
                    when = f"{cn[12:] if cn.lower().startswith('certificate ') else cn} · {when}"
                at = "" if r.get("certExpiresCt") is None else f" ({r['certExpiresCt']})"
                out.append(new_obs(pid, name, "Certificate", s["kind"], oid, r["name"], "cert", r["certLevel"],
                                   f"{singular(s['label'])} {r['name']} certificate {when}{at}"))
    lic = pod.get("license")
    if lic and lic["availability"] == AV_OK:
        covered.add(scope_of(pid, KIND_LICENSE))
        if alarming(lic["level"]):
            when = _days(lic["daysLeft"]) if lic.get("daysLeft") is not None else (lic.get("note") or lic.get("health") or "needs attention")
            at = "" if lic.get("expiresCt") is None else f" ({lic['expiresCt']})"
            out.append(new_obs(pid, name, "License", KIND_LICENSE, "license", "Horizon license", "expiry", lic["level"], f"Horizon license {when}{at}"))


def _readable(lst):
    ok = lst["availability"] == AV_OK
    return ok, ok and not lst["truncated"]


def _capacity(pod, options, out, covered):
    if pod["availability"] == AV_NOTCONN:
        return
    pid, name = pod["podId"], pod["podName"]
    ignore = {x.lower() for x in (options.IgnoreFlags or [])}
    mml = (options.MachineMinLevel or "").strip().lower()
    min_rank = 10**9 if not mml else rank(mml)

    ok, clr = _readable(pod["problemMachines"])
    if ok:
        if clr:
            covered.add(scope_of(pid, KIND_MACHINE))
        for m in pod["problemMachines"]["items"]:
            if not alarming(m["level"]) or rank(m["level"]) < min_rank:
                continue
            where = "" if m.get("pool") is None else f" in Pool {m['pool']}"
            out.append(new_obs(pid, name, "Machine", KIND_MACHINE, m["id"], m["name"], "state", m["level"], f"Machine {m['name']}{where}: {_state(m.get('state'))}"))
    for key, kind, cat in (("pools", KIND_POOL, "Pool"), ("farms", KIND_FARM, "Farm")):
        ok, clr = _readable(pod[key])
        if not ok:
            continue
        if clr:
            covered.add(scope_of(pid, kind))
        for p in pod[key]["items"]:
            for f in p["flags"]:
                if not alarming(f["level"]) or f["code"].lower() in ignore:
                    continue
                extra = ": " + p["lastError"] if f["code"] == "provisioning-error" and (p.get("lastError") or "").strip() else ""
                out.append(new_obs(pid, name, cat, kind, p["id"], p["name"], f["code"], f["level"], f"{cat} {p['name']}: {f['label']}{extra}"))
    ok, clr = _readable(pod["rdsHosts"])
    if ok:
        if clr:
            covered.add(scope_of(pid, KIND_RDS))
        for h in pod["rdsHosts"]["items"]:
            for f in h["flags"]:
                if not alarming(f["level"]) or f["code"].lower() in ignore:
                    continue
                farm = "" if h.get("farm") is None else f" (Farm {h['farm']})"
                out.append(new_obs(pid, name, "RDS host", KIND_RDS, h["id"], h["name"], f["code"], f["level"], f"RDS host {h['name']}{farm}: {f['label']}"))
    ok, clr = _readable(pod["datastores"])
    if ok:
        if clr:
            covered.add(scope_of(pid, KIND_DATASTORE))
        for d in pod["datastores"]["items"]:
            if not alarming(d["level"]):
                continue
            free = f"{_pct(d['freePercent'])}% free" if d.get("freePercent") is not None else _word(d.get("status"), d["level"])
            vc = "" if d.get("vCenter") is None else f" ({d['vCenter']})"
            out.append(new_obs(pid, name, "Datastore", KIND_DATASTORE, d["id"], d["name"], "free-space", d["level"], f"Datastore {d['name']}{vc}: {free}"))


# ---------------------------------------------------------------- thresholds
_TKEYS = [("certWarnDays", "CertWarnDays", int), ("licenseWarnDays", "LicenseWarnDays", int), ("expiryCriticalDays", "ExpiryCriticalDays", int), ("datastoreFreePercentMin", "DatastoreFreePercentMin", float),
          ("poolAvailablePercentMin", "PoolAvailablePercentMin", float), ("rdsHostLoadPercentMax", "RdsHostLoadPercentMax", float),
          ("rdsHostCpuPercentMax", "RdsHostCpuPercentMax", float), ("rdsHostMemoryPercentMax", "RdsHostMemoryPercentMax", float),
          ("serverCpuWarnPercent", "ServerCpuWarnPercent", float), ("serverCpuCriticalPercent", "ServerCpuCriticalPercent", float),
          ("serverMemoryWarnPercent", "ServerMemoryWarnPercent", float), ("serverMemoryCriticalPercent", "ServerMemoryCriticalPercent", float),
          ("sustainSamples", "SustainSamples", int)]
_TDEFAULTS = {"ServerCpuWarnPercent": 80.0, "ServerCpuCriticalPercent": 90.0, "ServerMemoryWarnPercent": 80.0, "ServerMemoryCriticalPercent": 90.0,
              "SustainSamples": 3, "RdsHostCpuPercentMax": 90.0, "RdsHostMemoryPercentMax": 90.0}


def validate_thresholds(t: dict) -> list:
    e = []
    rng = lambda v, a, b: v == v and a <= v <= b  # noqa: E731  (NaN check)
    if not 1 <= t["certWarnDays"] <= 365:
        e.append("Certificate warning must be 1-365 days.")
    if not 1 <= t["licenseWarnDays"] <= 365:
        e.append("License warning must be 1-365 days.")
    if not 1 <= t["expiryCriticalDays"] <= 365:
        e.append("Expiry critical must be 1-365 days.")
    elif 1 <= t["certWarnDays"] <= 365 and 1 <= t["licenseWarnDays"] <= 365 and t["expiryCriticalDays"] > min(t["certWarnDays"], t["licenseWarnDays"]):
        e.append("Expiry critical days can't be more than the certificate or license warning days.")
    if not rng(t["datastoreFreePercentMin"], 0, 100):
        e.append("Datastore free space must be 0-100%.")
    if not rng(t["poolAvailablePercentMin"], 0, 100):
        e.append("Pool available capacity must be 0-100%.")
    if not rng(t["rdsHostLoadPercentMax"], 1, 100):
        e.append("RDS host load must be 1-100%.")
    if not rng(t["rdsHostCpuPercentMax"], 1, 100):
        e.append("RDS host CPU must be 1-100%.")
    if not rng(t["rdsHostMemoryPercentMax"], 1, 100):
        e.append("RDS host memory must be 1-100%.")
    for what, w, c in (("CPU", "serverCpuWarnPercent", "serverCpuCriticalPercent"), ("Memory", "serverMemoryWarnPercent", "serverMemoryCriticalPercent")):
        if not (rng(t[w], 1, 100) and rng(t[c], 1, 100)):
            e.append(f"Server {what.lower()} must be 1-100%.")
        elif t[w] >= t[c]:
            e.append(f"Server {what.lower()} amber must be below red.")
    if not 2 <= t["sustainSamples"] <= 20:
        e.append("Sustained samples must be 2-20 (one sample never raises an alarm).")
    return e


# Certificates > 30 days healthy, <= 30 amber, <= 7 or expired red.
OLD_CERT_WARN, OLD_CRIT, NEW_CERT_WARN, NEW_CRIT = 60, 30, 30, 7


class ThresholdService:
    SETTING = "thresholds"

    def __init__(self, reach, store, clock):
        self.reach, self.store, self.clock = reach, store, clock
        t = reach.Thresholds
        if int(getattr(t, "CertWarnDays", 0)) == OLD_CERT_WARN and int(getattr(t, "ExpiryCriticalDays", 0)) == OLD_CRIT:
            t.CertWarnDays, t.ExpiryCriticalDays = NEW_CERT_WARN, NEW_CRIT  # an older appsettings.json still carries the previous defaults 60/30
        self._defaults = self._view_of(reach.Thresholds)
        self._load_saved()

    @staticmethod
    def _view_of(t):
        return {k: typ(getattr(t, p, _TDEFAULTS.get(p))) for k, p, typ in _TKEYS}

    @property
    def defaults(self):
        return dict(self._defaults)

    @property
    def effective(self):
        return self._view_of(self.reach.Thresholds)

    def get(self, can_edit):
        saved = self.store.get_setting(self.SETTING)
        return {"effective": self.effective, "defaults": self.defaults, "overridden": saved is not None, "updatedBy": saved[1] if saved else None,
                "updatedCt": self.clock.format(saved[2]) if saved else None, "canEdit": can_edit}

    def update(self, body, by):
        cur = self.effective
        nxt = {}
        for k, _p, typ in _TKEYS:
            v = body.get(k) if body is not None else None
            nxt[k] = cur[k] if v is None else typ(v)
        errors = validate_thresholds(nxt)
        if errors:
            return errors
        self.store.set_setting(self.SETTING, json.dumps(nxt, separators=(",", ":")), by, self.clock.utc_now())
        self._apply(nxt)
        return []

    def reset(self):
        self.store.delete_setting(self.SETTING)
        self._apply(self._defaults)

    def _apply(self, t):
        for k, p, typ in _TKEYS:
            setattr(self.reach.Thresholds, p, typ(t[k]))

    def _load_saved(self):
        saved = self.store.get_setting(self.SETTING)
        if not saved:
            return
        try:
            v = json.loads(saved[0])
            lower = {str(k).lower(): x for k, x in v.items()}
            cur = self.effective
            t = {k: typ(lower[k.lower()]) if k.lower() in lower else cur[k] for k, _p, typ in _TKEYS}
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        if not validate_thresholds(t):
            self._apply(t)


# ---------------------------------------------------------------- poller credential
ALARM_ENTROPY = b"NovaHub.AlarmPoller.v1"  # DPAPI entropy: changing it makes saved secrets unreadable


class AlarmCredential:
    def __init__(self, domain, username, password, source):
        self.domain, self.username, self.password, self.source = domain, username, password, source

    @property
    def account(self):
        return self.username if not self.domain.strip() else self.domain + "\\" + self.username

    def __repr__(self):
        return f"{self.account} ({self.source})"


class ConfiguredAlarmCredentialSource:
    def __init__(self, alarm_options, env=None):
        self.o = alarm_options.Poller
        self.env = env or os.environ.get

    def resolve(self):
        user = (self.o.Username or "").strip()
        domain = (self.o.Domain or "").strip()
        if not domain and "\\" in user:
            domain, user = user.split("\\", 1)
        if not user:
            return None, "No service credential is configured (Reach:Alarms:Poller:Username is empty), so the alarm poller is off."
        if (self.o.PasswordFile or "").strip():
            path = os.path.expandvars(self.o.PasswordFile.strip())
            if not os.path.isfile(path):
                return None, f"The poller password file was not found ({path})."
            if sys.platform != "win32":
                return None, "The DPAPI password file can only be read on Windows."
            with open(path, "rb") as fh:
                pwd = dpapi_unprotect(fh.read(), ALARM_ENTROPY)
            if pwd is None:
                return None, "The poller password file could not be decrypted on this server (re-run Set-NovaHubAlarmCredential.ps1)."
            pwd = pwd.rstrip("\r\n")
            if pwd:
                return AlarmCredential(domain, user, pwd, "DPAPI file"), None
        env_name = (self.o.PasswordEnvironmentVariable or "").strip()
        if env_name:
            ev = self.env(env_name)
            if ev:
                return AlarmCredential(domain, user, ev, "environment"), None
        if self.o.Password:
            return AlarmCredential(domain, user, self.o.Password, "config"), None
        return None, f"No password is configured for the poller account {domain + chr(92) if domain else ''}{user}, so the alarm poller is off."
