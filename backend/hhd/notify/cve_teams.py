"""A Teams message for each new CVE that hits a monitored component (Settings › Monitoring › Teams › Compliance).

- Off by default. While the rule is Disabled, or the first time it runs, every CVE that already hits is recorded without a message,
  so turning it on never floods the channel; only a CVE that starts to hit afterwards is sent.
- One message per CVE: what it is, severity / exploited, the components it hits (grouped by type), the fix, and reference links
  (NVD, CVE record, CISA KEV, vendor advisory, the Hub page).
- Severity: Critical = exploited (CISA KEV) or CVSS 9.0 and above; Warning = the rest. Scope limits it to named components or pods.
- At most MAX_PER_RUN per run (every 5 minutes), the rest follow. A rejected post is retried on the next run, 3 tries."""
from __future__ import annotations

import json
import logging
import re
import threading
from urllib.parse import quote

from ..compliance import cves as C
from ..compliance import versions as V
from .teams_rules import RULE_CVE, in_scope, severity_ok

log = logging.getLogger(__name__)

STATE_SETTING = "teams_cve_watch"
MAX_PER_RUN = 10
MAX_TRIES = 3
NAMES_PER_TYPE = 8
NVD = "https://nvd.nist.gov/vuln/detail/"
CVE_ORG = "https://www.cve.org/CVERecord?id="
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext="


def _one(s, n):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def level_of(rec):
    """'down' (Critical) for an exploited CVE or CVSS 9.0+, else 'warn'."""
    cv = rec.get("cvss")
    return "down" if rec.get("kev") or (isinstance(cv, (int, float)) and cv >= 9.0) else "warn"


def _group(comps):
    by = {}
    for c in comps:
        by.setdefault(c["type"], []).append(c)
    return by


def links(rec, hub=""):
    """[(label, url)] reference links for a CVE record."""
    cid = rec["id"]
    out = [("NVD", NVD + cid), ("CVE record", CVE_ORG + quote(cid))]
    if rec.get("kev"):
        out.append(("CISA KEV", KEV + quote(cid)))
    om = rec.get("omsa") or {}
    if str(om.get("url") or "").startswith("https://www.omnissa.com/"):
        out.append((f"Advisory {om.get('id') or ''}".strip(), om["url"]))
    if hub:
        out.append(("Compliance", f"{hub.rstrip('/')}/#/monitoring/compliance?view=cves"))
    return out


def card(rec, comps, rule, ct, hub="", test=False):
    """The MessageCard for one CVE (the Adaptive Card form is made from it per webhook)."""
    crit = level_of(rec) == "down"
    cv = rec.get("cvss")
    title = ("[TEST] " if test else "") + f"Nova Hub – New CVE: {rec['id']}" + (" (exploited)" if rec.get("kev") else "")
    facts = []
    if test:
        facts.append({"name": "Test", "value": "TEST message from Settings > Monitoring > Teams. This is a sample CVE."})
    name = _one(rec.get("name") or rec.get("summary"), 160)
    facts.append({"name": "CVE", "value": rec["id"] + (f" · {name}" if name else "")})
    sev = "Critical" if crit else "Warning"
    facts.append({"name": "Severity", "value": sev + (f" · CVSS {cv}" + (f" {rec['severity']}" if rec.get("severity") else "") if cv is not None else "")})
    if rec.get("kev"):
        bits = ["Yes · CISA KEV"] + ([f"added {rec['added']}"] if rec.get("added") else []) + ([f"due {rec['due']}"] if rec.get("due") else [])
        facts.append({"name": "Exploited", "value": ", ".join(bits) + (" · Ransomware" if rec.get("ransomware") else "")})
    else:
        facts.append({"name": "Exploited", "value": "No"})
    if rec.get("published"):
        facts.append({"name": "Published", "value": str(rec["published"])[:10]})
    for typ, items in _group(comps).items():
        names = sorted({c["name"] for c in items}, key=str.lower)
        shown = ", ".join(n.split(".")[0] if len(names) > 3 else n for n in names[:NAMES_PER_TYPE])
        more = f", +{len(names) - NAMES_PER_TYPE} more" if len(names) > NAMES_PER_TYPE else ""
        ver = sorted({c.get("running") for c in items if c.get("running")})
        facts.append({"name": V.PRODUCTS.get(typ, typ), "value": f"{len(names)}: {shown}{more}" + (f" · running {', '.join(ver[:3])}" if ver else "")})
        fix = C.component_fix(typ, [c.get("reason") for c in items])
        if fix:
            facts.append({"name": f"{V.PRODUCTS.get(typ, typ)} fixed in", "value": fix})
    states = sorted({c["stateLabel"] for c in comps})
    facts.append({"name": "State", "value": ", ".join(states)})
    if rec.get("summary"):
        facts.append({"name": "Summary", "value": _one(rec["summary"], 300)})
    if rec.get("action"):
        facts.append({"name": "Required action", "value": _one(rec["action"], 200)})
    om = rec.get("omsa") or {}
    if om.get("id"):
        facts.append({"name": "Advisory", "value": om["id"]})
    ls = links(rec, hub)
    facts.append({"name": "Links", "value": " · ".join(f"[{a}]({b})" for a, b in ls)})
    facts.append({"name": "Time", "value": ct})
    out = {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": title, "themeColor": "C0392B" if crit else "E0A800", "title": title,
           "sections": [{"facts": facts}]}
    out["potentialAction"] = [{"@type": "OpenUri", "name": a, "targets": [{"os": "default", "uri": b}]} for a, b in ls]
    return out


def sample():
    rec = {"id": "CVE-2026-00000", "name": "Sample vendor product flaw", "summary": "Sample record for the Send test button. No CVE is involved.", "cvss": 9.8,
           "severity": "CRITICAL", "kev": True, "added": "2026-01-01", "due": "2026-01-22", "ransomware": False, "published": "2026-01-01", "action": None, "omsa": None}
    comps = [{"name": "esx01.example.invalid", "type": V.ESXI, "running": "8.0.3 (24022510)", "stateLabel": "Affected", "reason": "Fixed in ESXi80U3d-24585383"}]
    return rec, comps


class CveTeams:
    """After each Compliance loop: a Teams message for every CVE that newly hits a monitored component. State lives in hub.db."""

    def __init__(self, compliance, store, notifier, rules, sender):
        self.compliance, self.store, self.notifier, self.rules, self.sender = compliance, store, notifier, rules, sender
        self._lock = threading.Lock()

    def _load(self):
        try:
            v = self.store.get_setting(STATE_SETTING)
            d = json.loads(v[0]) if v else {}
        except Exception:  # noqa: BLE001
            d = {}
        return {"init": d.get("init"), "seen": set(d.get("seen") or []), "tries": dict(d.get("tries") or {})}

    def _save(self, st, now):
        try:
            self.store.set_setting(STATE_SETTING, json.dumps({"init": st["init"], "seen": sorted(st["seen"]), "tries": st["tries"]}), "system", now)
        except Exception as ex:  # noqa: BLE001
            log.debug("Teams CVE state not saved: %s", ex)

    def run(self, now=None):
        with self._lock:
            return self._run(now)

    def _run(self, now):
        n = self.notifier
        now = now or n._now()  # noqa: SLF001
        hits = self.compliance.open_hits()
        st = self._load()
        rule = self.rules.rule(RULE_CVE)
        if rule is None or not rule["enabled"] or st["init"] is None:  # nothing is sent: what hits now is the baseline
            st["seen"] |= set(hits)
            st["init"] = st["init"] or int(now.timestamp())
            st["tries"] = {}
            self._save(st, now)
            return []
        s = n.cfg()
        hub = ""
        try:
            hub = n.hub_base() or ""
        except Exception:  # noqa: BLE001
            pass
        ct, done, sent = n._ct(now), [], 0  # noqa: SLF001
        order = sorted((k for k in hits if k not in st["seen"]), key=lambda k: (hits[k][0].get("kev") is not True, -(hits[k][0].get("cvss") or 0), k))
        for cid in order:
            rec, comps = hits[cid]
            comps = [c for c in comps if in_scope(rule["scope"], [c["name"], c.get("parent")] + list(c.get("pods") or []))]
            if not comps or not severity_ok(rule["severity"], level_of(rec)):
                st["seen"].add(cid)  # out of scope or below the severity: nothing to send, nothing to retry
                continue
            if sent >= MAX_PER_RUN:
                break
            sent += 1
            try:
                res = self.sender(card(rec, comps, rule, ct, hub), rule, cid, s, now)
            except Exception as ex:  # noqa: BLE001
                res = {"status": "error", "reason": str(ex)}
                log.warning("Teams CVE message for %s failed: %s", cid, ex)
            if res.get("status") in ("accepted", "staged") or any(w.get("status") in ("accepted", "pending") for w in res.get("webhooks") or []):
                st["seen"].add(cid)
                st["tries"].pop(cid, None)
            else:
                st["tries"][cid] = st["tries"].get(cid, 0) + 1
                if st["tries"][cid] >= MAX_TRIES:
                    st["seen"].add(cid)
                    st["tries"].pop(cid, None)
            done.append({"cve": cid, "teams": res.get("status")})
        self._save(st, now)
        return done
