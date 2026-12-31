"""Pod Health from the Health rules (Monitoring > Health rules, UI edits included). Each pod is scored on its own last poll
with the primary-site levels: Major / Partial = Critical, Degraded = Warning, Operational = Healthy. Single machines, pool
flags, datastores and open alarms never decide it; the service-accounts rule is not tied to a pod. A rule with no data for
the pod is skipped; no rule with data = No data (Critical when the pod's own infrastructure read failed)."""
from __future__ import annotations

import logging

from ..notify import rules as R
from .core import AV_OK, DOWN, OK, UNKNOWN, WARN, rank

log = logging.getLogger(__name__)

LEVEL = {R.MAJOR: DOWN, R.PARTIAL: DOWN, R.DEGRADED: WARN, R.OPERATIONAL: OK}
LABEL = {"cs": "Connection Servers", "uag": "Gateways", "vcenter": "vCenter", "esxi": "ESXi hosts", "rds": "RDS farms",
         "ad": "AD domains", "truesso": "SAML / TrueSSO", "eventdb": "Events DB", "cert": "Certificates", "pool": "Critical pools"}
CODE = {"cs": "connection-server", "uag": "gateway", "vcenter": "virtual-center", "esxi": "esxi-host", "rds": "RDS_SERVER",
        "ad": "ad-domain", "truesso": "saml", "eventdb": "events-db"}
SKIP = {"svcacct"}


def _pod_name(p):
    return (p.get("infra") or {}).get("podName") or p.get("podName") or "pod"


def _short_summary(summary, pod):
    s = (summary or "").strip().replace(f" ({pod})", "")
    return s[len(pod):].strip() if pod and s.lower().startswith(pod.lower() + " ") else s


def _pools_in(p):
    return {(it.get("name") or "").lower() for it in (((p.get("capacity") or {}).get("pools") or {}).get("items") or [])}


def score(p, rules, pool_sets=()):
    """-> {level, status, source: 'rules', reasons: [non-operational results, worst first], rules: [every scored rule]}.
    pool_sets: [(label, [pool names])] from the Monitoring components that use the pool rule."""
    pod = _pod_name(p)
    pol = rules.get("policy") or {}
    ctx = {"policy": pol, "siteRoles": {pod: "primary"}, "gaps": [], "accepting": None}
    view = [{"infra": p.get("infra") or {}, "capacity": p.get("capacity") or {}}]
    defs = rules.get("rules") or {}
    jobs = [(k, LABEL.get(k, k), r, None) for k, r in defs.items() if k not in SKIP and r.get("type") != "pool"]
    have = _pools_in(p)
    if defs.get("pool"):
        for label, names in pool_sets or ():
            mine = [n for n in names or [] if n.lower() in have]
            if mine:
                jobs.append(("pool", f"{LABEL['pool']}: {label}", defs["pool"], mine))
    out = []
    for key, label, rule, names in jobs:
        try:
            e = R.explain(rule, view, names, ctx)
        except Exception as ex:  # noqa: BLE001 - one odd rule never hides the others
            log.warning("Pod Health: rule %s not scored for %s: %s", key, pod, ex)
            continue
        st = e.get("status")
        if st not in LEVEL or not e.get("hasData"):
            continue
        out.append({"key": key, "label": label, "status": st, "statusLabel": R.LABEL.get(st, st), "level": LEVEL[st],
                    "summary": _short_summary(e.get("summary"), pod), "code": CODE.get(key)})
    if not out:
        infra = p.get("infra") or {}
        read = any(s.get("availability") == AV_OK for s in infra.get("sections") or [])
        lvl = DOWN if infra.get("level") == DOWN and not read else UNKNOWN
        return {"level": lvl, "status": None, "source": "rules", "reasons": [], "rules": [],
                "text": "Connection Server not read" if lvl == DOWN else "No rule had data"}
    worst = max(out, key=lambda r: (rank(r["level"]), R.RANK[r["status"]]))
    reasons = sorted((r for r in out if r["level"] != OK), key=lambda r: (-rank(r["level"]), -R.RANK[r["status"]], r["label"]))
    text = "; ".join(f"{r['label']}: {r['summary'] or r['statusLabel']}" for r in reasons[:3])
    return {"level": worst["level"], "status": worst["status"], "source": "rules", "reasons": reasons, "rules": out, "text": text}


def view(h):
    """What the list pages get: level, text and the failing rules."""
    return {"level": h["level"], "status": h.get("status"), "text": h.get("text") or "",
            "reasons": [{k: r.get(k) for k in ("key", "label", "statusLabel", "summary", "level", "code")} for r in h.get("reasons") or []]}


def overlay(out, snapshot):
    """Infra report pods (Pods list, Environment) take the scored pod Health. A pod not read this time keeps its own level."""
    if snapshot is None or not isinstance(out, dict) or not out.get("pods"):
        return out
    pods = []
    for p in out["pods"]:
        h, lvl = snapshot.health_of(p.get("podId"), p.get("podName")) if p.get("scope") == AV_OK else (None, None)
        pods.append(dict(p, level=lvl, health=view(h)) if h else p)
    return dict(out, pods=pods)


def scorer_for(notifier):
    """Pod scorer bound to the notifier's current rules and Monitoring components (pool mappings)."""
    from ..notify.monitoring import pool_map, rule_of

    def run(p):
        rules = notifier.rules()
        pmap = pool_map(notifier.o.Monitoring.PoolMap)
        sets = [(t.get("name") or t["key"], t.get("pools") or pmap.get(t["key"]) or []) for t in notifier.tiles() if rule_of(t) == "pool"]
        return score(p, rules, sets)
    return run
