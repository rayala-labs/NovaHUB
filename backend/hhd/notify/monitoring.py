"""Monitoring: health scoring, debounce and Teams alert payloads for Horizon components.

Component names, pool mappings, site roles and Teams webhook selection are configuration in hub.db (UI or
monitoring-export / monitoring-import). Health rules are declarative (monitoring_rules.json, editable in
Monitoring > Health rules) and evaluated by rules.py.

- Each rule is scored per Horizon site (primary or secondary role per discovered site).
- While the primary site is available, secondary-site failures are Informational (Teams only).
- Servers can be excluded per server under Monitoring > Components.
- Debounce: N polls (default 3); Major needs N Majors in a row. Unknown/stale data does not send; stale Teams alert after maxDataAgeMin.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import re
import threading
import time
from collections import deque

from ..reach.core import DOWN, OK, WARN, AV_OK
from ..reach.infra import K_AD, K_CS, K_ESX, K_EVDB, K_GW, K_SAML, K_TSSO, K_VC
from . import rules as R
from .hub import DEFAULT_INTERVAL_MIN, DEFAULT_TEAMS_REPEAT_MIN, INTERVAL_PRESETS, asset_object_name, default_format

OPERATIONAL, DEGRADED, PARTIAL, MAJOR = "operational", "degraded_performance", "partial_outage", "major_outage"
POST_KINDS = ("status", "outage", "event", "scheduled")


def status_page_post_kind(status):
    """Log label for a tile POST. Degraded is an Infrastructure Event. Partial and major stay outages."""
    if status == OPERATIONAL:
        return "status"
    if status == DEGRADED:
        return "event"
    return "outage"


def score_note(decision):
    """Component history › Scores: scoring-only note (no Monitoring send / schedule clauses)."""
    text = (decision or "").strip()
    if not text:
        return ""
    if text.startswith("Unknown"):
        head = text.split(";")[0].strip()
        return head if head.lower() != "unknown" else "Unknown"
    if text.startswith("No data"):
        return "No data"
    if text.startswith("Under maintenance"):
        return "Under maintenance"
    if text.startswith("Not applicable"):
        return "Not applicable"
    # Holding N of M = worse score seen this many polls; confirmed status does not move until M.
    m = re.search(r"debounce\s+(\d+)\s*/\s*(\d+)", text, re.I)
    if m:
        bits = [f"Holding {m.group(1)} of {m.group(2)}"]
        scored = re.search(r"^Scored\s+([^;]+)", text, re.I)
        kept = re.search(r"(?:Monitoring keeps|keeps)\s+([^);]+)", text, re.I)
        if scored:
            bits.append(f"this poll {scored.group(1).strip()}")
        if kept:
            bits.append(f"still {kept.group(1).strip()}")
        return " · ".join(bits)
    for part in text.split(";"):
        p = part.strip()
        low = p.lower()
        if low == "teams only" or low.startswith("teams only"):
            return "Teams only"
        if low.startswith("teams "):
            return p
    return ""


def plain_decision(decision):
    """Short Monitoring-action line (payload / support). Scores tab uses score_note instead."""
    text = (decision or "").strip()
    if not text:
        return ""
    if text.startswith("Unknown"):
        return "Nothing sent"
    if text.startswith("No data"):
        return "No data"
    if text.startswith("Under maintenance"):
        return "Maintenance"
    if text.startswith("Not applicable"):
        return "Not applicable"
    last = text.split(";")[-1].strip()
    # Prefer the Monitoring action clause (Posted / Unchanged / Staged)
    low = last.lower()
    if low.startswith("posted ") and " to monitoring" in low:
        return last
    if low.startswith("unchanged"):
        return last
    if low.startswith("staged"):
        return last
    if low.startswith("sent ") and " to monitoring" in low:  # stored poll rows can start this way
        return last
    if last.startswith("no Monitoring change") or low.startswith("no send"):
        return "Unchanged"
    if last.startswith("Monitoring post"):
        return "Monitoring post"
    if last.startswith("Teams only"):
        return "Teams only"
    if last.startswith("Teams "):
        return "Teams " + last[6:]
    return last


MAINT_START, MAINT_DONE = "under_maintenance", "maintenance_complete"
STATUS_RANK = {OPERATIONAL: 0, DEGRADED: 1, PARTIAL: 2, MAJOR: 3}
SUMMARY_MAX = 280  # site fractions + failing node/pod/why for partial/major

# The shipped seed holds only the internal Teams-only checks (no Monitoring component). Monitoring components, with their exact
# Monitoring display names and component IDs, are configuration: added in the UI or imported from a configuration file.
TILES = [
    {"n": 90, "key": "ad", "name": "Active Directory", "componentId": None, "localOnly": True},
    {"n": 91, "key": "svcacct", "name": "Service accounts", "componentId": None, "localOnly": True, "rule": "svcacct"},
]
ASSUMED_RULES = {"rds", "ad", "svcacct"}  # rules scored with a default threshold
SAVED_KEY = "[saved key]"


def status_page_token(value):
    """Trim an API key and drop a pasted 'Bearer ' prefix. The POST sends 'Bearer ' itself."""
    s = str(value or "").strip()
    if s[:7].lower() == "bearer ":
        s = s[7:].strip()
    return s


def tile_by_key(key):
    return next((t for t in TILES if t["key"] == key), None)


def payload_name(tile):
    """The exact Monitoring display name as configured on the component (no separate short name)."""
    return tile["name"]


WARN_STATUS = DEGRADED


def LABEL_OF(st):  # noqa: N802
    return R.LABEL.get(st, "its last status") if st else "its last status (none sent yet)"


def worst_status(statuses):
    return max(statuses, key=lambda s: STATUS_RANK[s], default=OPERATIONAL)


def _sections(infra, kind):
    return [s for s in (infra or {}).get("sections") or [] if s.get("kind") == kind and s.get("availability") == AV_OK]


def _rule(key, rules=None):
    return ((rules or R.shipped())["rules"]).get(key)


def score_rule(key, pods, pool_names=None, rules=None):
    """(status, summary, has_data) for one rule from the declarative rules (monitoring_rules.json + UI edits)."""
    rule = _rule(key, rules)
    if rule is None:
        return OPERATIONAL, "", False
    e = R.explain(rule, pods, pool_names, {"policy": (rules or R.shipped()).get("policy") or {}})
    return e["status"], e["summary"], e["hasData"]


def score_cs(pods, rules=None):
    return score_rule("cs", pods, rules=rules)


def score_uag(pods, rules=None):
    return score_rule("uag", pods, rules=rules)


def score_esxi(pods, rules=None):
    return score_rule("esxi", pods, rules=rules)


def score_vcenter(pods, rules=None):
    return score_rule("vcenter", pods, rules=rules)


def score_rds(pods, rules=None):
    return score_rule("rds", pods, rules=rules)


def score_pool(pods, pool_names, rules=None):
    """pool_names: local or global pool names counted for this tile (config: Notifications:Monitoring:PoolMap)."""
    return score_rule("pool", pods, pool_names or [], rules=rules)


def score_ad(pods, rules=None):
    return score_rule("ad", pods, rules=rules)


def score_svcacct(pods, rules=None):
    return score_rule("svcacct", pods, rules=rules)


def pool_map(raw):
    """Config Notifications:Monitoring:PoolMap: {"tile-key": "PoolA,PoolB", ...} (tile key -> comma-separated pool names)."""
    out = {}
    for k, v in (raw or {}).items():
        names = v if isinstance(v, list) else str(v).split(",")
        out[str(k)] = [str(x).strip() for x in names if str(x).strip()]
    return out


def score_all(pods, pool_map=None):
    pool_map = pool_map or {}
    fns = {"cs": score_cs, "uag": score_uag, "esxi": score_esxi, "vcenter": score_vcenter, "rds": score_rds, "ad": score_ad}
    res = {}
    for t in TILES:
        if t.get("pool") or t.get("rule") == "pool":
            res[t["key"]] = score_pool(pods, pool_map.get(t["key"]) or [])
        else:
            res[t["key"]] = fns[t.get("rule") or t["key"]](pods) if (t.get("rule") or t["key"]) in fns else (OPERATIONAL, "", False)
    return res


class Debouncer:
    """N polls (policy.debounce.polls, default 3) before a worse status is sent.
    - Unknown / no data is ignored: it neither counts toward a run nor breaks one.
    - Operational clears the window and is sent at once.
    - A step down (better than the confirmed status) is sent at once and restarts the window.
    - A worse status is confirmed once N scored polls are in the window; the confirmed status is the LOWEST in the window.
      So Major needs N Majors in a row; Major, Major, Partial sends Partial; until confirmed the previous status stays.
    push() returns (confirmed status or None, ready)."""

    def __init__(self, polls=3):
        self.polls = max(1, int(polls or 3))
        self.hist: dict[str, deque] = {}
        self.conf: dict[str, str] = {}

    def set_polls(self, n):
        self.polls = max(1, int(n or 3))

    def pop(self, key):
        self.hist.pop(key, None)
        self.conf.pop(key, None)

    def push(self, key, status):
        cur = self.conf.get(key)
        if status not in STATUS_RANK:
            return cur, cur is not None
        h = self.hist.get(key)
        if h is None or h.maxlen != self.polls:
            h = self.hist[key] = deque(h or [], maxlen=self.polls)
        if status == OPERATIONAL:
            h.clear()
            self.conf[key] = OPERATIONAL
            return OPERATIONAL, True
        if cur is not None and STATUS_RANK[status] < STATUS_RANK[cur]:
            h.clear()
            h.append(status)
            self.conf[key] = status
            return status, True
        h.append(status)
        if len(h) < self.polls:
            return cur, cur is not None
        new = min(h, key=lambda x: STATUS_RANK[x])
        if cur is None or STATUS_RANK[new] >= STATUS_RANK[cur]:
            self.conf[key] = new
        return self.conf[key], True


def maintenance_card(tile, m, start, now_text, window_text=None, links=None):
    """The Teams message for a maintenance window. Preview and send both use this, so the preview is what goes out."""
    word = "Maintenance started" if start else "Maintenance ended"
    facts = [{"name": "Component", "value": tile["name"]}, {"name": "Reference", "value": m["change"]}, {"name": "Status", "value": word}]
    if (m.get("description") or "").strip():
        facts.append({"name": "Summary", "value": m["description"].strip()[:SUMMARY_MAX]})
    if window_text:
        facts.append({"name": "Window", "value": window_text})
    facts.append({"name": "Time", "value": now_text})
    links = [x for x in links or [] if x and x[1]]
    card = {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": f"Nova Hub {tile['name']}: {word}",
            "themeColor": "E0A030" if start else "2E8B57", "title": f"[MAINTENANCE] Nova Hub – {tile['name']}: {word}",
            "sections": [{"facts": facts}]}
    if links:
        card["potentialAction"] = [{"@type": "OpenUri", "name": n, "targets": [{"os": "default", "uri": u}]} for n, u in links[:4]]
    return card


def card_message(card):
    """Title and facts of a Teams card, for the preview dialogs."""
    return {"title": card.get("title") or "", "facts": [f for sec in card.get("sections") or [] for f in sec.get("facts") or []]}


def change_ref(raw):
    """The operator's own reference for the work (ticket, change or job name). 1-40 characters, no spaces."""
    v = str(raw or "").strip()
    return v if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/#-]{0,39}", v) else None


def payload(tile, status, summary, page_name, now_utc=None):
    """Tile status body: status, component name, page name, short summary.
    {"component":{"status":"major_outage","name":"Component"},"page":{"name":"Page"},"summary":"Synthetic outage test"}"""
    del now_utc
    text = (summary or "").strip() or str(status or "").replace("_", " ")
    if len(text) > SUMMARY_MAX:
        text = text[: SUMMARY_MAX - 3] + "..."
    return {"component": {"status": status, "name": payload_name(tile)}, "page": {"name": page_name}, "summary": text}


def _impact_text(ex):
    """Which sites drive this status and whether users may be affected (from the scoring trace)."""
    gs = [g for g in (ex or {}).get("groups") or [] if g.get("status") not in (None, OPERATIONAL, "unknown")]
    if not gs:
        return "-"
    bits = []
    for g in gs[:4]:
        site = g.get("site") or g.get("group")
        role = f" ({g['role']})" if g.get("role") else ""
        bits.append(f"{site}{role}: " + (g.get("userImpact") or ("Informational: secondary site, Teams only while the primary site is available" if not g.get("toStatusPage") else "User impact not stated")))
    return "; ".join(bits)


KIND_LABEL = {"outage": "OUTAGE", "update": "UPDATE", "repeat": "UPDATE (still open)", "recovery": "RECOVERED", "stale": "DATA STALE",
              "cert": "CERTIFICATE", "test": "TEST", "dryrun": "DRY RUN", "confirm": "CONFIRM", "confirmed": "CONFIRMED REAL",
              "falsealarm": "FALSE ALARM", "autosent": "NO ANSWER", "cleared": "CLEARED", "reminder": "REMINDER",
              "maintenance": "MAINTENANCE"}


def _failing_text(ex, limit=12):
    out = []
    for g in (ex or {}).get("groups") or []:
        for d in g.get("failingDetail") or [{"name": n, "site": g.get("site"), "text": ""} for n in g.get("failing") or []]:
            site = f" ({d['site']})" if d.get("site") and d.get("site") != "all sites" else ""
            out.append(f"{d['name']}{site}" + (f": {d['text']}" if d.get("text") else ""))
    if not out:
        return "-"
    more = len(out) - limit
    return "\n".join(out[:limit]) + (f"\n…and {more} more" if more > 0 else "")


def _healthy_text(ex):
    bits = []
    for g in (ex or {}).get("groups") or []:
        v = g.get("vars") or {}
        if "total" in v and "healthy" in v:
            bits.append(f"{g.get('group')}: {v['healthy']}/{v['total']} healthy")
        elif "freeNow" in v:
            bits.append(f"{g.get('group')}: {v['freeNow']} of {v.get('total', 0)} desktops free")
    return "; ".join(bits[:6]) or "-"


def teams_card(tile, status, summary, now_ct_text, ex=None, kind="outage", info=None):
    """Detailed MessageCard: outage / update / recovery. info: {severity, sentToStatusPage, nextSend, started, duration, accepting,
    links: [(name, url)]}; every value is plain text and never holds a key or webhook URL."""
    info = info or {}
    label = {"recovery": "recovered", "stale": "data is stale", "cert": "certificate expiring"}.get(kind, R.LABEL.get(status, status.replace("_", " ")))
    color = "2E8B57" if kind == "recovery" or status == OPERATIONAL else "7A7A7A" if kind == "stale" else (
        "D04A4A" if status in (MAJOR, PARTIAL) else "E0A030")
    head = KIND_LABEL.get(kind, kind.upper())
    facts = [{"name": "Component", "value": tile["name"]}, {"name": "Status", "value": R.LABEL.get(status, status)}]
    if info.get("severity"):
        facts.append({"name": "Severity", "value": info["severity"]})
    facts += [{"name": "Sites / impact", "value": _impact_text(ex)},
              {"name": "Failing servers", "value": _failing_text(ex)},
              {"name": "Healthy / total", "value": _healthy_text(ex)},
              {"name": "Detail", "value": summary or "-"}]
    if info.get("accepting"):
        facts.append({"name": "Primary site service availability", "value": info["accepting"]})
    facts.append({"name": "Channel", "value": info.get("sentToStatusPage") or "Microsoft Teams"})
    if info.get("nextSend") and info.get("sentToStatusPage") not in (None, "Teams only"):
        facts.append({"name": "Next send", "value": info["nextSend"]})
    if info.get("started"):
        facts.append({"name": "Started", "value": info["started"] + (f" ({info['duration']})" if info.get("duration") else "")})
    facts.append({"name": "Time", "value": now_ct_text})
    links = [x for x in info.get("links") or [] if x and x[1]]
    if links:
        facts.append({"name": "Links", "value": " | ".join(f"[{n}]({u})" for n, u in links)})
    card = {
        "@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": f"Nova Hub {tile['name']}: {label}",
        "themeColor": color,
        "title": f"[{head}] Nova Hub – {tile['name']}: {label}",
        "sections": [{"facts": facts}],
    }
    if links:
        card["potentialAction"] = [{"@type": "OpenUri", "name": n, "targets": [{"os": "default", "uri": u}]} for n, u in links[:4]]
    return card


ADAPTIVE_COLOR = {"2E8B57": "good", "D04A4A": "attention", "E0A030": "warning"}


def adaptive_card(card):
    """The same message as an Adaptive Card wrapped the way Power Automate / Logic Apps 'post card to Teams'
    workflows expect: {"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive",...}]}."""
    facts = [f for sec in card.get("sections") or [] for f in sec.get("facts") or []]
    actions = [{"type": "Action.OpenUrl", "title": a.get("name") or "Open", "url": a["targets"][0]["uri"]}
               for a in card.get("potentialAction") or [] if a.get("targets")]
    body = [{"type": "TextBlock", "text": card.get("title") or card.get("summary") or "Nova Hub", "weight": "Bolder", "size": "Medium",
             "wrap": True, "color": ADAPTIVE_COLOR.get(card.get("themeColor"), "default")}]
    if facts:
        body.append({"type": "FactSet", "facts": [{"title": str(f.get("name")), "value": str(f.get("value") if f.get("value") is not None else "-")}
                                                  for f in facts if not (actions and f.get("name") == "Links")]})
    content = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
               "msteams": {"width": "Full"}, "body": body}
    if actions:
        content["actions"] = actions
    return {"type": "message", "summary": card.get("summary"),
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": content}]}


def teams_body(card, fmt):
    """The request body for one webhook: 'adaptive' (Power Automate workflow) or 'messagecard' (legacy connector)."""
    return adaptive_card(card) if fmt == "adaptive" else card


TEST_TITLE = "[TEST] Nova Hub – webhook test"


def test_card(hook_name, by, now_ct_text):
    """The webhook Test button's message. States plainly that nothing is wrong."""
    return {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": TEST_TITLE, "themeColor": "7A7A7A",
            "title": TEST_TITLE,
            "sections": [{"facts": [{"name": "Purpose", "value": "Webhook delivery test. No outage; no action needed."},
                                    {"name": "Webhook", "value": hook_name},
                                    {"name": "Monitoring", "value": "Not involved: this test posts only to this webhook."},
                                    {"name": "Sent by", "value": by or "-"},
                                    {"name": "Time", "value": now_ct_text}]}]}


def compact_pods(pods, failed=None):
    """The raw check output kept in the poll log: per pod, each scored section's rows trimmed to the fields the rules read."""
    keep = ("name", "status", "level", "baseLevel", "group", "detail", "servicesOk", "servicesTotal", "replOk", "replTotal", "certDaysLeft",
            "version", "sessions", "maintenance", "connectionState")
    out = []
    for p in pods or []:
        infra = p.get("infra") or {}
        secs = []
        for sx in infra.get("sections") or []:
            rows = [{k: r.get(k) for k in keep if r.get(k) is not None} | ({"services": [{"name": v.get("name"), "status": v.get("status")}
                    for v in r.get("services") or [] if v.get("level") in (DOWN, WARN)]} if r.get("services") else {}) for r in sx.get("rows") or []]
            secs.append({"kind": sx.get("kind"), "availability": sx.get("availability"), "error": sx.get("error"), "rows": rows[:300]})
        cap = p.get("capacity") or {}
        farms = [{k: f.get(k) for k in ("name", "level", "enabled", "hosts", "usable", "detail") if f.get(k) is not None}
                 for f in ((cap.get("farms") or {}).get("items") or [])][:200]
        pools = [{k: it.get(k) for k in ("name", "level", "machines", "availableMachines", "freePercent", "enabled") if it.get(k) is not None}
                 for it in ((cap.get("pools") or {}).get("items") or [])][:400]
        out.append({"server": p.get("server"), "pod": infra.get("podName"), "sections": secs, "farms": farms, "pools": pools})
    return {"pods": out, "failed": [{"server": f.get("server"), "why": f.get("why")} for f in failed or []]}


# ---------------------------------------------------------------- nodes (servers/hosts) under each tile
NODE_SECTION = {"cs": K_CS, "uag": K_GW, "vcenter": K_VC, "esxi": K_ESX, "ad": K_AD, "svcacct": "svcacct"}
# Hub checks that read more than one section (or a section with no Monitoring node actions of its own).
MULTI_SECTION = {"truesso": (K_SAML, K_TSSO), "eventdb": (K_EVDB,), "cert": (K_CS, K_GW, K_VC)}


def sections_for(key):
    return (NODE_SECTION[key],) if key in NODE_SECTION else MULTI_SECTION.get(key, ())
NODE_KIND = {"cs": "cs", "uag": "uag", "vcenter": "vcenter", "esxi": "esxi", "ad": "ad", "rds": "farm", "pool": "pool", "svcacct": "svcacct"}


def rule_of(tile):
    return tile.get("rule") or ("pool" if tile.get("pool") else tile["key"])


def nodes_of(tile, pods, pmap=None, score_soon=False):
    """[{name, pod, level, status}] for one tile, from the same poll that is scored.

    level is the scored level: baseLevel (status, services, replication) unless certificates.scoreExpiringSoon
    is on. A certificate warning stays on the row for Teams and must not turn a healthy server into 0/N."""
    key, out, seen = rule_of(tile), [], set()
    members = {m.lower() for m in tile.get("members") or []}

    def add(name, pod, level, status):
        if name and name.lower() not in seen and (not members or name.lower() in members or name.split(".")[0].lower() in members):
            seen.add(name.lower())
            out.append({"name": name, "pod": pod, "level": level, "status": status})
    for p in pods:
        pod = (p.get("infra") or {}).get("podName")
        if sections_for(key):
            for kind in sections_for(key):
                for s in _sections(p.get("infra"), kind):
                    for r in s["rows"]:
                        if key == "cert" and r.get("certDaysLeft") is None:
                            continue
                        lvl = r.get("level") if score_soon or key == "cert" else (r.get("baseLevel") or r.get("level"))
                        add(r.get("name"), pod, lvl, r.get("status"))
        elif key == "rds":
            for f in (((p.get("capacity") or {}).get("farms") or {}).get("items") or []):
                add(f.get("name"), pod, f.get("level"), None)
        elif key == "pool":
            want = {n.lower() for n in (tile.get("pools") or (pmap or {}).get(tile["key"]) or [])}
            for it in (((p.get("capacity") or {}).get("pools") or {}).get("items") or []):
                if (it.get("name") or "").lower() in want:
                    add(it.get("name"), pod, it.get("level"), None)
    return out


def without_nodes(tile, pods, excluded):
    """The poll with excluded node names removed for this tile only (still polled and shown everywhere else)."""
    if not excluded:
        return pods
    ex = {n.lower() for n in excluded}
    keep = lambda x: (x.get("name") or "").lower() not in ex  # noqa: E731
    key, out = rule_of(tile), []
    for p in pods:
        infra, cap = dict(p.get("infra") or {}), dict(p.get("capacity") or {})
        if sections_for(key):
            infra["sections"] = [dict(s, rows=[r for r in s["rows"] if keep(r)]) if s.get("kind") in sections_for(key) else s
                                 for s in infra.get("sections") or []]
        elif key in ("rds", "pool"):
            k = "farms" if key == "rds" else "pools"
            cap[k] = dict(cap.get(k) or {}, items=[x for x in ((cap.get(k) or {}).get("items") or []) if keep(x)])
        out.append(dict(p, infra=infra, capacity=cap))
    return out


# ---------------------------------------------------------------- did Monitoring accept it?
ACK_KEYS = ("id", "ackId", "eventId", "incidentId", "requestId", "messageId")
REJECT_HINT = {401: "HTTP 401: webhook or credential rejected. Check the Teams webhook URL or saved credential; not a Horizon sign-in problem.",
               403: "HTTP 403: the credential is not allowed for this destination.",
               404: "HTTP 404: destination or component mapping not found."}


def retryable(res, pol=None):
    """policy.send.retryOn: no response, 408, 429, 5xx. 400/401/403/404 are never retried."""
    code = res.get("status") if isinstance(res, dict) else None
    return code is None or code in (408, 429) or 500 <= int(code) < 600


def outcome(res):
    """{'accepted': True/False/None, 'ackId', 'reason'} from a transport response."""
    code = res.get("status")
    body = res.get("body")
    j = None
    if body:
        try:
            j = json.loads(body)
        except Exception:  # noqa: BLE001
            j = None
    if code is None:
        return {"accepted": None, "ackId": None, "reason": f"No response ({res.get('error') or 'network error'}); pending retry."}
    if body and "No access token available" in str(body):
        return {"accepted": False, "ackId": None, "reason": "Monitoring says no access token. Check the API key."}
    if isinstance(j, dict) and j.get("ok") is False:
        msg = j.get("error") or j.get("message") or j.get("detail") or "Monitoring rejected the post."
        return {"accepted": False, "ackId": None, "reason": str(msg)[:500]}
    if 200 <= code < 300:
        ack = next((str(j[k]) for k in ACK_KEYS if isinstance(j, dict) and j.get(k) not in (None, "")), None)
        return {"accepted": True, "ackId": ack, "reason": None}
    msg = None
    if isinstance(j, dict):
        msg = j.get("message") or j.get("error") or j.get("detail")
    reason = REJECT_HINT.get(code) or f"HTTP {code}"
    if msg:
        reason = f"{reason} {str(msg)[:200]}"
    return {"accepted": False, "ackId": None, "reason": reason}


def explain_tile(tile, pods, pmap=None, rules=None, ctx=None):
    """Full scoring trace for one tile (groups, counts, matched condition) from the rules config."""
    key = rule_of(tile)
    rule = _rule(key, rules)
    if rule is None:
        return {"status": OPERATIONAL, "statusPageStatus": None, "summary": "", "hasData": False, "groups": [], "unknown": []}
    names = (tile.get("pools") or (pmap or {}).get(tile["key"]) or []) if key == "pool" else None
    ctx = dict(ctx or {})
    ctx.setdefault("policy", (rules or R.shipped()).get("policy") or {})
    return R.explain(rule, pods, names, ctx)


def score_tile(tile, pods, pmap=None, rules=None):
    e = explain_tile(tile, pods, pmap, rules)
    return e["status"], e["summary"], e["hasData"]


def member_filter(tile, pods, pmap=None):
    """A tile with member servers scores only those servers."""
    if not tile.get("members"):
        return pods
    keep = {n["name"].lower() for n in nodes_of(tile, pods, pmap)}
    allnames = {n["name"] for n in nodes_of(dict(tile, members=[]), pods, pmap)}
    return without_nodes(tile, pods, [n for n in allnames if n.lower() not in keep])


STATE_ATTRS = ("deb", "fresh", "stale_sent", "server_pod", "gaps", "pending", "retry_q", "cert_sent", "last", "posted", "teams_posted",
               "node_state", "last_run", "pods", "sched_last", "sched_note", "teams_at", "open_since", "last_status_page", "accepting")


def _dur(a, b):
    m = int(max(0, (b - a).total_seconds()) // 60)
    return f"{m // 60} h {m % 60} min" if m >= 60 else f"{m} min"


class Notifier:
    """Scores each poll, debounces, builds Monitoring and Teams payloads and hands them to the transport only when every
    gate is on. Monitoring: master Sending, the tile's Monitoring switch, a Monitoring tile id, a live transport, Monitoring URL and API key, no active
    maintenance. Teams (independent of the Monitoring switch): master Sending, Teams on, the tile's Teams switch, a live transport
    and at least one enabled webhook picked for the tile. Anything that fails a gate is written to the 24 h payload log as
    'staged' with the reason. Every scoring run is kept for 24 h in the poll log (raw output + decision trace). Defaults: off."""

    def __init__(self, options, clock=None, transport=None, now=None, settings=None, plog=None, maint=None, tiles=None, rules=None, polls=None):
        self.o = options
        self.rule_store = rules  # RuleStore (monitoring_rules.json + UI edits); None = shipped file only
        self._shipped = None
        self.teams_posted: dict[str, str] = {}
        self.teams_at: dict[str, dt.datetime] = {}    # last Teams post per tile (repeat updates)
        self.open_since: dict[str, dt.datetime] = {}  # when the current outage started
        self.last_status_page: dict[str, dict] = {}           # last Monitoring result per tile (shown as 'Sent to Monitoring')
        self.accepting = None                         # primary site service availability (last poll)
        self.sched_last: dict[str, dt.datetime] = {}
        self.sched_note: dict[str, str] = {}
        self.poll_seconds = 300
        self.tile_store = tiles
        self.teams_rules = None  # TeamsRules (severity / scope per component), wired by the app context
        self.poll_log = polls
        self.svc = None  # ServiceAccountMonitor; its accounts are the 'svcacct' tile's nodes
        self.clock = clock
        self.transport = transport or RecordingTransport()
        self.settings, self.plog, self.maint = settings, plog, maint
        self.deb = Debouncer(int(options.Monitoring.DebouncePolls or 3))
        self.fresh: dict[str, dt.datetime] = {}       # last time each tile had readable data
        self.stale_sent: set[str] = set()
        self.server_pod: dict[str, str] = {}          # Connection Server host -> pod name (for failed polls)
        self.gaps: list[dict] = []
        self.pending: dict[str, str] = {}             # tile -> status waiting in the retry queue
        self.retry_q: list[dict] = []
        self.cert_sent: dict[str, int] = {}
        self._now = now or (lambda: dt.datetime.now(dt.timezone.utc))
        self.last: dict[str, dict] = {}
        self.posted: dict[str, str] = {}
        self.node_state: dict[str, str] = {}
        self.last_run = None
        self.pods = []
        self._lock = threading.Lock()
        self._run = threading.RLock()  # one scoring run (or dry run) at a time
        self.manual: dict[str, dict] = {}            # last Run check now result per tile
        self.manual_at: dict[str, float] = {}         # rate limit (per tile and '*' for all)
        self._dry = None               # list collecting would-be requests during a dry run (nothing leaves the server)
        self.holds = None              # confirm.HoldStore (Confirm in Teams mode), wired by the app context

    def rules(self):
        if self.rule_store is not None:
            eff = self.rule_store.effective()
        else:
            if self._shipped is None:
                self._shipped = R.shipped()
            eff = self._shipped
        return self._with_config_sites(eff)

    def _with_config_sites(self, eff):
        """Notifications:Monitoring:SiteRoles ({"<name or prefix*>": "primary"|"secondary"}) from the environment's config is
        checked before the shipped policy.sites.default patterns. Monitoring > Settings per-site choices still win."""
        sr = getattr(self.o.Monitoring, "SiteRoles", None) or {}
        pats = [{"match": k, "role": str(v).lower(), "from": "config"} for k, v in sr.items() if k and str(v).lower() in R.ROLES]
        if not pats:
            return eff
        pol = dict(eff.get("policy") or {})
        sites = dict(pol.get("sites") or {})
        sites["default"] = pats + list(sites.get("default") or [])
        pol["sites"] = sites
        return {**eff, "policy": pol}

    def policy(self):
        return self.rules().get("policy") or {}

    def site_roles(self, s=None):
        return (s or self.cfg()).get("siteRoles") or {}

    def sites(self, s=None):
        """Every pod seen in the last poll (plus failed servers' pods) with its role and whether the role is the default."""
        ov = self.site_roles(s)
        pol = self.policy()
        names = []
        for p in self.pods:
            n = (p.get("infra") or {}).get("podName")
            if n and n not in names:
                names.append(n)
        for g in self.gaps:
            if g.get("hostOnly"):
                continue
            if g["pod"] not in names:
                names.append(g["pod"])
        for n in ov:
            if n not in names:
                names.append(n)
        return [{"name": n, "role": R.role_of(n, pol, ov), "default": R.role_of(n, pol, {}), "overridden": n in ov,
                 "restricted": R.is_restricted(n)} for n in names]

    def max_age_min(self):
        return int(self.policy().get("maxDataAgeMin", 15) or 15)

    def interval_for(self, tile, s=None):
        """Minutes between scheduled Monitoring re-sends for this tile (0 = only on change)."""
        v = tile.get("intervalMin")
        if v is not None:
            return int(v)
        return int((s or self.cfg()).get("sendIntervalMin", DEFAULT_INTERVAL_MIN) or 0)

    def teams_repeat_for(self, tile, s=None):
        v = tile.get("teamsRepeatMin")
        if v is not None:
            return int(v)
        s = s or self.cfg()
        return int(s.get("teamsRepeatMin", (self.policy().get("teams") or {}).get("repeatMin", DEFAULT_TEAMS_REPEAT_MIN)) or 0)

    def teams_level_ok(self, tile, status):
        need = tile.get("teamsMin") or DEGRADED
        if not (status in STATUS_RANK and STATUS_RANK[status] >= STATUS_RANK.get(need, 1)):
            return False
        sev = (self.teams_rule(tile) or {}).get("severity") or "all"  # Teams rule severity
        return not ((sev == "critical" and status != MAJOR) or (sev == "warning" and status == MAJOR))

    def teams_rule(self, tile):
        """The saved Teams rule (severity, scope) for this component, or None."""
        tr = getattr(self, "teams_rules", None)
        if tr is None or not tile.get("key"):
            return None
        try:
            return tr.saved().get("monitoring:" + tile["key"])
        except Exception:  # noqa: BLE001
            return None

    def teams_scope(self, tile):
        return list((self.teams_rule(tile) or {}).get("scope") or [])

    def teams_scope_hit(self, tile, nodes, pods, excluded=()):
        """With a scope set, Teams only alerts while an in-scope server / pool (or pod) of this component is not OK."""
        scope = self.teams_scope(tile)
        if not scope:
            return True
        from .teams_rules import in_scope
        ex = {x.lower() for x in excluded}
        bad = [x for x in nodes if x.get("name") and x["name"].lower() not in ex and x.get("level") in ("warn", "down")]
        if bad:
            return any(in_scope(scope, [x["name"], x.get("pod")]) for x in bad)
        return in_scope(scope, [(p.get("infra") or {}).get("podName") for p in pods])

    def tiles(self):
        if self.tile_store is not None:
            return self.tile_store.list()
        return [dict(t, rule=rule_of(t), teamsOn=True, teamsMin=DEGRADED, webhooks=[], teamsRepeatMin=None) for t in TILES]

    def forget(self, key):
        with self._lock:
            for d in (self.last, self.posted, self.teams_posted, self.sched_last, self.fresh, self.teams_at, self.open_since, self.last_status_page):
                d.pop(key, None)
            self.deb.pop(key)
            self.deb.pop(key + "|monitoring")

    def pods_for(self, tile, pods):
        if rule_of(tile) == "svcacct" and self.svc is not None:
            return list(pods) + [self.svc.section()]
        return pods

    def node_send(self, tile, name, s):
        """Nodes default ON, except service accounts (per-account Monitoring/Teams default off)."""
        if self.settings is None:
            return rule_of(tile) != "svcacct"
        return self.settings.node_on(tile["key"], name, s, default=rule_of(tile) != "svcacct")

    def tile(self, key):
        return next((t for t in self.tiles() if t["key"] == key), None)

    # ------------------------------------------------------------ settings helpers
    def cfg(self):
        if self.settings is None:
            return {"sending": False, "components": {}, "nodes": {}, "statusPageBaseUrl": self.o.Monitoring.BaseUrl, "statusPageUrl": "", "teamsEnabled": False,
                    "statusPageId": self.o.Monitoring.PageId, "statusPageName": self.o.Monitoring.PageName, "statusPageGroupId": self.o.Monitoring.GroupId,
                    "assetPrefix": self.o.Monitoring.AssetPrefix, "statusPageEnvironment": "",
                    "sendIntervalMin": DEFAULT_INTERVAL_MIN, "teamsWebhooks": [], "teamsRepeatMin": DEFAULT_TEAMS_REPEAT_MIN,
                    "primaryAccepting": {"csHealthyMin": 1, "uagOkMin": 1}, "hubUrl": "", "statusPagePollSeconds": 0}
        return self.settings.get()

    def secret(self, k):
        return self.settings.secret(k) if self.settings is not None else None

    @property
    def sending(self):
        return bool(self.cfg()["sending"]) and bool(getattr(self.transport, "live", False))

    def status_page_conf(self, s=None):
        """Monitoring connection values from the settings (UI), falling back to appsettings Notifications:Monitoring. Empty by default."""
        s = s or self.cfg()
        o = self.o.Monitoring
        return {"baseUrl": (s.get("statusPageBaseUrl") or o.BaseUrl or "").rstrip("/"), "pageId": s.get("statusPageId") or o.PageId or "",
                "pageName": s.get("statusPageName") or o.PageName or "", "groupId": s.get("statusPageGroupId") or o.GroupId or "",
                "assetPrefix": s.get("assetPrefix") or o.AssetPrefix or "", "environment": getattr(o, "Environment", "") or "production"}

    def hub_base(self, s=None):
        """Hub base URL for message links: config / install.json override, else derived from the bound host, port and
        certificate (wired by the app context). Without the context (tests), the stored value."""
        fn = getattr(self, "hub_url_fn", None)
        if fn is not None:
            try:
                return (fn() or "").rstrip("/")
            except Exception:  # noqa: BLE001
                return ""
        return ((s or self.cfg()).get("hubUrl") or "").rstrip("/")

    def page_name(self, s=None):
        return self.status_page_conf(s)["pageName"]

    def _ct(self, t):
        try:
            return self.clock.format(t) if self.clock is not None else t.strftime("%Y-%m-%d %H:%M UTC")
        except Exception:  # noqa: BLE001
            return t.strftime("%Y-%m-%d %H:%M UTC")

    def _log(self, **kw):
        if self.plog is not None:
            return self.plog.add(**kw)
        return None

    # ------------------------------------------------------------ gates and dispatch
    def status_page_gate(self, tile, s, kind="status", node=None):
        """Always blocked: there is no status-page publishing. Alerts go to Teams only."""
        del tile, s, kind, node
        return "Status-page publishing is not available."

    def teams_targets(self, tile, s):
        """[(id, name, url)] of the enabled webhooks picked for this tile ([] picked = every enabled webhook)."""
        if self.settings is None:
            return []
        if hasattr(self.settings, "webhook_targets"):
            return self.settings.webhook_targets(tile.get("webhooks") or None, s)
        url = self.secret("teamsWebhook")
        return [("default", "Webhook 1", url)] if url else []

    def teams_names(self, tile, s):
        if self.settings is None or not hasattr(self.settings, "webhooks"):
            return []
        want = set(tile.get("webhooks") or [])
        return [h["name"] for h in self.settings.webhooks(s) if h.get("enabled", True) and (not want or h["id"] in want)]

    def teams_gate(self, tile, s, targets=None):
        if not s["sending"]:
            return "Publishing is disabled."
        if not s["teamsEnabled"]:
            return "Teams is off."
        if not tile.get("teamsOn", True):
            return f"Teams is off for {tile['name']}."
        if not getattr(self.transport, "live", False):
            return "No live transport."
        if not (targets if targets is not None else self.teams_targets(tile, s)):
            return "No enabled Teams webhook for this component."
        return None

    def status_page_components(self, refresh=False):
        return {"items": [], "error": "Remote component catalog removed.", "atUnix": None, "cached": False}

    def status_page_discover(self, page_id=None):
        return {"pages": [], "pageId": None, "groups": [], "error": "Remote discovery removed."}

    def _headers(self, dry=False, tile=None):
        raw = (SAVED_KEY if self._has("statusPageApiKey") else "[no key saved]") if dry else None
        if not dry:
            gid = (tile or {}).get("groupId") if isinstance(tile, dict) else None
            fn = getattr(self.settings, "secret_for_group", None)
            raw = fn(gid) if fn is not None else None
            if not raw:
                raw = self.secret("statusPageApiKey")
        key = raw if dry else status_page_token(raw)
        return {"Authorization": "Bearer " + (key or ""), "Accept": "application/json", "Content-Type": "application/json", "Connection": "close"}

    def send_status_page(self, tile, body, kind, s, node=None, note=None, attempt=0, queue_retry=True, idempotency_key=None):
        """Never publishes to a status page; alerting is Teams-only."""
        why = "Status-page publishing is not available."
        if self._dry is not None:
            self._dry.append({"tile": tile["key"], "channel": "teams-skipped", "kind": kind, "gate": why})
            return {"status": "dry-run", "reason": why}
        self._log(component=tile["key"], node=node, direction="out:teams", kind=kind, url=None, body=None, status="skipped", note=why)
        return {"status": "skipped", "reason": why, "accepted": False}

    def retry_due(self, now=None):
        now = now or self._now()
        s = self.cfg()
        due = [q for q in self.retry_q if q["due"] <= now]
        self.retry_q = [q for q in self.retry_q if q["due"] > now]
        out = []
        for q in due:
            t = self.tile(q["key"])
            if t is None:
                continue
            r = self.send_status_page(t, q["body"], q["kind"], s, node=q.get("node"), note="Retry.", attempt=q["attempt"])
            if r.get("status") == "accepted" and q["kind"] in POST_KINDS:
                self.posted[q["key"]] = q["body"]["component"]["status"]
            out.append({"tile": q["key"], "monitoring": r})
        return out

    def send_teams(self, tile, card, s, node=None, kind="outage"):
        """One post per selected webhook. The log names the webhook, never its URL."""
        targets = self.teams_targets(tile, s)
        why = self.teams_gate(tile, s, targets)
        names = [n for _, n, _ in targets] or self.teams_names(tile, s)
        if self._dry is not None:
            self._dry.append({"tile": tile["key"], "channel": "teams", "kind": kind, "webhooks": names, "card": card, "gate": why})
            return {"status": "dry-run", "reason": why, "webhooks": names}
        if why is not None:
            self._log(component=tile["key"], node=node, direction="out:teams", kind=kind, url="Teams webhook: " + (", ".join(names) or "(none)"),
                      body=card, status="staged", note=why)
            return {"status": "staged", "reason": why, "webhooks": names}
        res_all = []
        for hid, name, url in targets:
            res = self.transport.post("teams", url, teams_body(card, self._hook_fmt(hid, url, s)), {})
            oc = outcome(res)
            st = "accepted" if oc["accepted"] else "pending" if oc["accepted"] is None else "rejected"
            self._log(component=tile["key"], node=node, direction="out:teams", kind=kind, url="Teams webhook: " + name, body=card, status=st,
                      http=res.get("status"), accepted=oc["accepted"], ack=oc["ackId"], reason=oc["reason"])
            self.mark_sent(hid, st)
            res_all.append({"webhook": name, "status": st, "http": res.get("status"), "reason": oc["reason"]})
        st = "accepted" if all(r["status"] == "accepted" for r in res_all) else "rejected" if any(r["status"] == "rejected" for r in res_all) else "pending"
        if kind not in ("cert", "stale", "test"):
            self.teams_at[tile["key"]] = self._now()
        return {"status": st, "accepted": st == "accepted", "webhooks": res_all}

    def mark_sent(self, hid, status):
        """The webhook list's Last sent (best effort)."""
        st = self.settings
        if st is not None and hasattr(st, "mark_sent"):
            try:
                st.mark_sent(hid, int(self._now().timestamp() * 1000), status)
            except Exception:  # noqa: BLE001
                pass  # the send itself is already logged

    def _hook_fmt(self, hid, url, s=None):
        st = self.settings
        if st is not None and hasattr(st, "webhooks") and hasattr(st, "webhook_format"):
            h = next((x for x in st.webhooks(s) if x["id"] == hid), None)
            return st.webhook_format(h, url)
        return default_format(url)

    # ------------------------------------------------------------ webhook Test button and TEST sample alert
    def webhook_send(self, hid, card, kind="test", by=None, component="webhook-test"):
        """One post to ONE webhook, from an admin's Test click. It does not read the Sending / Teams toggles (an explicit test
        of this webhook) and never posts to Monitoring or any other webhook. Logged by webhook name; the URL is never logged."""
        st = self.settings
        if st is None or not hasattr(st, "webhook"):
            return None, "Webhooks are not available."
        h, url = st.webhook(hid)
        if h is None:
            return None, "That webhook no longer exists."
        if not url:
            return None, "This webhook has no URL saved."
        if not getattr(self.transport, "live", False):
            return None, "No live sender in this process."
        fmt = st.webhook_format(h, url)
        res = self.transport.post("teams", url, teams_body(card, fmt), {})
        oc = outcome(res)
        sts = "accepted" if oc["accepted"] else "pending" if oc["accepted"] is None else "rejected"
        self._log(component=component, node=None, direction="out:teams", kind=kind, url="Teams webhook: " + h["name"], body=card, status=sts,
                  http=res.get("status"), accepted=oc["accepted"], ack=oc["ackId"], reason=oc["reason"],
                  note=f"Webhook test by {by or '-'} ({fmt}). Nothing was sent to Monitoring.")
        self.mark_sent(hid, sts)
        return {"webhook": h["name"], "format": fmt, "status": sts, "http": res.get("status"), "reason": oc["reason"]}, None

    def webhook_test(self, hid, by=None):
        h = (self.settings.webhook(hid)[0] if self.settings is not None and hasattr(self.settings, "webhook") else None) or {}
        return self.webhook_send(hid, test_card(h.get("name") or "-", by, self._ct(self._now())), "test", by)

    def sample_card(self, key, d, status=None):
        """A TEST copy of the alert this component would raise, rendered from a dry-run tile d (live poll data). status
        simulates a level when the live result is Operational; the card says so, and that nothing went to Monitoring."""
        t = self.tile(key)
        s = self.cfg()
        now = self._now()
        live = d.get("status") if d.get("status") in STATUS_RANK else None
        sim = status if status in (DEGRADED, PARTIAL, MAJOR) and status != live else None
        st = sim or live or OPERATIONAL
        ex = d.get("explain") or {}
        status_page_would = sim or d.get("statusPageStatus") or st
        card = self._card(t, st, d.get("summary"), now, ex, "dryrun", s)
        label = R.LABEL.get(st, st)
        card["title"] = f"[TEST] Horizon VDI – {t['name']}: {label} (dry run)"
        card["summary"] = f"[TEST] {t['name']}: {label} (dry run)"
        reason = (f"Simulated {label} for this test. Live result: {R.LABEL.get(live, 'no data')}; {d.get('decision') or '-'}" if sim
                  else d.get("decision") or "-")
        facts = card["sections"][0]["facts"]
        for f in facts:
            if f["name"] == "Sent to Monitoring":
                f["name"], f["value"] = "Monitoring status (dry run)", (f"Would send {R.LABEL.get(status_page_would, status_page_would)}; not sent (TEST)" if t.get("componentId")
                                                                 else "Teams only (no Tile ID); not sent (TEST)")
        facts.insert(0, {"name": "Test", "value": "TEST / dry run sample. No outage is declared and nothing was sent to Monitoring."})
        facts.insert(3, {"name": "Reason", "value": reason})
        return card

    # ------------------------------------------------------------ Teams message details
    def _links(self, tile, s):
        hub = self.hub_base(s)
        out = []
        if hub:
            out.append(("Open component in Nova Hub", f"{hub}/#/monitoring?tile={tile['key']}"))
            out.append(("Poll log", f"{hub}/#/monitoring/polls?tile={tile['key']}"))
        if s.get("statusPageUrl"):
            out.append(("Status page", s["statusPageUrl"]))
        return out

    def _sent_text(self, tile, r_status_page, final_status_page, ex):
        if not tile.get("componentId"):
            return "Teams only (no Tile ID)"
        if (ex or {}).get("teamsOnly"):
            return "Teams only (rule): Monitoring keeps Operational"
        if r_status_page is None or r_status_page.get("status") == "held":
            held = self._hold_text(tile["key"])
            if held:
                return held
        if r_status_page is None:
            last = self.last_status_page.get(tile["key"])
            kept = LABEL_OF(self.posted.get(tile["key"]))
            if final_status_page and final_status_page != self.posted.get(tile["key"]):
                return f"Not yet: waiting for the debounce; Monitoring keeps {kept}"
            return f"No change: Monitoring keeps {kept}" + (f" (last {last['result']} {self._ct(dt.datetime.fromisoformat(last['atUtc']))})" if last else "")
        st = r_status_page.get("status")
        lab = R.LABEL.get(final_status_page, final_status_page)
        if st == "accepted":
            return f"{lab} sent {self._ct(self._now())} (HTTP {r_status_page.get('http')})"
        if st == "dry-run":
            return f"{lab} would be sent" + (f"; blocked: {r_status_page['reason']}" if r_status_page.get("reason") else " (every gate open)")
        if st == "staged":
            return f"{lab} NOT sent: {r_status_page.get('reason')}"
        return f"{lab} {st}" + (f" (HTTP {r_status_page.get('http')})" if r_status_page.get("http") else "") + (f": {r_status_page.get('reason')}" if r_status_page.get("reason") else "")

    def _next_text(self, tile, s, now):
        iv = self.interval_for(tile, s)
        if not tile.get("componentId"):
            return None
        if iv <= 0:
            return "only on change"
        last = self.sched_last.get(tile["key"])
        return self._ct((last or now) + dt.timedelta(minutes=iv)) + f" (every {iv} min)"

    def _card(self, t, final, summary, now, ex, kind, s, r_status_page=None, final_status_page=None):
        key = t["key"]
        st = final if final in STATUS_RANK else OPERATIONAL
        start = self.open_since.get(key)
        acc = self.accepting or {}
        info = {"severity": (ex or {}).get("teamsSeverity") or {MAJOR: "critical", PARTIAL: "high", DEGRADED: "warning"}.get(st),
                "sentToStatusPage": self._sent_text(t, r_status_page, final_status_page, ex), "nextSend": self._next_text(t, s, now),
                "started": self._ct(start) if start else None, "duration": _dur(start, now) if start else None,
                "accepting": acc.get("text") if rule_of(t) in ("cs", "uag") else None, "links": self._links(t, s)}
        if kind == "recovery":
            info["severity"] = "resolved"
        return teams_card(t, st, summary, self._ct(now), ex, kind, info)

    @staticmethod
    def _ms(t):
        return int(t.timestamp() * 1000)

    def _hold_text(self, key):
        return None

    def _hold(self, t, ev, s, now):
        return None

    def _confirm_card(self, t, h, s, now, ex, kind):
        return teams_card(t, MAJOR, "", self._ct(now), ex, kind, {})

    def _ask(self, t, h, s, now, ex, kind):
        return {"status": "skipped"}

    def _send_held(self, t, h, s, now, note):
        return {"status": "skipped"}

    def _hold_deliveries_due(self, now, s):
        return []

    def _holds_due(self, now, s):
        return []

    def _hold_reminders(self, now, s):
        return []

    def _holds_mode_changes(self, now, s):
        return []

    def _close_recovered(self, s, now):
        return

    def decide_hold(self, hid, real, by, note=None):
        return None, "Outage confirmation is not available."

    # ------------------------------------------------------------ the poll
    @staticmethod
    def dedupe(pods):
        """One entry per pod: several Connection Servers of a pod each report the whole pod. Prefer a fully readable one."""
        best: dict[str, dict] = {}
        order = []

        def score(p):
            secs = (p.get("infra") or {}).get("sections") or []
            return sum(1 for x in secs if x.get("availability") == AV_OK)
        for p in pods or []:
            infra = p.get("infra") or {}
            k = str(infra.get("podId") or infra.get("podName") or p.get("server") or id(p)).lower()
            if k not in best:
                order.append(k)
                best[k] = p
            elif score(p) > score(best[k]):
                best[k] = p
        return [best[k] for k in order]

    def observe(self, pods, failed=None, source="alarm"):
        """pods: list of {"infra", "capacity", "server"} from one poll; failed: [{"server", "why"}] for Connection Servers that
        could not be read (no credential, Horizon sign-in 401, read error). A failed or empty read is Unknown: nothing is staged,
        the last status is kept, and a Teams stale alert is raised once data is older than policy.maxDataAgeMin. Returns the
        dispatched events. Every run is written to the 24 h poll log."""
        with self._run:
            return self._observe(pods, failed, source)

    def _observe(self, pods, failed, source):
        t0 = time.time()
        now = self._now()
        s = self.cfg()
        rules = self.rules()
        pol = rules.get("policy") or {}
        self.deb.set_polls(self.o.Monitoring.DebouncePolls or (pol.get("debounce") or {}).get("polls") or 3)  # appsettings Notifications:Monitoring:DebouncePolls overrides the file
        if self.maint is not None and self._dry is None:
            self.tick(now, s)
        active = self.maint.active_keys(now) if self.maint is not None else (set(), set())
        pmap = pool_map(self.o.Monitoring.PoolMap)
        page_name = self.page_name()
        teams_pol = pol.get("teams") or {}
        max_age = dt.timedelta(minutes=self.max_age_min())
        events = []
        raw_pods = pods
        with self._lock:
            pods = self.dedupe(pods)
            for p in pods:
                if p.get("server") and (p.get("infra") or {}).get("podName"):
                    self.server_pod[str(p["server"]).lower()] = p["infra"]["podName"]
            have = {((p.get("infra") or {}).get("podName") or "").lower() for p in pods}
            gaps = []
            for f in failed or []:
                mapped = self.server_pod.get(str(f.get("server") or "").lower())
                pod = mapped or str(f.get("server") or "Connection Server")
                if pod.lower() not in have and not any(g["pod"] == pod for g in gaps):
                    # A failed host with no known pod is not a site. Listing it would invent a fake primary site name.
                    gaps.append({"pod": pod, "why": f"{f.get('server')}: {f.get('why') or 'not read'}", "hostOnly": not mapped})
            self.gaps = gaps
            self.pods = pods
            site_gaps = [g for g in gaps if not g.get("hostOnly")]
            pa = dict((pol.get("primaryAccepting") or {}), **{k: v for k, v in (s.get("primaryAccepting") or {}).items() if v})
            acc = R.primary_accepting(rules.get("rules") or {}, pods, pol, self.site_roles(s), int(pa.get("csHealthyMin", 1) or 1),
                                      int(pa.get("uagOkMin", 1) or 1), site_gaps)
            self.accepting = acc
            ctx = {"policy": pol, "siteRoles": self.site_roles(s), "gaps": site_gaps, "accepting": acc["value"], "acceptingInfo": acc}
            for t in self.tiles():
                key = t["key"]
                tp = self.pods_for(t, pods)
                score_soon = bool((pol.get("certificates") or {}).get("scoreExpiringSoon"))
                nodes = nodes_of(t, tp, pmap, score_soon)
                excluded = []
                for n in nodes:
                    nk = f"{key}|{n['name'].lower()}"
                    why = "Maintenance" if nk in active[1] else None if self.node_send(t, n["name"], s) else "Ignored for Monitoring"
                    if why:
                        excluded.append(n["name"])
                        state = f"{why}:{n['level']}"
                        if self.node_state.get(nk) != state:
                            self.node_state[nk] = state
                            self._log(component=key, node=n["name"], direction="node", kind="skip", status="skipped", url=None, body=None,
                                      note=f"{why}: {n['name']} is {n['level'] or 'unknown'}; excluded from Monitoring payloads and Teams alerts.")
                    else:
                        self.node_state.pop(nk, None)
                tpods = without_nodes(t, member_filter(t, tp, pmap), excluded)
                ex = explain_tile(t, tpods, pmap, rules, ctx if rule_of(t) != "svcacct" else dict(ctx, gaps=[]))
                st, summary, has = ex["status"], ex["summary"], ex["hasData"]
                base = {"tile": t, "excluded": excluded, "atUtc": now.isoformat(), "assumed": rule_of(t) in ASSUMED_RULES,
                        "explain": ex}
                prev = self.last.get(key) or {}
                if key in active[0]:
                    self.deb.pop(key)
                    self.deb.pop(key + "|monitoring")
                    self.last[key] = {**base, "raw": st if has else None, "status": "under_maintenance",
                                      "summary": "Under maintenance: outage payloads and Teams alerts are suppressed.", "wouldPost": None,
                                      "decision": "Under maintenance: nothing is scored or sent."}
                    continue
                if st == "not_applicable":
                    self.last[key] = {**base, "raw": None, "status": "not_applicable", "summary": summary, "wouldPost": None,
                                      "decision": "Not applicable on this install."}
                    continue
                if not has:
                    self.last[key] = {**base, "raw": None, "status": None, "summary": "no data", "wouldPost": None, "decision": "No data: nothing sent."}
                    continue
                if st == R.UNKNOWN:
                    seen = self.fresh.get(key)
                    stale = seen is None or now - seen > max_age
                    why = "; ".join(ex.get("unknown") or []) or "no readable data"
                    self.last[key] = {**base, "raw": None, "status": R.UNKNOWN, "stale": stale, "keptStatus": self.posted.get(key),
                                      "summary": f"Unknown ({why}). Nothing sent; Monitoring keeps {LABEL_OF(self.posted.get(key))}.",
                                      "wouldPost": None, "statusPageWould": None, "statusPageSummary": prev.get("statusPageSummary"),
                                      "decision": f"Unknown: nothing sent; Monitoring keeps {LABEL_OF(self.posted.get(key))}."}
                    if stale and seen is not None and key not in self.stale_sent and teams_pol.get("staleAlert", True):
                        self.stale_sent.add(key)
                        events.append({"t": t, "final": R.UNKNOWN, "summary": f"No fresh data for {int((now - seen).total_seconds() // 60)} min: {why}",
                                       "body": None, "teams": True, "kind": "stale", "ex": ex})
                    continue
                self.fresh[key] = now
                self.stale_sent.discard(key)
                final, ready = self.deb.push(key, st)
                cfinal, cready = self.deb.push(key + "|monitoring", ex.get("statusPageStatus") or OPERATIONAL)
                body = payload(t, cfinal, summary, page_name, now) if cready and cfinal and t.get("componentId") else None
                deb = {"polls": self.deb.polls, "window": list(self.deb.hist.get(key) or []), "confirmed": final if ready else None,
                       "statusPageWindow": list(self.deb.hist.get(key + "|monitoring") or []), "statusPageConfirmed": cfinal if cready else None}
                ev = {"t": t, "final": final, "summary": summary, "body": None, "teams": False, "kind": "outage", "ex": ex, "cfinal": cfinal}
                # Publishing off = validation mode: log every confirmed Monitoring payload as staged (not sent), every poll.
                # Publishing on: post on status change OR when the send schedule is due (incl. Operational→Operational).
                validate = not s["sending"]
                changed = cfinal != self.posted.get(key) and cfinal != self.pending.get(key)
                iv = self.interval_for(t, s)
                last_s = self.sched_last.get(key)
                due = (iv > 0 and bool(t.get("componentId")) and cready and bool(cfinal)
                       and (last_s is None or (now - last_s).total_seconds() >= iv * 60 - 5))
                if body is not None and (validate or changed or due):
                    ev["body"] = body
                    if validate:
                        ev["skipPosted"] = True
                    elif due and not changed:
                        ev["schedSend"] = True
                        ev["kind"] = "scheduled"
                # A Teams rule scope treats a component whose failing items are all out of scope as Operational (Teams only)
                tfinal = final if not ready or final == OPERATIONAL or self.teams_scope_hit(t, nodes, tp, excluded) else OPERATIONAL
                if ready and tfinal != self.teams_posted.get(key):
                    before = self.teams_posted.get(key)
                    self.teams_posted[key] = tfinal
                    ev["tfinal"] = tfinal
                    if tfinal != OPERATIONAL:
                        if before in (None, OPERATIONAL):
                            self.open_since[key] = now
                        if self.teams_level_ok(t, tfinal):
                            ev["teams"], ev["kind"] = True, ("outage" if before in (None, OPERATIONAL) or not self.teams_level_ok(t, before) else "update")
                    elif before not in (None, OPERATIONAL) and teams_pol.get("postRecovery", True) and self.teams_level_ok(t, before):
                        ev["teams"], ev["kind"] = True, "recovery"
                kept = LABEL_OF(self.posted.get(key))
                status_page_lab = R.LABEL.get(cfinal or ex.get("statusPageStatus") or OPERATIONAL, cfinal or OPERATIONAL)
                tile_lab = t.get("name") or key
                if not t.get("componentId"):
                    send_bit = "; Teams only"
                elif not cready:
                    send_bit = f" (debounce {len(deb['statusPageWindow'])}/{self.deb.polls}; Monitoring keeps {kept})"
                elif ev["body"] is not None:
                    if validate:
                        send_bit = f"; Staged — would post {status_page_lab} to Monitoring for {tile_lab} (Publishing off)"
                    elif ev.get("schedSend"):
                        send_bit = f"; Posted {status_page_lab} to Monitoring for {tile_lab} (scheduled)"
                    else:
                        send_bit = f"; Posted {status_page_lab} to Monitoring for {tile_lab} (status change)"
                elif iv <= 0:
                    send_bit = f"; Unchanged — Monitoring posts only on status change ({tile_lab})"
                else:
                    mins = 0 if last_s is None else max(0, int(iv - (now - last_s).total_seconds() / 60))
                    send_bit = f"; Unchanged — next Monitoring post in {mins} min ({tile_lab})"
                decision = (f"Scored {R.LABEL.get(st, st)}; Monitoring {R.LABEL.get(ex.get('statusPageStatus') or OPERATIONAL)}"
                            + send_bit
                            + (f"; Teams {ev['kind']}" if ev["teams"] else ""))
                self.last[key] = {**base, "raw": st, "status": final if ready else (prev.get("status") if prev.get("status") in STATUS_RANK else None),
                                  "pendingRaw": None if ready and final == st else st,
                                  "summary": summary, "wouldPost": body, "statusPageWould": cfinal if cready else None, "statusPageSummary": summary,
                                  "debounce": deb, "decision": decision}
                if ev["body"] is not None or ev["teams"]:
                    events.append(ev)
                events += self._cert_events(t, tp, pol, excluded)
            self.last_run = now.isoformat()
        self._close_recovered(s, now)
        out = []
        for ev in events:
            t, final = ev["t"], ev["final"]
            r = {"tile": t["key"], "status": final, "kind": ev["kind"]}
            if ev.get("body") is not None:
                st_ = ev["body"]["component"]["status"]
                held = self._hold(t, ev, s, now)
                if held is not None:
                    r["monitoring"] = held
                    e = self.last.get(t["key"])
                    if not ev.get("confirmDelivered") and e and e.get("decision"):
                        e["decision"] = re.sub(r"; Posted (.+?) to Monitoring for (.+?) \((?:status change|scheduled)\)",
                                               r"; Held \1 for confirmation in Teams (\2)", e["decision"])
                else:
                    kind = "scheduled" if ev.get("schedSend") else status_page_post_kind(st_)
                    note = "Scheduled re-send." if ev.get("schedSend") else ev.get("confirmNote")
                    r["monitoring"] = self.send_status_page(t, ev["body"], kind, s, note=note)
                    if ev.get("directHoldId") and self.holds is not None:
                        self.holds.set_result(ev["directHoldId"], self._sent_text(t, r["monitoring"], st_, None))
                    # Validation (Publishing off) must not mark posted, so the first real enable still sends.
                    if not ev.get("skipPosted") and not r["monitoring"].get("retryAt"):
                        self.posted[t["key"]] = st_
                self.sched_last[t["key"]] = now
            if ev["teams"] and ev.get("asked") and ev["kind"] in ("outage", "update"):
                r["teams"] = {"status": "replaced", "reason": "The Teams confirmation card covers this alert."}
            elif ev["teams"]:
                card = self._card(t, ev.get("tfinal", final), ev["summary"], now, ev.get("ex"), ev["kind"], s, r.get("monitoring"), ev.get("cfinal")) if ev["kind"] not in ("cert", "stale") \
                    else teams_card(t, final if final in STATUS_RANK else OPERATIONAL, ev["summary"], self._ct(now), ev.get("ex"), ev["kind"],
                                    {"links": self._links(t, s), "sentToStatusPage": "Teams only (warning)"})
                r["teams"] = self.send_teams(t, card, s, node=ev.get("node"), kind=ev["kind"])
                if ev["kind"] == "recovery":
                    self.open_since.pop(t["key"], None)
            out.append(r)
        if self.poll_log is not None and self._dry is None:
            try:
                self.poll_log.add(source, *self._poll_record(raw_pods, failed, out, acc), ms=int((time.time() - t0) * 1000))
            except Exception:  # noqa: BLE001
                pass
        return out

    def _poll_record(self, pods, failed, out, acc):
        tiles = {}
        detail = {}
        for t in self.tiles():
            e = self.last.get(t["key"]) or {}
            tiles[t["key"]] = {"name": t["name"], "status": e.get("status"), "raw": e.get("raw"), "monitoring": e.get("statusPageWould"),
                               "decision": e.get("decision"), "why": score_note(e.get("decision")),
                               "note": score_note(e.get("decision")), "statusPageWhy": plain_decision(e.get("decision")),
                               "summary": e.get("summary"), "body": e.get("wouldPost")}
            detail[t["key"]] = {"name": t["name"], "explain": e.get("explain"), "debounce": e.get("debounce"), "decision": e.get("decision"),
                                "excluded": e.get("excluded"), "summary": e.get("summary")}
        sent = [{"tile": r["tile"], "kind": r["kind"], "monitoring": (r.get("monitoring") or {}).get("status"),
                 "reason": (r.get("monitoring") or {}).get("reason"), "http": (r.get("monitoring") or {}).get("http"),
                 "teams": (r.get("teams") or {}).get("status")} for r in out]
        by_post = {x["tile"]: x for x in sent if x.get("monitoring")}
        for key, tile in tiles.items():
            hit = by_post.get(key)
            tile["post"] = hit.get("monitoring") if hit else None
            tile["postReason"] = hit.get("reason") if hit else None
        summary = {"pods": len(pods or []), "failed": len(failed or []), "accepting": (acc or {}).get("value"),
                   "bad": sorted(k for k, v in tiles.items() if v["status"] in (DEGRADED, PARTIAL, MAJOR)), "events": len(out), "tiles": tiles}
        data = {"raw": compact_pods(pods, failed), "accepting": acc, "tiles": detail, "dispatch": sent}
        return summary, data

    def _in_teams_scope(self, t, names):
        from .teams_rules import in_scope
        return in_scope(self.teams_scope(t), names)

    def _cert_events(self, t, pods, pol, excluded):
        """Teams-only warning when a CS / UAG / vCenter certificate expires within policy.certificates.warnDays."""
        c = pol.get("certificates") or {}
        if rule_of(t) not in (c.get("components") or ["cs", "uag", "vcenter"]) or rule_of(t) not in NODE_SECTION:
            return []
        warn = int(c.get("warnDays", 30) or 30)
        ex = {n.lower() for n in excluded}
        out = []
        for p in pods:
            for sec in _sections(p.get("infra"), NODE_SECTION[rule_of(t)]):
                for r in sec.get("rows") or []:
                    d = r.get("certDaysLeft")
                    name = r.get("name") or "?"
                    nk = f"{t['key']}|{name.lower()}"
                    if d is None or d > warn or name.lower() in ex or not self._in_teams_scope(t, [name, (p.get("infra") or {}).get("podName")]):
                        self.cert_sent.pop(nk, None)
                        continue
                    bucket = 0 if d <= 0 else 7 if d <= 7 else warn
                    if self.cert_sent.get(nk) == bucket:
                        continue
                    self.cert_sent[nk] = bucket
                    out.append({"t": t, "final": WARN_STATUS, "summary": f"{name}: certificate expires in {d} day(s)" + (f" ({r.get('certExpiresCt')})" if r.get("certExpiresCt") else ""),
                                "body": None, "teams": True, "kind": "cert", "node": name, "ex": None})
        return out

    # ------------------------------------------------------------ dry run
    def manual_check(self, pods, failed=None, keys=None, note=None, by=None):
        """Run check now. A live read-only poll scored exactly like a dry run (nothing is sent, no state changes), logged
        as MANUAL in the payload log and as a 'manual' poll record; the result is kept per component and shown in the views."""
        return self.dry_run(pods, failed, keys, note, mode="manual", by=by)

    def manual_wait(self, key, now=None):
        """Seconds until a manual check of key (or '*' for all) is allowed again (policy.manualCheck.minIntervalSec, 30 s default)."""
        gap = int((self.policy().get("manualCheck") or {}).get("minIntervalSec", 30) or 30)
        last = self.manual_at.get(key)
        t = now if now is not None else time.time()
        return 0 if last is None else max(0, int(gap - (t - last) + 0.999))

    def dry_run(self, pods, failed=None, keys=None, note=None, mode="dryrun", by=None):
        """Runs the full scoring on a fresh poll exactly like a live run, but nothing leaves the server and no state changes:
        debounce, last-sent, retry queue, Teams timers and the poll history are restored afterwards. Returns per tile the
        trace, the exact Monitoring request (key shown as [saved key]), the Teams card and webhook names, and the gate that would
        block a live send. Writes one DRY RUN entry per tile to the payload log and one dry-run poll record."""
        with self._run:
            snap = {a: copy.deepcopy(getattr(self, a)) for a in STATE_ATTRS}
            plog, plg = self.plog, self.poll_log
            self.plog = self.poll_log = None
            self._dry = []
            t0 = time.time()
            try:
                self._observe(pods, failed, "dryrun")
                last, acc, dry, gaps = copy.deepcopy(self.last), self.accepting, self._dry, list(self.gaps)
                now = self._now()
                s = self.cfg()
                res = []
                for t in self.tiles():
                    if keys and t["key"] not in keys:
                        continue
                    res.append(self._dry_tile(t, last.get(t["key"]) or {}, [d for d in dry if d["tile"] == t["key"]], s, now, snap))
            finally:
                for a, v in snap.items():
                    setattr(self, a, v)
                self.plog, self.poll_log = plog, plg
                self._dry = None
        if mode == "manual":
            return self._manual_done(pods, failed, res, acc, gaps, note, by, t0)
        for r in res:
            gate = r["statusPageGate"]
            self._log(component=r["key"], node=None, direction="dryrun", kind="dryrun", status="DRY RUN", url=r["monitoring"]["url"] if r.get("monitoring") else None,
                      body={"monitoring": (r.get("monitoring") or {}).get("body"), "teams": r["teams"]["card"]},
                      note=(f"Dry run ({note}). " if note else "Dry run. ") + f"Scored {R.LABEL.get(r['status'], r['status'] or 'no data')}; "
                      + (f"Monitoring {R.LABEL.get(r['statusPageStatus'], '-')}; a live send would be blocked by: {gate}" if gate else
                         f"Monitoring {R.LABEL.get(r['statusPageStatus'], '-')}; every Monitoring gate is open, a live send would go out")
                      + f". Teams: {r['teams']['gate'] or 'would post to ' + ', '.join(r['teams']['webhooks'])}. Nothing was sent.")
        if self.poll_log is not None:
            try:
                summ = {"pods": len(pods or []), "failed": len(failed or []), "accepting": (acc or {}).get("value"), "events": 0,
                        "bad": sorted(r["key"] for r in res if r["status"] in (DEGRADED, PARTIAL, MAJOR)),
                        "tiles": {r["key"]: {"name": r["name"], "status": r["status"], "monitoring": r["statusPageStatus"], "decision": r["decision"]} for r in res}}
                self.poll_log.add("dryrun", summ, {"raw": compact_pods(pods, failed), "accepting": acc, "tiles": {r["key"]: r for r in res}},
                                  ms=int((time.time() - t0) * 1000))
            except Exception:  # noqa: BLE001
                pass
        return {"atUtc": self._now().isoformat(), "accepting": acc, "gaps": gaps, "tiles": res, "note": note,
                "summary": "Dry run: nothing was sent; debounce, last-sent and schedules were not changed."}

    def _manual_view(self, key):
        m = self.manual.get(key)
        if not m:
            return None
        try:
            ct = self._ct(dt.datetime.fromisoformat(m["atUtc"]))
        except (TypeError, ValueError):
            ct = None
        return dict(m, atCt=ct, waitSec=self.manual_wait(key))

    def _manual_done(self, pods, failed, res, acc, gaps, note, by, t0):
        ms = int((time.time() - t0) * 1000)
        at = self._now()
        for r in res:
            ex = r.get("explain") or {}
            groups = [{"group": g.get("group"), "role": g.get("role"), "status": g.get("status"), "matched": g.get("matched"), "vars": g.get("vars"),
                       "failing": g.get("failing")} for g in ex.get("groups") or []]
            rec = {"atUtc": at.isoformat(), "status": r["status"], "statusPageStatus": r["statusPageStatus"], "summary": r["summary"], "by": by, "ms": ms,
                   "groups": groups, "unknown": ex.get("unknown") or [], "nodes": len(r.get("explain", {}).get("nodes") or []) or None,
                   "pods": len(pods or []), "failed": [f.get("server") for f in failed or []]}
            self.manual[r["key"]] = rec
            r["manual"] = rec
            # Full would-be Monitoring payload + gate in the payload log (same as dry run) so operators can prove the path before enabling send.
            monitoring = r.get("monitoring") or {}
            gate = r.get("statusPageGate")
            self._log(component=r["key"], node=None, direction="manual", kind="manual", status="MANUAL",
                      url=monitoring.get("url"),
                      body={"status": r["status"], "statusPageStatus": r["statusPageStatus"], "summary": r["summary"], "groups": groups,
                            "monitoring": monitoring.get("body"), "statusPageGate": gate, "teams": (r.get("teams") or {}).get("card")},
                      note=(f"Manual check{' by ' + by if by else ''}{' (' + note + ')' if note else ''}: scored "
                            + f"{R.LABEL.get(r['status'], r['status'] or 'no data')} in {ms} ms. "
                            + (f"Monitoring gate: {gate}. " if gate else "Monitoring gates open (would send if Publishing + tile Monitoring on). ")
                            + "Nothing was sent to Monitoring or Teams."))
        if self.poll_log is not None:
            try:
                summ = {"pods": len(pods or []), "failed": len(failed or []), "accepting": (acc or {}).get("value"), "events": 0, "by": by,
                        "bad": sorted(r["key"] for r in res if r["status"] in (DEGRADED, PARTIAL, MAJOR)),
                        "tiles": {r["key"]: {"name": r["name"], "status": r["status"], "monitoring": r["statusPageStatus"], "decision": r["decision"]} for r in res}}
                self.poll_log.add("manual", summ, {"raw": compact_pods(pods, failed), "accepting": acc, "tiles": {r["key"]: r for r in res}}, ms=ms)
            except Exception:  # noqa: BLE001
                pass
        return {"atUtc": at.isoformat(), "accepting": acc, "gaps": gaps, "note": note, "mode": "manual", "ms": ms,
                "tiles": [{k: r.get(k) for k in ("key", "name", "componentId", "status", "statusPageStatus", "summary", "explain", "manual", "excluded")} for r in res],
                "summary": "Manual check: live read-only poll, scored now. Nothing was sent to Monitoring or Teams; debounce and schedules were not changed."}

    def _dry_tile(self, t, e, dry, s, now, snap):
        key = t["key"]
        st = e.get("status")
        ex = e.get("explain") or {}
        raw_status_page = ex.get("statusPageStatus") if e.get("raw") else None
        gate = self.status_page_gate(t, s)
        tst = st if st in STATUS_RANK else raw_status_page if raw_status_page in STATUS_RANK else OPERATIONAL
        kind = "recovery" if tst == OPERATIONAL else "outage" if snap["teams_posted"].get(key) in (None, OPERATIONAL) else "update"
        card = self._card(t, e.get("raw") if e.get("raw") in STATUS_RANK else tst, e.get("summary"), now, ex, kind, s, None, raw_status_page)
        targets = self.teams_targets(t, s)
        names = [n for _, n, _ in targets] or self.teams_names(t, s)
        tgate = self.teams_gate(t, s, targets)
        if tst == OPERATIONAL and kind == "recovery" and snap["teams_posted"].get(key) in (None, OPERATIONAL):
            tgate_note = "No Teams message: the tile is Operational and no outage is open."
        elif not self.teams_level_ok(t, tst) and tst != OPERATIONAL:
            tgate_note = f"No Teams message: below this tile's Teams minimum ({R.LABEL.get(t.get('teamsMin') or DEGRADED)})."
        else:
            tgate_note = None
        return {"key": key, "name": t["name"], "componentId": t.get("componentId"), "status": st, "raw": e.get("raw"),
                "statusPageStatus": raw_status_page, "summary": e.get("summary"), "decision": e.get("decision"), "debounce": e.get("debounce"),
                "explain": ex, "excluded": e.get("excluded") or [], "monitoring": None, "statusPageGate": gate,
                "wouldDispatch": dry,
                "teams": {"webhooks": names, "card": card, "gate": tgate, "note": tgate_note, "kind": kind},
                "lastSent": snap["posted"].get(key), "unchanged": "Debounce and last-sent were not changed."}

    # ------------------------------------------------------------ scheduled re-send, Teams repeat
    def scheduled(self, now=None):
        """Re-send each Monitoring tile's current status every N minutes (global default, per-tile override; 0 = only on change).
        Only when Sending, the tile toggle and every other Monitoring gate are open; otherwise nothing is sent or logged and the
        reason is shown on the tile. The status is the last debounced one from the poll (it does not poll again).
        Also repeats a Teams update every teamsRepeatMin (default 30) while a tile is not Operational."""
        with self._run:
            return self._scheduled(now)

    def _scheduled(self, now=None):
        now = now or self._now()
        s = self.cfg()
        out = self.retry_due(now)
        out += self._hold_deliveries_due(now, s)
        out += self._holds_mode_changes(now, s)
        out += self._holds_due(now, s)
        out += self._hold_reminders(now, s)
        max_age = dt.timedelta(minutes=self.max_age_min())
        poll_stale = self.last_run is not None and now - dt.datetime.fromisoformat(self.last_run) > max_age
        repeats = []
        with self._lock:
            due = []
            for t in self.tiles():
                key = t["key"]
                e = self.last.get(key) or {}
                tp = self.teams_posted.get(key)
                rp = self.teams_repeat_for(t, s)
                if (rp > 0 and tp not in (None, OPERATIONAL) and self.teams_level_ok(t, tp) and not poll_stale
                        and e.get("status") not in (R.UNKNOWN, "under_maintenance") and self.teams_gate(t, s) is None):
                    at = self.teams_at.get(key)
                    if at is None or (now - at).total_seconds() >= rp * 60 - 5:
                        self.teams_at[key] = now
                        repeats.append((t, tp, e))
                iv = self.interval_for(t, s)
                if not t.get("componentId") or iv <= 0:
                    self.sched_note.pop(key, None)
                    continue
                st = self.posted.get(key)
                if poll_stale or e.get("status") == R.UNKNOWN:
                    self.sched_note[key] = f"Paused: no fresh data (older than {self.max_age_min()} min). Nothing is sent; Monitoring keeps the last status."
                    continue
                if key in self.pending:
                    self.sched_note[key] = "Waiting for a retry."
                    continue
                hold = self.holds.open_for(key) if self.holds is not None else None
                if hold is not None and hold["state"] in ("pending", "false"):
                    self.sched_note[key] = ("Held: waiting for outage confirmation." if hold["state"] == "pending"
                                            else "Paused: this outage was marked as a false alarm.")
                    continue
                if st is None or e.get("status") in (None, "under_maintenance", "not_applicable"):
                    self.sched_note[key] = ("Under maintenance." if e.get("status") == "under_maintenance" else
                                            "Not applicable here." if e.get("status") == "not_applicable" else "Waiting for a scored poll.")
                    continue
                why = self.status_page_gate(t, s)
                if why is not None:
                    self.sched_note[key] = f"Paused: {why}"
                    continue
                last = self.sched_last.get(key)
                if last is not None and (now - last).total_seconds() < iv * 60 - 5:
                    continue
                self.sched_last[key] = now
                self.sched_note.pop(key, None)
                due.append((t, payload(t, st, e.get("statusPageSummary"), self.page_name(), now)))
        for t, tp, e in repeats:
            card = self._card(t, tp, e.get("summary"), now, e.get("explain"), "repeat", s, None, e.get("statusPageWould"))
            out.append({"tile": t["key"], "teams": self.send_teams(t, card, s, kind="repeat")})
        return out

    # ------------------------------------------------------------ maintenance
    def tick(self, now=None, s=None):
        """Start due windows and end finished ones. Component windows post to Teams."""
        if self.maint is None:
            return []
        now = now or self._now()
        s = s or self.cfg()
        done = []
        for m in self.maint.due(now):
            done.append(self._maint_post(m, start=m["state"] == "scheduled", s=s, now=now))
        return done

    def _maint_post(self, m, start, s, now):
        """Local mute always; Teams message for component windows (server windows stay local-only)."""
        t = self.tile(m["component"])
        label = "Start" if start else "End"
        r = {"status": "local", "accepted": False}
        if t is None:
            self._log(component=m["component"], node=m.get("node"), direction="out:teams", kind="maintenance", status="local",
                      url=None, body=None, change=m["change"], note=f"{label} {m['change']}; unknown component.")
        elif m.get("node"):
            self._log(component=m["component"], node=m.get("node"), direction="out:teams", kind="maintenance", status="local",
                      url=None, body=None, change=m["change"], note=f"{label} {m['change']}; server window local mute only.")
        else:
            card = self._maint_card(t, m, start, s, now)
            teams = self.send_teams(t, card, s, node=None, kind="maintenance")
            r = {**teams, "accepted": bool(teams.get("accepted"))}
        self.maint.advance(m["id"], "active" if start else "completed", r.get("status"), now)
        if not start:
            self.posted.pop(m["component"], None)
            self.teams_posted.pop(m["component"], None)
            self.deb.pop(m["component"])
        return {"id": m["id"], "start": start, **r}


    def _maint_card(self, t, m, start, s, now):
        window = None
        if m.get("startUnix") and m.get("endUnix"):
            a, b = (self._ct(dt.datetime.fromtimestamp(int(m[k]), dt.timezone.utc)) for k in ("startUnix", "endUnix"))
            window = f"{a} – {b}"
        return maintenance_card(t, m, start, self._ct(now), window, self._links(t, s))

    def start_maintenance(self, mid, by=None):
        """Start now for a scheduled window: the same Teams message as the automatic start."""
        now = self._now()
        m = self.maint.get(mid)
        if m is None:
            return None, "Not found."
        if m["state"] != "scheduled":
            return None, f"Window is already {m['state']}."
        return self._maint_post(m, start=True, s=self.cfg(), now=now), None

    def end_maintenance(self, mid, by=None):
        now = self._now()
        m = self.maint.get(mid)
        if m is None:
            return None, "Not found."
        if m["state"] == "scheduled":
            self.maint.advance(mid, "cancelled", None, now)
            self._log(component=m["component"], node=m.get("node"), direction="out:teams", kind="maintenance", status="staged", url=None, body=None, change=m["change"],
                      note=f"Cancelled {m['change']} before it started; nothing to complete.")
            return {"id": mid, "status": "cancelled"}, None
        if m["state"] != "active":
            return None, f"Window is already {m['state']}."
        return self._maint_post(m, start=False, s=self.cfg(), now=now), None

    def preview_maintenance(self, m, start=True):
        """The Teams message this window sends at start or end. m needs component and change; nothing is sent."""
        t = self.tile(m["component"])
        if t is None:
            return None
        return {"component": m["component"], "name": t.get("name"), "message": card_message(self._maint_card(t, m, start, self.cfg(), self._now()))}

    def preview_maintenance_window(self, mid):
        """The next message for this window: start when scheduled, end when active."""
        m = self.maint.get(mid)
        if m is None:
            return None, "Not found."
        if m["state"] not in ("scheduled", "active"):
            return None, f"Window is already {m['state']}."
        start = m["state"] == "scheduled"
        prev = self.preview_maintenance(m, start)
        if prev is None:
            return None, "Unknown component."
        return {"id": mid, "kind": "start" if start else "end", "change": m["change"], "state": m["state"], "component": m["component"],
                "node": m.get("node"), "name": prev["name"], "message": None if m.get("node") else prev["message"],
                "serverOnly": bool(m.get("node"))}, None

    # ------------------------------------------------------------ send test
    def send_test(self, key):
        s = self.cfg()
        t = self.tile(key)
        if t is None:
            return None, "Unknown component."
        if not s["sending"] or not s["components"].get(key, False):
            return None, "Turn on Sending and this component first."
        now = self._now()
        e = self.last.get(key) or {}
        st = e.get("status") if e.get("status") in STATUS_RANK else OPERATIONAL
        out = {"tile": key}
        if t.get("componentId"):
            out["monitoring"] = self.send_status_page(t, payload(t, st, "test from Nova Hub", self.page_name(), now), "test", s)
        if s["teamsEnabled"]:
            out["teams"] = self.send_teams(t, self._card(t, st, "Test from Nova Hub", now, e.get("explain"), "test", s), s, kind="test")
        return out, None

    # ------------------------------------------------------------ views
    def _has(self, k):
        st = self.settings
        if st is None:
            return False
        return st.has_secret(k) if hasattr(st, "has_secret") else bool(st.secret(k))

    def _preview(self, t, local, summary, s):
        """What would leave the server for this tile right now, and why it does not (gates; nothing is sent here)."""
        monitoring = self.status_page_gate(t, s)
        alert = local in (MAJOR, PARTIAL, DEGRADED)
        teams = self.teams_gate(t, s)
        e = self.last.get(t["key"]) or {}
        ex = e.get("explain") or {}
        sec = [g["site"] for g in ex.get("groups") or [] if g.get("role") == "secondary" and g.get("site")]
        route = ("Teams only (no Tile ID)." if not t.get("componentId") else
                 "Teams only by rule: Monitoring keeps Operational." if ex.get("teamsOnly") else
                 "Per site: a primary-site result goes to Monitoring. A secondary-site result is Informational (Teams only) while the primary site "
                 "is available; when it is not, secondary-site Connection Server and gateway results use the primary levels." +
                 (f" Secondary sites: {', '.join(sorted(set(sec)))}." if sec else ""))
        return {"statusPageGate": monitoring, "teamsGate": teams if alert else "No alert: the component is Operational.", "teamsGateRaw": teams, "route": route,
                "teamsPreview": self._card(t, local, summary, self._now(), ex, "outage", s, None, e.get("statusPageWould")) if alert else None}

    def board(self, tiles):
        """Site x component grid: per tile and site, the worst server level and counts (from the same poll)."""
        sites = [x["name"] for x in self.sites()]
        rows = []
        for t in tiles:
            cells = {}
            for n in t.get("nodes") or []:
                pod = n.get("pod") or "?"
                c = cells.setdefault(pod, {"ok": 0, "warn": 0, "down": 0, "unknown": 0, "total": 0})
                lv = n.get("level") if n.get("level") in (OK, WARN, DOWN) else "unknown"
                c[lv] += 1
                c["total"] += 1
            for pod, c in cells.items():
                c["level"] = DOWN if c["down"] else WARN if c["warn"] else "unknown" if c["unknown"] and not c["ok"] else OK
                if pod not in sites:
                    sites.append(pod)
            for g in self.gaps:
                if g.get("hostOnly"):
                    continue
                cells.setdefault(g["pod"], {"ok": 0, "warn": 0, "down": 0, "unknown": 0, "total": 0, "level": "unknown", "gap": g["why"]})
            rows.append({"key": t["key"], "name": t["name"], "status": t.get("status"), "statusPageWould": t.get("statusPageWould"), "cells": cells})
        return {"sites": sites, "rows": rows}

    # ------------------------------------------------------------ Environment Health page
    def why_no_data(self, t, e, nodes):
        """The real reason a component shows No data (never a bare dash): not applicable, nothing mapped, not reported by this
        Horizon version, a pod that could not be read, or no poll yet. None when the component has data."""
        ex = e.get("explain") or {}
        if e.get("status") not in (None, R.UNKNOWN, "not_applicable") and nodes:
            return None
        rule = rule_of(t)
        if not self.pods and not self.gaps:
            return "Waiting for the first health poll"
        if ex.get("notApplicable"):
            sm = ex.get("summary") or ""
            if "Restricted" in sm and rule == "pool":
                return "No Restricted pods on this environment (desktop pools are scored on Restricted pods only)"
            return sm[:1].upper() + sm[1:] if sm else "Not applicable on this environment"
        kind = NODE_SECTION.get(rule)
        if kind and kind != "svcacct" and not nodes:
            secs = [s for p in self.pods for s in (p.get("infra") or {}).get("sections") or [] if s.get("kind") == kind]
            if secs and not any(s.get("availability") == AV_OK for s in secs):
                if rule == "esxi" and any(s.get("availability") == R.AV_NA for s in secs):
                    return "This Horizon version does not report ESXi hosts (monitor API not available)"
                note = next((s.get("note") for s in secs if s.get("note")), None)
                return note or "Not reported by Horizon"
        if ex.get("unknown"):
            return "; ".join(str(x) for x in ex["unknown"])[:300]
        if rule == "pool":
            want = t.get("pools") or pool_map(self.o.Monitoring.PoolMap).get(t["key"]) or []
            if not want:
                return "No pools mapped"
            have = {(it.get("name") or "").lower() for p in self.pods for it in (((p.get("capacity") or {}).get("pools") or {}).get("items") or [])}
            if not any(w.lower() in have for w in want):
                return "None of the mapped pools are on this environment (" + ", ".join(want[:4]) + ("…" if len(want) > 4 else "") + ")"
        if rule == "rds":
            av = [((p.get("capacity") or {}).get("farms") or {}).get("availability") for p in self.pods]
            if av and all(a == R.AV_NA for a in av):
                return "Horizon does not report RDS farms on this environment"
            if not nodes:
                return "No RDS farms on this environment"
        if kind and kind != "svcacct":
            if not nodes:
                return {"esxi": "Horizon reported no ESXi hosts", "vcenter": "No vCenter Servers on this environment",
                        "cs": "No Connection Servers reported", "uag": "No Unified Access Gateways reported",
                        "ad": "No AD domains reported"}.get(rule, "Nothing reported on this environment")
        if rule == "svcacct" and not nodes:
            return "No service accounts are monitored (Settings › Service accounts)"
        if nodes and e.get("status") is None:
            return "Read, but not scored yet: waiting for the next poll"
        return "No data from the last poll" if not nodes else None

    def history(self, hours=24, limit=600):
        """Per component, the scored status of each scheduled and manual poll in the last 24 h (oldest first) for the sparkline."""
        if self.poll_log is None:
            return {}
        try:
            rows = self.poll_log.list(limit)
        except Exception:  # noqa: BLE001
            return {}
        since = self._now().timestamp() - hours * 3600
        out = {}
        for r in reversed(rows):
            if r.get("source") == "dryrun" or (r.get("atUnix") or 0) < since:
                continue
            for k, v in (r.get("tiles") or {}).items():
                out.setdefault(k, []).append([r["atUnix"], (v or {}).get("status"), "manual" if r.get("source") == "manual" else "poll"])
        return out

    def site_availability(self, tiles, s=None):
        """Per site: healthy Connection Servers and UAGs against the primary-availability minimums (same rule for every site)."""
        pa = dict({"csHealthyMin": 1, "uagOkMin": 1}, **((s or self.cfg()).get("primaryAccepting") or {}))
        need = {"cs": int(pa.get("csHealthyMin", 1) or 1), "uag": int(pa.get("uagOkMin", 1) or 1)}
        gaps = {g["pod"]: g.get("why") for g in self.gaps}
        out = []
        for site in self.sites(s):
            c = {}
            for key in ("cs", "uag"):
                ns = [n for t in tiles if rule_of(t) == key for n in t.get("nodes") or [] if n.get("pod") == site["name"] and not n.get("maintenance")]
                c[key] = {"healthy": sum(1 for n in ns if n.get("level") == OK), "total": len(ns)}
            if site["name"] in gaps and not (c["cs"]["total"] or c["uag"]["total"]):
                val, why = None, f"Not read: {gaps[site['name']]}"
            elif not c["cs"]["total"] or not c["uag"]["total"]:
                val, why = None, "No Connection Server or UAG data"
            else:
                val = c["cs"]["healthy"] >= need["cs"] and c["uag"]["healthy"] >= need["uag"]
                why = f"CS {c['cs']['healthy']}/{c['cs']['total']} healthy, UAG {c['uag']['healthy']}/{c['uag']['total']} OK"
            out.append({"site": site["name"], "role": site["role"], "value": val, "why": why, **c})
        return out

    def view(self):
        o = self.o
        s = self.cfg()
        cc = self.status_page_conf(s)
        last_by = self.plog.last_payloads() if self.plog is not None else {}
        active = self.maint.active_keys(self._now()) if self.maint is not None else (set(), set())
        pmap = pool_map(o.Monitoring.PoolMap)
        hooks = self.settings.webhooks_public(s) if self.settings is not None and hasattr(self.settings, "webhooks_public") else []
        with self._lock:
            tiles = []
            for t in self.tiles():
                e = self.last.get(t["key"]) or {}
                nodes = []
                score_soon = bool((self.policy().get("certificates") or {}).get("scoreExpiringSoon"))
                for n in nodes_of(t, self.pods_for(t, self.pods), pmap, score_soon):
                    nk = f"{t['key']}|{n['name'].lower()}"
                    on = self.node_send(t, n["name"], s)
                    nodes.append({**n, "send": on, "maintenance": nk in active[1], "editKind": NODE_KIND.get(rule_of(t)),
                                  "lastPayload": last_by.get(nk) or last_by.get(t["key"])})
                # Tile face = local score (poll or last Run check now). Monitoring send is separate (Publishing + per-tile Monitoring on).
                man = self._manual_view(t["key"])
                local = e.get("status")
                summary = e.get("summary")
                status_page_would = e.get("statusPageWould")
                if man and man.get("status") is not None:
                    local = man["status"]
                    summary = man.get("summary") or summary
                    if man.get("statusPageStatus") is not None:
                        status_page_would = man["statusPageStatus"]
                no_data = None if (local not in (None, R.UNKNOWN, "not_applicable") or (man and man.get("status") not in (None, R.UNKNOWN))) else self.why_no_data(t, e, nodes)
                iv = self.interval_for(t, s)
                last_s = self.sched_last.get(t["key"])
                nxt = (last_s + dt.timedelta(minutes=iv)) if (last_s and iv > 0 and t.get("componentId")) else None
                lc = self.last_status_page.get(t["key"])
                ta = self.teams_at.get(t["key"])
                osn = self.open_since.get(t["key"])
                tiles.append({**t, "assumed": rule_of(t) in ASSUMED_RULES, "status": local, "raw": e.get("raw"), "summary": summary,
                              "wouldPost": e.get("wouldPost"), "enabled": bool(s["components"].get(t["key"], False)),
                              "maintenance": t["key"] in active[0], "nodes": nodes, "excluded": e.get("excluded") or [],
                              "pageId": cc["pageId"], "assetTag": asset_object_name(cc["pageId"], t.get("componentId"), cc["assetPrefix"]),
                              "statusPageWould": status_page_would, "stale": bool(e.get("stale")), "keptStatus": e.get("keptStatus"),
                              "posted": self.posted.get(t["key"]),
                              "sentToStatusPage": dict(lc, atCt=self._ct(dt.datetime.fromisoformat(lc["atUtc"]))) if lc else None,
                              "teamsLastCt": self._ct(ta) if ta else None, "openSinceCt": self._ct(osn) if osn else None,
                              "effectiveIntervalMin": iv if t.get("componentId") else None, "intervalInherited": t.get("intervalMin") is None,
                              "effectiveTeamsRepeatMin": self.teams_repeat_for(t, s), "teamsRepeatInherited": t.get("teamsRepeatMin") is None,
                              "nextSendUtc": nxt.isoformat() if nxt else None, "nextSendCt": self._ct(nxt) if nxt else None,
                              "scheduleNote": self.sched_note.get(t["key"]),
                              "explain": e.get("explain") or ({"groups": man.get("groups"), "unknown": man.get("unknown")} if man else None),
                              "debounce": e.get("debounce"), "decision": e.get("decision"),
                              "teamsWebhookNames": self.teams_names(t, s),
                              "lastPayload": last_by.get(t["key"]), "manual": man,
                              "noData": no_data,
                              **self._preview(t, local, summary, s)})
            sent = list(self.transport.sent) if hasattr(self.transport, "sent") else []
            acc = self.accepting
        return {
            "enabled": bool(s["sending"]), "source": o.Source, "mode": "Live" if s["sending"] else "Staged", "sending": self.sending,
            "note": "Publishing is disabled: payloads are built and logged as staged; nothing leaves the server." if not s["sending"] else "Publishing is enabled.",
            "monitoring": {"baseUrl": cc["baseUrl"], "statusPageUrl": s.get("statusPageUrl") or "", "pageId": cc["pageId"],
                    "pageName": cc["pageName"], "groupId": cc["groupId"], "environment": cc["environment"], "assetPrefix": cc["assetPrefix"],
                    "configured": bool(cc["baseUrl"] and cc["pageId"]), "debouncePolls": self.deb.polls, "maxDataAgeMin": self.max_age_min()},
            "sites": self.sites(s), "gaps": list(self.gaps), "accepting": acc,
            "retries": [{"tile": q["key"], "attempt": q["attempt"], "dueUtc": q["due"].isoformat()} for q in self.retry_q],
            "schedule": {"intervalMin": int(s.get("sendIntervalMin", DEFAULT_INTERVAL_MIN) or 0), "presets": list(INTERVAL_PRESETS),
                         "default": DEFAULT_INTERVAL_MIN, "pollSeconds": self.poll_seconds, "statusPagePollSeconds": int(s.get("statusPagePollSeconds") or 0),
                         "note": f"Health data refreshes on each alarm poll (every {max(1, self.poll_seconds // 60)} min)" +
                                 (f" and on the Monitoring poll (every {int(s.get('statusPagePollSeconds')) // 60} min)" if s.get("statusPagePollSeconds") else "") +
                                 ". A scheduled send repeats the latest debounced status; it only goes out while Sending and the tile are on."},
            "teams": {"enabled": bool(s["teamsEnabled"]), "webhook": "configured" if any(h["configured"] for h in hooks) else "not set",
                      "webhooks": hooks, "repeatMin": int(s.get("teamsRepeatMin", DEFAULT_TEAMS_REPEAT_MIN) or 0), "repeatDefault": DEFAULT_TEAMS_REPEAT_MIN,
                      "hubUrl": self.hub_base(s)},
            "primaryAccepting": dict({"csHealthyMin": 1, "uagOkMin": 1}, **(s.get("primaryAccepting") or {})),
            "lastRunUtc": self.last_run, "tiles": tiles, "board": self.board(tiles),
            "siteAvailability": self.site_availability(tiles, s), "history": self.history(), "nowUnix": int(time.time()),
            "manualCheckSec": int((self.policy().get("manualCheck") or {}).get("minIntervalSec", 30) or 30),
            "recorded": [{"channel": x["channel"], "url": x["url"] if x["channel"] == "monitoring" else "Teams webhook", "body": x["body"]} for x in sent[:50]],
        }


class RecordingTransport:
    """Test transport: keeps the requests in memory and never opens a connection. live=False unless a test says so."""

    def __init__(self, keep=200, live=False, reply=None):
        self.sent = deque(maxlen=keep)
        self.live = live
        self.reply = reply or (lambda channel, url, body: {"status": 202, "body": '{"id": "ack-1"}'})
        self._lock = threading.Lock()

    def post(self, channel, url, body, headers=None):
        with self._lock:
            self.sent.appendleft({"channel": channel, "url": url, "body": body,
                                  "headers": {k: ("<redacted>" if k.lower() == "authorization" else v) for k, v in (headers or {}).items()}})
        return self.reply(channel, url, body)

    def get(self, url, headers=None):
        with self._lock:
            self.sent.appendleft({"channel": "mon-get", "url": url, "body": None, "headers": {}})
        return self.reply("mon-get", url, None)


def dumps(o):
    return json.dumps(o, ensure_ascii=False)
