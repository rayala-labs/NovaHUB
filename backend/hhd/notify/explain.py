"""How Monitoring works: generated from monitoring_rules.json + UI overrides, components, settings, site roles and the
last poll so the page matches the scorer. Secrets are never shown; Teams webhook URLs appear masked by name only."""
from __future__ import annotations

import json

from . import rules as R
from .monitoring import payload, rule_of

STATUS_MEANING = [
    {"status": R.OPERATIONAL, "label": "Operational", "meaning": "Everything this component monitors is healthy, or the problem is below every threshold. Never sent for missing or stale data."},
    {"status": R.DEGRADED, "label": "Degraded performance", "meaning": "Reduced redundancy or performance; users can continue to work (redundancy or another site is covering it)."},
    {"status": R.PARTIAL, "label": "Partial outage", "meaning": "A real part of the service is down; some users or some features may be affected."},
    {"status": R.MAJOR, "label": "Major outage", "meaning": "Users are or may be unable to use the service. Only from a level that states the user impact, or when every site is down."},
    {"status": R.UNKNOWN, "label": "Unknown (shown here only)", "meaning": "No readable data (sign-in failed, 0 nodes, section not reported, data older than the max age). Nothing is sent; the last delivered status is kept internally."},
    {"status": "not_applicable", "label": "Not applicable (shown here only)", "meaning": "The rule does not cover this environment (pools are Restricted only). Nothing is sent."},
]

GLOSSARY = [
    ("Component", "One monitored item (Connection Servers, gateways, pools, and so on). Added or edited under Monitoring > Components."),
    ("Site", "A Horizon site discovered from the onboarded pods. Each site is scored on its own."),
    ("Primary site", "The site whose failures raise Teams outage alerts at full severity. Assigned per site in Monitoring > Configuration; an unassigned site is treated as primary."),
    ("Secondary (DR) site", "A disaster-recovery site. Its failures are capped and are Informational (Teams only) unless the level states a user impact, or the primary site is unavailable. Every server inherits its site's role."),
    ("Service availability", "The primary site is available when at least the configured number of Connection Servers are healthy and gateways are OK there."),
    ("User-impacting", "A result that affects users. Only user-impacting levels can send Major outage."),
    ("Informational", "A secondary-site result sent to Teams only while the primary site is available; no outage escalation."),
    ("Severity", "Operational, Degraded performance, Partial outage, or Major outage."),
    ("Suppressed", "Not sent because of a maintenance window, a per-server exclusion or a rule that is Teams-only warnings."),
    ("Dry run", "Shows exactly what would be sent and which gate blocks it. Never sends or changes state."),
    ("Node", "One thing the rule counts: a Connection Server, UAG, vCenter, ESXi host, RDS farm, AD domain, pool or service account."),
    ("Failing", "A node whose state is in the rule's 'counts as failing' list (down, warn). Unknown nodes are never failing."),
    ("Group", "The set of nodes scored together: a site, a cluster ('pod / cluster') or all sites together."),
    ("Level", "A row 'status when condition' (e.g. major_outage when bad >= 2). Checked top to bottom; first match wins; no match = Operational."),
    ("Debounce", "A worse status is only sent after N scored polls in a row (N = policy.debounce.polls). The status sent is the lowest seen in those N polls, so Major needs N Majors. Better statuses and Operational are sent at once. Unknown polls are skipped: they neither count nor reset the run."),
    ("Max data age", "If a component has had no readable data for longer than policy.maxDataAgeMin, it shows Unknown, nothing is staged or sent, and Teams gets one stale-data alert."),
    ("Staged", "The Teams card was built and logged but not delivered because Sending, Teams, the component toggle or webhooks blocked it."),
    ("Accepted", "Teams answered HTTP 2xx. Anything else is pending (retrying) or rejected."),
    ("Maintenance window", "A planned local mute for a component or a single server (left out of scoring)."),
    ("Reference", "The ticket, change or job name entered for a maintenance window. Any format."),
    ("Override", "A UI edit of levels, secondaryLevels or ignore. Stored in SQLite; wins over monitoring_rules.json until reset."),
    ("Environment", "A user-defined name assigned to pods and components (Settings › Monitored components). Pool rules may scope to one environment."),
]


def _cred_text(c, rule):
    which = (rule.get("source") or {}).get("credential")
    if which == "ad":
        return "Runs as the Nova Hub Windows service identity (no saved password); read-only directory search."
    if which != "horizon":
        return which or "-"
    try:
        comps = [x for x in c.components_store.list() if x.get("kind") == "cs" and x.get("enabled")]
        sets = {x["id"]: x["name"] for x in c.components_store.list_sets()}
    except Exception:  # noqa: BLE001
        comps, sets = [], {}
    names = sorted({sets.get(x.get("credentialSetId")) or "its own saved login" for x in comps})
    if not names:
        return "The read-only service account assigned to each Connection Server (Settings > Monitored components, #/settings/components)."
    return ("Signed in to each Connection Server with the credential set assigned to it (Settings > Monitored components, #/settings/components): "
            + ", ".join(names) + ".")


def _poll_text(c, rule):
    if rule.get("section") == "svcacct":
        return "Every 15 min (service-account monitor), then scored on the next alarm poll. Older than 45 min = Unknown."
    return f"Every {max(1, c.notifier.poll_seconds // 60)} min (alarm poll)."


def _filter_text(t, rule):
    if rule["type"] == "pool":
        return "Pools counted: " + (", ".join(t.get("pools") or []) or "none mapped (Unknown, nothing is sent)") + "."
    if t.get("members"):
        return "Only these servers are counted: " + ", ".join(t["members"]) + "."
    return f"Every {rule.get('unit', 'node')} Horizon reports is counted, except ignored ones, servers excluded on the component and servers in a maintenance window."


def _levels(rule, levels):
    return [{"status": lv["status"], "label": R.LABEL[lv["status"]], "when": lv["when"], "plain": R.say_when(lv["when"], rule),
             "userImpact": lv.get("userImpact"), "toStatusPage": True} for lv in levels or []]


def _sec_levels(rule, levels, cap):
    """A secondary-site level is Informational (Teams only) while the primary site is available (or that is unknown).
    With followPrimaryWhenDown and the primary site unavailable, the secondary site is scored with primary levels and alerts on Teams."""
    out = []
    follow = bool(rule.get("followPrimaryWhenDown"))
    for lv in levels or []:
        x = _levels(rule, [lv])[0]
        if rule.get("teamsOnly"):
            x["toStatusPage"], x["route"] = False, "Teams warnings only (no component outage status)"
        elif follow:
            x["toStatusPage"] = False
            x["route"] = "Informational (Teams only) while the primary site is available; full severity when it is unavailable"
        else:
            x["toStatusPage"] = bool(lv.get("userImpact"))
            x["route"] = "Teams outage" if x["toStatusPage"] else "Teams only (informational)"
        out.append(x)
    return out


def _latest_raw(n):
    """The newest poll-log record that kept raw check output (alarm poll, manual check or dry run)."""
    pl = getattr(n, "poll_log", None)
    if pl is None:
        return None
    try:
        for row in pl.list(limit=5):
            rec = pl.get(row["id"])
            if rec and (rec.get("data") or {}).get("raw"):
                return {"id": rec["id"], "atUnix": rec["atUnix"], "source": rec["source"], "data": rec["data"]["raw"]}
    except Exception:  # noqa: BLE001
        return None
    return None


def _collector(key, rule, cfg, latest, n):
    from . import sources as S
    try:
        x = S.for_rule(key, rule, cfg, latest)
    except Exception as ex:  # noqa: BLE001
        return {"error": f"Collector metadata unavailable ({type(ex).__name__})."}
    if x is None:
        return None
    if key == "svcacct" and getattr(n, "svc", None) is not None:
        try:
            v = n.svc.view()
            x["lastRaw"] = {"pollId": None, "atUnix": None, "source": "service-account monitor", "data": S.redact(v)}
        except Exception:  # noqa: BLE001
            pass
    if x.get("lastRaw") and x["lastRaw"].get("atUnix") and getattr(n, "clock", None) is not None:
        try:
            x["lastRaw"]["atCt"] = n.clock.format(x["lastRaw"]["atUnix"])
        except Exception:  # noqa: BLE001
            pass
    return x


def _site_rows(n, s):
    return n.sites(s)


def how(c):
    n = c.notifier
    s = n.cfg()
    eff = n.rules()
    pol = eff.get("policy") or {}
    sites_pol = pol.get("sites") or {}
    pub = c.notify_settings.public() if c.notify_settings is not None else {}
    key_name = pub.get("statusPageCredentialName")
    now = n._now()
    page = n.o.Monitoring.PageName
    polls = int((pol.get("debounce") or {}).get("polls") or 3)
    send = pol.get("send") or {}
    backoff = list(send.get("backoffSec") or [30, 60, 120])[: int(send.get("retries", 3) or 0)]
    poll_s = n.poll_seconds
    worst_s = polls * poll_s + 30 + sum(backoff) + int(send.get("timeoutSec", 10) or 10) * (len(backoff) + 1)
    cap = sites_pol.get("secondaryCap") or R.DEGRADED
    latest = _latest_raw(n)
    cfg = getattr(c, "cfg", None)
    out = []
    for t in n.tiles():
        key = rule_of(t)
        rule = eff["rules"].get(key)
        if rule is None:
            continue
        e = n.last.get(t["key"]) or {}
        live = e.get("explain")
        iv = n.interval_for(t, s)
        body = None
        if t.get("componentId"):
            body = e.get("wouldPost") or payload(t, R.OPERATIONAL, "example detail", page, now)
        role_applies = rule.get("roleApplies", True)
        out.append({
            "key": t["key"], "n": t["n"], "name": t["name"], "rule": key, "componentId": t.get("componentId"),
            "roleApplies": role_applies, "scope": rule.get("scope"),
            "collected": {"what": rule["what"], "fields": rule.get("fields") or [], "nodeRule": rule.get("nodeRule"), "filter": _filter_text(t, rule)},
            "source": {"system": rule["source"]["system"], "endpoints": rule["source"]["endpoints"], "credential": _cred_text(c, rule),
                       "poll": _poll_text(c, rule), "doc": rule["source"].get("doc")},
            "calc": {"grouping": R.say_group(rule), "failing": [str(b) for b in rule.get("bad") or []], "ignore": rule.get("ignore") or [],
                     "ignoreNote": rule.get("ignoreNote"),
                     "levels": _levels(rule, rule.get("levels")),
                     "secondaryLevels": _sec_levels(rule, rule.get("secondaryLevels"), cap) if role_applies else None,
                     "unknownWhen": R.say_when(rule["unknownWhen"], rule) if rule.get("unknownWhen") else None,
                     "excludeMaintenance": bool(rule.get("excludeMaintenance")),
                     "edited": rule.get("edited") or []},
            "routing": {
                "monitoring": ("Teams warnings only." if rule.get("teamsOnly") else
                        "Worst site status is alerted on Teams. A secondary site counts only through a level that states user impact; every site down = Major."
                        if role_applies else "Same rule for every site; worst group alerts on Teams."),
                "teams": "Any change away from Operational, recovery to Operational, stale data and expiring certificates (when Teams is on).",
            },
            "schedule": {"intervalMin": iv, "inherited": t.get("intervalMin") is None,
                         "text": ("Only when the status changes." if iv == 0 else
                                  f"On every change, and repeat reminder every {iv} min" + (" (default)" if t.get("intervalMin") is None else " (component override)") + " while not Operational.")},
            "live": {"status": e.get("status"), "raw": e.get("raw"), "summary": e.get("summary"), "groups": (live or {}).get("groups") or [],
                     "unknown": (live or {}).get("unknown") or [], "atUtc": e.get("atUtc"), "stale": bool(e.get("stale"))},
            "collector": _collector(key, rule, cfg, latest, n),
            "manual": n._manual_view(t["key"]),
        })
    maint = pol.get("maintenance") or {}
    return {
        "generatedUtc": now.isoformat(),
        "rulesFile": "backend/hhd/notify/monitoring_rules.json",
        "editedRules": sorted(k for k, r in eff["rules"].items() if r.get("edited")),
        "statuses": STATUS_MEANING,
        "glossary": [{"term": a, "text": b} for a, b in GLOSSARY],
        "sites": _site_rows(n, s), "sitesAbout": sites_pol.get("about"),
        "policy": [
            "Each site is scored on its own with its role's levels. Roles are assigned per discovered site in Monitoring > Configuration (#/monitoring/connection); an unassigned site is primary.",
            f"A secondary site is capped at {R.LABEL.get(cap, cap)} and is Informational (Teams only) unless its level states a user impact.",
            "Every site down for a component (healthy == 0 everywhere, with no unreadable site) = Major outage.",
            "Major outage is only sent by a level that states the user impact (or every site down). Anything else tops out at Partial outage.",
            "Unknown or stale data never sends Operational (or anything else): nothing is staged or delivered.",
            (pol.get("errors") or {}).get("horizon401", ""),
            (pol.get("errors") or {}).get("webhook401", ""),
            (pol.get("debounce") or {}).get("about", ""),
        ],
        "flow": [
            {"step": "Collect", "text": f"Every {max(1, poll_s // 60)} min the alarm poll signs in to each Connection Server (read-only REST) and reads servers, gateways, vCenters, ESXi hosts, AD domains, farms and pools. Several Connection Servers of one pod report the same pod; it is counted once."},
            {"step": "Rate each node", "text": "Each server, host, farm or pool gets OK, warning, down or unknown from what Horizon reports (see 'Counts as failing' per component). Nodes in maintenance (ESXi maintenance mode, a server window) and excluded servers are left out."},
            {"step": "Score each site", "text": "Nodes are grouped (per site, per cluster or all together) and counted. The site's role picks its levels; first match wins; no match = Operational. A site that could not be read is Unknown."},
            {"step": "Combine", "text": "The component takes the worst group. Primary site service availability: at least 1 primary-site Connection Server is healthy and at least 1 primary-site gateway (UAG) is OK (default; configurable). While the primary site is available, secondary-site results are Informational (Teams only); when it is not, the secondary site uses the primary levels. RDS is scored per farm across sites. Desktop pools are Major only at 0 available. ESXi raises Teams warnings only. vCenter unreachable or down = Degraded. If any site is Unknown and the rest are Operational, the component is Unknown."},
            {"step": "Debounce", "text": f"{polls} scored polls before a worse status is sent (lowest of the {polls}); better statuses at once."},
            {"step": "Send", "text": f"Teams: only when Sending, Teams on, the component's Teams switch and level, and at least one enabled webhook; otherwise the card is staged. Outage start, change, repeat every {int(s.get('teamsRepeatMin', 30) or 0)} min while open, and recovery. Dry run shows gates without delivery. Accepted = HTTP 2xx. No response, 408, 429 or 5xx is retried {len(backoff)} times after {', '.join(str(x) for x in backoff)} s; 400/401/403/404 are not retried."},
            {"step": "Repeat", "text": f"Repeat Teams reminders every {int(s.get('teamsRepeatMin', 30) or 0)} min while not Operational. Recovery sends a recovery card when enabled. Paused while data is Unknown or stale. Every poll (raw output + decision trace) is kept 24 h in Monitoring > Poll log (#/monitoring/polls), exportable as JSON."},
        ],
        "delay": {"seconds": worst_s, "text": f"Worst case from a failure to an accepted Teams post: {polls} polls x {poll_s} s + up to 30 s for the background loop + "
                                               f"retries {' + '.join(str(x) for x in backoff)} s + {int(send.get('timeoutSec', 10) or 10)} s timeout per attempt = about {round(worst_s / 60)} min."},
        "maintenance": [maint.get("component") or maint.get("tile", ""), maint.get("node", ""), maint.get("change", "")],
        "permissions": [
            "Viewing every Monitoring tab needs 'View monitoring settings' (reach.config.read) or 'Change Help Desk settings' (settings.write).",
            "Changing anything (settings, components, rules, site roles, maintenance, tests, sending) needs settings.write.",
            "Every change is written to the audit log (Administration > Audit, /api/app/admin/audit) and to the Monitoring delivery log (Monitoring > Status).",
        ],
        "credentials": [
            "Teams webhooks: add several (name + URL), enable, rename or delete each in Monitoring > Configuration, and pick which ones each component uses. URLs are encrypted and shown masked; logs show only the webhook name.",
            "Horizon is read with the credential set assigned to each Connection Server (Settings > Monitored components).",
            "Saved secrets are encrypted at rest with Windows DPAPI (machine scope) and never shown in the UI, logs or this page; only the credential name appears.",
        ],
        "editing": [
            "Rules: Monitoring > Health rules (#/monitoring/rules). Only levels, secondaryLevels, ignore and (pool rules) lowWater are editable; they are saved as overrides in SQLite and win over monitoring_rules.json.",
            "Condition grammar: `value op number`, joined with `and` / `or` (and binds tighter), e.g. `healthy == 0 and total > 0`. Ops: " + ", ".join(R.OPS) + ".",
            "Reset: one field, one rule, or all rules back to the shipped file. Each edit and reset is audited.",
            "Site roles: Monitoring > Configuration (#/monitoring/connection). Components: Monitoring > Components (#/monitoring/tiles). Schedule: #/monitoring/schedule. Maintenance: #/monitoring/maintenance.",
        ],
        "code": eff.get("code") or [],
        "openItems": eff.get("openItems") or [],
        "resolved": eff.get("resolved") or [],
        "sources": eff.get("sources") or {},
        "vars": {"nodes": "total, healthy (= total - failing - unknown), bad (failing), down, warn, unknown, maint (left out), badPct (failing as % of total)",
                 "pool": "found (mapped pools found), enabled, metrics (pools reporting capacity), freeNow (desktops available now), headroom (more desktops the pool may still provision), free (= freeNow + headroom), total, freePct, provErrors"},
        "sending": bool(s.get("sending")), "teamsEnabled": bool(s.get("teamsEnabled")),
        "schedule": {"intervalMin": int(s.get("sendIntervalMin", 10) or 0), "teamsRepeatMin": int(s.get("teamsRepeatMin", 30) or 0), "pollSeconds": poll_s, "debouncePolls": polls,
                     "maxDataAgeMin": int(pol.get("maxDataAgeMin", 15) or 15)},
        "monitoring": {"pageId": n.o.Monitoring.PageId, "pageName": page, "baseUrl": (s.get("statusPageBaseUrl") or n.o.Monitoring.BaseUrl), "credential": key_name},
        "tiles": out,
    }


def _md_levels(L, levels, secondary=False):
    L += ["", "| Status | When | User impact |" + (" Route |" if secondary else ""), "|---|---|---|" + ("---|" if secondary else "")]
    for lv in levels:
        L.append(f"| {lv['label']} | {lv['plain']} (`{lv['when']}`) | {lv.get('userImpact') or '-'} |" + (f" {lv['route']} |" if secondary else ""))
    L.append("| Operational | nothing above matched | - |" + (" - |" if secondary else ""))


def _md_collector(x):
    if not x or x.get("error"):
        return []
    out = ["- **Health-check code** (commit `" + (x.get("commit") or "HEAD")[:12] + "`): " +
           "; ".join(f"[`{f['file']}` {f['function']}]({f['url']})" for f in x["collectors"])]
    if x.get("auth"):
        out.append("- **Sign-in:** " + "; ".join(f"`{a}`" for a in x["auth"]))
    if x.get("requests"):
        out.append("- **API calls (read-only):** " + "; ".join(f"{r['what']}: `{r['method']} {r['path']}`" for r in x["requests"]))
    ps = x.get("powershell")
    if ps:
        out.append(f"- **PowerShell:** [`{ps['file']}` op `{ps['op']}`]({ps['url']}); cmdlets " + ", ".join(f"`{c}`" for c in ps["cmdlets"]) +
                   "; LDAP via " + ", ".join(f"`{d}`" for d in ps["dotnet"][:2]))
    out.append("- **Scoring code:** " + "; ".join(f"[{f['function']}]({f['url']})" for f in x["scoring"]))
    return out


def markdown(h):
    """Plain-language markdown of how(): same content as the page."""
    L = ["# Monitoring: how it works", "",
         f"_Generated from `{h['rulesFile']}`" + (f" (edited in the UI: {', '.join(h['editedRules'])})" if h["editedRules"] else "") +
         f" and the live server at {h['generatedUtc']}. Sending is {'on' if h['sending'] else 'off'}; Teams is {'on' if h['teamsEnabled'] else 'off'}._", "",
         "## In one minute", ""]
    L += [f"{i}. **{f['step']}.** {f['text']}" for i, f in enumerate(h["flow"], 1)]
    L += ["", h["delay"]["text"]]
    L += ["", "## Glossary", ""] + [f"- **{g['term']}:** {g['text']}" for g in h["glossary"]]
    L += ["", "## What the statuses mean", "", "| Status | Meaning |", "|---|---|"]
    L += [f"| {x['label']} | {x['meaning']} |" for x in h["statuses"]]
    L += ["", "## Sites and roles", "", h.get("sitesAbout") or "", "", "| Site | Role | Default | Restricted |", "|---|---|---|---|"]
    L += [f"| {x['name']} | {x['role']}{' (edited)' if x['overridden'] else ''} | {x['default']} | {'yes' if x['restricted'] else 'no'} |" for x in h["sites"]] or ["| (no poll yet) | | | |"]
    L += ["", "## Rules that always apply", ""] + [f"- {p}" for p in h["policy"] if p]
    L += ["", "## Components", "", "| # | Component | Alerts | Site roles | Sends | Data from |", "|---|---|---|---|---|---|"]
    for t in h["tiles"]:
        L.append(f"| {t['n']} | {t['name']} | {t['componentId'] or 'Teams only'} | {'per site' if t['roleApplies'] else 'all sites alike'}"
                 f"{' (Restricted only)' if t.get('scope') == 'restricted' else ''} | {t['schedule']['text']} | {', '.join(t['source']['endpoints'])} |")
    pools_done = False
    for t in h["tiles"]:
        is_pool = t["rule"] == "pool"
        if is_pool and pools_done:
            continue
        if is_pool:
            pts = [x for x in h["tiles"] if x["rule"] == "pool"]
            L += ["", f"### Desktop pools ({len(pts)} components)", "", "<details><summary>One rule for every pool component: " +
                  ", ".join(x["name"] for x in pts) + "</summary>", ""]
            L += [f"- {x['name']}: {x['collected']['filter']} Now: {x['live']['status'] or '-'}" for x in pts]
            pools_done = True
        else:
            L += ["", f"### {t['name']}", ""]
        L += [f"- **What we collect:** {t['collected']['what']} Fields: {', '.join(t['collected']['fields'])}.",
              f"- **How:** {t['source']['system']}: {', '.join('`' + e + '`' for e in t['source']['endpoints'])}." + (f" Docs: {t['source']['doc']}." if t['source'].get('doc') else ""),
              f"- **Credential:** {t['source']['credential']}",
              f"- **How often:** {t['source']['poll']}",
              *_md_collector(t.get("collector")),
              f"- **Counts as failing:** {t['collected']['nodeRule']}" + ("" if is_pool else f" {t['collected']['filter']}"),
              f"- **Grouping:** {t['calc']['grouping']}." + (f" Not counted: {', '.join(t['calc']['ignore'])}." if t['calc']['ignore'] else "") +
              (f" {t['calc']['ignoreNote']}" if t['calc'].get('ignoreNote') else ""),
              f"- **Unknown when:** {t['calc']['unknownWhen']} (nothing is sent)." if t["calc"].get("unknownWhen") else None,
              "- **Maintenance mode:** hosts in maintenance mode are left out of the counts." if t["calc"].get("excludeMaintenance") else None,
              "", "Primary site (or every site, when site roles do not apply):" if t["roleApplies"] else "Every site:"]
        L[:] = [x for x in L if x is not None]
        _md_levels(L, t["calc"]["levels"])
        if t["calc"].get("secondaryLevels") is not None:
            L += ["", "Secondary site:"]
            _md_levels(L, t["calc"]["secondaryLevels"], True)
        L += ["", f"- **Teams routing:** {t['routing']['monitoring']}", f"- **Teams messages:** {t['routing']['teams']}", f"- **Schedule:** {t['schedule']['text']}"]
        if t["live"]["status"]:
            L.append(f"- **Now:** {t['live']['status']}: {t['live']['summary'] or '-'}")
        if is_pool:
            L += ["", "</details>"]
    L += ["", "## Maintenance", ""] + [f"- {x}" for x in h["maintenance"] if x]
    L += ["", "## Permissions", ""] + [f"- {x}" for x in h["permissions"]]
    L += ["", "## Credentials", ""] + [f"- {x}" for x in h["credentials"]]
    L += ["", "## Change a threshold", ""] + [f"- {x}" for x in h["editing"]]
    L += [f"- Values for server rules: {h['vars']['nodes']}.", f"- Values for pool rules: {h['vars']['pool']}."]
    L += ["", "## What is in the file and what is code", "", "Everything above (levels, site roles, debounce, data age, retries, certificate warning, maintenance text) is read from monitoring_rules.json. These parts are code:", ""]
    L += [f"- {x}" for x in h["code"]]
    if h["openItems"]:
        L += ["", "## Open items", "", "| Item | Current behaviour | Why it needs a decision |", "|---|---|---|"]
        L += [f"| {x['item']} | {x['current']} | {x['why']} |" for x in h["openItems"]]
    if h["resolved"]:
        L += ["", "## Decided", ""] + [f"- **{x['item']}:** {x['decision']} ({x['source']})" for x in h["resolved"]]
    src = h["sources"]
    if src:
        L += ["", "## Sources", "", f"- {src.get('about', '')}", f"- Production: {src.get('production', '')}",
              f"- Statuses: {', '.join(src.get('statuses') or [])}"]
        if src.get("design"):
            L.append(f"- Design: {src.get('design')}")
    L.append("")
    return "\n".join(L)
