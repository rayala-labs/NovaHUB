"""Teams notification rules. One rule per alert type Hub raises: Enabled / Disabled, severity (All / Critical / Warning),
the webhooks it posts to ([] = every enabled webhook), a repeat override and an optional scope (pods, servers, pools).

- Monitoring component rows (monitoring:<tile>) write Enabled / webhooks / repeat through to the component itself, so Settings > Monitoring stays the same.
- critical-pools is the capacity alert (on by default to every enabled webhook).
- alarm:<type> rows post Hub alarms. They are Disabled by default.
Ignored items never notify (their alarms never open, and a recovery is not sent for an item that is now ignored)."""
from __future__ import annotations

import datetime as dt
import json
import logging
import threading

from ..db import Db

log = logging.getLogger(__name__)

SEVERITIES = ("all", "critical", "warning")
CRITICAL_KEY = "critical-pools"
RULE_CVE = "compliance-cve"  # a new CVE that hits a monitored component
STATE_SETTING = "teams_alarm_watch"
MAX_PER_RUN = 25
SCHEMA = "CREATE TABLE IF NOT EXISTS teams_alert_rules (key TEXT PRIMARY KEY, v TEXT NOT NULL);"

# (key, name, objectKinds, codes) – first match wins; codes None = any code of those kinds
ALARM_TYPES = (
    ("cert", "Certificate expiry", None, ("cert",)),
    ("load", "Server CPU or memory", None, ("cpu", "memory")),
    ("pod", "Pod not reachable", ("pod",), None),
    ("cs", "Connection Server", ("connection-server",), None),
    ("gateway", "Gateway", ("gateway",), None),
    ("uag", "UAG", ("uag",), None),
    ("vcenter", "vCenter", ("virtual-center", "vcenter-probe"), None),
    ("esxi", "ESXi host", ("esxi-host",), None),
    ("nutanix", "Nutanix", ("prism-central", "nutanix-cluster", "ahv-host", "nutanix-storage", "nutanix-alert"), None),
    ("ad", "AD domain", ("ad-domain",), None),
    ("saml", "SAML", ("saml",), None),
    ("truesso", "True SSO", ("true-sso",), None),
    ("eventdb", "Event database", ("events-db",), None),
    ("license", "License expiry", ("license",), None),
    ("pool", "Desktop pool", ("pool",), None),
    ("farm", "Farm", ("farm",), None),
    ("rds", "RDS host", ("rds-host",), None),
    ("machine", "Machine", ("machine",), None),
    ("datastore", "Datastore free space", ("datastore",), None),
    ("poller", "Poller", ("poller",), None),
    ("other", "Other alarms", None, None),
)
TYPE_NAME = {k: n for k, n, _, _ in ALARM_TYPES}


def alarm_type(a):
    """alarm:<type> for a Hub alarm record, or None for one that has its own rule (Critical Pools)."""
    if (a.get("scope") or "") == CRITICAL_KEY or (a.get("code") or "") == "critical-capacity-low":
        return None
    kind, code = (a.get("objectKind") or "").lower(), (a.get("code") or "").lower()
    for k, _n, kinds, codes in ALARM_TYPES:
        if (kinds is None or kind in kinds) and (codes is None or code in codes) and not (kinds is None and codes is None):
            return "alarm:" + k
    return "alarm:other"


def _norm(x):
    return str(x or "").strip().lower()


def in_scope(scope, names):
    """True when scope is empty (any item) or any name (or its short host name) is in scope."""
    if not scope:
        return True
    cand = set()
    for n in names:
        n = _norm(n)
        if n:
            cand.update((n, n.split(".")[0]))
    return any(_norm(s) in cand or _norm(s).split(".")[0] in cand for s in scope)


def severity_ok(sev, level):
    """level: 'down' (Critical) or 'warn' (Warning)."""
    return sev == "all" or (sev == "critical" and level == "down") or (sev == "warning" and level == "warn")


def _sev_of_min(tmin):
    return "critical" if tmin == "major_outage" else "all"


def is_ignored(rec):
    try:
        from ..monitoring.ignores import drop_ignored
        return not drop_ignored([rec])
    except Exception:  # noqa: BLE001
        return False


class TeamsRules:
    def __init__(self, db_path, tiles=None):
        self.db = Db(db_path)
        self.db.script(SCHEMA)
        self.tiles = tiles

    # ---------------------------------------------------------------- storage
    def saved(self):
        c = self.db.connect()
        try:
            return {r["key"]: json.loads(r["v"]) for r in c.execute("SELECT key, v FROM teams_alert_rules")}
        finally:
            c.close()

    def _put(self, key, v):
        with self.db.lock:
            c = self.db.connect()
            try:
                c.execute("INSERT INTO teams_alert_rules(key, v) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET v = excluded.v", (key, json.dumps(v)))
            finally:
                c.close()

    # ---------------------------------------------------------------- effective rules
    def _tile_list(self):
        try:
            return self.tiles.list() if self.tiles is not None else []
        except Exception:  # noqa: BLE001
            return []

    def rule(self, key, saved=None, tile=None):
        sv = (self.saved() if saved is None else saved).get(key) or {}
        if key.startswith("monitoring:"):
            t = tile or next((x for x in self._tile_list() if x["key"] == key[4:]), None)
            if t is None:
                return None
            return {"key": key, "name": t["name"], "group": "component", "enabled": bool(t.get("teamsOn", True)),
                    "severity": sv.get("severity") or _sev_of_min(t.get("teamsMin")), "webhooks": list(t.get("webhooks") or []),
                    "repeatMin": t.get("teamsRepeatMin"), "scope": list(sv.get("scope") or [])}
        if key == CRITICAL_KEY:
            name, group, on = "Critical Pools capacity", "capacity", True
        elif key == RULE_CVE:
            name, group, on = "New CVE reported", "compliance", False
        elif key.startswith("alarm:") and key[6:] in TYPE_NAME:
            name, group, on = TYPE_NAME[key[6:]], "alarm", False
        else:
            return None
        return {"key": key, "name": name, "group": group, "enabled": bool(sv.get("enabled", on)), "severity": sv.get("severity") or "all",
                "webhooks": list(sv.get("webhooks") or []), "repeatMin": sv.get("repeatMin"), "scope": list(sv.get("scope") or [])}

    def rows(self):
        saved = self.saved()
        out = [self.rule("monitoring:" + t["key"], saved, t) for t in self._tile_list()]
        out.append(self.rule(CRITICAL_KEY, saved))
        out.append(self.rule(RULE_CVE, saved))
        out += [self.rule("alarm:" + k, saved) for k, *_ in ALARM_TYPES]
        return [r for r in out if r]

    def save(self, key, patch):
        """Returns (rule, error)."""
        cur = self.rule(key)
        if cur is None:
            return None, "Not found."
        from .hub import interval_value
        sev = str(patch.get("severity", cur["severity"]) or "all")
        if sev not in SEVERITIES:
            return None, "Severity: all, critical or warning."
        hooks = patch.get("webhooks", cur["webhooks"])
        if not isinstance(hooks, list) or len(hooks) > 20:
            return None, "Webhooks: a list of webhook ids ([] = every enabled webhook)."
        rep = interval_value(patch.get("repeatMin", cur["repeatMin"]))
        if rep is False:
            return None, "Repeat: blank (default), 0 (no repeat) or 1-1440 minutes."
        scope = patch.get("scope", cur["scope"])
        if not isinstance(scope, list) or len(scope) > 100:
            return None, "Scope: a list of names ([] = any item)."
        scope = sorted({str(x).strip()[:120] for x in scope if str(x).strip()}, key=str.lower)
        enabled = bool(patch.get("enabled", cur["enabled"]))
        hooks = [str(x)[:40] for x in hooks]
        if key.startswith("monitoring:"):
            t = next((x for x in self._tile_list() if x["key"] == key[4:]), None)
            tmin = "major_outage" if sev == "critical" else (t.get("teamsMin") if t.get("teamsMin") != "major_outage" else "degraded_performance")
            _, e = self.tiles.update(t["key"], {"teamsOn": enabled, "webhooks": hooks, "teamsRepeatMin": rep, "teamsMin": tmin})
            if e:
                return None, e
            self._put(key, {"severity": sev, "scope": scope})
        else:
            self._put(key, {"enabled": enabled, "severity": sev, "webhooks": hooks, "repeatMin": rep, "scope": scope})
        return self.rule(key), None


class AlarmTeams:
    """After each scheduled alarm poll: a Teams alert for each Hub alarm whose rule is Enabled (severity, scope), an update when its
    level changes, a repeat at the repeat interval and a recovery when it clears. Same gates as Critical Pools: the Teams switch and
    a live sender (nothing goes to Monitoring). State is kept in hub.db so a restart neither re-alerts nor forgets."""

    def __init__(self, store, notifier, rules):
        self.store, self.notifier, self.rules = store, notifier, rules
        self._lock = threading.Lock()

    def _load(self):
        try:
            v = self.store.get_setting(STATE_SETTING)
            return json.loads(v[0]) if v else {}
        except Exception:  # noqa: BLE001
            return {}

    def _save(self, state, now):
        try:
            self.store.set_setting(STATE_SETTING, json.dumps(state), "system", now)
        except Exception as ex:  # noqa: BLE001
            log.debug("Teams alarm state not saved: %s", ex)

    @staticmethod
    def _names(a):
        return [a.get("podName"), a.get("podId"), a.get("objectName"), a.get("objectId")]

    def passes(self, rule, a, level=None):
        return bool(rule and rule["enabled"] and severity_ok(rule["severity"], level or a.get("level"))
                    and in_scope(rule["scope"], self._names(a)) and not is_ignored(a))

    def repeat_min(self, rule, s):
        if rule.get("repeatMin") is not None:
            return int(rule["repeatMin"])
        return int(s.get("teamsRepeatMin", 30) or 0)

    def run(self, now=None):
        with self._lock:
            return self._run(now)

    def _run(self, now):
        from ..reach.alarm_store import OPEN
        n = self.notifier
        now = now or n._now()
        now_ms = int(now.timestamp() * 1000)
        s = n.cfg()
        saved = self.rules.saved()
        rules = {}
        state = self._load()
        events, seen = [], set()
        for a in self.store.list(OPEN, None, None, 10_000):
            typ = alarm_type(a)
            if typ is None:
                continue
            k = a["key"]
            seen.add(k)
            rule = rules.setdefault(typ, self.rules.rule(typ, saved))
            st = state.get(k)
            if not self.passes(rule, a):
                state.pop(k, None)  # disabled, below severity, out of scope or ignored: nothing to send, nothing to recover
                continue
            keep = {f: a.get(f) for f in ("podId", "podName", "category", "objectKind", "objectId", "objectName", "code", "message")}
            if st is None:
                events.append(("alert", a, rule))
                state[k] = dict(keep, type=typ, level=a["level"], sentAt=now_ms, since=a.get("firstSeenUtc").isoformat() if a.get("firstSeenUtc") else None)
            elif st.get("level") != a["level"]:
                events.append(("update", a, rule))
                st.update(keep, level=a["level"], sentAt=now_ms)
            else:
                rp = self.repeat_min(rule, s)
                if rp > 0 and now_ms - (st.get("sentAt") or 0) >= rp * 60_000 - 5000:
                    events.append(("repeat", a, rule))
                    st.update(keep, sentAt=now_ms)
        for k in [k for k in state if k not in seen]:
            st = state.pop(k)
            a = dict(st, key=k)
            rule = rules.setdefault(st.get("type"), self.rules.rule(st.get("type") or "", saved))
            if self.passes(rule, a, st.get("level")):
                events.append(("recovery", a, rule))
        done = []
        for i, (ev, a, rule) in enumerate(events):
            if i >= MAX_PER_RUN and ev != "recovery":
                if ev == "alert":
                    state.pop(a["key"], None)  # sent on the next run
                continue
            try:
                res = self.send(ev, a, rule, s, now)
            except Exception as ex:  # noqa: BLE001
                res = {"status": "error", "reason": str(ex)}
                log.warning("Teams %s for alarm %s failed: %s", ev, a.get("key"), ex)
            done.append({"event": ev, "key": a.get("key"), "teams": res.get("status")})
        self._save(state, now)
        return done

    # ---------------------------------------------------------------- Teams
    def card(self, ev, a, rule, now, test=False):
        n = self.notifier
        crit = (a.get("level") or "") == "down"
        what = a.get("objectName") or a.get("podName") or "-"
        head = {"alert": "", "update": "changed: ", "repeat": "still open: ", "recovery": "recovered: "}.get(ev, "")
        title = ("[TEST] " if test else "") + f"Nova Hub – {rule['name']}: {head}{what}"
        facts = [{"name": "Alert", "value": a.get("message") or rule["name"]},
                 {"name": "Severity", "value": "Recovered" if ev == "recovery" else "Critical" if crit else "Warning"},
                 {"name": "Pod", "value": a.get("podName") or "-"},
                 {"name": "Item", "value": what}]
        since = a.get("since") or (a.get("firstSeenUtc").isoformat() if isinstance(a.get("firstSeenUtc"), dt.datetime) else None)
        if since:
            try:
                facts.append({"name": "Since", "value": n._ct(dt.datetime.fromisoformat(since))})
            except Exception:  # noqa: BLE001
                pass
        facts.append({"name": "Time", "value": n._ct(now)})
        if test:
            facts.insert(0, {"name": "Test", "value": "TEST message from Settings > Monitoring > Teams. No alarm is open."})
        hub = ""
        try:
            hub = n.hub_base() or ""
        except Exception:  # noqa: BLE001
            pass
        color = "2E8B57" if ev == "recovery" else "C0392B" if crit else "E0A800"
        card = {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": title, "themeColor": color, "title": title,
                "sections": [{"facts": facts}]}
        if hub:
            url = f"{hub.rstrip('/')}/#/alarms"
            facts.append({"name": "Links", "value": f"[Alarms]({url})"})
            card["potentialAction"] = [{"@type": "OpenUri", "name": "Open Alarms", "targets": [{"os": "default", "uri": url}]}]
        return card

    def send(self, ev, a, rule, s, now, card=None):
        return self.post(card or self.card(ev, a, rule, now), rule, a.get("objectName"), ev, s)

    def post(self, card, rule, node, ev, s):
        """The card to each webhook of the rule (or staged with the reason). Never posts to Monitoring."""
        n = self.notifier
        targets = n.settings.webhook_targets(rule["webhooks"] or None, s) if n.settings is not None else []
        comp = rule["key"]
        why = ("Teams is off." if not s.get("teamsEnabled") else "No live transport." if not getattr(n.transport, "live", False)
               else "No enabled Teams webhook for this alert." if not targets else None)
        if why is not None:
            n._log(component=comp, node=node, direction="out:teams", kind=ev, url="Teams webhook: " + (", ".join(x[1] for x in targets) or "(none)"),
                   body=card, status="staged", note=why)
            return {"status": "staged", "reason": why}
        from .monitoring import outcome, teams_body
        res_all = []
        for hid, name, url in targets:
            res = n.transport.post("teams", url, teams_body(card, n._hook_fmt(hid, url, s)), {})
            oc = outcome(res)
            st = "accepted" if oc["accepted"] else "pending" if oc["accepted"] is None else "rejected"
            n._log(component=comp, node=node, direction="out:teams", kind=ev, url="Teams webhook: " + name, body=card, status=st,
                   http=res.get("status"), accepted=oc["accepted"], ack=oc["ackId"], reason=oc["reason"])
            n.mark_sent(hid, st)
            res_all.append({"webhook": name, "status": st})
        return {"status": "accepted" if res_all and all(x["status"] == "accepted" for x in res_all) else "rejected", "webhooks": res_all}

    def test(self, key, by=None):
        """[TEST] card for one rule to each of its webhooks (ignores the switches; nothing goes to Monitoring). Returns (results, error)."""
        n = self.notifier
        rule = self.rules.rule(key)
        if rule is None:
            return None, "Not found."
        s = n.cfg()
        hooks = rule["webhooks"] or [h["id"] for h in n.settings.webhooks(s) if h.get("enabled", True)]
        if not hooks:
            return None, "No enabled Teams webhook for this alert."
        if key == RULE_CVE:
            from . import cve_teams
            rec, comps = cve_teams.sample()
            hub = ""
            try:
                hub = n.hub_base() or ""
            except Exception:  # noqa: BLE001
                pass
            card = cve_teams.card(rec, comps, rule, n._ct(n._now()), hub, test=True)
        else:
            a = {"key": "test", "podName": "-", "objectName": "Test", "level": "down" if rule["severity"] != "warning" else "warn",
                 "message": f"Test of the {rule['name']} Teams alert"}
            card = self.card("alert", a, rule, n._now(), test=True)
        out = []
        for hid in hooks:
            r, e = n.webhook_send(hid, card, "test", by, component=key)
            out.append(r or {"webhook": hid, "status": "error", "reason": e})
        return out, None
