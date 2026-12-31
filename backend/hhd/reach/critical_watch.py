"""A Teams alert when a Critical Pools item (a GE summed over its local pools, or one desktop pool) has less than
the alert threshold (default 5%) of its max VMs available, i.e. usage >= 95%. Debounced over 2 polls each way, repeats at the Teams
repeat interval while open, sends a recovery when it is back at or above the threshold, raises a Hub alarm while open, and audits each
open / recovery. Only the existing Teams webhooks and the Teams alerts switch are used; nothing goes to Monitoring."""
from __future__ import annotations

import json
import logging

from .alarm_store import obs
from .core import DOWN

log = logging.getLogger(__name__)

DEFAULT_ALERT_PCT = 5.0
DEBOUNCE = 2
SCOPE = "critical-pools"
STATE_SETTING = "critical_pools_watch"


def free_pct(row):
    """% of max VMs not in use; None when the item was not found or has no max VMs."""
    if not row.get("found") or not row.get("maxVms"):
        return None
    return round(100.0 * max(0, row["maxVms"] - (row.get("sessions") or 0)) / row["maxVms"], 1)


def wanted_of(cfg, resolved=None):
    """The saved list as build() input: ids are GE ids, or "pool:<id>" for a plain desktop pool. A names-only list uses the GE ids
    last resolved by the Critical Pools page (resolved)."""
    out = []
    for raw in cfg.get("ids") or []:
        s = str(raw).strip()
        if s:
            out.append({"id": s[5:], "type": "pool", "name": s[5:]} if s.lower().startswith("pool:") else {"id": s, "type": "ge", "name": s})
    if not out:
        out = [dict(x) for x in resolved or [] if x.get("id")]
    return out[:50]


class CriticalWatch:
    def __init__(self, alarm_store, notifier, audit=None, hub_url=None):
        self.store, self.notifier, self.audit = alarm_store, notifier, audit
        self.hub_url = hub_url
        self.state = self._load()

    # ---------------------------------------------------------------- state (kept in hub.db so a restart neither re-alerts nor forgets)
    def _load(self):
        try:
            v = self.store.get_setting(STATE_SETTING)
            return json.loads(v[0]) if v else {}
        except Exception:  # noqa: BLE001
            return {}

    def _save(self, now):
        try:
            self.store.set_setting(STATE_SETTING, json.dumps(self.state), "system", now)
        except Exception as ex:  # noqa: BLE001
            log.debug("Critical Pools watch state not saved: %s", ex)

    # ---------------------------------------------------------------- one poll
    def evaluate(self, rows, alert_pct, now_ms):
        """Advance the debounce for each row. Returns [(event, row, st)] with event in "alert" | "repeat" | "recovery"."""
        events, seen = [], set()
        rep = self._repeat_min()
        for r in rows:
            fp = free_pct(r)
            if fp is None:
                continue  # not found / no data: keep the state as it is
            k = f"{r.get('type') or 'ge'}:{r['id']}".lower()
            seen.add(k)
            st = self.state.setdefault(k, {"open": False, "low": 0, "ok": 0, "sentAt": None, "since": None})
            st["name"] = r.get("name")
            low = fp < alert_pct
            st["low"], st["ok"] = (st["low"] + 1, 0) if low else (0, st["ok"] + 1)
            if not st["open"] and st["low"] >= DEBOUNCE:
                st.update(open=True, since=now_ms, sentAt=now_ms)
                events.append(("alert", r, st))
            elif st["open"] and st["ok"] >= DEBOUNCE:
                st.update(open=False, sentAt=None)
                events.append(("recovery", r, st))
            elif st["open"] and rep and st.get("sentAt") is not None and now_ms - st["sentAt"] >= rep * 60_000:
                st["sentAt"] = now_ms
                events.append(("repeat", r, st))
        return events

    def _rule(self):
        """The Critical Pools capacity Teams rule (Enabled, webhooks, repeat, scope); None without rules."""
        tr = getattr(self.notifier, "teams_rules", None)
        if tr is None:
            return None
        try:
            return tr.rule("critical-pools")
        except Exception:  # noqa: BLE001
            return None

    def _repeat_min(self):
        rule = self._rule()
        if rule and rule.get("repeatMin") is not None:
            return int(rule["repeatMin"])
        try:
            return int(self.notifier.cfg().get("teamsRepeatMin", 30) or 0)
        except Exception:  # noqa: BLE001
            return 30

    def observations(self, rows, alert_pct):
        """A Hub alarm for every item that is open (debounced)."""
        out = []
        for r in rows:
            k = f"{r.get('type') or 'ge'}:{r['id']}".lower()
            st = self.state.get(k)
            if not st or not st["open"]:
                continue
            fp = free_pct(r)
            what = "Desktop pool" if r.get("type") == "pool" else "Global Desktop"
            msg = (f"{what} {r.get('name')}: {fp if fp is not None else '–'}% available (below {alert_pct:g}%); "
                   f"{r.get('sessions')} / {r.get('maxVms')} sessions / max VMs, {r.get('available')} available VMs.")
            pods = ", ".join(sorted({p["pod"] for p in r.get("pods") or [] if p.get("pod")})) or "Critical Pools"
            out.append(obs("critical:" + k, SCOPE, SCOPE, pods,
                           "Capacity", "pool" if r.get("type") == "pool" else "ge", str(r["id"]), r.get("name") or str(r["id"]), "critical-capacity-low", DOWN, msg))
        return out

    # ---------------------------------------------------------------- Teams
    def card(self, event, r, alert_pct, now_text):
        fp = free_pct(r)
        name = r.get("name") or r["id"]
        title = {"alert": f"Critical Pools – {name}: under {alert_pct:g}% available",
                 "repeat": f"Critical Pools – {name}: still under {alert_pct:g}% available",
                 "recovery": f"Critical Pools – {name}: recovered ({fp:g}% available)" if fp is not None else f"Critical Pools – {name}: recovered"}[event]
        facts = [{"name": "Global Desktop" if r.get("type") != "pool" else "Desktop pool", "value": name},
                 {"name": "Sessions / Max VMs", "value": f"{r.get('sessions')} / {r.get('maxVms')} ({r.get('usedPercent')}% used)"},
                 {"name": "Available VMs", "value": f"{r.get('available') if r.get('available') is not None else '–'} ({fp if fp is not None else '–'}% of max VMs)"},
                 {"name": "Alert below", "value": f"{alert_pct:g}% available"}]
        for p in r.get("pods") or []:
            facts.append({"name": p.get("label") or p.get("pod"), "value": f"{p.get('sessions')} / {p.get('maxVms')} ({p.get('usedPercent')}% used)"})
        facts.append({"name": "Time", "value": now_text})
        hub = (self.hub_url() if callable(self.hub_url) else self.hub_url) or ""
        if hub:
            facts.append({"name": "Links", "value": f"[Critical Pools]({hub.rstrip('/')}/#/overview/critical-pools)"})
        color = "2E8B57" if event == "recovery" else "C0392B"
        card = {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": title, "themeColor": color, "title": title,
                "sections": [{"facts": facts}]}
        if hub:
            card["potentialAction"] = [{"@type": "OpenUri", "name": "Open Critical Pools", "targets": [{"os": "default", "uri": f"{hub.rstrip('/')}/#/overview/critical-pools"}]}]
        return card

    def send(self, event, r, alert_pct, now_text):
        """Posts to every enabled Teams webhook. Respects the Teams alerts switch (not the Monitoring Sending switch: nothing goes to Monitoring)."""
        n = self.notifier
        rule = self._rule()
        tile = {"key": "critical-pools", "name": "Critical Pools", "teamsOn": True, "webhooks": (rule or {}).get("webhooks") or []}
        card = self.card(event, r, alert_pct, now_text)
        s = n.cfg()
        targets = n.teams_targets(tile, s)
        why = ("Teams is off." if not s.get("teamsEnabled") else self._rule_block(rule, r)
               or ("No live transport." if not getattr(n.transport, "live", False) else "No enabled Teams webhook." if not targets else None))
        if why is not None:
            n._log(component="critical-pools", node=r.get("name"), direction="out:teams", kind=event, url="Teams webhook: " + (", ".join(x[1] for x in targets) or "(none)"),
                   body=card, status="staged", note=why)
            return {"status": "staged", "reason": why}
        res_all = []
        from ..notify.monitoring import outcome, teams_body
        for hid, name, url in targets:
            res = n.transport.post("teams", url, teams_body(card, n._hook_fmt(hid, url, s)), {})
            oc = outcome(res)
            st = "accepted" if oc["accepted"] else "pending" if oc["accepted"] is None else "rejected"
            n._log(component="critical-pools", node=r.get("name"), direction="out:teams", kind=event, url="Teams webhook: " + name, body=card, status=st,
                   http=res.get("status"), accepted=oc["accepted"], ack=oc["ackId"], reason=oc["reason"])
            if hasattr(n, "mark_sent"):
                n.mark_sent(hid, st)
            res_all.append({"webhook": name, "status": st})
        return {"status": "accepted" if res_all and all(x["status"] == "accepted" for x in res_all) else "rejected", "webhooks": res_all}

    @staticmethod
    def _rule_block(rule, r):
        """Why the Teams rule stops this item (Disabled, severity, scope or ignored), else None."""
        if rule is None:
            return None
        if not rule.get("enabled", True):
            return "Teams is Disabled for this alert."
        if rule.get("severity") == "warning":
            return "This alert is Critical; the rule sends Warning only."
        from ..notify.teams_rules import in_scope, is_ignored
        pods = [p.get("pod") for p in r.get("pods") or []]
        if not in_scope(rule.get("scope"), [r.get("name"), r.get("id")] + pods):
            return "Not in this alert's scope."
        if is_ignored({"objectKind": "pool" if r.get("type") == "pool" else "ge", "objectName": r.get("name"), "podName": ", ".join(x for x in pods if x)}):
            return "Ignored item."
        return None

    def run(self, rows, alert_pct, now, now_text):
        """One poll: debounce, Teams, audit. Returns (observations, covered scopes, events sent)."""
        now_ms = int(now.timestamp() * 1000)
        events = self.evaluate(rows, alert_pct, now_ms)
        done = []
        for ev, r, _st in events:
            try:
                res = self.send(ev, r, alert_pct, now_text)
            except Exception as ex:  # noqa: BLE001
                res = {"status": "error", "reason": str(ex)}
                log.warning("Critical Pools Teams %s for %s failed: %s", ev, r.get("name"), ex)
            if ev != "repeat" and self.audit is not None:
                try:
                    fp = free_pct(r)
                    self.audit("system", "critical-pools." + ("low" if ev == "alert" else "recovered"), r.get("name") or r["id"],
                               f"{fp}% available (alert below {alert_pct:g}%), {r.get('sessions')} / {r.get('maxVms')}; Teams {res.get('status')}"
                               + (f" to {', '.join(x['webhook'] + ' (' + x['status'] + ')' for x in res.get('webhooks') or [])}" if res.get("webhooks") else
                                  f" ({res.get('reason')})" if res.get("reason") else "") + ".")
                except Exception:  # noqa: BLE001
                    pass
            done.append({"event": ev, "name": r.get("name"), "teams": res.get("status")})
        self._save(now)
        return self.observations(rows, alert_pct), {SCOPE}, done
