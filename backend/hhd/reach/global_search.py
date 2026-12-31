"""Permission-aware global search over local poll snapshots and the session ledger."""
from __future__ import annotations

import re
import threading

from ..security import permissions as P

_SPACE = re.compile(r"\s+")
_INFRA_KINDS = {
    "connection-server": "cs", "connection-servers": "cs", "cs": "cs",
    "gateway": "uag", "gateways": "uag", "uag": "uag", "uags": "uag",
    "virtual-center": "vcenter", "virtual-centers": "vcenter", "vcenter": "vcenter", "vcenters": "vcenter",
    "esxi-host": "esxi", "esxi-hosts": "esxi", "esxi": "esxi", "hosts": "esxi",
    "datastore": "datastore", "datastores": "datastore",
}


def _text(value) -> str:
    return _SPACE.sub(" ", str(value or "").strip())


def _scope(entry, env, pod) -> bool:
    return (not env or env == "all" or _text(entry.get("env")).lower() == env.lower()) and (
        not pod or pod == "all" or pod.lower() in {
            _text(entry.get("podId")).lower(), _text(entry.get("pod")).lower()
        }
    )


class GlobalSearch:
    """A bounded in-memory index. Rebuilds only when local source stamps change."""

    def __init__(self, activity, snapshot, components):
        self.activity, self.snapshot, self.components = activity, snapshot, components
        self._lock = threading.Lock()
        self._key = None
        self._entries: list[dict] = []

    @staticmethod
    def _entry(kind, ident, label, detail, permission, *, pod_id=None, pod=None, env=None, terms=()):
        label, ident = _text(label), _text(ident)
        if not label or not ident:
            return None
        searchable = "\n".join(_text(x).lower() for x in (label, ident, detail, *terms) if _text(x))
        return {"kind": kind, "id": ident, "label": label, "detail": _text(detail), "permission": permission,
                "podId": _text(pod_id) or None, "pod": _text(pod) or None, "env": _text(env) or None,
                "_label": label.lower(), "_search": searchable}

    def _build(self, sessions, pods, configured):
        entries, seen = [], set()

        def add(entry):
            if entry is None:
                return
            key = (entry["kind"], entry["id"].lower())
            if key not in seen:
                seen.add(key)
                entries.append(entry)

        for row in sessions:
            pod, pod_name, env = row.get("pod"), row.get("pod_name"), row.get("env")
            detail = " • ".join(x for x in (_text(row.get("machine")), _text(row.get("pool_id")), _text(pod_name)) if x)
            terms = (row.get("user_sid"), row.get("machine"), row.get("client"), row.get("pool_id"),
                     row.get("farm_id"), row.get("protocol"), row.get("state"))
            add(self._entry("session", row.get("sid"), row.get("user_name") or row.get("machine") or row.get("sid"), detail,
                            P.HELPDESK_READ, pod_id=pod, pod=pod_name, env=env, terms=terms))
            if row.get("machine"):
                add(self._entry("machine", row.get("machine"), row.get("machine"), f"{row.get('user_name') or 'Active session'} • {pod_name or pod}",
                                P.HELPDESK_READ, pod_id=pod, pod=pod_name, env=env,
                                terms=(row.get("user_name"), row.get("user_sid"), row.get("client"))))

        for item in configured:
            kind = _INFRA_KINDS.get(_text(item.get("kind")).lower())
            if not kind:
                continue
            ident = item.get("id") or item.get("host") or item.get("name")
            label = item.get("name") or item.get("host") or ident
            add(self._entry(kind, ident, label, "Configured • " + (_text(item.get("site")) or _text(item.get("env")) or "Unassigned"),
                            P.INFRASTRUCTURE_READ, pod=item.get("pod"), env=item.get("env"),
                            terms=(item.get("host"), item.get("site"), *(item.get("addresses") or []))))

        for pod in pods:
            pid, pname, env = pod.get("podId"), pod.get("podName"), pod.get("env")
            add(self._entry("pod", pid or pname, pname or pid, _text(env), P.INFRASTRUCTURE_READ,
                            pod_id=pid, pod=pname, env=env, terms=(pod.get("broker"),)))
            for section in ((pod.get("infra") or {}).get("sections") or []):
                kind = _INFRA_KINDS.get(_text(section.get("kind")).lower())
                if not kind:
                    continue
                for row in section.get("rows") or []:
                    ident = row.get("id") or row.get("host") or row.get("name")
                    label = row.get("name") or row.get("host") or ident
                    add(self._entry(kind, ident, label, " • ".join(x for x in (_text(pname), _text(row.get("status"))) if x),
                                    P.INFRASTRUCTURE_READ, pod_id=pid, pod=pname, env=env,
                                    terms=(row.get("host"), row.get("address"), row.get("ip"), row.get("vCenter"),
                                           row.get("cluster"), row.get("site"))))
            capacity = pod.get("capacity") or {}
            for plural, kind, permission in (("pools", "pool", P.CAPACITY_READ), ("farms", "farm", P.CAPACITY_READ),
                                              ("datastores", "datastore", P.CAPACITY_READ)):
                for row in ((capacity.get(plural) or {}).get("items") or []):
                    ident = row.get("id") or row.get("name")
                    add(self._entry(kind, ident, row.get("name") or ident, pname, permission,
                                    pod_id=pid, pod=pname, env=env,
                                    terms=(row.get("vCenter"), row.get("cluster"), *(row.get("datastores") or []))))
        return entries

    def _index(self):
        configured = self.components.list() if self.components is not None else []
        key = (getattr(self.activity, "stamp", -1), str(getattr(self.snapshot, "updated_utc", None)),
               tuple((x.get("id"), x.get("kind"), x.get("name"), x.get("host"), x.get("enabled")) for x in configured))
        with self._lock:
            if key == self._key:
                return self._entries
            sessions = self.activity.open_sessions() if self.activity is not None and self.activity.enabled else []
            pods = self.snapshot.pods() if self.snapshot is not None else []
            self._entries = self._build(sessions, pods, configured)
            self._key = key
            return self._entries

    def search(self, query, permissions, *, env=None, pod=None, limit=20):
        query = _text(query).lower()[:80]
        if len(query) < 2:
            return []
        words = query.split()
        rows = []
        for entry in self._index():
            if entry["permission"] not in permissions or not _scope(entry, env, pod):
                continue
            text = entry["_search"]
            if not all(word in text for word in words):
                continue
            label = entry["_label"]
            score = 0 if label == query else 10 if label.startswith(query) else 20 if any(
                token.startswith(query) for token in label.split()) else 30 + text.find(query)
            rows.append((score, label, entry))
        out = []
        for _score, _label, entry in sorted(rows, key=lambda x: (x[0], x[1], x[2]["kind"]))[:max(1, min(int(limit), 50))]:
            out.append({k: v for k, v in entry.items() if not k.startswith("_") and k != "permission"})
        return out
