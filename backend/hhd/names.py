"""One id -> display-name lookup for every Horizon object the API returns.

Every JSON object with ``<base>Id`` (or ``<base>_id``) gets a ``<base>Name`` filled in when it is missing, blank, the id itself
or GUID-shaped. Names are learned from every list the app already reads (farms, pools, applications, machines, pods, sites,
Connection Servers, vCenters, ESXi hosts, UAGs, global entitlements) and, for farms / pools / global entitlements, loaded on
demand once (GET-only, cached) when an id is still unknown. The UI shows the name and links by id.
"""
from __future__ import annotations

import re
import time
from typing import Any, Awaitable, Callable

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Horizon ids that are not GUIDs: base64-ish blobs like "ZGVza3RvcC1wb29s..." or "VM-123" style refs (vm-1234, host-12, domain-c8).
OPAQUE = re.compile(r"^(?:[A-Za-z0-9+/]{20,}={1,2}|[A-Za-z0-9+/]*[+/][A-Za-z0-9+/]{30,}=*|(?:vm|host|domain-c|datastore|group-v|resgroup)-\d+)$")
NAME_KEYS = ("displayName", "display_name", "name", "label", "hostName", "dnsName", "host")
# Keys whose value is a reference id; the matching *Name key is filled.
ID_SUFFIXES = ("Id", "_id")
SKIP_KEYS = {"id", "sessionId", "userId", "userSid", "processId", "clientGuid", "guid", "linkId", "requestId", "eventId"}
LOAD_TTL = 300.0


def looks_like_id(v: Any) -> bool:
    return isinstance(v, str) and bool(GUID.match(v.strip()) or OPAQUE.match(v.strip()))


def _name_of(d: dict) -> str | None:
    for k in NAME_KEYS:
        v = d.get(k)
        if isinstance(v, str) and v.strip() and not looks_like_id(v):
            return v.strip()
    return None


def _base(key: str) -> str | None:
    if key in SKIP_KEYS:
        return None
    for suf in ID_SUFFIXES:
        if key.endswith(suf) and len(key) > len(suf):
            return key[: -len(suf)]
    return None


def _name_key(base: str, key: str) -> str:
    return base + ("_name" if key.endswith("_id") else "Name")


class NameIndex:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._names: dict[str, str] = {}
        self._loaded: dict[str, float] = {}
        self._clock = clock

    def __len__(self):
        return len(self._names)

    def add(self, iid: Any, name: Any):
        if isinstance(iid, str) and iid.strip() and isinstance(name, str) and name.strip() and not looks_like_id(name):
            self._names[iid.strip().lower()] = name.strip()

    def get(self, iid: Any) -> str | None:
        return self._names.get(iid.strip().lower()) if isinstance(iid, str) and iid.strip() else None

    def learn(self, obj: Any):
        """Register every {id, name} record in a JSON tree."""
        if isinstance(obj, list):
            for x in obj:
                self.learn(x)
        elif isinstance(obj, dict):
            iid, nm = obj.get("id"), _name_of(obj)
            if nm:
                self.add(iid, nm)
                for alias in ("podId", "guid", "hostId", "serverId"):
                    if obj.get("id") is None:
                        self.add(obj.get(alias), nm)
            for k, v in obj.items():
                b = _base(k)
                if b and isinstance(v, str):
                    self.add(v, obj.get(_name_key(b, k)))
                elif isinstance(v, (dict, list)):
                    self.learn(v)

    def _unresolved(self, obj: Any, out: set[str]):
        if isinstance(obj, list):
            for x in obj:
                self._unresolved(x, out)
        elif isinstance(obj, dict):
            for k, v in list(obj.items()):
                b = _base(k)
                if b and isinstance(v, str) and v.strip() and self.get(v) is None:
                    nk = _name_key(b, k)
                    cur = obj.get(nk)
                    if not (isinstance(cur, str) and cur.strip() and not looks_like_id(cur)):
                        out.add(b.rstrip("_").lower())
                if isinstance(v, (dict, list)):
                    self._unresolved(v, out)

    def apply(self, obj: Any) -> Any:
        """Fill <base>Name next to every <base>Id; replace id-shaped display values with names. Mutates and returns obj."""
        if isinstance(obj, list):
            for x in obj:
                self.apply(x)
        elif isinstance(obj, dict):
            for k, v in list(obj.items()):
                b = _base(k)
                if b and isinstance(v, str) and v.strip():
                    nk = _name_key(b, k)
                    cur = obj.get(nk)
                    if not (isinstance(cur, str) and cur.strip() and not looks_like_id(cur) and cur.strip().lower() != v.strip().lower()):
                        nm = self.get(v)
                        if nm:
                            obj[nk] = nm
                        elif nk in obj or looks_like_id(cur):
                            obj[nk] = None  # never show the id as a name
                elif isinstance(v, str) and k.endswith(("Name", "_name")) and k not in ("userName", "loginName") and looks_like_id(v):
                    obj[k] = self.get(v)
                if isinstance(v, (dict, list)):
                    self.apply(v)
        return obj

    async def resolve(self, obj: Any, loaders: dict[str, Callable[[], Awaitable[Any]]] | None = None) -> Any:
        """learn + load the kinds still missing (once per TTL) + apply."""
        self.learn(obj)
        if loaders:
            need: set[str] = set()
            self._unresolved(obj, need)
            now = self._clock()
            for kind, load in loaders.items():
                if not any(kind in n for n in need):
                    continue
                if now - self._loaded.get(kind, -1e9) < LOAD_TTL:
                    continue
                self._loaded[kind] = now
                try:
                    self.learn(_plain(await load()))
                except Exception:  # noqa: BLE001 - names are best effort; ids still link
                    pass
        return _sid_names(self.apply(obj))


def _plain(obj: Any) -> Any:
    from .web import dumps
    import json
    return json.loads(dumps(obj))


def plain(obj: Any) -> Any:
    return _plain(obj)


ACTIVE: NameIndex | None = None


def apply_active(obj: Any) -> Any:
    if ACTIVE is None or not isinstance(obj, (dict, list)) and not hasattr(obj, "to_json"):
        return obj
    try:
        o = _plain(obj)
        ACTIVE.learn(o)
        return _sid_names(ACTIVE.apply(o))
    except Exception:  # noqa: BLE001
        return obj


def _sid_names(obj: Any) -> Any:
    """User SIDs -> names from the persistent SID table (no directory call)."""
    try:
        from .sid_users import decorate
        return decorate(obj)
    except Exception:  # noqa: BLE001
        return obj
