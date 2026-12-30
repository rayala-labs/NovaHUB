"""Users of a Hub-mapped AD group (Settings › Access control › Domains & groups), read on demand from AD as the domain's bind
account (AdProbe op mappedmembers, nested members included). Read-only; cached 15 minutes per domain + group; failed reads are not cached."""
from __future__ import annotations

import threading
import time

TTL = 900
MAX = 5000


class MappedMembers:
    def __init__(self, run, now=time.time):
        self.run, self.now = run, now
        self._cache: dict[tuple[str, str], dict] = {}
        self._lock = threading.Lock()

    def get(self, domain: str, group: str, fresh: bool = False) -> dict:
        """{ok, dn, members: [{sam, displayName, upn, direct, disabled}], truncated, readAt, cached} or {ok: False, error}."""
        key = ((domain or "").lower(), (group or "").lower())
        with self._lock:
            hit = self._cache.get(key)
        if hit and not fresh and self.now() - hit["readAt"] < TTL:
            return {**hit, "cached": True}
        try:
            r = self.run({"op": "mappedmembers", "domain": domain, "group": group, "max": MAX}) or {}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"AD lookup failed ({type(e).__name__})."}
        if not r.get("ok"):
            return {"ok": False, "error": str(r.get("error") or "AD lookup failed.")[:300]}
        if not r.get("dn"):
            return {"ok": False, "error": f"AD group '{group}' was not found in {domain or 'the domain'}."}
        rows = []
        for m in r.get("members") or []:
            if isinstance(m, dict) and m.get("sam"):
                rows.append({"sam": str(m["sam"]), "displayName": m.get("displayName") or None, "upn": m.get("upn") or None,
                             "direct": bool(m.get("direct")), "disabled": bool(m.get("disabled"))})
        rows.sort(key=lambda x: x["sam"].lower())
        out = {"ok": True, "dn": r["dn"], "members": rows, "truncated": bool(r.get("truncated")), "readAt": self.now()}
        with self._lock:
            self._cache[key] = out
        return {**out, "cached": False}

    def count(self, domain: str, group: str):
        """Members count from the cache only (no AD read); None when not read yet or stale."""
        hit = self._cache.get(((domain or "").lower(), (group or "").lower()))
        return len(hit["members"]) if hit and self.now() - hit["readAt"] < TTL else None
