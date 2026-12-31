"""Local component catalog for Monitoring (no remote status-page API)."""
from __future__ import annotations


class ComponentList:
    def get(self, conf, has_key, get, headers, refresh=False):
        return {"items": [], "error": None, "atUnix": None, "cached": True}


def discover(get, base, page_id, headers):
    return {"pages": [], "pageId": page_id, "groups": [], "error": None}