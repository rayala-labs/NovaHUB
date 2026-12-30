"""Monitoring tile configuration export / import (CLI only). Secrets are never exported."""
from __future__ import annotations

import json

TILE_FIELDS = ("name", "componentId", "rule", "pools", "members", "intervalMin", "targetType", "targets")


def export_config(settings, tiles):
    """settings: notify settings dict; tiles: notify_tiles.list()."""
    s = settings or {}
    return {"format": "nova-hub-monitoring-config", "version": 1,
            "siteRoles": dict(s.get("siteRoles") or {}),
            "components": [{k: t.get(k) for k in TILE_FIELDS if t.get(k) not in (None, "", [])}
                           for t in tiles if not t.get("builtin")]}


def import_config(c, b):
    """Apply an exported file. Existing components are never overwritten."""
    if not isinstance(b, dict):
        return None, "The file isn't a valid configuration object."
    fmt = str(b.get("format") or "")
    if fmt not in ("nova-hub-monitoring-config", "nova-hub-mon-config"):
        return None, "Unrecognized configuration format."
    patch = {}
    if isinstance(b.get("siteRoles"), dict):
        patch["siteRoles"] = {k: v for k, v in b["siteRoles"].items() if not str(k).startswith("<")}
    changes = []
    if patch:
        _, changes, e = c.notify_settings.update(patch)
        if e:
            return None, e
    items = b.get("components") or []
    if isinstance(b.get("monitoring"), dict):
        gid = str((b["monitoring"] or {}).get("groupId") or "").strip()
        if gid:
            items = [dict(d, groupId=d.get("groupId") or gid) if isinstance(d, dict) else d for d in items]
    added, skipped, errors = c.notify_tiles.import_many(items)
    note = f"Configuration imported: {len(added)} component(s) added, {len(skipped)} skipped, {len(errors)} error(s)"
    c.notify_log.add(component="all", direction="config", kind="import", status="imported", note=note)
    return {"added": added, "skipped": skipped, "errors": errors, "settings": changes,
            "audit": json.dumps({"settings": changes, "added": added, "skipped": skipped, "errors": errors})}, None