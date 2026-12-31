"""Alarm runbooks: short checklists + Hub deep links by alarm code (kind fallback). No Horizon / CS calls."""
from __future__ import annotations

# Hub hash routes only (#/…). Labels only — no helper prose in the UI.
KIND_PAGE = {
    "pod": "pod",
    "connection-server": "cs",
    "cs": "cs",
    "gateway": "uag",
    "uag": "uag",
    "virtual-center": "vcenter",
    "vcenter": "vcenter",
    "esxi-host": "esxi",
    "esxi": "esxi",
    "datastore": "datastore",
    "pool": "pool",
    "farm": "farm",
    "rds-host": "rds",
    "rds": "rds",
    "machine": "machine",
}


def _href(kind: str, oid: str | None) -> str | None:
    page = KIND_PAGE.get((kind or "").lower())
    if not page or not oid:
        return None
    return f"#/c/{page}/{oid}"


def _link(label: str, href: str | None):
    return {"label": label, "href": href} if href else None


def _rb(title: str, checks: list[str], links: list | None = None):
    return {"title": title, "checks": checks, "links": [x for x in (links or []) if x]}


# Exact code → runbook. Codes match reach/alarms.py + capacity flag codes.
BY_CODE = {
    "unreachable": lambda a: _rb(
        "Pod unreachable",
        ["Connection Servers for this pod", "Poller credential / network path", "Recent poll runs"],
        [_link("Pod", _href("pod", a.get("podId"))), _link("Alarms", "#/alarms")],
    ),
    "status": lambda a: _rb(
        "Component status",
        ["Open the object page", "Sibling servers in the same pod", "Certificate and services"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId"))),
         _link("Pod", _href("pod", a.get("podId")))],
    ),
    "cpu": lambda a: _rb(
        "Sustained CPU",
        ["Object CPU on detail page", "Session load on siblings", "Recent maintenance windows"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "mem": lambda a: _rb(
        "Sustained memory",
        ["Object memory on detail page", "Session load on siblings", "Recent maintenance windows"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "hardware": lambda a: _rb(
        "ESXi hardware",
        ["ESXi Issues tab", "Dell OME health if mapped", "Affected VMs / pools on this host"],
        [_link(a.get("objectName") or "ESXi", _href("esxi", a.get("objectId"))),
         _link("Problem machines", "#/problem-machines")],
    ),
    "ome": lambda a: _rb(
        "Dell OME",
        ["ESXi Firmware / Issues", "OME service tag on the host", "Hardware sensors"],
        [_link(a.get("objectName") or "ESXi", _href("esxi", a.get("objectId")))],
    ),
    "cert": lambda a: _rb(
        "Certificate",
        ["Days left on the object page", "Replacement owner / change window", "Sibling certs in the pod"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "expiry": lambda a: _rb(
        "Horizon license",
        ["License days left", "Usage vs entitlement", "Renewal owner"],
        [_link("Pod", _href("pod", a.get("podId")))],
    ),
    "state": lambda a: _rb(
        "Machine state",
        ["Machine detail / agent", "Pool or farm membership", "Problem machines list"],
        [_link(a.get("objectName") or "Machine", _href("machine", a.get("objectId"))),
         _link("Problem machines", "#/problem-machines")],
    ),
    "disabled": lambda a: _rb(
        "Disabled",
        ["Confirm intentional disable", "Entitlement / assignment impact", "Re-enable owner"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "provisioning-disabled": lambda a: _rb(
        "Provisioning disabled",
        ["Pool / farm provisioning setting", "Available capacity", "Change window"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "provisioning-error": lambda a: _rb(
        "Provisioning error",
        ["Last error on the pool / farm", "vCenter / datastore free space", "Image / snapshot"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId"))),
         _link("Datastores", "#/datastores")],
    ),
    "image-push-failed": lambda a: _rb(
        "Image push failed",
        ["Parent VM / snapshot", "vCenter tasks", "Affected pools / farms"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "image-pending": lambda a: _rb(
        "Image push pending",
        ["Push progress on the pool / farm", "Maintenance window", "Sibling pools on the image"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "snapshot-drift": lambda a: _rb(
        "Snapshot drift",
        ["Parent / snapshot on the object", "Sibling pools / farms on the image", "Push or recompose plan"],
        [_link(a.get("objectName") or "Object", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "host-snapshot-drift": lambda a: _rb(
        "RDS host snapshot drift",
        ["Farm snapshot", "Hosts not on the farm image", "Recompose / refresh"],
        [_link(a.get("objectName") or "Farm", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "low-capacity": lambda a: _rb(
        "Low free capacity",
        ["Available vs max machines", "Provisioning enabled", "Critical pools / entitlements"],
        [_link(a.get("objectName") or "Pool", _href(a.get("objectKind"), a.get("objectId"))),
         _link("Critical pools", "#/dashboard")],
    ),
    "problem-machines": lambda a: _rb(
        "Problem machines in pool",
        ["Problem machines filtered to this pool", "Agent / maintenance state", "Bulk reboot / reset if approved"],
        [_link(a.get("objectName") or "Pool", _href(a.get("objectKind"), a.get("objectId"))),
         _link("Problem machines", "#/problem-machines")],
    ),
    "rds-hosts": lambda a: _rb(
        "RDS hosts need attention",
        ["Farm RDS hosts", "Load / CPU / memory flags", "Disabled or full hosts"],
        [_link(a.get("objectName") or "Farm", _href(a.get("objectKind"), a.get("objectId")))],
    ),
    "free-space": lambda a: _rb(
        "Datastore free space",
        ["Datastore detail", "Pools / farms on this store", "vCenter datastore growth"],
        [_link(a.get("objectName") or "Datastore", _href("datastore", a.get("objectId"))),
         _link("Datastores", "#/datastores")],
    ),
    "load": lambda a: _rb(
        "RDS host load",
        ["Host load on detail", "Session limit", "Sibling hosts in the farm"],
        [_link(a.get("objectName") or "RDS host", _href("rds", a.get("objectId")))],
    ),
    "full": lambda a: _rb(
        "Session limit reached",
        ["Host sessions vs limit", "Farm capacity", "Drain or add hosts"],
        [_link(a.get("objectName") or "RDS host", _href("rds", a.get("objectId")))],
    ),
    "blocked": lambda a: _rb(
        "Load preference BLOCK",
        ["Host load preference", "Farm balancing", "Intentional block vs fault"],
        [_link(a.get("objectName") or "RDS host", _href("rds", a.get("objectId")))],
    ),
}

BY_KIND = {
    "pod": lambda a: _rb("Pod", ["Pod detail", "Open alarms in this pod", "Connection Servers"],
                         [_link("Pod", _href("pod", a.get("podId") or a.get("objectId")))]),
    "connection-server": lambda a: _rb("Connection Server", ["CS detail", "Replica siblings", "Certificate"],
                                       [_link(a.get("objectName") or "CS", _href("cs", a.get("objectId")))]),
    "gateway": lambda a: _rb("UAG", ["UAG services", "Blast / PCoIP / Tunnel", "Certificate"],
                             [_link(a.get("objectName") or "UAG", _href("uag", a.get("objectId")))]),
    "virtual-center": lambda a: _rb("vCenter", ["vCenter detail", "ESXi hosts", "Datastores"],
                                    [_link(a.get("objectName") or "vCenter", _href("vcenter", a.get("objectId")))]),
    "esxi-host": lambda a: _rb("ESXi host", ["ESXi detail", "Hardware / OME", "Problem machines"],
                               [_link(a.get("objectName") or "ESXi", _href("esxi", a.get("objectId"))),
                                _link("Problem machines", "#/problem-machines")]),
    "datastore": lambda a: _rb("Datastore", ["Free space", "vCenter", "Pools using this store"],
                               [_link(a.get("objectName") or "Datastore", _href("datastore", a.get("objectId")))]),
    "pool": lambda a: _rb("Pool", ["Pool capacity", "Provisioning", "Problem machines"],
                          [_link(a.get("objectName") or "Pool", _href("pool", a.get("objectId"))),
                           _link("Problem machines", "#/problem-machines")]),
    "farm": lambda a: _rb("Farm", ["Farm capacity", "RDS hosts", "Provisioning"],
                          [_link(a.get("objectName") or "Farm", _href("farm", a.get("objectId")))]),
    "rds-host": lambda a: _rb("RDS host", ["Host load", "Farm membership", "Snapshot"],
                              [_link(a.get("objectName") or "RDS host", _href("rds", a.get("objectId")))]),
    "machine": lambda a: _rb("Machine", ["Agent / state", "Pool", "Help Desk actions"],
                             [_link(a.get("objectName") or "Machine", _href("machine", a.get("objectId"))),
                              _link("Problem machines", "#/problem-machines")]),
    "license": lambda a: _rb("License", ["Days left", "Pod usage"],
                             [_link("Pod", _href("pod", a.get("podId")))]),
}


def runbook_for(alarm: dict) -> dict:
    """Return {title, checks, links, matched} for an alarm row (store or view shape)."""
    code = (alarm.get("code") or "").strip().lower()
    kind = (alarm.get("objectKind") or "").strip().lower()
    fn = BY_CODE.get(code) or BY_KIND.get(kind)
    if fn is None:
        out = _rb(
            "Alarm",
            ["Open the source object", "Related alarms in the pod", "Ack when investigated"],
            [_link(alarm.get("objectName") or "Object", _href(kind, alarm.get("objectId"))),
             _link("Pod", _href("pod", alarm.get("podId")))],
        )
        out["matched"] = "default"
        return out
    out = fn(alarm)
    out["matched"] = "code" if code in BY_CODE else "kind"
    return out
