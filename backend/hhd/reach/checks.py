"""Per-check alarm switches. A check id is '<object kind>:<code>' (e.g. 'rds-host:cpu'); 'uag:service-*' covers every UAG edge service.
Turning a check off stops new alarms for it and clears its open ones on the next poll (the scope stays covered). Saved in the alarm DB."""
from __future__ import annotations

import json

SETTING = "disabledChecks"

# (id, label, group). Order = display order.
CATALOG = [
    ("pod:unreachable", "Pod not reachable", "Pods"),
    ("connection-server:status", "Connection Server down or degraded", "Connection Servers"),
    ("connection-server:cert", "Connection Server certificate expiring", "Connection Servers"),
    ("connection-server:cpu", "Connection Server CPU high (sustained)", "Connection Servers"),
    ("connection-server:memory", "Connection Server memory high (sustained)", "Connection Servers"),
    ("gateway:status", "Horizon-registered gateway problem", "Gateways"),
    ("gateway:cert", "Gateway certificate expiring", "Gateways"),
    ("virtual-center:status", "vCenter down (Horizon view)", "vCenters"),
    ("virtual-center:cert", "vCenter certificate expiring", "vCenters"),
    ("vcenter-probe:unreachable", "vCenter not answering (direct probe)", "vCenters"),
    ("esxi-host:status", "ESXi host not responding", "ESXi hosts"),
    ("esxi-host:cpu", "ESXi host CPU high (sustained)", "ESXi hosts"),
    ("esxi-host:memory", "ESXi host memory high (sustained)", "ESXi hosts"),
    ("esxi-host:hardware", "ESXi hardware sensor problem (vCenter read)", "ESXi hosts"),
    ("esxi-host:ome", "ESXi Dell OME health", "ESXi hosts"),
    ("prism-central:unreachable", "Prism Central not reachable", "Nutanix"),
    ("prism-central:sign-in", "Prism Central sign-in refused", "Nutanix"),
    ("nutanix-cluster:status", "Nutanix cluster not available or less fault tolerant", "Nutanix"),
    ("nutanix-cluster:storage", "Nutanix cluster storage low", "Nutanix"),
    ("ahv-host:status", "AHV host disconnected or degraded", "Nutanix"),
    ("ahv-host:cpu", "AHV host CPU high (sustained)", "Nutanix"),
    ("ahv-host:memory", "AHV host memory high (sustained)", "Nutanix"),
    ("nutanix-storage:free-space", "Storage container free space low", "Nutanix"),
    ("nutanix-alert:critical", "Critical Prism alert", "Nutanix"),
    ("ad-domain:status", "AD domain problem", "Services"),
    ("saml:status", "SAML authenticator problem", "Services"),
    ("true-sso:status", "True SSO problem", "Services"),
    ("events-db:status", "Events database problem", "Services"),
    ("license:expiry", "Horizon licence expiring", "Expiry"),
    ("cert-tls:cert", "Certificate expiring (TLS read: ESXi and other hosts)", "Expiry"),
    ("machine:state", "Problem machines", "Machines"),
    ("pool:low-capacity", "Pool free capacity low", "Pools"),
    ("pool:problem-machines", "Pool has problem machines", "Pools"),
    ("pool:disabled", "Pool disabled", "Pools"),
    ("pool:provisioning-disabled", "Pool provisioning disabled", "Pools"),
    ("pool:provisioning-error", "Pool provisioning error", "Pools"),
    ("pool:image-push-failed", "Pool image push failed", "Pools"),
    ("pool:image-pending", "Pool image push pending", "Pools"),
    ("pool:snapshot-drift", "Pool snapshot differs", "Pools"),
    ("farm:disabled", "Farm disabled", "Farms"),
    ("farm:provisioning-disabled", "Farm provisioning disabled", "Farms"),
    ("farm:provisioning-error", "Farm provisioning error", "Farms"),
    ("farm:rds-hosts", "Farm has RDS hosts needing attention", "Farms"),
    ("farm:host-snapshot-drift", "Farm RDS hosts off snapshot", "Farms"),
    ("farm:snapshot-drift", "Farm snapshot differs", "Farms"),
    ("farm:image-push-failed", "Farm image push failed", "Farms"),
    ("farm:image-pending", "Farm image push pending", "Farms"),
    ("rds-host:state", "RDS host state", "RDS hosts"),
    ("rds-host:load", "RDS host load high", "RDS hosts"),
    ("rds-host:cpu", "RDS host CPU high", "RDS hosts"),
    ("rds-host:memory", "RDS host memory high", "RDS hosts"),
    ("rds-host:full", "RDS host session limit reached", "RDS hosts"),
    ("rds-host:disabled", "RDS host disabled", "RDS hosts"),
    ("rds-host:blocked", "RDS host load preference BLOCK", "RDS hosts"),
    ("rds-host:snapshot-drift", "RDS host not on Farm snapshot", "RDS hosts"),
    ("datastore:free-space", "Datastore free space low", "Datastores"),
    ("uag:unreachable", "UAG not reachable", "UAGs"),
    ("uag:status", "UAG status not OK", "UAGs"),
    ("uag:service-*", "UAG edge service down", "UAGs"),
    ("uag:quiesced", "UAG in quiesce mode", "UAGs"),
    ("uag:cert", "UAG certificate expiring", "UAGs"),
    ("poller:sign-in", "Alarm poller can't sign in", "Poller"),
]
IDS = {c[0] for c in CATALOG}


def check_id(o):
    return f"{o['objectKind']}:{o['code']}"


def is_disabled(o, disabled):
    if not disabled:
        return False
    cid = check_id(o)
    if cid in disabled:
        return True
    return any(d.endswith("*") and cid.startswith(d[:-1]) for d in disabled)


def disabled_checks(store, configured=()):
    """Config list (Reach:Alarms:DisabledChecks) unioned with the list saved from Settings."""
    out = {c.strip() for c in configured or [] if c and c.strip()}
    try:
        saved = store.get_setting(SETTING)
    except Exception:  # noqa: BLE001
        saved = None
    if saved:
        try:
            out |= {str(x) for x in json.loads(saved[0])}
        except ValueError:
            pass
    return out


def drop_disabled(observations, disabled):
    return [o for o in observations if not is_disabled(o, disabled)]


class CheckService:
    def __init__(self, store, alarm_options, clock):
        self.store, self.o, self.clock = store, alarm_options, clock

    def get(self, can_edit):
        configured = {c for c in (getattr(self.o, "DisabledChecks", None) or [])}
        off = disabled_checks(self.store, configured)
        saved = self.store.get_setting(SETTING)
        return {"checks": [{"id": i, "label": l, "group": g, "enabled": i not in off, "lockedByConfig": i in configured} for i, l, g in CATALOG],
                "updatedBy": saved[1] if saved else None, "updatedCt": self.clock.format(saved[2]) if saved else None, "canEdit": can_edit}

    def update(self, body, by):
        lst = (body or {}).get("disabled")
        if not isinstance(lst, list) or not all(isinstance(x, str) for x in lst):
            return ["Send {\"disabled\": [check ids]}."]
        bad = sorted(set(lst) - IDS)
        if bad:
            return [f"Unknown check: {', '.join(bad)}."]
        self.store.set_setting(SETTING, json.dumps(sorted(set(lst))), by, self.clock.utc_now())
        return []
