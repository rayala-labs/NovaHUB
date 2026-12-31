"""Where UAG/vCenter/CS targets come from: config appliances plus Settings > Monitored components."""
from __future__ import annotations

import ipaddress

from ..reach.infra import host_of
from .store import UAG, VCENTER

SRC_CONFIG, SRC_MANUAL, SRC_HORIZON = "config", "manual", "horizon"
COMPONENT_ENTROPY = b"NovaHub.Components.v1"  # DPAPI entropy: changing it makes saved secrets unreadable


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _bare(h):
    h = str(h).strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def same_host(a, b):
    if not a or not a.strip() or not b or not b.strip():
        return False
    a, b = _bare(a), _bare(b)  # "https://CS01.Corp.Test:8472/" and "cs01.corp.test" are the same host
    if not a or not b:
        return False
    if a.lower() == b.lower():
        return True
    if "." in a and "." in b:
        return False
    if _is_ip(a) or _is_ip(b):
        return False
    return a.split(".")[0].lower() == b.split(".")[0].lower()


def _blank(s):
    return None if s is None or not str(s).strip() else str(s).strip()


class ComponentDirectory:
    def __init__(self, reach, store=None, protector=None):
        self.reach, self.store, self.protector = reach, store, protector

    def uags(self):
        by_host, order = {}, []
        for a in self.reach.Insights.Uag.Appliances or []:
            url = (a.AdminUrl or "").strip()
            if not url:
                continue
            host = host_of(url) or url
            if host.lower() in by_host:
                continue
            name = host if not (a.Name or "").strip() else a.Name.strip()
            by_host[host.lower()] = {"name": name, "adminUrl": url.rstrip("/"), "host": host, "site": _blank(a.Site), "pod": None, "env": None,
                                     "source": SRC_CONFIG, "componentId": None, "credential": None, "credentialNote": None}
            order.append(host.lower())
        if self.store is not None:
            for m in self.store.list():
                if m["kind"] != UAG or not m["enabled"]:
                    continue
                key = next((k for k in by_host if same_host(k, m["host"])), m["host"].lower())
                cred, note = self.credential_for(m)
                prior = by_host.get(key)
                if prior is None:
                    order.append(key)
                by_host[key] = {"name": m["name"], "adminUrl": m["url"], "host": m["host"], "site": prior["site"] if prior else None, "pod": m["pod"],
                                "env": m["env"], "source": SRC_MANUAL if prior is None else SRC_CONFIG + "+" + SRC_MANUAL, "componentId": m["id"],
                                "credential": cred, "credentialNote": note}
        return [by_host[h] for h in order]

    def credential_for(self, m):
        """Returns ((username, password, source) | None, note)."""
        sid = m.get("credentialSetId")
        if sid is not None and self.store is not None:
            s = self.store.get_set(sid)
            if s is None:
                return None, "The credential set this component uses was removed."
            if not s["hasPassword"]:
                return None, f"No password is saved in credential set {s['name']}."
            if self.protector is None or not self.protector.available:
                return None, "Saved passwords can't be read on this server."
            blob = self.store.get_set_secret(sid)
            plain = None if blob is None else self.protector.unprotect(blob)
            if plain is None:
                return None, f"The password in credential set {s['name']} can't be decrypted on this server. Enter it again in Settings."
            return (s["username"], plain, f"Credential set {s['name']}"), None
        if not (m.get("username") or "").strip():
            return None, None
        if not m["hasPassword"] or self.store is None:
            return None, f"No password is saved for {m['username']}."
        if self.protector is None or not self.protector.available:
            return None, "Saved passwords can't be read on this server."
        blob = self.store.get_secret(m["id"])
        plain = None if blob is None else self.protector.unprotect(blob)
        if plain is None:
            return None, "The saved password can't be decrypted on this server. Enter it again in Settings."
        return (m["username"], plain, "Monitored components"), None


def merge_inventory(pods, manual, configured):
    items = []

    def new(kind, name, host, pod, env, status, level, cid, enabled, src):
        return {"kind": kind, "name": name, "host": host, "pod": pod, "env": env, "sources": [src], "horizonStatus": status, "level": level,
                "componentId": cid, "enabled": enabled}

    def add(i, s):
        if s not in i["sources"]:
            i["sources"].append(s)
    for pod in pods:
        for sec in pod["sections"]:
            kind = UAG if sec["kind"] == "gateway" else VCENTER if sec["kind"] == "virtual-center" else None
            if kind is None:
                continue
            for row in sec["rows"]:
                host = host_of(row["name"]) or row["name"]
                hit = next((i for i in items if i["kind"] == kind and same_host(i["host"], host)), None)
                if hit:
                    add(hit, SRC_HORIZON)
                    continue
                items.append(new(kind, row["name"], host, pod["podName"], None, row["status"], row["level"], None, True, SRC_HORIZON))
    for a in configured:
        url = (a.AdminUrl or "").strip()
        if not url:
            continue
        host = host_of(url) or url
        hit = next((i for i in items if i["kind"] == UAG and same_host(i["host"], host)), None)
        if hit:
            add(hit, SRC_CONFIG)
            if "." not in hit["host"]:
                hit["host"] = host
            continue
        items.append(new(UAG, host if not (a.Name or "").strip() else a.Name.strip(), host, None, None, None, "unknown", None, True, SRC_CONFIG))
    for m in manual:
        hit = next((i for i in items if i["kind"] == m["kind"] and same_host(i["host"], m["host"])), None)
        if hit:
            add(hit, SRC_MANUAL)
            hit.update(host=m["host"], name=m["name"], pod=m["pod"] or hit["pod"], env=m["env"], componentId=m["id"], enabled=m["enabled"])
            continue
        items.append(new(m["kind"], m["name"], m["host"], m["pod"], m["env"], None, "unknown", m["id"], m["enabled"], SRC_MANUAL))
    items.sort(key=lambda i: (0 if i["kind"] == UAG else 1, i["name"].lower()))
    return items
