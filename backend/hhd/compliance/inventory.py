"""What each component runs, read from the last poll snapshot only (no extra calls): Connection Servers, UAGs, vCenters, ESXi
(vCenter read for the build), Dell BIOS / iDRAC (OME firmware), Connection Server host OS and golden images (pools / farms)."""
from __future__ import annotations

from ..reach.core import env_of
from ..reach.infra import K_CS, K_ESX, K_GW, K_VC
from . import versions as V

ROLE_CS_HOST, ROLE_IMAGE = "Connection Server host", "Golden image"


def _low(s):
    return str(s or "").strip().lower()


def _firmware(rows, want):
    for f in rows or []:
        n = _low(f.get("name"))
        if want == V.DELL_BIOS and "bios" in n:
            return f
        if want == V.DELL_IDRAC and ("idrac" in n or "remote access controller" in n):
            return f
    return None


def collect(pods):
    """InfraTreeSnapshot.pods() -> {key: item}. One item per component; a vCenter or host two pods see is listed once."""
    out = {}

    def add(key, item, pod):
        cur = out.get(key)
        if cur is None:
            item["pods"] = [pod] if pod else []
            out[key] = item
        elif pod and pod not in cur["pods"]:
            cur["pods"].append(pod)

    for p in pods:
        pod, broker = p.get("podName"), p.get("broker")
        env = env_of(pod, broker)
        for s in (p.get("infra") or {}).get("sections") or []:
            kind = s.get("kind")
            for r in s.get("rows") or []:
                name = r.get("name")
                if not name:
                    continue
                if kind == K_CS:
                    add(f"cs:{_low(name)}", {"type": V.HORIZON, "name": name, "env": env, "version": r.get("version"), "build": r.get("build")}, pod)
                    if r.get("osVersion"):
                        add(f"win:cs:{_low(name)}", {"type": V.WINDOWS, "role": ROLE_CS_HOST, "name": name, "env": env, "osName": r.get("osVersion"),
                                                     "server": True, "version": None, "build": None}, pod)
                elif kind == K_GW:
                    add(f"uag:{_low(name)}", {"type": V.UAG, "name": name, "env": env, "version": r.get("version"), "build": None,
                                              "gatewayType": r.get("gatewayType"), "address": r.get("address"), "gwStatus": r.get("status"),
                                              "lastContact": r.get("lastContactCt"), "internal": r.get("internal")}, pod)
                elif kind == K_VC:
                    add(f"vc:{_low(name)}", {"type": V.VCENTER, "name": name, "env": env, "version": r.get("version"), "build": r.get("build")}, pod)
                elif kind == K_ESX:
                    hw = r.get("hardware") or {}
                    vc = r.get("vCenter")
                    add(f"esx:{_low(vc)}:{_low(name)}", {"type": V.ESXI, "name": name, "env": env, "parent": vc, "group": r.get("group"),
                                                          "version": hw.get("version") or r.get("version"), "build": hw.get("build")}, pod)
                    ome = r.get("ome") or {}
                    if ome.get("state") == "ok":
                        for prod in V.DELL:
                            f = _firmware(ome.get("firmware"), prod)
                            add(f"{prod}:{_low(name)}", {"type": prod, "name": name, "env": env, "parent": vc, "model": ome.get("model"),
                                                         "serviceTag": ome.get("serviceTag"), "version": (f or {}).get("version"), "build": None}, pod)
        cap = p.get("capacity") or {}
        for coll in ("pools", "farms"):
            for r in (cap.get(coll) or {}).get("items") or []:
                img = r.get("image") or {}
                vm = img.get("parentVmId")
                if not vm:
                    continue
                key = f"win:img:{_low(r.get('vCenter'))}:{_low(vm)}"
                add(key, {"type": V.WINDOWS, "role": ROLE_IMAGE, "name": img.get("parentVm") or vm, "env": env, "parent": r.get("vCenter"),
                          "vmId": vm, "server": coll == "farms", "version": None, "build": None, "usedBy": []}, pod)
                used = out[key].setdefault("usedBy", [])
                if r.get("name") and r["name"] not in used:
                    used.append(r["name"])
    return out
