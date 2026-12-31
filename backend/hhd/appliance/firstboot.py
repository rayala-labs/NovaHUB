"""Root-owned Rocky appliance first-boot orchestration."""
from __future__ import annotations

import os
import sys
from collections.abc import Mapping

from .apply import FirstBootApplyResult, apply_first_boot
from .render import render_first_boot
from .vmware import read_vmware_guestinfo


INTERFACE_ENV = "HHD_APPLIANCE_INTERFACE"
SYS_CLASS_NET = "/sys/class/net"
ARPHRD_ETHER = "1"


class InterfaceDetectionError(RuntimeError):
    pass


def detect_interface(sys_class_net: str = SYS_CLASS_NET) -> str:
    """The one physical Ethernet adapter. vSphere names it from its PCI slot (ens33, ens160, ens192, ...),
    which changes between the build VM and each deployment, so the name is never fixed in the image."""
    found = []
    for name in sorted(os.listdir(sys_class_net)):
        base = os.path.join(sys_class_net, name)
        if not os.path.exists(os.path.join(base, "device")):
            continue
        try:
            with open(os.path.join(base, "type"), encoding="ascii") as f:
                kind = f.read(16).strip()
        except (OSError, UnicodeError):
            continue
        if kind == ARPHRD_ETHER:
            found.append(name)
    if len(found) != 1:
        raise InterfaceDetectionError(f"Expected one network adapter, found {len(found)}.")
    return found[0]


def run_first_boot(
    interface_name: str,
    *,
    reader=read_vmware_guestinfo,
    renderer=render_first_boot,
    applicator=apply_first_boot,
) -> FirstBootApplyResult:
    """Read, validate, render and transactionally apply one first-boot configuration."""
    properties = reader()
    plan = renderer(properties, interface_name=interface_name)
    return applicator(plan)


def main(env: Mapping[str, str] = os.environ, detector=detect_interface) -> int:
    interface_name = str(env.get(INTERFACE_ENV) or "")
    if not interface_name:
        try:
            interface_name = detector()
        except (InterfaceDetectionError, OSError) as exc:
            print(f"Nova Hub first boot failed: {exc}", file=sys.stderr)
            return 2
    try:
        result = run_first_boot(interface_name)
    except Exception as exc:  # noqa: BLE001 - systemd records a safe class/message and retries
        print(f"Nova Hub first boot failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print("Nova Hub first boot is complete." if result.changed else "Nova Hub first boot was already complete.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
