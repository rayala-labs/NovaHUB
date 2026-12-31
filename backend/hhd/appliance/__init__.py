"""Rocky appliance first-boot support."""

from .parser import (
    ALLOWED_PROPERTIES,
    ApplianceProperties,
    OvfPropertyError,
    parse_ovf_properties,
)
from .apply import FirstBootApplyError, FirstBootApplyResult, apply_first_boot
from .firstboot import run_first_boot
from .render import FirstBootRenderPlan, TextFilePlan, render_first_boot
from .vmware import VmwareGuestInfoError, read_vmware_guestinfo

__all__ = [
    "ALLOWED_PROPERTIES",
    "ApplianceProperties",
    "OvfPropertyError",
    "FirstBootRenderPlan",
    "FirstBootApplyError",
    "FirstBootApplyResult",
    "apply_first_boot",
    "TextFilePlan",
    "VmwareGuestInfoError",
    "parse_ovf_properties",
    "read_vmware_guestinfo",
    "render_first_boot",
    "run_first_boot",
]
