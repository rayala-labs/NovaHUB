"""Build-time post-processor: add the Nova Hub vApp properties to the OVF that Packer exports, then update the
SHA-256 manifest. vsphere-iso cannot declare OVF properties itself.

Adds one ProductSection with exactly the keys the appliance reads (first-boot network keys from parser.py, the two masked
account passwords from accounts.py) and turns on the com.vmware.guestInfo transport on the VirtualHardwareSection. Refuses
a descriptor that already declares any of these keys, has a DOCTYPE/ENTITY, is oversized, or whose manifest does not list
the OVF with SHA256. Writes nothing unless every check passes. Build box only; nothing here runs on the appliance."""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import sys
import xml.etree.ElementTree as ET

from . import accounts as ACC
from . import parser as P

OVF_NS = "http://schemas.dmtf.org/ovf/envelope/1"
VMW_NS = "http://www.vmware.com/schema/ovf"
GUESTINFO_TRANSPORT = "com.vmware.guestInfo"
MAX_OVF_BYTES = 10 * 1024 * 1024
MAX_MF_BYTES = 64 * 1024

# (key, category, label, qualifiers, password)
PROPERTIES = (
    (P.HOSTNAME, "Network", "Hostname (FQDN)", f"MaxLen({P.MAX_HOSTNAME_LENGTH})", False),
    (P.IPV4_ADDRESS, "Network", "IPv4 address (blank = DHCP)", "MaxLen(15)", False),
    (P.IPV4_PREFIX, "Network", "IPv4 prefix length", "MaxLen(2)", False),
    (P.IPV4_GATEWAY, "Network", "IPv4 gateway", "MaxLen(15)", False),
    (P.DNS, "Network", "DNS servers (comma-separated)", f"MaxLen({P.MAX_PROPERTY_VALUE_LENGTH})", False),
    (P.NTP, "Time", "NTP servers (comma-separated)", f"MaxLen({P.MAX_PROPERTY_VALUE_LENGTH})", False),
    (P.TIMEZONE, "Time", "Time zone (IANA, e.g. America/New_York)", f"MaxLen({P.MAX_TIMEZONE_LENGTH})", False),
    (ACC.ADMIN_PASSWORD, "Accounts", "admin password (SSH and Hub web)", f"MinLen({ACC.MIN_LENGTH}),MaxLen({ACC.MAX_LENGTH})", True),
    (ACC.ROOT_PASSWORD, "Accounts", "root password", f"MinLen({ACC.MIN_LENGTH}),MaxLen({ACC.MAX_LENGTH})", True),
)
PASSWORD_RULES = (f"Required. {ACC.MIN_LENGTH}-{ACC.MAX_LENGTH} printable ASCII characters, no ':' and no leading or "
                  "trailing space; three of lower case, upper case, digit, symbol. admin and root must differ.")
KEYS = tuple(p[0] for p in PROPERTIES)
# Default VM name in the vSphere deploy wizard; the build VM has its own name so a deployed appliance never blocks a build.
DEPLOY_NAME = "nova-hub"
# Replaces the build port group name, which the exporter writes into the descriptor.
DEPLOY_NETWORK = "VM Network"
RASD_NS = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"

_DTD_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)

EULA_TEXT = (
    "Nova Hub Appliance - End User License Notice\n\n"
    "This appliance and its included open-source software are provided \"AS IS\", without warranty of any kind, "
    "express or implied, including but not limited to the warranties of merchantability, fitness for a particular "
    "purpose and noninfringement.\n\n"
    "By deploying or using this appliance, you agree that:\n"
    "1. You are solely responsible for deployment, configuration, security, backups, ongoing support and any "
    "downtime or loss of data.\n"
    "2. In no event shall the authors or contributors be liable for any claim, damages or other liability arising "
    "from, out of or in connection with the appliance or the use of it.\n"
    "3. Nova Hub is licensed under the Apache License 2.0 with the Commons Clause (the LICENSE and NOTICE files are in "
    "the application folder). It may not be sold.\n"
    "4. Underlying operating system (Rocky Linux) and third-party open-source packages remain governed by their "
    "respective open-source licenses.\n"
)


def eula_section() -> ET.Element:
    sec = ET.Element(_q("EulaSection"))
    ET.SubElement(sec, _q("Info")).text = "End User License Notice"
    ET.SubElement(sec, _q("License")).text = EULA_TEXT
    return sec


class DescriptorError(ValueError):
    """The exported OVF or its manifest cannot be processed safely."""


def _q(tag: str, ns: str = OVF_NS) -> str:
    return f"{{{ns}}}{tag}"


def _register_namespaces(data: bytes) -> None:
    """Keep the exporter's prefixes (ovf, rasd, vssd, vmw, ...) instead of ElementTree's ns0/ns1."""
    for _, (prefix, uri) in ET.iterparse(io.BytesIO(data), events=("start-ns",)):
        if prefix:
            ET.register_namespace(prefix, uri)
        else:
            ET.register_namespace("", uri)


def _read_bounded(path: str, limit: int) -> bytes:
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise DescriptorError(f"{os.path.basename(path)} is larger than {limit} bytes.")
    return data


def _property(key: str, label: str, qualifiers: str, password: bool) -> ET.Element:
    attrs = {_q("key"): key, _q("type"): "string", _q("userConfigurable"): "true", _q("value"): "",
             _q("qualifiers"): qualifiers}
    if password:
        attrs[_q("password")] = "true"
    el = ET.Element(_q("Property"), attrs)
    ET.SubElement(el, _q("Label")).text = label
    if password:
        ET.SubElement(el, _q("Description")).text = PASSWORD_RULES
    return el


def product_section(version: str) -> ET.Element:
    sec = ET.Element(_q("ProductSection"), {_q("required"): "false"})
    ET.SubElement(sec, _q("Info")).text = "Nova Hub appliance settings"
    ET.SubElement(sec, _q("Product")).text = "Nova Hub"
    ET.SubElement(sec, _q("Vendor")).text = "Nova Hub"
    ET.SubElement(sec, _q("Version")).text = version
    ET.SubElement(sec, _q("FullVersion")).text = version
    # Product identity only — Horizon environments are configured in the Hub UI after deploy (user-defined names).
    category = None
    for key, cat, label, qualifiers, password in PROPERTIES:
        if cat != category:
            ET.SubElement(sec, _q("Category")).text = cat
            category = cat
        sec.append(_property(key, label, qualifiers, password))
    return sec


def add_properties(ovf_bytes: bytes, version: str) -> bytes:
    """Return the new descriptor bytes; raises DescriptorError without side effects."""
    if len(ovf_bytes) > MAX_OVF_BYTES:
        raise DescriptorError("The OVF descriptor is too large.")
    if _DTD_RE.search(ovf_bytes):
        raise DescriptorError("The OVF descriptor has a DOCTYPE or ENTITY declaration.")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version or ""):
        raise DescriptorError("The version must be N.N.N.")
    try:
        _register_namespaces(ovf_bytes)
        root = ET.fromstring(ovf_bytes)
    except ET.ParseError as ex:
        raise DescriptorError(f"The OVF descriptor is not valid XML ({ex}).") from None
    if root.tag != _q("Envelope"):
        raise DescriptorError("The OVF descriptor is not an OVF 1.x envelope.")
    systems = root.findall(_q("VirtualSystem"))
    if len(systems) != 1:
        raise DescriptorError("The OVF must contain exactly one VirtualSystem.")
    vs = systems[0]
    existing = {p.get(_q("key")) for p in vs.iter(_q("Property"))}
    if existing & set(KEYS):
        raise DescriptorError("The OVF already declares Nova Hub properties.")
    hw = vs.findall(_q("VirtualHardwareSection"))
    if len(hw) != 1:
        raise DescriptorError("The OVF must contain exactly one VirtualHardwareSection.")
    transports = [t for t in (hw[0].get(_q("transport")) or "").split() if t]
    if GUESTINFO_TRANSPORT not in transports:
        transports.append(GUESTINFO_TRANSPORT)
    hw[0].set(_q("transport"), " ".join(transports))
    name = vs.find(_q("Name"))
    if name is None:
        info = vs.find(_q("Info"))
        name = ET.Element(_q("Name"))
        vs.insert(list(vs).index(info) + 1 if info is not None else 0, name)
    name.text = DEPLOY_NAME
    vs.set(_q("id"), DEPLOY_NAME)
    networks = root.findall(f"{_q('NetworkSection')}/{_q('Network')}")
    if len(networks) != 1:
        raise DescriptorError("The OVF must contain exactly one network.")
    source = networks[0].get(_q("name"))
    networks[0].set(_q("name"), DEPLOY_NETWORK)
    for desc in networks[0].findall(_q("Description")):
        desc.text = "Nova Hub appliance network"
    for conn in hw[0].iter(_q("Connection", RASD_NS)):
        if conn.text != source:
            raise DescriptorError("A network adapter uses a network the OVF does not declare.")
        conn.text = DEPLOY_NETWORK
    for desc in hw[0].iter(_q("Description", RASD_NS)):
        if source and desc.text and source in desc.text:
            desc.text = desc.text.replace(source, DEPLOY_NETWORK)
    if source and source != DEPLOY_NETWORK and source.encode("utf-8") in ET.tostring(root, encoding="utf-8"):
        raise DescriptorError("The OVF still names the build network.")
    children = list(vs)
    idx = children.index(hw[0]) + 1
    vs.insert(idx, product_section(version))
    vs.insert(idx + 1, eula_section())
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n"


def update_manifest(mf_text: str, ovf_name: str, ovf_bytes: bytes) -> str:
    """Replace the SHA256 line for the OVF; every other line is kept as-is."""
    line_re = re.compile(r"^SHA256\((?P<name>[^)]+)\)\s*=\s*[0-9a-fA-F]{64}\s*$")
    out, hit = [], 0
    for line in mf_text.splitlines():
        m = line_re.match(line)
        if m and m.group("name") == ovf_name:
            out.append(f"SHA256({ovf_name})= {hashlib.sha256(ovf_bytes).hexdigest()}")
            hit += 1
        else:
            if line.strip() and not line_re.match(line):
                raise DescriptorError("The manifest has a line that is not SHA256(file)= hash.")
            out.append(line)
    if hit != 1:
        raise DescriptorError(f"The manifest does not list {ovf_name} exactly once with SHA256.")
    return "\n".join(out) + "\n"


def process(ovf_path: str, version: str) -> tuple[str, str]:
    """Rewrite <name>.ovf and <name>.mf in place after all checks pass. Returns (ovf sha256, mf path)."""
    if not ovf_path.lower().endswith(".ovf") or not os.path.isfile(ovf_path):
        raise DescriptorError("Give the exported .ovf file.")
    mf_path = ovf_path[:-4] + ".mf"
    if not os.path.isfile(mf_path):
        raise DescriptorError("The SHA-256 manifest (.mf) next to the OVF is missing.")
    new_ovf = add_properties(_read_bounded(ovf_path, MAX_OVF_BYTES), version)
    try:
        mf_text = _read_bounded(mf_path, MAX_MF_BYTES).decode("ascii")
    except UnicodeDecodeError:
        raise DescriptorError("The manifest is not ASCII.") from None
    new_mf = update_manifest(mf_text, os.path.basename(ovf_path), new_ovf)
    staged = []
    try:
        for path, data in ((ovf_path, new_ovf), (mf_path, new_mf.encode("ascii"))):
            tmp = path + ".tmp"
            with open(tmp, "xb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            staged.append((tmp, path))
    except OSError:
        for tmp, _ in staged:
            os.remove(tmp)
        raise
    for tmp, path in staged:  # both written before either is replaced
        os.replace(tmp, path)
    return hashlib.sha256(new_ovf).hexdigest(), mf_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m hhd.appliance.ovf_descriptor",
                                 description="Add the Nova Hub vApp properties to an exported OVF and update its manifest.")
    ap.add_argument("--ovf", required=True)
    ap.add_argument("--version", required=True)
    a = ap.parse_args(argv)
    try:
        digest, mf = process(a.ovf, a.version)
    except (DescriptorError, OSError) as ex:
        print(f"OVF properties not added: {ex}", file=sys.stderr)
        return 1
    print(f"Added {len(KEYS)} properties; OVF SHA-256 {digest}; updated {os.path.basename(mf)}.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
