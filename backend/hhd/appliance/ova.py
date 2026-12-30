"""Build-time: pack the processed OVF export into one .ova, after re-checking every file
against the SHA-256 manifest. OVA order per DMTF: descriptor first, then the manifest, then the files in the order of
the OVF References section. USTAR, regular files only, names without folders. Build box only."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import tarfile
import xml.etree.ElementTree as ET

from .ovf_descriptor import MAX_MF_BYTES, MAX_OVF_BYTES, OVF_NS, DescriptorError, _DTD_RE, _read_bounded

CHUNK = 4 * 1024 * 1024
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_MF_RE = re.compile(r"^SHA256\((?P<name>[^)]+)\)\s*=\s*(?P<hash>[0-9a-fA-F]{64})\s*$")


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def referenced_files(ovf_bytes: bytes) -> list[str]:
    if _DTD_RE.search(ovf_bytes):
        raise DescriptorError("The OVF descriptor has a DOCTYPE or ENTITY declaration.")
    root = ET.fromstring(ovf_bytes)
    refs = root.find(f"{{{OVF_NS}}}References")
    names = [f.get(f"{{{OVF_NS}}}href") or "" for f in (refs if refs is not None else [])]
    if not names:
        raise DescriptorError("The OVF References section lists no files.")
    for n in names:
        if not _NAME_RE.match(n):
            raise DescriptorError(f"Referenced file name is not a plain file name: {n!r}.")
    if len(set(names)) != len(names):
        raise DescriptorError("The OVF references a file twice.")
    return names


def manifest(mf_text: str) -> dict[str, str]:
    out = {}
    for line in mf_text.splitlines():
        if not line.strip():
            continue
        m = _MF_RE.match(line)
        if not m or m.group("name") in out:
            raise DescriptorError("The manifest has a line that is not a unique SHA256(file)= hash.")
        out[m.group("name")] = m.group("hash").lower()
    return out


def pack(ovf_path: str, ova_path: str) -> str:
    """Write ova_path (must not exist). Returns its SHA-256."""
    folder, ovf_name = os.path.split(os.path.abspath(ovf_path))
    if not ovf_name.lower().endswith(".ovf"):
        raise DescriptorError("Give the exported .ovf file.")
    mf_name = ovf_name[:-4] + ".mf"
    ovf_bytes = _read_bounded(ovf_path, MAX_OVF_BYTES)
    try:
        hashes = manifest(_read_bounded(os.path.join(folder, mf_name), MAX_MF_BYTES).decode("ascii"))
    except UnicodeDecodeError:
        raise DescriptorError("The manifest is not ASCII.") from None
    refs = referenced_files(ovf_bytes)
    order = [ovf_name, mf_name] + refs
    if set(hashes) != {ovf_name, *refs}:
        raise DescriptorError("The manifest must list exactly the OVF and its referenced files.")
    for name in order:
        path = os.path.join(folder, name)
        if os.path.islink(path) or not os.path.isfile(path):
            raise DescriptorError(f"{name} is missing or not a regular file.")
        if name != mf_name and _sha256(path) != hashes[name]:
            raise DescriptorError(f"{name} does not match the manifest.")
    if os.path.exists(ova_path):
        raise DescriptorError("The OVA already exists.")
    temp = ova_path + ".tmp"
    try:
        with tarfile.open(temp, "x", format=tarfile.USTAR_FORMAT) as tar:
            for name in order:
                path = os.path.join(folder, name)
                info = tar.gettarinfo(path, arcname=name)
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.mode = 0o644
                with open(path, "rb") as fh:
                    tar.addfile(info, fh)
        os.replace(temp, ova_path)
    except BaseException:
        if os.path.exists(temp):
            os.remove(temp)
        raise
    return _sha256(ova_path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m hhd.appliance.ova", description="Pack a processed OVF export into one OVA.")
    ap.add_argument("--ovf", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        digest = pack(a.ovf, a.out)
    except (DescriptorError, OSError, ET.ParseError) as ex:
        print(f"OVA not written: {ex}", file=sys.stderr)
        return 1
    print(f"OVA written: {a.out} (SHA-256 {digest}).")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
