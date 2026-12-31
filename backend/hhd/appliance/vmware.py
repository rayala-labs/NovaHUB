"""Bounded VMware guestinfo datasource for appliance first boot."""
from __future__ import annotations

from collections.abc import Callable
import math
import os
import re
import selectors
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any

from .parser import ALLOWED_PROPERTIES, ApplianceProperties, parse_ovf_properties


VMTOOLSD = "/usr/bin/vmtoolsd"
DEFAULT_TIMEOUT_SECONDS = 2.0
MAX_TOTAL_OUTPUT_BYTES = 16 * 1024
OVF_ENV_KEY = "guestinfo.ovfEnv"
MAX_OVF_ENV_BYTES = 64 * 1024
OVF_ENV_NS = "http://schemas.dmtf.org/ovf/environment/1"
_DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)

_MISSING_OUTPUTS = frozenset({b"No value found", b"No value found."})


class VmwareGuestInfoError(RuntimeError):
    """Raised when guestinfo cannot be read safely and completely."""


def _run_bounded(argv: list[str], timeout: float, output_limit: int) -> subprocess.CompletedProcess:
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
    streams = {"stdout": bytearray(), "stderr": bytearray()}
    selector = selectors.DefaultSelector()
    try:
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        deadline = time.monotonic() + timeout
        total = 0
        while selector.get_map():
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            events = selector.select(remaining_time)
            if not events:
                raise subprocess.TimeoutExpired(argv, timeout)
            for key, _ in events:
                chunk = os.read(key.fileobj.fileno(), min(4096, output_limit - total + 1))
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                streams[key.data].extend(chunk)
                total += len(chunk)
                if total > output_limit:
                    raise VmwareGuestInfoError("vmtoolsd output exceeded the total limit.")
        return subprocess.CompletedProcess(argv, process.wait(), bytes(streams["stdout"]), bytes(streams["stderr"]))
    finally:
        selector.close()
        if process.poll() is None:
            process.kill()
            process.wait()
        for stream in (process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                stream.close()


def _output_bytes(value: object, stream: str) -> bytes:
    if value is None:
        return b""
    if not isinstance(value, bytes):
        raise VmwareGuestInfoError(f"vmtoolsd returned non-bytes {stream}.")
    return value


def read_vmware_guestinfo(
    *,
    runner: Callable[..., Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_total_output: int = MAX_TOTAL_OUTPUT_BYTES,
) -> ApplianceProperties:
    """Read the fixed OVF allowlist with vmtoolsd and validate the result."""
    return parse_ovf_properties(
        read_properties(sorted(ALLOWED_PROPERTIES), runner=runner, timeout=timeout, max_total_output=max_total_output)
    )


def parse_ovf_environment(text: str, keys: list[str]) -> dict[str, str]:
    """Values for `keys` from a vApp OVF environment document (guestinfo.ovfEnv). Other properties are ignored."""
    if len(text.encode("utf-8")) > MAX_OVF_ENV_BYTES:
        raise VmwareGuestInfoError("The OVF environment is too large.")
    if _DTD_RE.search(text):
        raise VmwareGuestInfoError("The OVF environment has a DOCTYPE or ENTITY declaration.")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise VmwareGuestInfoError("The OVF environment is not valid XML.") from None
    if root.tag != f"{{{OVF_ENV_NS}}}Environment":
        raise VmwareGuestInfoError("The OVF environment is not an OVF Environment document.")
    wanted, found = set(keys), {}
    for prop in root.iter(f"{{{OVF_ENV_NS}}}Property"):
        key = prop.get(f"{{{OVF_ENV_NS}}}key")
        if key not in wanted:
            continue
        if key in found:
            raise VmwareGuestInfoError(f"The OVF environment lists {key} more than once.")
        value = prop.get(f"{{{OVF_ENV_NS}}}value")
        if value is None:
            raise VmwareGuestInfoError(f"The OVF environment has no value for {key}.")
        found[key] = value
    return found


def read_properties(
    keys: list[str],
    *,
    runner: Callable[..., Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_total_output: int = MAX_TOTAL_OUTPUT_BYTES,
) -> dict[str, str]:
    """Individual guestinfo keys first; keys that are absent are taken from the vApp OVF environment
    (guestinfo.ovfEnv), which is how vCenter delivers vApp properties over the com.vmware.guestInfo transport."""
    values = read_guestinfo_keys(keys, runner=runner, timeout=timeout, max_total_output=max_total_output)
    missing = [k for k in keys if k not in values]
    if not missing:
        return values
    env = read_guestinfo_keys([OVF_ENV_KEY], runner=runner, timeout=timeout, max_total_output=MAX_OVF_ENV_BYTES)
    if OVF_ENV_KEY in env:
        values.update(parse_ovf_environment(env[OVF_ENV_KEY], missing))
    return values


def read_guestinfo_keys(
    keys: list[str],
    *,
    runner: Callable[..., Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_total_output: int = MAX_TOTAL_OUTPUT_BYTES,
) -> dict[str, str]:
    """Raw values for fixed keys; a missing key is omitted. Callers validate."""
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number.")
    if not isinstance(max_total_output, int) or isinstance(max_total_output, bool) or max_total_output <= 0:
        raise ValueError("max_total_output must be a positive integer.")

    properties: dict[str, str] = {}
    total_output = 0
    for key in keys:
        argv = [VMTOOLSD, "--cmd", f"info-get {key}"]
        try:
            if runner is None:
                result = _run_bounded(argv, timeout, max_total_output - total_output)
            else:
                result = runner(
                    argv,
                    capture_output=True,
                    check=False,
                    shell=False,
                    timeout=timeout,
                )
        except subprocess.TimeoutExpired:
            raise VmwareGuestInfoError(f"vmtoolsd timed out while reading {key}.") from None
        except OSError as exc:
            raise VmwareGuestInfoError(f"vmtoolsd could not read {key}: {exc.__class__.__name__}.") from None

        stdout = _output_bytes(getattr(result, "stdout", None), "stdout")
        stderr = _output_bytes(getattr(result, "stderr", None), "stderr")
        total_output += len(stdout) + len(stderr)
        if total_output > max_total_output:
            raise VmwareGuestInfoError("vmtoolsd output exceeded the total limit.")

        returncode = getattr(result, "returncode", None)
        if not isinstance(returncode, int):
            raise VmwareGuestInfoError("vmtoolsd returned an invalid status.")
        if returncode != 0:
            messages = tuple(part.strip() for part in (stdout, stderr) if part.strip())
            if len(messages) == 1 and messages[0] in _MISSING_OUTPUTS:
                continue
            raise VmwareGuestInfoError(f"vmtoolsd failed while reading {key}.")

        try:
            properties[key] = stdout.decode("utf-8")
        except UnicodeDecodeError:
            raise VmwareGuestInfoError(f"vmtoolsd returned invalid UTF-8 for {key}.") from None

    return properties
