"""Version parsing and the Up to date / Patch behind / Release behind rule for every product the Compliance page lists."""
from __future__ import annotations

import functools
import re

ESXI, VCENTER, HORIZON, UAG, WINDOWS, DELL_BIOS, DELL_IDRAC = "esxi", "vcenter", "horizon", "uag", "windows", "dell-bios", "dell-idrac"
PRODUCTS = {ESXI: "ESXi", VCENTER: "vCenter", HORIZON: "Connection Server", UAG: "UAG", WINDOWS: "Windows", DELL_BIOS: "Dell BIOS",
            DELL_IDRAC: "Dell iDRAC"}
DELL = (DELL_BIOS, DELL_IDRAC)

CURRENT, PATCH, RELEASE, UNKNOWN = "current", "patch", "release", "unknown"
STATUS_LABEL = {CURRENT: "Up to date", PATCH: "Patch behind", RELEASE: "Release behind", UNKNOWN: "Unknown"}

# Horizon 8 reports 8.<minor>.<patch>; CVE records often use the YYMM name. Minors not listed here are compared as 8.x only.
HORIZON_YYMM = {0: 2006, 1: 2012, 2: 2103, 3: 2106, 4: 2111, 5: 2203, 6: 2206, 7: 2209, 8: 2212, 9: 2303, 10: 2306, 11: 2309,
                12: 2312, 13: 2406, 14: 2412, 15: 2503}
HORIZON_LAST = max(HORIZON_YYMM.values())

_NUM = re.compile(r"\d+")


def nums(v) -> tuple[int, ...] | None:
    """'8.0.3' -> (8, 0, 3); '7.00.00.171' -> (7, 0, 0, 171); 'A15' -> (15,); nothing numeric -> None."""
    return None if v is None else _nums(str(v))


@functools.lru_cache(maxsize=16384)
def _nums(s):
    found = _NUM.findall(s)
    return tuple(int(x) for x in found[:6]) if found else None


def pad(t, n):
    t = tuple(t or ())
    return t + (0,) * (n - len(t)) if len(t) < n else t


def cmp_tuple(a, b) -> int:
    n = max(len(a), len(b))
    a, b = pad(a, n), pad(b, n)
    return (a > b) - (a < b)


def uag_key(v):
    """UAG 2312.1 and 23.12.1.0 both -> (2312, 1, ...). Older 3.x stays as is."""
    n = nums(v)
    if not n:
        return None
    if n[0] >= 2000:
        return n
    if 20 <= n[0] <= 99 and len(n) >= 2:
        return (n[0] * 100 + n[1],) + n[2:]
    return n


def horizon_yymm(v):
    """8.12.1 -> (2312, 1); 2312.1 stays. An 8.x newer than HORIZON_YYMM -> just after its last YYMM (see horizon_past_map); None otherwise."""
    n = nums(v)
    if not n:
        return None
    if n[0] >= 2000:
        return n
    if n[0] == 8 and len(n) >= 2 and n[1] in HORIZON_YYMM:
        return (HORIZON_YYMM[n[1]],) + n[2:]
    if horizon_past_map(v):
        return (HORIZON_LAST + 1,)
    return None


def horizon_past_map(v):
    """8.x with a minor newer than HORIZON_YYMM knows: newer than every YYMM up to HORIZON_LAST, unknown against later ones."""
    n = nums(v)
    return bool(n) and n[0] == 8 and len(n) >= 2 and n[1] > max(HORIZON_YYMM)


def vkey(product, version):
    """The comparable tuple for a version string of this product."""
    return uag_key(version) if product == UAG else nums(version)


def _build(b):
    n = nums(b)
    return n[-1] if n else None


def compare(product, a_version, a_build, b_version, b_build) -> int | None:
    """-1 / 0 / 1 (a vs b), None when either version can't be read. Builds break a tie only when both sides have one."""
    a, b = vkey(product, a_version), vkey(product, b_version)
    if a is None or b is None:
        return None
    c = cmp_tuple(a, b)
    if c != 0:
        return c
    ab, bb = _build(a_build), _build(b_build)
    if ab is None or bb is None:
        return 0
    return (ab > bb) - (ab < bb)


def norm_model(m):
    s = re.sub(r"\s+", "", str(m or "")).lower()
    return s.replace("poweredge", "").replace("dell", "")


def train(product, version, model=None):
    """Which release line a version belongs to: 8.0.3 (ESXi / vCenter), 8.12 (Horizon), 2312 (UAG), 19045 (Windows), the model (Dell)."""
    if product in DELL:
        return norm_model(model) or None
    k = vkey(product, version)
    if not k:
        return None
    if product == UAG:
        return str(k[0])
    if product == WINDOWS:
        return str(k[2]) if len(k) >= 3 else None
    if product in (ESXI, VCENTER):  # 8.0.2 = 8.0 Update 2; a newer Update is a release, a newer build of it a patch
        return ".".join(str(x) for x in pad(k, 3)[:3])
    return ".".join(str(x) for x in pad(k, 2)[:2])


def display(product, version, build=None):
    """'8.0.3 (24022510)'; '8.0.3' with no build; None when nothing is known."""
    if not version:
        return None
    return f"{version} ({build})" if build and str(build) not in str(version) else str(version)


def status(product, version, build, catalog, model=None):
    """(status, newest on the component's own line | None, newest in the same train | None, reason | None). catalog: rows {product, version, build, model}.
    A 7.0 / 8.0 host is never measured against a 9.x release (no major upgrade path); see newest() for that reference."""
    if not version or vkey(product, version) is None:
        return UNKNOWN, None, None, "Version not read"
    mine_line = line(product, version, model)
    rows = [c for c in catalog if c["product"] == product and vkey(product, c["version"]) is not None
            and line(product, c["version"], c.get("model")) == mine_line
            and (product not in DELL or norm_model(c.get("model")) == norm_model(model))]
    if not rows:
        return UNKNOWN, None, None, "No latest set"

    def order(x, y):
        return compare(product, x["version"], x.get("build"), y["version"], y.get("build")) or 0
    newest = max(rows, key=functools.cmp_to_key(order))
    mine = train(product, version, model)
    same = [c for c in rows if train(product, c["version"], c.get("model")) == mine]
    newest_same = max(same, key=functools.cmp_to_key(order)) if same else None
    if compare(product, version, build, newest["version"], newest.get("build")) >= 0:
        if not _build(build) and _build(newest.get("build")) and compare(product, version, None, newest["version"], None) == 0:
            return UNKNOWN, newest, newest_same, "Build not read"
        return CURRENT, newest, newest_same, None
    if newest_same is not None and compare(product, version, build, newest_same["version"], newest_same.get("build")) < 0:
        return PATCH, newest, newest_same, None
    return RELEASE, newest, newest_same, None


def newest(product, catalog, model=None):
    """The newest version of the product on any line (reference only; a major upgrade), or None."""
    rows = [c for c in catalog if c["product"] == product and vkey(product, c["version"]) is not None
            and (product not in DELL or norm_model(c.get("model")) == norm_model(model))]
    if not rows:
        return None
    return max(rows, key=functools.cmp_to_key(lambda x, y: compare(product, x["version"], x.get("build"), y["version"], y.get("build")) or 0))


# Criticality: what an exec reads first. Open CVEs decide it; with none, how far behind the component is.
CRITICAL, HIGH, MEDIUM, LOW, OK = "critical", "high", "medium", "low", "ok"
RISK_LABEL = {CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", OK: "OK", UNKNOWN: "Unknown"}
RISK_RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4, OK: 5}


def risk(open_cves, st):
    """open_cves: [(kev, cvss | None)] for the component's Affected / Check build CVEs; st: the Up to date / Patch behind / ... status.
    Critical = an exploited (CISA KEV) CVE or CVSS 9.0+; High = CVSS 7.0+; Medium = any other open CVE, or a release behind;
    Low = a patch behind; OK = up to date and no open CVE; Unknown = no open CVE and the version could not be compared."""
    if open_cves:
        if any(k or (s is not None and s >= 9) for k, s in open_cves):
            return CRITICAL
        if any(s is not None and s >= 7 for _, s in open_cves):
            return HIGH
        return MEDIUM
    return {CURRENT: OK, PATCH: LOW, RELEASE: MEDIUM}.get(st, UNKNOWN)


def action(open_states, fixed_in, st, latest, reason):
    """The one thing to do, as a short label: Patch to <fix> / Apply vendor fix / Verify build / Update to <latest> / <why unknown> / None."""
    if open_states:
        if "affected" in open_states:
            return f"Patch to {fixed_in}" if fixed_in else "Apply vendor fix"
        return "Verify build"
    if st in (PATCH, RELEASE) and latest:
        return f"Update to {latest}"
    if st == UNKNOWN:
        return reason or "Version not read"
    return "None"


def line(product, version, model=None):
    """The line a component can move along without a major upgrade: 7.0 / 8.0 (ESXi, vCenter), 8 (Horizon), every UAG, else the train."""
    k = vkey(product, version)
    if product in (ESXI, VCENTER):
        return ".".join(str(x) for x in pad(k, 2)[:2]) if k else None
    if product == HORIZON:
        return str(k[0]) if k and k[0] < 2000 else "8" if k else None
    if product == UAG:
        return "uag" if k else None
    return train(product, version, model)


def latest_in_line(product, version, catalog, model=None):
    """The newest version the Latest versions list knows on this component's line, or None."""
    mine = line(product, version, model)
    rows = [c for c in catalog if c["product"] == product and vkey(product, c["version"]) is not None and mine is not None
            and line(product, c["version"], c.get("model")) == mine and (product not in DELL or norm_model(c.get("model")) == norm_model(model))]
    if not rows:
        return None
    return max(rows, key=functools.cmp_to_key(lambda x, y: compare(product, x["version"], x.get("build"), y["version"], y.get("build")) or 0))
