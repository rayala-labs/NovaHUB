"""Actively exploited CVEs (CISA KEV) for the products the Compliance page lists, and whether a running version is hit.

KEV says a CVE is exploited and which product. For VMware, Omnissa and Dell the vendor's own CVE record (cveawg) gives the fixed
build per release line (ESXi80U3d-24585383, vCenter 8.0 U3b); that decides when it is there. Otherwise NVD (hasKev) CPE ranges
decide; Windows uses those (build ranges). A CVE neither source can place is Check until a decision clears it."""
from __future__ import annotations

import re

from . import versions as V

AFFECTED, CHECK, FIXED, ACCEPTED, UNREAD = "affected", "check", "fixed", "accepted", "unread"
STATE_LABEL = {AFFECTED: "Affected", CHECK: "Check build", FIXED: "Fixed", ACCEPTED: "Not affected", UNREAD: "Version not read"}
HITS = (AFFECTED, CHECK)
SUMMARY_MAX = 400

_HORIZON_CPE = {"horizon", "horizon_view", "horizon_connection_server", "horizon_server"}
_WIN_CPE = re.compile(r"^windows(_|$)")  # every release, so a CVE NVD scoped to old releases only isn't read as "no range yet"
_COLON = re.compile(r"(?<!\\):")


def cpe_product(vendor, product):
    """Our product key for a CPE vendor:product, or None when it isn't in scope."""
    v, p = (vendor or "").lower(), (product or "").lower()
    if v in ("vmware", "broadcom") and p == "esxi":
        return V.ESXI
    if v in ("vmware", "broadcom") and p == "vcenter_server":
        return V.VCENTER
    if v in ("vmware", "omnissa") and p in _HORIZON_CPE:
        return V.HORIZON
    if v in ("vmware", "omnissa") and p == "unified_access_gateway":
        return V.UAG
    if v == "microsoft" and _WIN_CPE.match(p):
        return V.WINDOWS
    if v == "dell" and "idrac" in p:
        return V.DELL_IDRAC
    if v == "dell" and "bios" in p:
        return V.DELL_BIOS
    return None


def kev_product(vendor, product):
    """Our product key for a KEV vendorProject / product, or None."""
    v, p = (vendor or "").strip().lower(), (product or "").strip().lower()
    if v in ("vmware", "broadcom") and re.search(r"\besxi?\b", p):
        return V.ESXI
    if v in ("vmware", "broadcom") and "vcenter" in p:
        return V.VCENTER
    if v in ("vmware", "omnissa") and "unified access gateway" in p:
        return V.UAG
    if v in ("vmware", "omnissa") and "horizon" in p and "client" not in p:
        return V.HORIZON
    if v == "microsoft" and (p.startswith("windows") or p.startswith("win32k")):
        return V.WINDOWS
    if v == "dell" and "idrac" in p:
        return V.DELL_IDRAC
    if v == "dell" and "bios" in p:
        return V.DELL_BIOS
    return None


def split_cpe(criteria):
    """'cpe:2.3:o:vmware:esxi:8.0:update_3:*...' -> (vendor, product, version, update)."""
    parts = _COLON.split(str(criteria or ""))
    if len(parts) < 7 or parts[0] != "cpe":
        return None
    return parts[3], parts[4], parts[5], parts[6]


def _english(descs):
    for d in descs or []:
        if (d.get("lang") or "").lower().startswith("en"):
            return str(d.get("value") or "")
    return ""


def _cvss(metrics):
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in (metrics or {}).get(k) or []:
            d = m.get("cvssData") or {}
            score = d.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score), str(d.get("baseSeverity") or m.get("baseSeverity") or "").upper() or None
    return None, None


def _walk(nodes):
    for n in nodes or []:
        yield from n.get("cpeMatch") or []
        yield from _walk(n.get("children"))


def parse_nvd_cve(cve):
    """One NVD 2.0 'cve' object -> {id, matches: {product: [entry]}, ...}; None when no CPE is in scope."""
    matches = {}
    for conf in cve.get("configurations") or []:
        for m in _walk(conf.get("nodes")):
            if not m.get("vulnerable"):
                continue
            sp = split_cpe(m.get("criteria"))
            if sp is None:
                continue
            prod = cpe_product(sp[0], sp[1])
            if prod is None:
                continue
            e = {"cpe": sp[1].lower(), "v": sp[2], "u": sp[3]}
            for src, dst in (("versionStartIncluding", "si"), ("versionStartExcluding", "se"), ("versionEndIncluding", "ei"),
                             ("versionEndExcluding", "ee")):
                if m.get(src):
                    e[dst] = str(m[src])
            matches.setdefault(prod, []).append(e)
    score, sev = _cvss(cve.get("metrics"))
    return {"id": str(cve.get("id") or "").upper(), "matches": matches, "cvss": score, "severity": sev,
            "summary": _english(cve.get("descriptions"))[:SUMMARY_MAX] or None, "published": (cve.get("published") or "")[:10] or None,
            "kevName": cve.get("cisaVulnerabilityName"), "kevAdded": cve.get("cisaExploitAdd"), "kevDue": cve.get("cisaActionDue"),
            "kevAction": cve.get("cisaRequiredAction")}


def plain(n, name=None):
    """An in-scope record for a CVE that is not in the KEV catalog (every other CVE NVD places on a product we run)."""
    s = n.get("summary") or ""
    return {"id": n["id"], "name": name or s.split(". ")[0][:100] or None, "vendor": None, "product": None, "added": None, "due": None,
            "ransomware": False, "action": None, "summary": n.get("summary"), "cvss": n.get("cvss"), "severity": n.get("severity"),
            "products": sorted(n.get("matches") or {}), "matches": n.get("matches") or {}, "nvd": True, "kev": bool(n.get("kevAdded")),
            "published": n.get("published")}


def merge(kev, nvd):
    """KEV rows (CISA feed) + parsed NVD records -> in-scope CVE records keyed by id. Every KEV row on a product we list is in scope
    (kev: True); so is any other NVD record with a CPE on one of them (kev: False)."""
    by_nvd = {r["id"]: r for r in nvd if r and r.get("id")}
    out = {}
    for k in kev:
        cid = str(k.get("cveID") or "").strip().upper()
        if not cid:
            continue
        n = by_nvd.get(cid) or {}
        prods = set(n.get("matches") or {})
        kp = kev_product(k.get("vendorProject"), k.get("product"))
        if kp is not None:
            prods.add(kp)
        if not prods:
            continue
        out[cid] = {"id": cid, "name": k.get("vulnerabilityName") or n.get("kevName"), "vendor": k.get("vendorProject"),
                    "product": k.get("product"), "added": k.get("dateAdded") or n.get("kevAdded"), "due": k.get("dueDate") or n.get("kevDue"),
                    "ransomware": str(k.get("knownRansomwareCampaignUse") or "").lower() == "known",
                    "action": (k.get("requiredAction") or n.get("kevAction") or "")[:SUMMARY_MAX] or None,
                    "summary": n.get("summary") or (k.get("shortDescription") or "")[:SUMMARY_MAX] or None,
                    "cvss": n.get("cvss"), "severity": n.get("severity"), "products": sorted(prods), "matches": n.get("matches") or {},
                    "nvd": bool(n), "kev": True, "published": n.get("published")}
    for cid, n in by_nvd.items():
        if cid not in out and n.get("matches"):
            out[cid] = plain(n)
    return out


def _conv(product, s):
    """Version string from a CPE -> the tuple we compare against the running version (None when it can't be read)."""
    if product == V.UAG:
        return V.uag_key(s)
    return V.nums(s)


def _running(product, version, scheme_yymm=False):
    if product == V.HORIZON and scheme_yymm:
        return V.horizon_yymm(version)
    if product in (V.ESXI, V.VCENTER):
        return V.pad(V.nums(version) or (), 3)[:3] if V.nums(version) else None
    return _conv(product, version)


def _yymm(s):
    n = V.nums(s)
    return bool(n) and n[0] >= 2000


def _past_map(version, bounds):
    """A running 8.x newer than the YYMM map can't be placed against a YYMM bound after the map's last release."""
    return V.horizon_past_map(version) and any(_yymm(b) and V.nums(b)[0] > V.HORIZON_LAST for b in bounds if b)


def _update(u):
    """CPE update field -> int (Update N), '*' (any), 0 (GA and its 'a' / 'b' patches), 'pre' (beta / rc) or None (can't tell)."""
    u = (u or "").lower()
    if u in ("*", ""):
        return "*"
    if u == "-" or re.fullmatch(r"[a-z]", u) or re.fullmatch(r"ga\w*", u):
        return 0
    if u.startswith(("beta", "rc")):
        return "pre"
    m = re.match(r"^(?:update|u)_?(\d+)", u)
    return int(m.group(1)) if m else None


def entry_hits(product, e, version):
    """True / False, or None when the entry can't be compared with this version."""
    bounds = [(k, e[k]) for k in ("si", "se", "ei", "ee") if e.get(k)]
    yy = product == V.HORIZON and any(_yymm(x) for x in [e.get("v")] + [b for _, b in bounds])
    if yy and _past_map(version, [e.get("v")] + [b for _, b in bounds]):
        return None
    run = _running(product, version, yy)
    if run is None:
        return None
    if bounds:
        for k, b in bounds:
            bt = _conv(product, b)
            if bt is None:
                return None
            c = V.cmp_tuple(run, bt)
            if (k == "si" and c < 0) or (k == "se" and c <= 0) or (k == "ei" and c > 0) or (k == "ee" and c >= 0):
                return False
        return True
    v = e.get("v") or "*"
    if v in ("*", "-"):
        return True
    want = _conv(product, v)
    if not want:
        return None
    if product in (V.ESXI, V.VCENTER) and len(want) < 3:
        if V.pad(run, 2)[:2] != V.pad(want, 2)[:2]:
            return False
        u = _update(e.get("u"))
        if u == "pre":
            return False
        if u is None or u == "*":
            return True
        return V.pad(run, 3)[2] == u
    return V.pad(run, len(want))[:len(want)] == want


VENDOR_PRODUCTS = (V.ESXI, V.VCENTER, V.HORIZON, V.UAG, V.DELL_BIOS, V.DELL_IDRAC)


def record_product(vendor, product):
    """Our product key for a CVE-record affected entry (vendor is often 'n/a'), or None."""
    v, p = (vendor or "").strip().lower(), (product or "").strip().lower()
    if "cloud foundation" in p or "telco" in p or "vsphere foundation" in p or "forefront" in p:
        return None
    if v in ("vmware", "broadcom", "n/a", "") or p.startswith("vmware"):
        if re.search(r"\besxi?\b", p):
            return V.ESXI
        if "vcenter" in p:
            return V.VCENTER
    if v in ("vmware", "omnissa", "broadcom", "n/a", "") and "unified access gateway" in p:
        return V.UAG
    if v in ("vmware", "omnissa", "n/a", "") and "horizon" in p and not re.search(r"client|agent", p):
        return V.HORIZON
    if v == "dell" and "idrac" in p:
        return V.DELL_IDRAC
    if v == "dell" and "bios" in p:
        return V.DELL_BIOS
    return None


_CLEAN = re.compile(r"(?i)^[0-9a-z.\-_*]+(\s?u\d+[a-z]?)?$")


def parse_cve_record(doc):
    """CVE 5 record -> {product: [{v, lt, lte}]} from the CNA's affected list (status affected only). A product with any
    free-text entry ('7.x before 7.0 U1c') is left out so NVD decides it."""
    out, text = {}, set()
    cna = ((doc or {}).get("containers") or {}).get("cna") or {}
    for a in cna.get("affected") or []:
        prod = record_product(a.get("vendor"), a.get("product"))
        if prod is None:
            continue
        for x in a.get("versions") or []:
            if (x.get("status") or "").lower() != "affected" or not x.get("version"):
                continue
            e = {"v": str(x["version"]).strip()[:80]}
            for src, dst in (("lessThan", "lt"), ("lessThanOrEqual", "lte")):
                if x.get(src) and str(x[src]) not in ("*", "unspecified"):
                    e[dst] = str(x[src]).strip()[:80]
            if not all(_CLEAN.match(e[k]) for k in e):
                text.add(prod)
            out.setdefault(prod, []).append(e)
    return {k: v for k, v in out.items() if k not in text}


_ESX_LINE = re.compile(r"(?i)^esxi?-?(\d)(\d)u(\d+)([a-z]*)-(\d+)$")
_ESX_NUM = re.compile(r"(?i)^esxi?-(\d+(?:\.\d+)+)-(\d+)$")
_VC_LINE = re.compile(r"(?i)^(\d+)\.(\d+)\s*u(\d+)([a-z]?)$")
_VC_NOTE = re.compile(r"(?i)\b(\d+)\.(\d+)\s*u(\d+)([a-z]?)\b")


def esx_fixed(s):
    """'ESXi80U3d-24585383' -> ((8, 0, 3), 24585383); 'ESXi-9.0.2.0100-25595025' -> ((9, 0, 2), 25595025); else None."""
    m = _ESX_LINE.match(str(s or "").strip())
    if m:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3))), int(m.group(5))
    m = _ESX_NUM.match(str(s or "").strip())
    if m:
        n = V.pad(V.nums(m.group(1)), 3)
        return n[:3], int(m.group(2))
    return None


def vc_fixed(s):
    """'8.0 U3b' -> ((8, 0, 3), 'b'); '8.0U2' -> ((8, 0, 2), ''); else None."""
    m = _VC_LINE.match(str(s or "").strip())
    return ((int(m.group(1)), int(m.group(2)), int(m.group(3))), m.group(4).lower()) if m else None


def vc_build_for(line, letter, catalog):
    """The build of vCenter <line> U<n><letter> from the Latest versions list (its note names the release, e.g. '8.0 U3b')."""
    for c in catalog or []:
        if c.get("product") != V.VCENTER or not c.get("build"):
            continue
        m = _VC_NOTE.search(str(c.get("note") or ""))
        if m and (int(m.group(1)), int(m.group(2)), int(m.group(3))) == line and m.group(4).lower() == letter:
            n = V.nums(c["build"])
            return n[-1] if n else None
    return None


def _prefix(product, v):
    """CVE-record 'version' -> the lower bound / exact prefix: '8.0' (8, 0), '9.0.x.x' (9, 0), '17.x' (17,), '0' or '*' ()."""
    s = str(v or "").split("x")[0].rstrip(". ")
    if s in ("", "*", "0", "n/a", "unspecified"):
        return ()
    return _conv(product, s)


def _lines(run, build, fixes):
    """ESXi / vCenter on one major.minor. fixes: [(line (maj, min, upd), fixed build, label)]; build 0 = the Update itself
    carries the fix, None = the build behind a vCenter letter release isn't known."""
    same = [f for f in fixes if f[0][2] == run[2]]
    if same:
        _, fb, label = max(same, key=lambda f: f[1] or 0)
        if fb == 0:
            return None
        if fb is None:
            return CHECK, f"Add {label} with its build to Latest versions"
        b = V.nums(build)
        if not b:
            return CHECK, "Build not read"
        return (AFFECTED, f"Fixed in {label}") if b[-1] < fb else None
    ups = sorted(f[0][2] for f in fixes)
    if run[2] > ups[-1]:
        return None
    if run[2] < ups[0]:
        return AFFECTED, "Fixed in " + min(fixes, key=lambda f: f[0][2])[2]
    return AFFECTED, f"No fix listed for Update {run[2]}"


def _vmware(product, entries, version, build, catalog):
    run = V.pad(V.nums(version), 3)[:3]
    mine = [e for e in entries if _prefix(product, e["v"]) and V.pad(_prefix(product, e["v"]), 2)[:2] == run[:2]]
    fixes = []
    for e in mine:
        lt = e.get("lt") or e.get("lte")
        if not lt:
            return AFFECTED, f"No fix listed for {e['v']}"
        if product == V.ESXI:
            p = esx_fixed(lt)
            if p is None:
                return CHECK, f"Fix {lt} not read"
            fixes.append((p[0], p[1], lt))
            continue
        p = vc_fixed(lt)
        if p is not None:
            line, letter = p
            fixes.append((line, vc_build_for(line, letter, catalog) if letter else 0, f"{line[0]}.{line[1]} U{line[2]}{letter}"))
            continue
        n = V.nums(lt)
        if not n or len(n) < 3:
            return CHECK, f"Fix {lt} not read"
        if V.cmp_tuple(V.nums(version), n) < 0:  # vCenter 9: plain version numbers
            return AFFECTED, f"Fixed in {lt}"
    return _lines(run, build, fixes) if fixes else None


def vendor_eval(product, entries, version, build, catalog=None):
    """(state, reason) or None from the vendor's CVE-record entries for this product. CVE 5 range: version <= x < lessThan."""
    if not V.nums(version):
        return UNREAD, None
    if product in (V.ESXI, V.VCENTER):
        return _vmware(product, entries, version, build, catalog)
    for e in entries:
        lt, lte = e.get("lt"), e.get("lte")
        yy = product == V.HORIZON and any(_yymm(x) for x in (e["v"], lt, lte) if x)
        if yy and _past_map(version, (e["v"], lt, lte)):
            return CHECK, "Horizon version newer than the release map"
        run = _running(product, version, yy)
        pre = _prefix(product, e["v"])
        if run is None or pre is None:
            return CHECK, "Version scheme not matched"
        if not lt and not lte:
            if pre and V.pad(run, len(pre))[:len(pre)] == pre:
                return AFFECTED, f"No fix listed for {e['v']}"
            continue
        bound = _conv(product, lt or lte)
        if bound is None:
            return CHECK, f"Fix {lt or lte} not read"
        if pre and V.cmp_tuple(run, pre) < 0:
            continue
        c = V.cmp_tuple(run, bound)
        if (lt and c < 0) or (not lt and c <= 0):
            return AFFECTED, f"Fixed in {lt}" if lt else f"Fixed after {lte}"
    return None


_ESX_U = re.compile(r"(?i)^(?:update|u)_?(\d+)([a-z]*)$")


def esx_known(recs):
    """{(major, minor, update): {letter: build}} for the ESXi patch releases the vendor's CVE records name (ESXi70U3p-23307199)."""
    out = {}
    for rec in (recs or {}).values():
        for e in (rec.get("vendorRanges") or {}).get(V.ESXI) or []:
            m = _ESX_LINE.match(str(e.get("lt") or "").strip())
            if m:
                out.setdefault((int(m.group(1)), int(m.group(2)), int(m.group(3))), {})[m.group(4).lower()] = int(m.group(5))
    return out


def _esx_release(e):
    """NVD ESXi entry naming one release ('7.0' + 'update_3g') -> (major, minor, update, letter); None for ranges and '*'."""
    if any(e.get(k) for k in ("si", "se", "ei", "ee")):
        return None
    v = V.nums(e.get("v"))
    if not v or len(v) < 2:
        return None
    u = str(e.get("u") or "").lower()
    if u == "-" or re.fullmatch(r"ga\w*", u):
        return v[0], v[1], 0, ""
    m = _ESX_U.match(u)
    return (v[0], v[1], int(m.group(1)), m.group(2)) if m else None


def _esx_after(e, build, known):
    """(past, fix label). past: the running build is at or after a later patch of the same Update that the vendor names.
    fix: the first such patch NVD's list stops before. Two-letter security patches (U3sq) are left out: their order isn't alphabetical."""
    rel = _esx_release(e)
    if rel is None:
        return False, None
    later = sorted((l, b) for l, b in (known or {}).get(rel[:3], {}).items() if len(l) == 1 and l > rel[3])
    if not later:
        return False, None
    b = V.nums(build)
    if b and any(b[-1] >= fb for _, fb in later):
        return True, None
    return False, f"ESXi{rel[0]}{rel[1]}U{rel[2]}{later[0][0]}-{later[0][1]}"


def idrac_cpes(version):
    """NVD product names for the iDRAC generation a firmware version belongs to: 3.x and later iDRAC9, 2.x iDRAC7 / 8."""
    n = V.nums(version)
    if not n:
        return None
    if n[0] >= 3:
        return {"idrac9_firmware"}
    if n[0] == 2:
        return {"idrac7_firmware", "idrac8_firmware"}
    return None


def _fix_key(product, v):
    return (V.horizon_yymm(v) if product == V.HORIZON else _conv(product, v)) or ()


def _nvd_fixed(product, hit):
    """'Fixed in <the highest end-excluding bound>' when every NVD range the version is in has one."""
    ee = [e["ee"] for e in hit if e.get("ee")]
    return f"Fixed in {max(ee, key=lambda x: _fix_key(product, x))}" if ee and len(ee) == len(hit) else None


def evaluate(cve, product, version, build=None, cpe_names=None, decision=None, catalog=None, esx=None):
    """(state, reason) for one CVE on one running component; None when it doesn't apply. esx: esx_known() of the in-scope records."""
    if product not in cve.get("products") or []:
        return None
    if decision and decision.get("state") == "not_affected":
        return ACCEPTED, decision.get("note") or None
    if not version:
        return UNREAD, None
    if decision and decision.get("state") == "fixed_in" and decision.get("version"):
        c = V.compare(product, version, build, decision["version"], decision.get("build"))
        if c is not None:
            return (FIXED, None) if c >= 0 else (AFFECTED, f"Fixed in {V.display(product, decision['version'], decision.get('build'))}")
    ranges = (cve.get("vendorRanges") or {}).get(product)
    entries = (cve.get("matches") or {}).get(product) or []
    if product == V.DELL_IDRAC and entries:  # the CVE record doesn't say which iDRAC generation; NVD's CPEs do
        gens = idrac_cpes(version)
        if gens is None:
            return CHECK, "iDRAC generation not known"
        entries, ranges = [e for e in entries if e.get("cpe") in gens], None
        if not entries:
            return None
    if ranges:
        return vendor_eval(product, ranges, version, build, catalog)
    if product == V.WINDOWS:
        if cpe_names is None:
            return UNREAD, None
        entries = [e for e in entries if e["cpe"] in cpe_names and any(e.get(k) for k in ("si", "se", "ei", "ee"))]
        if not entries:
            return (CHECK, "No version range in NVD yet") if not (cve.get("matches") or {}).get(product) else None
    if not entries:
        om = (cve.get("omsa") or {}).get("id")
        return CHECK, f"See {om}" if om else "No version range in NVD yet"
    res = [entry_hits(product, e, version) for e in entries]
    hit = [e for e, r in zip(entries, res) if r is True]
    if hit and product == V.ESXI:
        after = [_esx_after(e, build, esx) for e in hit]
        fixes = [f for past, f in after if not past]
        if not fixes and all(past for past, _ in after):
            hit = []
        elif fixes and all(fixes):
            return CHECK, f"Fixed in {max(fixes, key=lambda f: esx_fixed(f)[1])} or earlier"
        else:
            return CHECK, "Fix is a patch build; set Fixed in"
    if hit:
        return (CHECK, "Fix is a patch build; set Fixed in") if product == V.VCENTER else (AFFECTED, _nvd_fixed(product, hit))
    if None in res:
        return CHECK, "Version scheme not matched"
    return None


def windows_cpe(build, server):
    """CPE product names for a Windows build (10.0.<os>.<ubr>) so NVD ranges for that release apply."""
    n = V.nums(build)
    if not n or len(n) < 3:
        return None
    os_ = n[2]
    server_map = {14393: ["windows_server_2016"], 17763: ["windows_server_2019"], 20348: ["windows_server_2022"],
                  25398: ["windows_server_2022_23h2"], 26100: ["windows_server_2025"]}
    client_map = {14393: ["windows_10_1607"], 17763: ["windows_10_1809"], 19044: ["windows_10_21h2"], 19045: ["windows_10_22h2"],
                  22621: ["windows_11_22h2"], 22631: ["windows_11_23h2"], 26100: ["windows_11_24h2"]}
    return (server_map if server else client_map).get(os_) or []


# --- every CVE on a product we run (not only the exploited ones) -------------------------------------------------------------------

PRODUCT_CPES = {
    V.UAG: ("cpe:2.3:a:omnissa:unified_access_gateway", "cpe:2.3:a:vmware:unified_access_gateway"),
    V.HORIZON: ("cpe:2.3:a:omnissa:horizon", "cpe:2.3:a:vmware:horizon", "cpe:2.3:a:vmware:horizon_view"),
    V.ESXI: ("cpe:2.3:o:vmware:esxi",),
    V.VCENTER: ("cpe:2.3:a:vmware:vcenter_server",),
    V.DELL_IDRAC: ("cpe:2.3:o:dell:idrac9_firmware", "cpe:2.3:o:dell:idrac8_firmware"),
}
KEYWORDS = {V.UAG: ("Unified Access Gateway",), V.HORIZON: ("Horizon Connection Server", "Omnissa Horizon"), V.VCENTER: ("vCenter Server",),
            V.ESXI: ("VMware ESXi",)}


def scope_queries(items):
    """(CPE strings, keywords) to ask NVD for, from what the poll found: only products we actually run."""
    types = {i["type"] for i in items}
    cpes = [c for p, cs in PRODUCT_CPES.items() if p in types for c in cs]
    for i in items:
        if i["type"] == V.WINDOWS and i.get("version"):
            cpes += [f"cpe:2.3:o:microsoft:{n}" for n in windows_cpe(i["version"], bool(i.get("server"))) or []]
        elif i["type"] == V.DELL_BIOS and i.get("model"):
            cpes.append("cpe:2.3:o:dell:" + re.sub(r"[^a-z0-9]+", "_", str(i["model"]).lower()).strip("_") + "_bios")
    kw = [k for p, ks in KEYWORDS.items() if p in types for k in ks]
    return list(dict.fromkeys(cpes)), kw


def record_products(doc):
    """Products we list that a CVE record's affected list names (versions or not)."""
    cna = ((doc or {}).get("containers") or {}).get("cna") or {}
    return sorted({p for a in cna.get("affected") or [] if (p := record_product(a.get("vendor"), a.get("product")))})


def record_title(doc):
    cna = ((doc or {}).get("containers") or {}).get("cna") or {}
    return str(cna.get("title") or "").strip()[:160] or None


_OMSA_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


def _omsa_products(label):
    low = label.lower()
    if "unified access gateway" in low:
        return [V.UAG]
    if "multiple omnissa products" in low:
        return [V.UAG, V.HORIZON]
    if re.search(r"horizon server|connection server", low) or low.strip() == "horizon":
        return [V.HORIZON]
    return []


def omnissa_map(rows):
    """Omnissa's advisory table -> {CVE id: {id (OMSA-...), year, severity, cvss, products, title, url}} for the products we run."""
    out = {}
    for r in rows or []:
        imp = re.sub(r"<[^>]+>", "", str(r.get("impacted") or ""))
        label = imp.split(":", 1)[0]
        prods, ids = _omsa_products(label), sorted(set(_OMSA_CVE.findall(imp)))
        m = re.match(r"OMSA-(\d{4})-", str(r.get("identifier") or ""))
        if not prods or not ids or not m:
            continue
        scores = [float(x) for x in re.findall(r"\d+(?:\.\d+)?", str(r.get("range") or ""))]
        link = str(r.get("read_more") or "")
        link = "https://www.omnissa.com" + link if link.startswith("/") else link
        for cid in ids:
            out[cid] = {"id": r["identifier"], "year": int(m.group(1)), "severity": str(r.get("severity") or "").upper() or None,
                        "cvss": max(scores) if scores else None, "products": prods, "label": label.strip()[:80],
                        "title": re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", str(r.get("description") or ""))).strip()[:160] or None,
                        "url": link if link.startswith("https://www.omnissa.com/") else None}
    return out


def add_omnissa(recs, omsa, year, keep_years=1):
    """Put Omnissa's own CVE list on the in-scope records. A CVE only Omnissa places (an OpenJDK fix, say) gets a record when the
    advisory is this year's or last year's; older ones need a version range from NVD or the CVE record to show."""
    for cid, o in omsa.items():
        recent = o["year"] >= year - keep_years
        r = recs.get(cid)
        if r is None:
            if not recent:
                continue
            r = recs[cid] = {"id": cid, "name": o["title"], "vendor": "Omnissa", "product": o["label"], "added": None, "due": None,
                             "ransomware": False, "action": None, "summary": o["title"], "cvss": o["cvss"], "severity": o["severity"],
                             "products": [], "matches": {}, "nvd": False, "kev": False, "published": None}
        r["omsa"] = {"id": o["id"], "url": o["url"]}
        if r.get("cvss") is None and o["cvss"] is not None:
            r["cvss"], r["severity"] = o["cvss"], o["severity"]
        r["products"] = sorted(set(r["products"]) | {p for p in o["products"] if recent or p in r["products"]})


_INV_YYMM = {v: k for k, v in V.HORIZON_YYMM.items()}


def _fixed(product, lt):
    """A CVE record's 'fixed before' string -> (version, build) in the form the Latest versions list uses, or None."""
    if product == V.ESXI:
        p = esx_fixed(lt)
        return (".".join(str(x) for x in p[0]), str(p[1])) if p else None
    n = V.nums(lt)
    if not n:
        return None
    if product == V.VCENTER:
        return (str(lt).strip(), None) if len(n) >= 3 and vc_fixed(lt) is None else None  # a letter release needs its build
    if product == V.HORIZON:
        if n[0] >= 2000:
            minor = _INV_YYMM.get(n[0])
            return (f"8.{minor}.{n[1] if len(n) > 1 else 0}", None) if minor is not None else None
        return (str(lt).strip(), None) if n[0] == 8 else None
    if product == V.UAG:
        return (str(lt).strip(), None) if V.uag_key(lt) else None
    return None


def advisory_latest(recs):
    """The newest version the vendors' own CVE records say fixes something, per product and release line. Not the newest release: the
    newest fix the advisories name. A Latest versions row you add by hand outranks it."""
    best = {}
    for rec in recs.values():
        for prod, ents in (rec.get("vendorRanges") or {}).items():
            for e in ents:
                got = _fixed(prod, e.get("lt")) if e.get("lt") else None
                if not got:
                    continue
                key = (prod, V.train(prod, got[0]))
                cur = best.get(key)
                if cur is None or (V.compare(prod, got[0], got[1], cur["version"], cur["build"]) or 0) > 0:
                    best[key] = {"product": prod, "version": got[0], "build": got[1], "model": None, "released": None,
                                 "note": f"Fixed by {rec['id']}", "source": "advisory"}
    return sorted(best.values(), key=lambda r: (r["product"], V.vkey(r["product"], r["version"]) or ()))


_FIX = re.compile(r"^Fixed in (.+?)(?: or earlier)?$")
_ADD = re.compile(r"^Add (.+) with its build")


def fix_view(product, label):
    """A fix as a CVE reason names it -> (sort key, label shown like Running): 'ESXi70U3s-24585291' -> '7.0 U3s (24585291)'."""
    if product == V.ESXI:
        m = _ESX_LINE.match(label)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(5))), \
                f"{m.group(1)}.{m.group(2)} U{m.group(3)}{m.group(4)} ({m.group(5)})"
        m = _ESX_NUM.match(label)
        if m:
            p = esx_fixed(label)
            return p[0] + (p[1],), f"{m.group(1)} ({m.group(2)})"
    if product == V.VCENTER:
        p = vc_fixed(label)
        if p:
            return p[0] + (ord(p[1]) if p[1] else 0,), label
    k = _fix_key(product, label)
    return (k, label) if k else None


def component_fix(product, reasons):
    """The version that clears the open CVEs on this component: the highest fix their reasons name (ESXi / vCenter: on its own line)."""
    got = []
    for r in reasons:
        m = _FIX.match(r or "") or _ADD.match(r or "")
        v = fix_view(product, m.group(1)) if m else None
        if v:
            got.append(v)
    return max(got, key=lambda x: x[0])[1] if got else None
