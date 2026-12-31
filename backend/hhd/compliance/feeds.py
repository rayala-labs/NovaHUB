"""Outbound reads for Compliance: the CISA KEV catalog, NVD records (KEV, per-product CPE, keyword, single CVE), the Omnissa advisory listing and the public CVE record.
HTTPS with certificate checks, GET only, fixed hosts, size caps. Only a CVE id or a public product name / CPE prefix is sent; nothing about this Hub or its components."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import quote

import httpx

from .. import tlstrust

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_URL = "https://cveawg.mitre.org/api/cve/"
OMNISSA_URL = "https://www.omnissa.com/omnissa-security-response/"
HOSTS = ("www.cisa.gov", "services.nvd.nist.gov", "cveawg.mitre.org", "www.omnissa.com")
OMNISSA_MAX = 6 * 1024 * 1024
KEV_MAX = 16 * 1024 * 1024
NVD_MAX = 96 * 1024 * 1024
CVE_MAX = 2 * 1024 * 1024
CVE_GAP_S = 0.3
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
NVD_PAGE = 2000
NVD_GAP_S = 6.5  # NVD without an API key: 5 requests per 30 s


class FeedError(Exception):
    pass


def _get(url, params, cap, timeout, text=False):
    host = httpx.URL(url).host
    if host not in HOSTS:
        raise FeedError(f"Host not allowed: {host}")
    headers = {"User-Agent": "NovaHub-compliance", "Accept": "text/html" if text else "application/json"}
    with httpx.Client(verify=tlstrust.verify_arg(True, host), timeout=timeout, follow_redirects=False, headers=headers) as c:
        with c.stream("GET", url, params=params) as r:
            if r.status_code != 200:
                raise FeedError(f"{host}: HTTP {r.status_code}")
            buf = bytearray()
            for chunk in r.iter_bytes():
                buf += chunk
                if len(buf) > cap:
                    raise FeedError(f"{host}: response over {cap // (1024 * 1024)} MB")
    if text:
        return bytes(buf).decode("utf-8", errors="replace")
    try:
        return json.loads(bytes(buf))
    except ValueError as ex:
        raise FeedError(f"{host}: not JSON ({ex})") from ex


def fetch_kev(timeout=60):
    doc = _get(KEV_URL, None, KEV_MAX, timeout)
    rows = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise FeedError("www.cisa.gov: no vulnerabilities list")
    return rows, str(doc.get("catalogVersion") or "") or None


def fetch_cve_records(ids, timeout=30, sleep=time.sleep):
    """The public CVE record (CVE 5) for each id: the vendor's own affected / fixed versions. {id: doc or Exception}."""
    out = {}
    for i, cid in enumerate(ids):
        if not _CVE_ID.match(cid):
            continue
        if i:
            sleep(CVE_GAP_S)
        try:
            out[cid] = _get(CVE_URL + cid, None, CVE_MAX, timeout)
        except Exception as ex:  # noqa: BLE001 - one record failing never stops the rest
            out[cid] = ex
    return out


def fetch_omnissa(timeout=60):
    """The advisory table on Omnissa's security response page: [{identifier, severity, range, impacted, description, read_more}]."""
    html = _get(OMNISSA_URL, None, OMNISSA_MAX, timeout, text=True)
    i = html.find("tableRows")
    j = html.find("[", i) if i >= 0 else -1
    if j < 0:
        raise FeedError("www.omnissa.com: no advisory table")
    try:
        rows, _ = json.JSONDecoder().raw_decode(html[j:])
    except ValueError as ex:
        raise FeedError(f"www.omnissa.com: advisory table not read ({ex})") from ex
    if not isinstance(rows, list):
        raise FeedError("www.omnissa.com: no advisory table")
    return [r for r in rows if isinstance(r, dict) and r.get("identifier")]


def _nvd_query(query, timeout, sleep):
    """Every page of one NVD query (query = 'name=value&...'). Returns the 'cve' objects."""
    out, start = [], 0
    while True:
        doc = _get(f"{NVD_URL}?{query}&resultsPerPage={NVD_PAGE}&startIndex={start}", None, NVD_MAX, timeout)
        vul = doc.get("vulnerabilities") if isinstance(doc, dict) else None
        if not isinstance(vul, list):
            raise FeedError("services.nvd.nist.gov: no vulnerabilities list")
        out.extend(v["cve"] for v in vul if isinstance(v, dict) and isinstance(v.get("cve"), dict))
        total = int(doc.get("totalResults") or 0)
        start += len(vul)
        if not vul or start >= total or start >= 20000:
            return out
        sleep(NVD_GAP_S)


def fetch_nvd_scope(cpes, keywords, since, until, timeout=120, sleep=time.sleep):
    """NVD records for each product CPE (every CVE on a product we run) and, for CVEs NVD has not placed yet, a keyword search over the
    last 119 days (since / until: 'YYYY-MM-DDTHH:MM:SS.000'). -> {"cpe": {id: cve}, "keyword": {id: cve}, "errors": [str]}. One failing
    query never stops the rest."""
    out = {"cpe": {}, "keyword": {}, "errors": []}
    first = True
    for kind, items in (("cpe", cpes), ("keyword", keywords)):
        for item in items:
            if not first:
                sleep(NVD_GAP_S)
            first = False
            q = f"virtualMatchString={quote(item, safe=':*_')}" if kind == "cpe" else \
                f"keywordSearch={quote(item)}&pubStartDate={since}&pubEndDate={until}"
            try:
                for c in _nvd_query(q, timeout, sleep):
                    out[kind][str(c.get("id") or "").upper()] = c
            except Exception as ex:  # noqa: BLE001
                out["errors"].append(f"{item}: {ex}")
    return out


def fetch_nvd_cve(cid, timeout=60):
    """One NVD record by id (None when NVD has none)."""
    if not _CVE_ID.match(cid):
        return None
    doc = _get(f"{NVD_URL}?cveId={cid}", None, NVD_MAX, timeout)
    vul = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    return vul[0].get("cve") if isinstance(vul, list) and vul and isinstance(vul[0], dict) else None


def fetch_nvd_kev(timeout=120, sleep=time.sleep):
    """Every NVD record flagged as a KEV (hasKev), paged. Returns the 'cve' objects."""
    out, start = [], 0
    while True:
        doc = _get(f"{NVD_URL}?hasKev&resultsPerPage={NVD_PAGE}&startIndex={start}", None, NVD_MAX, timeout)  # hasKev takes no value
        vul = doc.get("vulnerabilities") if isinstance(doc, dict) else None
        if not isinstance(vul, list):
            raise FeedError("services.nvd.nist.gov: no vulnerabilities list")
        out.extend(v["cve"] for v in vul if isinstance(v, dict) and isinstance(v.get("cve"), dict))
        total = int(doc.get("totalResults") or 0)
        start += len(vul)
        if not vul or start >= total or start >= 20000:
            return out
        sleep(NVD_GAP_S)
