"""سحب بيانات NVD الرسمية، من غير مفتاح، مع تباعد بين الطلبات.

NVD مجاني وبحد معدل خمس طلبات كل تلاتين ثانية من غير مفتاح. السحب بيتم مرة واحدة
وبيتحفظ في قاعدة محلية، وبعد كده الفحص مابيلمسش الشبكة خالص.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MIN_INTERVAL_SECONDS = 6.5
PAGE_SIZE = 2000


def _sleep_between(last_call, interval=MIN_INTERVAL_SECONDS):
    elapsed = time.monotonic() - last_call
    if elapsed < interval:
        time.sleep(interval - elapsed)


def fetch_page(keyword, start_index=0, page_size=PAGE_SIZE, timeout=90, opener=None):
    """يرجع صفحة واحدة من نتائج البحث بالكلمة المفتاحية."""
    query = urllib.parse.urlencode(
        {"keywordSearch": keyword, "resultsPerPage": page_size, "startIndex": start_index}
    )
    url = f"{NVD_ENDPOINT}?{query}"
    request = urllib.request.Request(url, headers={"User-Agent": "misbar/0.1"})
    open_url = opener or urllib.request.urlopen
    with open_url(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def iter_cves(keyword, max_pages=20, opener=None, progress=None):
    """يسحب كل نتائج البحث صفحة صفحة، ويقف عند max_pages أو لما النتايج تخلص."""
    start_index = 0
    last_call = 0.0
    for page in range(max_pages):
        _sleep_between(last_call)
        last_call = time.monotonic()
        payload = fetch_page(keyword, start_index=start_index, opener=opener)
        vulnerabilities = payload.get("vulnerabilities") or []
        if progress:
            progress(start_index, payload.get("totalResults"), len(vulnerabilities))
        for item in vulnerabilities:
            yield item.get("cve") or {}
        start_index += len(vulnerabilities)
        if not vulnerabilities or start_index >= (payload.get("totalResults") or 0):
            return


def severity_of(cve):
    """أعلى درجة CVSS v3.1 ثم v3.0 ثم v2، مع الاسم المقابل."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        for entry in entries:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score), (data.get("baseSeverity") or "").lower() or severity_name(score)
    return None, "unknown"


def severity_name(score):
    if score is None:
        return "unknown"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def english_summary(cve):
    for description in cve.get("descriptions") or []:
        if description.get("lang") == "en":
            return (description.get("value") or "").strip()
    return ""


def cpe_ranges(cve):
    """كل نطاقات الإصدارات اللي في configurations، بصيغة (vendor, product, start, start_incl, end, end_incl, exact)."""
    ranges = []
    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria") or ""
                parts = criteria.split(":")
                if len(parts) < 6:
                    continue
                vendor, product, version = parts[3], parts[4], parts[5]
                ranges.append(
                    {
                        "vendor": vendor,
                        "product": product,
                        "exact": None if version in ("*", "-") else version,
                        "start": match.get("versionStartIncluding") or match.get("versionStartExcluding"),
                        "start_incl": bool(match.get("versionStartIncluding")),
                        "end": match.get("versionEndIncluding") or match.get("versionEndExcluding"),
                        "end_incl": bool(match.get("versionEndIncluding")),
                        "vulnerable": bool(match.get("vulnerable", True)),
                    }
                )
    return ranges
