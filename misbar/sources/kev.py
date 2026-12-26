"""قائمة CISA للثغرات المستغلة فعليًا. مجانية ومن غير مفتاح."""

from __future__ import annotations

import json
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_kev(opener=None, timeout=90):
    """يرجع (set من أرقام CVE، تاريخ نشر القائمة)."""
    request = urllib.request.Request(KEV_URL, headers={"User-Agent": "misbar/0.1"})
    open_url = opener or urllib.request.urlopen
    with open_url(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    ids = {item.get("cveID") for item in payload.get("vulnerabilities") or [] if item.get("cveID")}
    return ids, payload.get("dateReleased") or ""
