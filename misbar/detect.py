"""كشف ووردبريس وإصدارات النواة والقوالب والإضافات من صفحات الموقع.

كل حاجة هنا طلب قراءة واحد (GET). مفيش أي كتابة على الموقع المستهدف، ومفيش أي
طلب بيغيّر حالة، ومفيش تخمين لكلمات مرور.
"""

from __future__ import annotations

import re
import urllib.error
import urllib.request

USER_AGENT = "misbar/0.1 (+https://github.com/engineerahmedmansouri-cell/misbar)"
TIMEOUT = 20

GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I)
GENERATOR_ALT = re.compile(r'<meta[^>]+content=["\']([^"\']*WordPress[^"\']*)["\'][^>]+name=["\']generator["\']', re.I)
PLUGIN = re.compile(r"/wp-content/plugins/([A-Za-z0-9._-]+)/")
THEME = re.compile(r"/wp-content/themes/([A-Za-z0-9._-]+)/")
VERSION = re.compile(r"WordPress\s*([0-9][0-9A-Za-z.\-]*)", re.I)
STABLE_TAG = re.compile(r"^[ \t]*Stable tag:[ \t]*(\S+)", re.I | re.M)
STYLE_VERSION = re.compile(r"^[ \t]*Version:[ \t]*(\S+)", re.I | re.M)


def fetch(url, opener=None, timeout=TIMEOUT):
    """طلب قراءة واحد. بيرجع (الحالة، النص، العنوان النهائي) أو (None، سبب، url)."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    open_url = opener or urllib.request.urlopen
    try:
        with open_url(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            raw = response.read(400_000)
            charset = response.headers.get_content_charset() or "utf-8"
            return status, raw.decode(charset, errors="replace"), response.geturl()
    except urllib.error.HTTPError as error:
        return error.code, "", url
    except (urllib.error.URLError, OSError, ValueError) as error:
        return None, f"تعذر الوصول: {error}", url


def core_version(html):
    match = GENERATOR.search(html) or GENERATOR_ALT.search(html)
    if not match:
        return None, "الصفحة مافيهاش وسم generator، فإصدار النواة مش مقروء"
    found = VERSION.search(match.group(1))
    if not found:
        return None, "وسم generator موجود بس من غير رقم إصدار"
    return found.group(1), ""


def plugins_from_html(html):
    return sorted({slug for slug in PLUGIN.findall(html) if slug and not slug.startswith(".")})


def themes_from_html(html):
    return sorted({slug for slug in THEME.findall(html) if slug and not slug.startswith(".")})


def readme_version(text):
    if not text:
        return None
    match = STABLE_TAG.search(text)
    if match and match.group(1).lower() not in ("trunk", "n/a"):
        return match.group(1)
    match = STYLE_VERSION.search(text)
    return match.group(1) if match else None


def plugin_version(base_url, slug, opener=None):
    """بيقرا readme.txt بتاع الإضافة، ولو مش موجود بيرجع None مع سبب."""
    url = f"{base_url.rstrip('/')}/wp-content/plugins/{slug}/readme.txt"
    status, text, _ = fetch(url, opener=opener)
    if status != 200 or not text:
        return None, f"readme.txt مش متاح ({status})"
    version = readme_version(text)
    if not version:
        return None, "readme.txt موجود بس مافيهوش Stable tag"
    return version, ""


def theme_version(base_url, slug, opener=None):
    url = f"{base_url.rstrip('/')}/wp-content/themes/{slug}/style.css"
    status, text, _ = fetch(url, opener=opener)
    if status != 200 or not text:
        return None, f"style.css مش متاح ({status})"
    match = STYLE_VERSION.search(text)
    if not match:
        return None, "style.css موجود بس مافيهوش Version"
    return match.group(1), ""


def detect(url, opener=None, deep=True):
    """كشف كامل. deep=True يعني بنجرب readme.txt/style.css لكل إضافة وقالب."""
    status, html, final_url = fetch(url, opener=opener)
    if status != 200 or not html:
        return {
            "ok": False,
            "reason": f"تعذر قراءة الصفحة الرئيسية ({status}) {html if status is None else ''}".strip(),
            "url": url,
        }
    version, reason = core_version(html)
    result = {
        "ok": True,
        "url": final_url,
        "is_wordpress": bool(version) or bool(plugins_from_html(html)) or "/wp-content/" in html,
        "core_version": version,
        "core_reason": reason,
        "plugins": [],
        "themes": [],
    }
    for slug in plugins_from_html(html):
        entry = {"slug": slug, "version": None, "reason": ""}
        if deep:
            entry["version"], entry["reason"] = plugin_version(final_url, slug, opener=opener)
        else:
            entry["reason"] = "الكشف السطحي شغال، مفيش قراءة لملف الإضافة"
        result["plugins"].append(entry)
    for slug in themes_from_html(html):
        entry = {"slug": slug, "version": None, "reason": ""}
        if deep:
            entry["version"], entry["reason"] = theme_version(final_url, slug, opener=opener)
        else:
            entry["reason"] = "الكشف السطحي شغال، مفيش قراءة لملف القالب"
        result["themes"].append(entry)
    return result
