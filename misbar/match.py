"""مطابقة اللي اتكشف بالثغرات اللي في القاعدة المحلية.

قاعدة الصدق: أي حاجة مش قادرين نحكم عليها بتطلع «مش معروف» مع سبب مطبوع،
مش «سليم». والحالة «مصاب» محتاجة نطاق إصدار مقروء، مش مجرد ذكر الاسم في الوصف.
"""

from __future__ import annotations

from . import db, versions

SEVERITY_AR = {
    "critical": "حرجة",
    "high": "عالية",
    "medium": "متوسطة",
    "low": "منخفضة",
    "info": "معلوماتية",
    "unknown": "مش معروفة",
}

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": 0}


def product_names(slug):
    """الأسماء اللي ممكن NVD تكتب بيها نفس الإضافة."""
    base = slug.lower().replace("_", "-")
    names = {base, base.replace("-", "_")}
    for suffix in ("-project", "_project", "-wordpress", "_wordpress", "-plugin"):
        names.add(base.replace("-", "_") + suffix.replace("-", "_"))
    names.add(base + "-project")
    names.add(base + "_project")
    return {name for name in names if name}


def _finding(cve, status, reason, matched_version):
    return {
        "cve": cve["id"],
        "cvss": cve.get("cvss"),
        "severity": cve.get("severity") or "unknown",
        "severity_ar": SEVERITY_AR.get((cve.get("severity") or "unknown").lower(), "مش معروفة"),
        "kev": bool(cve.get("kev")),
        "url": cve.get("url"),
        "summary_en": cve.get("summary_en") or "",
        "status": status,
        "reason": reason,
        "version": matched_version,
    }


def check_component(path, slug, version, component_type="plugin"):
    """يرجع (الحالة العامة، قائمة الثغرات). الحالة: vulnerable / unknown / clean."""
    names = product_names(slug)
    ranged = db.cves_for_product(path, sorted(names))
    findings = []
    seen = set()
    for cve in ranged:
        seen.add(cve["id"])
        if not version:
            findings.append(
                _finding(
                    cve,
                    "unknown",
                    "الثغرة ليها نطاق إصدار، بس إصدار المكوّن مش مقروء فمش ممكن نحكم",
                    version,
                )
            )
            continue
        verdict = versions.in_range(
            version,
            start=cve.get("version_start"),
            start_incl=bool(cve.get("version_start_incl")),
            end=cve.get("version_end"),
            end_incl=bool(cve.get("version_end_incl")),
            exact=cve.get("exact_version"),
        )
        if verdict is True:
            findings.append(_finding(cve, "vulnerable", "الإصدار داخل النطاق المتأثر", version))
        elif verdict is False:
            findings.append(_finding(cve, "clean", "الإصدار بره النطاق المتأثر", version))
        else:
            findings.append(
                _finding(cve, "unknown", "نطاق الإصدار في NVD غير مقروء آليًا", version)
            )
    if not ranged:
        for cve in db.cves_mentioning(path, slug):
            if cve["id"] in seen:
                continue
            findings.append(
                _finding(
                    cve,
                    "unknown",
                    "الثغرة بتذكر الاسم في وصفها بس مفيش نطاق إصدار مقروء في NVD",
                    version,
                )
            )
    if any(item["status"] == "vulnerable" for item in findings):
        overall = "vulnerable"
    elif any(item["status"] == "unknown" for item in findings):
        overall = "unknown"
    elif findings:
        overall = "clean"
    else:
        overall = "unknown" if not version else "clean"
    if not findings:
        if version:
            overall = "clean"
            reason = (
                "مفيش ثغرة في القاعدة المحلية بتطابق الإصدار ده. ده مش دليل إن المكوّن سليم، "
                "بس معناه إن مفيش حاجة معروفة عندنا في اللقطة دي."
            )
            status = "clean"
        else:
            overall = "unknown"
            reason = "إصدار المكوّن مش مقروء، فمفيش مطابقة ممكنة"
            status = "unknown"
        findings.append(
            {
                "cve": None,
                "cvss": None,
                "severity": "unknown",
                "severity_ar": "مش معروفة",
                "kev": False,
                "url": None,
                "summary_en": "",
                "status": status,
                "reason": reason,
                "version": version,
            }
        )
    return overall, findings


def scan_result(path, detected):
    """يحوّل نتيجة الكشف لتقرير كامل."""
    components = []
    for entry in detected.get("plugins", []):
        overall, findings = check_component(path, entry["slug"], entry.get("version"), "plugin")
        components.append(
            {
                "type": "plugin",
                "slug": entry["slug"],
                "version": entry.get("version"),
                "version_reason": entry.get("reason", ""),
                "status": overall,
                "findings": findings,
            }
        )
    for entry in detected.get("themes", []):
        overall, findings = check_component(path, entry["slug"], entry.get("version"), "theme")
        components.append(
            {
                "type": "theme",
                "slug": entry["slug"],
                "version": entry.get("version"),
                "version_reason": entry.get("reason", ""),
                "status": overall,
                "findings": findings,
            }
        )
    summary = {
        "vulnerable": sum(1 for item in components if item["status"] == "vulnerable"),
        "unknown": sum(1 for item in components if item["status"] == "unknown"),
        "clean": sum(1 for item in components if item["status"] == "clean"),
        "kev": sum(
            1
            for item in components
            for finding in item["findings"]
            if finding["kev"] and finding["status"] == "vulnerable"
        ),
    }
    return {"components": components, "summary": summary}
