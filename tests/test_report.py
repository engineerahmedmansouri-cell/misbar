import unittest

from misbar import report

STATS = {"cves": 10, "ranges": 12, "kev": 1, "built_at": "2026-12-26 10:00", "kev_date": "2026-12-23"}


def component(slug="contact-form-7", status="vulnerable", version="5.8.0"):
    finding = {
        "cve": "CVE-2024-0001",
        "cvss": 8.8,
        "severity": "high",
        "severity_ar": "عالية",
        "kev": False,
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
        "summary_en": "Contact Form 7 before 5.8.2 allows XSS.",
        "status": status,
        "reason": "الإصدار داخل النطاق المتأثر",
        "version": version,
    }
    return {
        "type": "plugin",
        "slug": slug,
        "version": version,
        "version_reason": "",
        "status": status,
        "findings": [finding],
    }


class TestReport(unittest.TestCase):
    def render(self, components):
        result = {
            "components": components,
            "summary": {
                "vulnerable": sum(1 for c in components if c["status"] == "vulnerable"),
                "unknown": sum(1 for c in components if c["status"] == "unknown"),
                "clean": sum(1 for c in components if c["status"] == "clean"),
                "kev": 0,
            },
        }
        detected = {"ok": True, "url": "https://example.test/", "core_version": "6.4.3", "core_reason": "", "plugins": [], "themes": []}
        return report.render("https://example.test/", result, detected, STATS)

    def test_report_is_arabic_and_rtl(self):
        html = self.render([component()])
        self.assertIn('dir="rtl"', html)
        self.assertIn("تقرير مِسبار", html)
        self.assertIn("متأثر", html)
        self.assertIn("CVE-2024-0001", html)

    def test_report_explains_the_status(self):
        html = self.render([component()])
        for word in ("المعنى", "الخطر", "الإصلاح", "التحقق"):
            self.assertIn(word, html)

    def test_report_escapes_injection_in_slug(self):
        html = self.render([component(slug="<script>alert(1)</script>")])
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_unknown_component_is_not_reported_as_clean(self):
        html = self.render([component(status="unknown", version=None)])
        self.assertIn("مش معروف", html)
        self.assertNotIn(">سليم<", html)

    def test_report_states_what_it_cannot_measure(self):
        html = self.render([component()])
        self.assertIn("مش بتقيس إيه", html)
        self.assertIn("مفيش أي محاولة دخول", html)
