import os
import sqlite3
import tempfile
import unittest

from misbar import db, match


def build_fixture_db(path):
    connection = sqlite3.connect(path)
    connection.executescript(db.SCHEMA)
    connection.execute(
        "INSERT INTO cves (id, published, cvss, severity, summary_en, url, kev)"
        " VALUES ('CVE-2024-0001', '2024-01-01', 8.8, 'high', 'Contact Form 7 before 5.8.2 allows XSS.', 'https://nvd.nist.gov/vuln/detail/CVE-2024-0001', 0)"
    )
    connection.execute(
        "INSERT INTO cves (id, published, cvss, severity, summary_en, url, kev)"
        " VALUES ('CVE-2024-0002', '2024-02-01', 9.8, 'critical', 'The WooCommerce plugin has an issue.', 'https://nvd.nist.gov/vuln/detail/CVE-2024-0002', 1)"
    )
    connection.execute(
        "INSERT INTO cpe_ranges (cve_id, vendor, product, exact_version, version_start,"
        " version_start_incl, version_end, version_end_incl, vulnerable)"
        " VALUES ('CVE-2024-0001', 'rocklobster', 'contact-form-7', NULL, NULL, 0, '5.8.1', 1, 1)"
    )
    connection.commit()
    connection.close()


class TestMatch(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.path = os.path.join(self.directory, "misbar.db")
        build_fixture_db(self.path)

    def test_version_inside_range_is_vulnerable(self):
        status, findings = match.check_component(self.path, "contact-form-7", "5.8.0")
        self.assertEqual("vulnerable", status)
        self.assertEqual("CVE-2024-0001", findings[0]["cve"])
        self.assertEqual("vulnerable", findings[0]["status"])

    def test_version_outside_range_is_clean(self):
        status, findings = match.check_component(self.path, "contact-form-7", "5.9.0")
        self.assertEqual("clean", status)
        self.assertEqual("clean", findings[0]["status"])

    def test_unknown_version_is_unknown_not_clean(self):
        status, findings = match.check_component(self.path, "contact-form-7", None)
        self.assertEqual("unknown", status)
        self.assertEqual("unknown", findings[0]["status"])
        self.assertIn("مش مقروء", findings[0]["reason"])

    def test_cve_without_range_is_unknown_and_says_why(self):
        status, findings = match.check_component(self.path, "woocommerce", "3.0.0")
        self.assertEqual("unknown", status)
        self.assertEqual("CVE-2024-0002", findings[0]["cve"])
        self.assertIn("نطاق إصدار", findings[0]["reason"])
        self.assertTrue(findings[0]["kev"])

    def test_component_with_no_data_says_clean_but_not_proof_of_safety(self):
        status, findings = match.check_component(self.path, "never-heard-of-it", "1.0")
        self.assertEqual("clean", status)
        self.assertEqual(1, len(findings))
        self.assertIsNone(findings[0]["cve"])
        self.assertIn("مش دليل", findings[0]["reason"])

    def test_component_with_no_data_and_no_version_is_unknown(self):
        status, findings = match.check_component(self.path, "never-heard-of-it", None)
        self.assertEqual("unknown", status)
        self.assertIsNone(findings[0]["cve"])

    def test_product_names_cover_common_nvd_spellings(self):
        names = match.product_names("contact-form-7")
        self.assertIn("contact-form-7", names)
        self.assertIn("contact_form_7", names)
