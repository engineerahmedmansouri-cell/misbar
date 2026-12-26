import io
import unittest

from misbar import detect

HOME = """<html><head>
<meta name="generator" content="WordPress 6.4.3" />
<link rel="stylesheet" href="https://example.test/wp-content/themes/twentytwentyfour/style.css" />
<script src="https://example.test/wp-content/plugins/contact-form-7/includes/js/script.js"></script>
<script src="https://example.test/wp-content/plugins/woocommerce/assets/app.js"></script>
</head><body>hello</body></html>"""

README = "=== Contact Form 7 ===\nStable tag: 5.8.1\nRequires at least: 6.0\n"
STYLE = "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.1\n*/\n"


class FakeHeaders:
    @staticmethod
    def get_content_charset():
        return "utf-8"


class FakeResponse(io.BytesIO):
    def __init__(self, body, status=200, url="https://example.test/"):
        super().__init__(body.encode("utf-8"))
        self.status = status
        self._url = url
        self.headers = FakeHeaders()

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener_for(mapping):
    def opener(request, timeout=None):
        url = request.full_url
        if url not in mapping:
            import urllib.error

            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return FakeResponse(mapping[url], url=url)

    return opener


class TestDetect(unittest.TestCase):
    def test_core_version_from_generator(self):
        version, reason = detect.core_version(HOME)
        self.assertEqual("6.4.3", version)
        self.assertEqual("", reason)

    def test_missing_generator_is_unknown_with_reason(self):
        version, reason = detect.core_version("<html><body>no meta</body></html>")
        self.assertIsNone(version)
        self.assertIn("generator", reason)

    def test_plugins_and_themes_from_html(self):
        self.assertEqual(["contact-form-7", "woocommerce"], detect.plugins_from_html(HOME))
        self.assertEqual(["twentytwentyfour"], detect.themes_from_html(HOME))

    def test_readme_and_style_versions(self):
        self.assertEqual("5.8.1", detect.readme_version(README))
        self.assertEqual("1.1", detect.readme_version(STYLE))
        self.assertIsNone(detect.readme_version("nothing here"))

    def test_detect_uses_readme_for_each_plugin(self):
        mapping = {
            "https://example.test/": HOME,
            "https://example.test/wp-content/plugins/contact-form-7/readme.txt": README,
            "https://example.test/wp-content/plugins/woocommerce/readme.txt": README,
            "https://example.test/wp-content/themes/twentytwentyfour/style.css": STYLE,
        }
        result = detect.detect("https://example.test/", opener=opener_for(mapping))
        self.assertTrue(result["ok"])
        self.assertTrue(result["is_wordpress"])
        self.assertEqual("6.4.3", result["core_version"])
        plugins = {entry["slug"]: entry["version"] for entry in result["plugins"]}
        self.assertEqual({"contact-form-7": "5.8.1", "woocommerce": "5.8.1"}, plugins)
        self.assertEqual("1.1", result["themes"][0]["version"])

    def test_missing_readme_is_unknown_with_reason(self):
        mapping = {"https://example.test/": HOME}
        result = detect.detect("https://example.test/", opener=opener_for(mapping))
        entry = result["plugins"][0]
        self.assertIsNone(entry["version"])
        self.assertIn("readme.txt", entry["reason"])

    def test_unreachable_site_reports_reason(self):
        def failing(request, timeout=None):
            import urllib.error

            raise urllib.error.URLError("no route")

        result = detect.detect("https://example.test/", opener=failing)
        self.assertFalse(result["ok"])
        self.assertIn("تعذر", result["reason"])
