import unittest

from misbar import versions


class TestCompare(unittest.TestCase):
    def test_numeric_compare(self):
        self.assertEqual(1, versions.compare("6.2.6", "6.2.5"))
        self.assertEqual(0, versions.compare("6.2.6", "6.2.6"))
        self.assertEqual(-1, versions.compare("1.9.9", "1.10.2"))
        self.assertEqual(0, versions.compare("5.0", "5.0.0"))

    def test_non_version_returns_none(self):
        self.assertIsNone(versions.compare("trunk", "1.0"))
        self.assertIsNone(versions.compare("", "1.0"))

    def test_suffix_sorts_before_release(self):
        self.assertEqual(-1, versions.compare("2.0-beta", "2.0"))


class TestInRange(unittest.TestCase):
    def test_end_including(self):
        self.assertTrue(versions.in_range("6.2.5", end="6.2.5"))
        self.assertFalse(versions.in_range("6.2.6", end="6.2.5"))

    def test_end_excluding(self):
        self.assertFalse(versions.in_range("6.2.5", end="6.2.5", end_incl=False))
        self.assertTrue(versions.in_range("6.2.4", end="6.2.5", end_incl=False))

    def test_start_and_end(self):
        self.assertTrue(versions.in_range("2.1.0", start="2.0.0", end="2.3.0"))
        self.assertFalse(versions.in_range("1.9.9", start="2.0.0", end="2.3.0"))

    def test_exact(self):
        self.assertTrue(versions.in_range("1.2.3", exact="1.2.3"))
        self.assertFalse(versions.in_range("1.2.4", exact="1.2.3"))

    def test_no_bounds_is_unknown(self):
        self.assertIsNone(versions.in_range("1.0"))
