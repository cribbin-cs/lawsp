import unittest

from lawsp.checks import errors


class TestErrorsScan(unittest.TestCase):
    def test_detects_python_traceback(self):
        text = "Traceback (most recent call last):\n  File x\nValueError: bad"
        findings = errors.scan(text, "body")
        self.assertTrue(any("Python traceback" in f.message for f in findings))

    def test_detects_django_debug_page(self):
        findings = errors.scan("Django Version: 4.2\nException Type: KeyError", "body")
        self.assertTrue(any("Django" in f.message for f in findings))

    def test_clean_body_no_findings(self):
        self.assertEqual(errors.scan('{"status": "ok"}', "body"), [])


if __name__ == "__main__":
    unittest.main()
