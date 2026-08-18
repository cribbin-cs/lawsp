import unittest

from lawsp.checks import headers
from lawsp.severity import Severity


class TestHeaderValidation(unittest.TestCase):
    def test_flags_missing_csp(self):
        findings = headers.validate({"Content-Type": "application/json"}, is_https_target=True)
        self.assertTrue(any("Content-Security-Policy" in f.message for f in findings))

    def test_flags_missing_hsts_only_for_https(self):
        http_findings = headers.validate({}, is_https_target=False)
        https_findings = headers.validate({}, is_https_target=True)
        self.assertFalse(any("Strict-Transport-Security" in f.message for f in http_findings))
        self.assertTrue(any("Strict-Transport-Security" in f.message for f in https_findings))

    def test_full_secure_headers_no_findings_for_those_headers(self):
        full = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=63072000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        findings = headers.validate(full, is_https_target=True)
        self.assertEqual([f for f in findings if f.category == "missing-header"], [])

    def test_flags_cookie_without_secure_httponly(self):
        findings = headers.validate({"Set-Cookie": "session=abc; Path=/"}, is_https_target=True)
        messages = [f.message for f in findings]
        self.assertTrue(any("Secure" in m for m in messages))
        self.assertTrue(any("HttpOnly" in m for m in messages))

    def test_insecure_cookie_over_http_is_critical(self):
        findings = headers.validate({"Set-Cookie": "session=abc"}, is_https_target=False)
        secure_finding = next(f for f in findings if "Secure flag" in f.message)
        self.assertEqual(secure_finding.severity, Severity.CRITICAL)

    def test_verbose_server_header_flagged(self):
        findings = headers.validate({"Server": "nginx/1.18.0"}, is_https_target=True)
        self.assertTrue(any(f.category == "info-leak" for f in findings))


if __name__ == "__main__":
    unittest.main()
