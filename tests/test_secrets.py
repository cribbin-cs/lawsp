import unittest

from lawsp.checks import secrets
from lawsp.severity import Severity


class TestSecretsScan(unittest.TestCase):
    def test_detects_aws_key(self):
        findings = secrets.scan("aws_key=AKIAFAKEFAKEFAKEFAKE", "body")
        self.assertTrue(any(f.severity == Severity.CRITICAL and "AWS" in f.message for f in findings))

    def test_detects_private_key_block(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJ...\n-----END RSA PRIVATE KEY-----"
        findings = secrets.scan(text, "body")
        self.assertTrue(any("Private Key" in f.message for f in findings))

    def test_detects_generic_api_key_assignment(self):
        findings = secrets.scan('{"api_key": "sk_test_abcdefghijklmnop1234"}', "body")
        self.assertTrue(any(f.category == "secret-leak" for f in findings))

    def test_clean_text_has_no_findings(self):
        findings = secrets.scan('{"message": "hello world"}', "body")
        self.assertEqual(findings, [])

    def test_empty_text(self):
        self.assertEqual(secrets.scan("", "body"), [])


if __name__ == "__main__":
    unittest.main()
