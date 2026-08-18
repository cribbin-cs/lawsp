import base64
import json
import time
import unittest

from lawsp.checks import jwt_inspector
from lawsp.severity import Severity


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(header: dict, payload: dict, signature: str = "sig") -> str:
    return f"{_b64url(header)}.{_b64url(payload)}.{signature}"


class TestJwtInspector(unittest.TestCase):
    def test_finds_jwt_in_text(self):
        token = make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1"})
        found = jwt_inspector.find_jwts(f"Authorization: Bearer {token}")
        self.assertEqual(found, [token])

    def test_finds_jwt_with_empty_signature_before_punctuation(self):
        # alg=none tokens have an empty signature segment — a naive trailing
        # \b regex anchor fails to match here since "." and the following
        # quote are both non-word chars with no boundary between them.
        token = make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1"}, signature="")
        text = f'{{"token": "{token}"}}'
        self.assertEqual(jwt_inspector.find_jwts(text), [token])
        findings = jwt_inspector.scan(text, "response body")
        self.assertTrue(any(f.severity == Severity.CRITICAL and "none" in f.message for f in findings))

    def test_alg_none_is_critical(self):
        token = make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1"}, signature="")
        findings = jwt_inspector.analyze(token, "header")
        self.assertTrue(any(f.severity == Severity.CRITICAL and "none" in f.message for f in findings))

    def test_missing_signature_is_critical(self):
        token = make_jwt({"alg": "HS256"}, {"sub": "1"}, signature="")
        findings = jwt_inspector.analyze(token, "header")
        self.assertTrue(any(f.severity == Severity.CRITICAL for f in findings))

    def test_expired_token_is_warning(self):
        token = make_jwt({"alg": "HS256"}, {"exp": int(time.time()) - 3600})
        findings = jwt_inspector.analyze(token, "header")
        self.assertTrue(any(f.severity == Severity.WARNING and "expired" in f.message for f in findings))

    def test_missing_exp_is_info(self):
        token = make_jwt({"alg": "HS256"}, {"sub": "1"})
        findings = jwt_inspector.analyze(token, "header")
        self.assertTrue(any("no exp claim" in f.message for f in findings))

    def test_malformed_token(self):
        findings = jwt_inspector.analyze("not.a.validjwt", "header")
        self.assertTrue(len(findings) >= 1)


if __name__ == "__main__":
    unittest.main()
