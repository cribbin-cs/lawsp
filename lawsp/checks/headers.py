"""OWASP secure-headers validation for proxied responses."""

import re

from lawsp.finding import Finding
from lawsp.severity import Severity

# header name (case-insensitive) -> (severity if missing, advice)
_RECOMMENDED_HEADERS = {
    "content-security-policy": (Severity.WARNING, "Content-Security-Policy"),
    "strict-transport-security": (Severity.WARNING, "Strict-Transport-Security"),
    "x-content-type-options": (Severity.WARNING, "X-Content-Type-Options"),
    "x-frame-options": (Severity.INFO, "X-Frame-Options"),
    "referrer-policy": (Severity.INFO, "Referrer-Policy"),
    "permissions-policy": (Severity.INFO, "Permissions-Policy"),
}

_VERSION_LEAK = re.compile(r"[0-9]+\.[0-9]+(\.[0-9]+)?")


def validate(headers: dict, is_https_target: bool) -> list[Finding]:
    """headers: dict of response headers (any casing)."""
    lower = {k.lower(): v for k, v in headers.items()}
    findings: list[Finding] = []

    for key, (severity, canonical) in _RECOMMENDED_HEADERS.items():
        if key == "strict-transport-security" and not is_https_target:
            continue  # HSTS is meaningless advice for a plain-HTTP target
        if key not in lower:
            findings.append(
                Finding(
                    severity=severity,
                    category="missing-header",
                    message=f"Missing {canonical} response header",
                    location="response headers",
                )
            )

    for verbose_header in ("server", "x-powered-by"):
        if verbose_header in lower and _VERSION_LEAK.search(lower[verbose_header]):
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="info-leak",
                    message=f"{verbose_header.title()} header discloses version info",
                    location="response headers",
                    detail=lower[verbose_header],
                )
            )

    if "set-cookie" in lower:
        cookie = lower["set-cookie"]
        cookie_lower = cookie.lower()
        if "secure" not in cookie_lower:
            findings.append(
                Finding(
                    severity=Severity.WARNING if is_https_target else Severity.CRITICAL,
                    category="cookie-flags",
                    message="Set-Cookie missing Secure flag",
                    location="response headers",
                    detail=cookie.split(";")[0],
                )
            )
        if "httponly" not in cookie_lower:
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="cookie-flags",
                    message="Set-Cookie missing HttpOnly flag",
                    location="response headers",
                    detail=cookie.split(";")[0],
                )
            )
        if "samesite" not in cookie_lower:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="cookie-flags",
                    message="Set-Cookie missing SameSite attribute",
                    location="response headers",
                    detail=cookie.split(";")[0],
                )
            )

    return findings
