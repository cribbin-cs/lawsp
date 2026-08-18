"""Regex + entropy based detection of leaked credentials in headers/bodies."""

import math
import re

from lawsp.finding import Finding
from lawsp.severity import Severity

# (name, compiled pattern, severity) — patterns with a well-known prefix are
# high-confidence and rated CRITICAL; looser generic patterns are WARNING.
_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL),
    (
        "AWS Secret Access Key",
        re.compile(r"(?i)aws(.{0,20})?(secret|access)?.{0,3}key.{0,3}[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}\b"),
        Severity.CRITICAL,
    ),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b"), Severity.CRITICAL),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), Severity.CRITICAL),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), Severity.CRITICAL),
    (
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "Generic API Key / Secret Assignment",
        re.compile(r"(?i)(api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|access[_-]?token)[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{16,}"),
        Severity.WARNING,
    ),
    (
        "JWT-like Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"),
        Severity.INFO,  # actual JWT risk is scored by jwt_inspector, not here
    ),
]

_ENTROPY_CANDIDATE = re.compile(r"\b[A-Za-z0-9+/_=-]{32,}\b")
_ENTROPY_THRESHOLD = 4.2  # bits/char; random base64/hex data lands well above this


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _redact(match: str, keep: int = 6) -> str:
    if len(match) <= keep * 2:
        return "*" * len(match)
    return f"{match[:keep]}...{match[-keep:]}"


def scan(text: str, location: str) -> list[Finding]:
    """Scan a header block or body text for leaked secrets."""
    if not text:
        return []

    findings: list[Finding] = []
    matched_spans: list[tuple[int, int]] = []

    for name, pattern, severity in _PATTERNS:
        for m in pattern.finditer(text):
            matched_spans.append(m.span())
            findings.append(
                Finding(
                    severity=severity,
                    category="secret-leak",
                    message=f"Possible {name} exposed",
                    location=location,
                    detail=_redact(m.group(0)),
                )
            )

    # Entropy pass: flag long random-looking tokens not already matched above.
    for m in _ENTROPY_CANDIDATE.finditer(text):
        span = m.span()
        if any(s <= span[0] < e or s < span[1] <= e for s, e in matched_spans):
            continue
        token = m.group(0)
        entropy = _shannon_entropy(token)
        if entropy >= _ENTROPY_THRESHOLD:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="secret-leak",
                    message=f"High-entropy token detected (possible secret, entropy={entropy:.2f} bits/char)",
                    location=location,
                    detail=_redact(token),
                )
            )

    return findings
