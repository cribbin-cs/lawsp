"""Real-time JWT inspection: weak/none algorithms, missing signature, expiry."""

import base64
import binascii
import json
import re
import time

from lawsp.finding import Finding
from lawsp.severity import Severity

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")

_WEAK_ALGS = {"hs256"}  # symmetric algs are fine *if* the secret is strong, but
# from a passive proxy we can't know the secret strength — flagged as INFO only.


def find_jwts(text: str) -> list[str]:
    if not text:
        return []
    return _JWT_RE.findall(text)


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _decode_segment(segment: str) -> dict | None:
    try:
        raw = _b64url_decode(segment)
        return json.loads(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def analyze(token: str, location: str) -> list[Finding]:
    parts = token.split(".")
    if len(parts) != 3:
        return [
            Finding(
                severity=Severity.INFO,
                category="jwt",
                message="Malformed JWT-like string (expected 3 dot-separated segments)",
                location=location,
                detail=token[:40] + "...",
            )
        ]

    header_b64, payload_b64, signature_b64 = parts
    header = _decode_segment(header_b64)
    payload = _decode_segment(payload_b64)
    findings: list[Finding] = []

    if header is None:
        findings.append(
            Finding(
                severity=Severity.INFO,
                category="jwt",
                message="JWT header segment could not be decoded",
                location=location,
            )
        )
        return findings

    alg = str(header.get("alg", "")).lower()

    if alg in ("none", ""):
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                category="jwt",
                message='JWT uses alg="none" — signature validation can be bypassed entirely',
                location=location,
            )
        )
    elif not signature_b64:
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                category="jwt",
                message=f"JWT declares alg={header.get('alg')} but signature segment is empty",
                location=location,
            )
        )
    elif alg in _WEAK_ALGS:
        findings.append(
            Finding(
                severity=Severity.INFO,
                category="jwt",
                message=f"JWT signed with {header.get('alg')} — verify the signing secret has sufficient entropy",
                location=location,
            )
        )

    if payload is not None:
        exp = payload.get("exp")
        if exp is None:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="jwt",
                    message="JWT has no exp claim — token never expires",
                    location=location,
                )
            )
        else:
            try:
                if float(exp) < time.time():
                    findings.append(
                        Finding(
                            severity=Severity.WARNING,
                            category="jwt",
                            message="JWT is expired but was still accepted/sent",
                            location=location,
                        )
                    )
            except (TypeError, ValueError):
                pass

    return findings


def scan(text: str, location: str) -> list[Finding]:
    findings: list[Finding] = []
    for token in find_jwts(text):
        findings.extend(analyze(token, location))
    return findings
