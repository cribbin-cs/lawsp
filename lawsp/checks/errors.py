"""Detects verbose error pages / stack traces leaking internals."""

import re

from lawsp.finding import Finding
from lawsp.severity import Severity

_PATTERNS = [
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("Werkzeug/Flask debugger", re.compile(r"Werkzeug Debugger|werkzeug\.exceptions")),
    ("Django debug page", re.compile(r"Django Version:|You're seeing this error because")),
    ("Java stack trace", re.compile(r"\bat [\w.$]+\([\w.]+:\d+\)|Exception in thread")),
    ("Spring Boot whitelabel error", re.compile(r"Whitelabel Error Page")),
    (".NET / C# exception", re.compile(r"System\.[A-Za-z.]*Exception")),
    ("Node.js stack trace", re.compile(r"at .+\(.+:\d+:\d+\)\s*$", re.MULTILINE)),
    ("SQL error", re.compile(r"SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|SQL Server.*Error")),
    ("PHP fatal error", re.compile(r"Fatal error:|Warning: .+ in .+ on line \d+")),
]


def scan(text: str, location: str) -> list[Finding]:
    if not text:
        return []
    findings: list[Finding] = []
    for name, pattern in _PATTERNS:
        m = pattern.search(text)
        if m:
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="verbose-error",
                    message=f"{name} leaked in response body",
                    location=location,
                    detail=m.group(0)[:80],
                )
            )
    return findings
