from dataclasses import dataclass, field

from lawsp.severity import Severity


@dataclass
class Finding:
    severity: Severity
    category: str          # e.g. "secret-leak", "missing-header", "jwt", "verbose-error"
    message: str
    location: str = ""      # e.g. "request header: Authorization", "response body"
    detail: str = ""        # extra context, e.g. the matched snippet (redacted)

    def to_dict(self) -> dict:
        return {
            "severity": self.severity.label,
            "category": self.category,
            "message": self.message,
            "location": self.location,
            "detail": self.detail,
        }
