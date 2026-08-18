import sys
import time

from lawsp.finding import Finding
from lawsp.severity import Severity

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RULE_COLOR = "\033[2;37m"


class Reporter:
    def __init__(self, use_color: bool | None = None):
        self.use_color = sys.stdout.isatty() if use_color is None else use_color

    def _c(self, code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if self.use_color else text

    def print_audit(self, method: str, path: str, status: int, target: str, findings: list[Finding]) -> None:
        ts = time.strftime("%H:%M:%S")
        rule = self._c(_RULE_COLOR, "─" * 70)
        print(rule)
        header = f"{ts}  {method} {path} -> {status}   {self._c(_DIM, '(target: ' + target + ')')}"
        print(self._c(_BOLD, header))

        if not findings:
            print(self._c("\033[1;92m", "  ✔ No issues detected"))
            print(rule)
            sys.stdout.flush()
            return

        ordered = sorted(findings, key=lambda f: f.severity)
        for f in ordered:
            tag = self._c(f.severity.color, f"[{f.severity.label}]".ljust(10))
            line = f"  {tag} {f.category}: {f.message}"
            print(line)
            if f.location:
                print(self._c(_DIM, f"             location: {f.location}"))
            if f.detail:
                print(self._c(_DIM, f"             detail:   {f.detail}"))

        counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
        summary = "  Summary: " + ", ".join(
            self._c(s.color, f"{counts[s]} {s.label}") for s in Severity if counts[s]
        )
        print(summary)
        print(rule)
        sys.stdout.flush()
