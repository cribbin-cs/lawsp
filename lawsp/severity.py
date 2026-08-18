from enum import IntEnum


class Severity(IntEnum):
    """Ordered so CRITICAL sorts first when findings are ranked."""

    CRITICAL = 0
    WARNING = 1
    INFO = 2

    @property
    def label(self) -> str:
        return self.name

    @property
    def color(self) -> str:
        return {
            Severity.CRITICAL: "\033[1;91m",  # bold red
            Severity.WARNING: "\033[1;93m",   # bold yellow
            Severity.INFO: "\033[1;96m",      # bold cyan
        }[self]
