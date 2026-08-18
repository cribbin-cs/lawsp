import json
import threading
import time

from lawsp.finding import Finding

_lock = threading.Lock()


def append_record(path: str, method: str, url: str, status: int, findings: list[Finding]) -> None:
    record = {
        "timestamp": time.time(),
        "method": method,
        "url": url,
        "status": status,
        "findings": [f.to_dict() for f in findings],
    }
    line = json.dumps(record)
    with _lock:
        with open(path, "a") as fh:
            fh.write(line + "\n")
