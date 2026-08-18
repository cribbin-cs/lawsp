"""A deliberately insecure local HTTP server for exercising lawsp.

All "secrets" below are obviously fake placeholders (they only exist to match
the detection regexes) — nothing here is a real credential.

Run:
    python examples/vulnerable_server.py            # serves on :5000
    lawsp --target http://127.0.0.1:5000 --port 8080  # in another terminal
    curl http://127.0.0.1:8080/leak
    curl http://127.0.0.1:8080/jwt-none
    curl http://127.0.0.1:8080/error
"""

import base64
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

FAKE_AWS_KEY = "AKIA" + "FAKE" * 4  # matches AKIA[0-9A-Z]{16}, not a real key
FAKE_STRIPE_KEY = "sk_live_" + "FAKE" * 6


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


NONE_ALG_JWT = _b64url({"alg": "none", "typ": "JWT"}) + "." + _b64url({"sub": "1234567890", "admin": True}) + "."


class VulnerableHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send(self, status: int, body: bytes, headers: dict | None = None):
        self.send_response(status)
        # Deliberately NO Content-Security-Policy / X-Content-Type-Options / HSTS
        self.send_header("Server", "Werkzeug/2.0.1 Python/3.9.1")  # verbose version leak
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/leak":
            body = json.dumps({
                "message": "user record",
                "aws_access_key_id": FAKE_AWS_KEY,
                "stripe_key": FAKE_STRIPE_KEY,
            }).encode()
            self._send(200, body, {
                "Content-Type": "application/json",
                "Set-Cookie": "session=abc123; Path=/",  # missing Secure/HttpOnly/SameSite
            })
        elif self.path == "/jwt-none":
            body = json.dumps({"token": NONE_ALG_JWT}).encode()
            self._send(200, body, {"Content-Type": "application/json"})
        elif self.path == "/error":
            body = (
                b"Traceback (most recent call last):\n"
                b'  File "app.py", line 42, in handle\n'
                b"    raise ValueError('bad input')\n"
                b"ValueError: bad input\n"
            )
            self._send(500, body, {"Content-Type": "text/plain"})
        else:
            self._send(200, b'{"status": "ok"}', {"Content-Type": "application/json"})


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 5000), VulnerableHandler)
    print("Vulnerable demo server on http://127.0.0.1:5000  (routes: /leak /jwt-none /error)")
    server.serve_forever()
