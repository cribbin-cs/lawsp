"""Explicit reverse proxy: point your app/webhook sender at lawsp instead of
the real endpoint. Every request/response pair is scanned before/after being
relayed, and an audit is printed (and optionally exported as JSON) per hop.
"""

import ssl
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, urlunsplit

from lawsp.checks import errors as errors_check
from lawsp.checks import headers as headers_check
from lawsp.checks import jwt_inspector
from lawsp.checks import secrets as secrets_check
from lawsp.export import append_record
from lawsp.finding import Finding
from lawsp.report import Reporter
from lawsp.severity import Severity

_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}


class ProxyHandler(BaseHTTPRequestHandler):
    server_version = "lawsp-proxy/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # silence default stderr access log
        pass

    def _proxy(self, method: str) -> None:
        cfg = self.server.lawsp_config
        target_base = cfg["target"]
        on_audit = cfg["on_audit"]
        insecure = cfg["insecure"]

        parts = urlsplit(target_base)
        dest_url = urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/") + self.path, "", ""))
        is_https = parts.scheme == "https"

        content_length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(content_length) if content_length else b""

        request_headers = {k: v for k, v in self.headers.items()}
        findings: list[Finding] = []

        req_header_text = "\n".join(f"{k}: {v}" for k, v in request_headers.items())
        findings += secrets_check.scan(req_header_text, "request headers")
        findings += jwt_inspector.scan(req_header_text, "request headers")

        body_text = self._decode(body)
        if body_text:
            findings += secrets_check.scan(body_text, "request body")
            findings += jwt_inspector.scan(body_text, "request body")

        if not is_https and (
            any(f.category == "secret-leak" for f in findings)
            or any(f.category == "jwt" for f in findings)
        ):
            findings.append(
                Finding(
                    severity=Severity.CRITICAL,
                    category="transport",
                    message="Sensitive data sent to an unencrypted HTTP target",
                    location="connection",
                    detail=target_base,
                )
            )

        fwd_headers = {k: v for k, v in request_headers.items() if k.lower() not in _HOP_BY_HOP}
        req = urllib.request.Request(dest_url, data=body or None, headers=fwd_headers, method=method)

        ctx = None
        if is_https and insecure:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        try:
            resp = urllib.request.urlopen(req, timeout=30, context=ctx)
            status = resp.status
            resp_headers = dict(resp.headers.items())
            resp_body = resp.read()
        except urllib.error.HTTPError as e:
            status = e.code
            resp_headers = dict(e.headers.items()) if e.headers else {}
            resp_body = e.read()
        except urllib.error.URLError as e:
            self.send_response(502)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(f"lawsp: upstream connection failed: {e.reason}".encode())
            return

        resp_header_text = "\n".join(f"{k}: {v}" for k, v in resp_headers.items())
        findings += headers_check.validate(resp_headers, is_https)
        findings += secrets_check.scan(resp_header_text, "response headers")
        findings += jwt_inspector.scan(resp_header_text, "response headers")

        resp_body_text = self._decode(resp_body)
        if resp_body_text:
            findings += secrets_check.scan(resp_body_text, "response body")
            findings += jwt_inspector.scan(resp_body_text, "response body")
            findings += errors_check.scan(resp_body_text, "response body")

        on_audit(method, self.path, status, dest_url, findings)

        self.send_response_only(status)
        self.send_header("Date", self.date_time_string())
        for k, v in resp_headers.items():
            if k.lower() not in _HOP_BY_HOP and k.lower() not in ("date",):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if resp_body:
            self.wfile.write(resp_body)

    @staticmethod
    def _decode(data: bytes) -> str:
        if not data:
            return ""
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return ""

    def do_GET(self):
        self._proxy("GET")

    def do_POST(self):
        self._proxy("POST")

    def do_PUT(self):
        self._proxy("PUT")

    def do_PATCH(self):
        self._proxy("PATCH")

    def do_DELETE(self):
        self._proxy("DELETE")

    def do_HEAD(self):
        self._proxy("HEAD")

    def do_OPTIONS(self):
        self._proxy("OPTIONS")


def build_server(target: str, port: int, insecure: bool, on_audit) -> ThreadingHTTPServer:
    """Construct a bound (but not yet serving) proxy server.

    on_audit(method, path, status, dest_url, findings) is invoked once per
    request/response pair, from whichever worker thread handled it — the
    caller is responsible for thread-safety if it touches shared UI state.
    """
    server = ThreadingHTTPServer(("127.0.0.1", port), ProxyHandler)
    server.lawsp_config = {"target": target, "insecure": insecure, "on_audit": on_audit}
    return server


def serve(
    target: str,
    port: int,
    export_path: str | None,
    insecure: bool,
    use_color: bool | None,
) -> None:
    reporter = Reporter(use_color=use_color)

    def on_audit(method, path, status, dest_url, findings):
        reporter.print_audit(method, path, status, target, findings)
        if export_path:
            append_record(export_path, method, dest_url, status, findings)

    server = build_server(target, port, insecure, on_audit)
    print(f"lawsp listening on http://127.0.0.1:{port}  ->  forwarding to {target}")
    print("Point your app/webhook sender at the proxy address above. Ctrl+C to stop.\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
