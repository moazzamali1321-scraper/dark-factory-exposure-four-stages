"""The HTTP layer: routing, body reading and JSON-only responses (spec §4).

Every error, including the ones the standard library would answer itself (an unknown
route, an unsupported method, a malformed request line, an oversized body), is the §4 JSON
shape. An unexpected exception is a generic 500 with no traceback.
"""
from __future__ import annotations

import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from . import dashboard
from .errors import ApiError, invalid
from .service import Request, Service

MAX_BODY = 2 * 1024 * 1024          # normal requests
MAX_IMPORT_BODY = 64 * 1024 * 1024  # POST /_test/import

SEGMENT = r"([^/]+)"
ROUTES = [
    (re.compile(r"/health"), {"GET": "health"}, ()),
    (re.compile(r"/_test/reset"), {"POST": "reset"}, ()),
    (re.compile(r"/_test/export"), {"GET": "export"}, ()),
    (re.compile(r"/_test/import"), {"POST": "import"}, ()),
    (re.compile(r"/tokens"), {"POST": "tokens"}, ()),
    (re.compile(r"/releases"), {"POST": "releases"}, ()),
    (re.compile(r"/advisories"), {"POST": "advisories"}, ()),
    (re.compile(r"/advisories/" + SEGMENT), {"GET": "advisory"}, ("advisory_id",)),
    (re.compile(r"/advisories/" + SEGMENT + r"/exploited"), {"POST": "exploited"},
     ("advisory_id",)),
    (re.compile(r"/advisories/" + SEGMENT + r"/amendments"), {"POST": "amendments"},
     ("advisory_id",)),
    (re.compile(r"/advisories/" + SEGMENT + r"/withdrawal"), {"POST": "withdrawal"},
     ("advisory_id",)),
    (re.compile(r"/acceptances"), {"POST": "acceptances"}, ()),
    (re.compile(r"/deployments/" + SEGMENT), {"GET": "deployment"}, ("deployment_id",)),
    (re.compile(r"/deployments/" + SEGMENT + r"/scans"), {"POST": "scans"},
     ("deployment_id",)),
    (re.compile(r"/deployments/" + SEGMENT + r"/changes"), {"POST": "changes"},
     ("deployment_id",)),
    (re.compile(r"/exposures"), {"GET": "exposures"}, ()),
    (re.compile(r"/summary"), {"GET": "summary"}, ()),
    (re.compile(r"/plans"), {"POST": "plans"}, ()),
    (re.compile(r"/yanks"), {"POST": "yanks"}, ()),
    (re.compile(r"/freezes"), {"POST": "freezes"}, ()),
    (re.compile(r"/dashboard"), {"GET": "dashboard"}, ()),
]


def route(path: str):
    """(methods, params) of the route matching `path`, or None."""
    for pattern, methods, names in ROUTES:
        found = pattern.fullmatch(path)
        if found:
            return methods, {n: unquote(v) for n, v in zip(names, found.groups())}
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure"
    sys_version = ""
    service: Service = None  # set by `serve`

    # ---- answering ----------------------------------------------------------------------

    def _send(self, status: int, body, extra: dict | None = None) -> None:
        data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and data:
            self.wfile.write(data)

    def _page(self) -> None:
        """The dashboard: a fixed page with its own security headers (stage 2)."""
        self.send_response(200)
        for name, value in dashboard.HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(dashboard.PAGE)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(dashboard.PAGE)

    def _error(self, error: ApiError, extra: dict | None = None) -> None:
        self._send(error.status, error.body(), extra)

    def send_error(self, code, message=None, explain=None):  # noqa: D401 - stdlib override
        """The standard library's own errors (bad request line, headers too long, …)."""
        self.close_connection = True
        if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":
            # an unparsable request line: answer with a status line and headers anyway
            self.request_version = "HTTP/1.1"
        codes = {400: "validation_failed", 404: "not_found", 405: "method_not_allowed",
                 408: "timeout", 413: "validation_failed", 414: "validation_failed",
                 431: "validation_failed", 501: "method_not_allowed"}
        status = 422 if code in (400, 413, 414, 431) else code
        try:
            self._send(status, {"error": {"code": codes.get(code, "error"),
                                          "message": message or "request refused"}})
        except OSError:
            pass

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """Silent: request lines could reveal ids and headers are never logged."""

    # ---- dispatch -----------------------------------------------------------------------

    def _dispatch(self) -> None:
        try:
            self._dispatch_inner()
        except Exception:  # pylint: disable=broad-exception-caught
            self.close_connection = True
            self._send(500, {"error": {"code": "internal", "message": "internal error"}})

    def _dispatch_inner(self) -> None:
        parts = urlsplit(self.path)
        found = route(parts.path)
        raw, body_error = self._read_body(found)
        if found is None:
            self._error(ApiError(404, "not_found", "no such endpoint"))
            return
        methods, params = found
        method = "GET" if self.command == "HEAD" else self.command
        if method not in methods:
            self._error(ApiError(405, "method_not_allowed", "method not allowed"),
                        {"Allow": ", ".join(sorted(methods))})
            return
        name = methods[method]
        if name == "health":
            self._send(200, {"status": "ok"})
            return
        if name == "dashboard":
            self._page()
            return
        request = Request(method, name, params, parse_qs(parts.query, keep_blank_values=True),
                          self._bearer(), self.headers.get("Idempotency-Key"), raw, body_error)
        request.path = parts.path
        status, body = self.service.handle(request)
        self._send(status, body)

    def _bearer(self):
        value = self.headers.get("Authorization")
        if value is None:
            return None
        scheme, _, token = value.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        return token

    def _read_body(self, found):
        """(raw bytes, error to raise at the body step). Never reads an oversized body."""
        if self.command != "POST":
            # Not read by any route; drain a small one to keep the connection usable.
            length = self.headers.get("Content-Length") or "0"
            if length.isascii() and length.isdigit() and int(length) <= MAX_BODY:
                self.rfile.read(int(length))
            else:
                self.close_connection = True
            return b"", None
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            self.close_connection = True
            return b"", invalid("a chunked body is not accepted: send Content-Length")
        length = self.headers.get("Content-Length")
        if length is None:
            return b"", invalid("Content-Length is required")
        if not length.isascii() or not length.isdigit():
            self.close_connection = True
            return b"", invalid("Content-Length is not a number")
        size = int(length)
        limit = MAX_IMPORT_BODY if found and found[0].get("POST") == "import" else MAX_BODY
        if size > limit:
            self.close_connection = True
            return b"", invalid("the body is too large")
        raw = self.rfile.read(size) if size else b""
        if len(raw) != size:
            self.close_connection = True
            return b"", invalid("the body is shorter than its Content-Length")
        return raw, None

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _dispatch


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    allow_reuse_address = True


def serve() -> None:
    data_dir = os.environ.get("DATA_DIR", "/data")
    port = int(os.environ.get("PORT", "8080"))
    Handler.service = Service(data_dir)
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure listening on {port}", file=sys.stderr, flush=True)
    server.serve_forever()
