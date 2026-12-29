import http.server
import socket
import threading
import unittest
from test.modules.test_nuclei import _check_static_redirect_service

import requests


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    status_code: int = 301
    location: str | None = "https://example.com/"

    def do_GET(self) -> None:
        self.send_response(self.status_code)
        if self.location is not None:
            self.send_header("Location", self.location)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def _start_server(status_code: int, location: str | None) -> tuple[http.server.HTTPServer, int]:
    class Handler(_RedirectHandler):
        pass

    Handler.status_code = status_code
    Handler.location = location
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


class StaticRedirectServiceCheckTest(unittest.TestCase):
    def test_accepts_redirect_to_example_com_without_following(self) -> None:
        server, port = _start_server(301, "https://example.com/check-redirect")
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        _check_static_redirect_service("127.0.0.1", port)

    def test_fails_when_service_is_unreachable(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        with self.assertRaises(requests.RequestException):
            _check_static_redirect_service("127.0.0.1", unused_port, timeout=1.0)

    def test_fails_when_service_returns_non_redirect(self) -> None:
        server, port = _start_server(200, None)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        with self.assertRaises(AssertionError):
            _check_static_redirect_service("127.0.0.1", port)

    def test_fails_when_redirect_target_is_unexpected(self) -> None:
        server, port = _start_server(302, "https://other.invalid/")
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        with self.assertRaises(AssertionError):
            _check_static_redirect_service("127.0.0.1", port)
