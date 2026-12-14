import logging
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from unittest.mock import patch
from urllib.parse import urlsplit

from artemis import http_requests
from artemis.config import Config

# Larger than what the kernel socket buffers can hold, so the server can only send all of it
# if the client actually reads the body.
LARGE_REDIRECT_BODY_SIZE = 64 * 1024 * 1024
CHUNK = b"\0" * (1024 * 1024)
SMALL_REDIRECT_BODY = b"redirect body"


class _RedirectServer(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _RedirectHandler)
        self.large_redirect_body_bytes_sent = 0
        self.large_redirect_finished = threading.Event()

    def handle_error(self, request: Any, client_address: Any) -> None:
        return  # connections closed by the client are expected here


class _RedirectHandler(BaseHTTPRequestHandler):
    server: _RedirectServer
    # Keep-alive, like real web servers - with HTTP/1.0 every connection is closed after one response,
    # which would hide bugs in connection reuse between redirect hops.
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/large-redirect":
            self._send_large_redirect()
        elif path == "/small-redirect":
            self._send(302, SMALL_REDIRECT_BODY, location="/final")
        else:
            self._send(200, b"final page")

    def _send(self, status: int, body: bytes, location: Optional[str] = None) -> None:
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_large_redirect(self) -> None:
        self.send_response(302)
        self.send_header("Location", "/final")
        self.send_header("Content-Length", str(LARGE_REDIRECT_BODY_SIZE))
        self.end_headers()
        try:
            while self.server.large_redirect_body_bytes_sent < LARGE_REDIRECT_BODY_SIZE:
                self.wfile.write(CHUNK)
                self.server.large_redirect_body_bytes_sent += len(CHUNK)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the client closed the connection without reading the whole body
        finally:
            self.server.large_redirect_finished.set()

    def log_message(self, format: str, *args: Any) -> None:
        return


class RedirectBodyTest(unittest.TestCase):
    """When following redirects, requests reads the whole decoded body of every intermediate 3xx response,
    bypassing max_size - a scanned server could send a small compressed redirect body that expands to
    gigabytes. http_requests must not read these bodies.
    """

    def setUp(self) -> None:
        self.server = _RedirectServer()
        self.addCleanup(self.server.server_close)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        # Cleanups run in reverse order: stop serving, wait for the thread, then close the socket (registered above).
        # They are registered only after start(), as shutdown() would block forever without a running serve_forever().
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

        # The server listens on loopback, which the SSRF protection would block.
        ssrf_protection = patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False)
        ssrf_protection.start()
        self.addCleanup(ssrf_protection.stop)

    def test_intermediate_redirect_body_is_not_read(self) -> None:
        response = http_requests.get(f"{self.base_url}/large-redirect", requests_per_second=0)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, "final page")
        self.assertTrue(response.is_redirect)
        self.assertEqual(response.url, f"{self.base_url}/final")

        self.assertTrue(self.server.large_redirect_finished.wait(timeout=30))
        self.assertLess(self.server.large_redirect_body_bytes_sent, LARGE_REDIRECT_BODY_SIZE)

    def test_redirect_over_keep_alive_connection_is_followed(self) -> None:
        # A small redirect body is buffered together with the headers, so the connection looks idle. If it went back
        # to the pool with that body unread, the next hop would reuse it and fail with ResponseNotReady('Request-sent').
        response = http_requests.get(f"{self.base_url}/small-redirect", requests_per_second=0)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, "final page")
        self.assertTrue(response.is_redirect)
        self.assertEqual(response.url, f"{self.base_url}/final")

    def test_redirect_body_is_returned_when_not_following_redirects(self) -> None:
        response = http_requests.get(f"{self.base_url}/small-redirect", allow_redirects=False, requests_per_second=0)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.content_bytes, SMALL_REDIRECT_BODY)

    def test_status_log_uses_supplied_logger_and_sanitized_url(self) -> None:
        logger = logging.getLogger("test.http_status")
        url = f"http://user:password@127.0.0.1:{self.server.server_port}/small-redirect?token=secret#fragment"

        with self.assertLogs(logger, level="INFO") as logs:
            response = http_requests.get(url, logger=logger, requests_per_second=0)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.is_redirect)
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            [f"HTTP_REQUEST method=GET status=200 url='{self.base_url}/small-redirect'"],
        )
