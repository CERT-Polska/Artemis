import ipaddress
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, List, Tuple
from unittest.mock import patch

from artemis import http_requests
from artemis.config import Config
from artemis.reporting.modules.vcs.reporter import (
    _is_public_git_repository,
    _is_public_svn_repository,
    _is_publicly_readable,
)

DUMB_REFS = b"8a1c5e0c2f1f6a1b2c3d4e5f60718293a4b5c6d7\trefs/heads/main\n"
SVN_DAV = "1,2, version-control, http://subversion.tigris.org/xmlns/dav/svn/depth"
# The server listens on all of 127.0.0.0/8; requests to this address are the ones that must be blocked.
BLOCKED_LOOPBACK = "127.0.0.2"


class _ForgeHandler(BaseHTTPRequestHandler):
    seen: List[Tuple[str, str, str, bool]] = []

    def _record(self) -> None:
        local_address = self.connection.getsockname()[0]
        self.seen.append((self.command, self.path, local_address, "Authorization" in self.headers))

    def _respond(self, status: int, body: bytes = b"", headers: Tuple[Tuple[str, str], ...] = ()) -> None:
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._record()
        path, _, query = self.path.partition("?")
        if path == "/public.git/info/refs" and query == "service=git-upload-pack":
            self._respond(
                200,
                b"001e# service=git-upload-pack\n0000",
                (("Content-Type", "application/x-git-upload-pack-advertisement"),),
            )
        elif path.startswith("/private.git/"):
            self._respond(401, headers=(("WWW-Authenticate", 'Basic realm="git"'),))
        elif path == "/dumb.git/info/refs":
            self._respond(200, DUMB_REFS, (("Content-Type", "text/plain"),))
        elif path.startswith("/catchall"):
            self._respond(200, b"<html>Welcome</html>", (("Content-Type", "text/html"),))
        elif path.startswith("/redirect.git/"):
            port = self.connection.getsockname()[1]
            location = f"http://{BLOCKED_LOOPBACK}:{port}/public.git/info/refs?{query}"
            self._respond(302, headers=(("Location", location),))
        else:
            self._respond(404)

    def do_OPTIONS(self) -> None:
        self._record()
        if self.path == "/svn/public":
            self._respond(200, headers=(("DAV", SVN_DAV),))
        elif self.path == "/svn/private":
            self._respond(401, headers=(("WWW-Authenticate", 'Basic realm="svn"'),))
        else:
            self._respond(405)

    def log_message(self, format: str, *args: Any) -> None:
        return


class VCSRemoteProbeTestCase(unittest.TestCase):
    def setUp(self) -> None:
        _ForgeHandler.seen = []
        self.server = ThreadingHTTPServer(("0.0.0.0", 0), _ForgeHandler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # Only BLOCKED_LOOPBACK is blocked, so that 127.0.0.1 can stand in for a public forge.
        self.blocklist = patch("artemis.ssrf._BAD_NETS", (ipaddress.ip_network(f"{BLOCKED_LOOPBACK}/32"),))
        self.blocklist.start()

    def tearDown(self) -> None:
        self.blocklist.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def url(self, path: str, host: str = "127.0.0.1") -> str:
        return f"http://{host}:{self.port}{path}"


class TestGitProbe(VCSRemoteProbeTestCase):
    def test_smart_http_public_repository(self) -> None:
        self.assertTrue(_is_publicly_readable(self.url("/public.git"), _is_public_git_repository))

    def test_dumb_http_public_repository(self) -> None:
        self.assertTrue(_is_publicly_readable(self.url("/dumb.git"), _is_public_git_repository))

    def test_private_repository(self) -> None:
        self.assertFalse(_is_publicly_readable(self.url("/private.git"), _is_public_git_repository))

    def test_catchall_page_is_not_a_repository(self) -> None:
        self.assertFalse(_is_publicly_readable(self.url("/catchall/repo.git"), _is_public_git_repository))

    def test_missing_repository(self) -> None:
        self.assertFalse(_is_publicly_readable(self.url("/missing.git"), _is_public_git_repository))

    def test_credentials_are_not_sent(self) -> None:
        remote_url = f"http://user@127.0.0.1:{self.port}/public.git"
        self.assertTrue(_is_publicly_readable(remote_url, _is_public_git_repository))
        self.assertFalse(any(has_authorization for *_, has_authorization in _ForgeHandler.seen))


class TestSVNProbe(VCSRemoteProbeTestCase):
    def test_public_repository(self) -> None:
        self.assertTrue(_is_publicly_readable(self.url("/svn/public"), _is_public_svn_repository))

    def test_private_repository(self) -> None:
        self.assertFalse(_is_publicly_readable(self.url("/svn/private"), _is_public_svn_repository))

    def test_catchall_page_is_not_a_repository(self) -> None:
        self.assertFalse(_is_publicly_readable(self.url("/catchall/svn"), _is_public_svn_repository))


class TestProbeSSRF(VCSRemoteProbeTestCase):
    def assert_blocked(self, remote_url: str, probe: Any) -> None:
        for enabled in (True, False):
            with self.subTest(ssrf_protection_enabled=enabled):
                _ForgeHandler.seen = []
                with patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", enabled):
                    self.assertFalse(_is_publicly_readable(remote_url, probe))
                self.assertFalse(
                    [request for request in _ForgeHandler.seen if request[2] == BLOCKED_LOOPBACK],
                    "a blocked address was connected to",
                )

    def test_blocked_ip_literal(self) -> None:
        self.assert_blocked(self.url("/public.git", host=BLOCKED_LOOPBACK), _is_public_git_repository)
        self.assert_blocked(self.url("/svn/public", host=BLOCKED_LOOPBACK), _is_public_svn_repository)

    def test_blocked_decimal_ip(self) -> None:
        decimal = str(int(ipaddress.ip_address(BLOCKED_LOOPBACK)))
        self.assert_blocked(self.url("/public.git", host=decimal), _is_public_git_repository)

    def test_redirect_to_blocked_address(self) -> None:
        self.assert_blocked(self.url("/redirect.git"), _is_public_git_repository)

    def test_non_http_schemes_are_not_fetched(self) -> None:
        for remote_url in (
            f"git@{BLOCKED_LOOPBACK}:repo.git",
            f"ssh://git@{BLOCKED_LOOPBACK}/repo.git",
            f"git://{BLOCKED_LOOPBACK}/repo.git",
            f"svn://{BLOCKED_LOOPBACK}/repo",
            f"svn+ssh://{BLOCKED_LOOPBACK}/repo",
            "file:///etc/passwd",
            "ext::sh -c id",
        ):
            with self.subTest(remote_url=remote_url), patch.object(http_requests, "request") as request:
                self.assertFalse(_is_publicly_readable(remote_url, _is_public_git_repository))
                request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
