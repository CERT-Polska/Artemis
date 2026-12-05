import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

from artemis import http_requests
from artemis.config import DEFAULTS, Config
from artemis.modules.nuclei import build_common_nuclei_command
from artemis.ssrf import SSRFDetected, ssrf_fence


class _TestHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"local-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


class TestSSRFProtectionConfig(unittest.TestCase):
    def test_ssrf_protection_enabled_by_default(self) -> None:
        self.assertTrue(Config.SSRF.SSRF_PROTECTION_ENABLED)
        self.assertIs(DEFAULTS["SSRF_PROTECTION_ENABLED"], True)


class TestSSRFFence(unittest.TestCase):
    PRIVATE_ADDRESSES = (
        ("loopback.test", socket.AF_INET, ("127.0.0.1", 80)),
        ("private.test", socket.AF_INET, ("10.0.0.1", 80)),
        ("ipv6-loopback.test", socket.AF_INET6, ("::1", 80, 0, 0)),
    )

    def test_blocks_private_addresses_when_enabled(self) -> None:
        for host, family, sockaddr in self.PRIVATE_ADDRESSES:
            fake_infos = [(family, socket.SOCK_STREAM, 6, "", sockaddr)]
            with (
                patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
                patch("artemis.ssrf._getaddrinfo", return_value=fake_infos),
            ):
                with ssrf_fence():
                    with self.assertRaises(SSRFDetected):
                        socket.getaddrinfo(host, 80)

    def test_allows_private_addresses_when_disabled(self) -> None:
        for host, family, sockaddr in self.PRIVATE_ADDRESSES:
            fake_infos = [(family, socket.SOCK_STREAM, 6, "", sockaddr)]
            with (
                patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False),
                patch("artemis.ssrf._getaddrinfo", return_value=fake_infos),
            ):
                with ssrf_fence():
                    self.assertEqual(socket.getaddrinfo(host, 80), fake_infos)

    def test_forced_fence_blocks_private_addresses_when_disabled(self) -> None:
        for host, family, sockaddr in self.PRIVATE_ADDRESSES:
            fake_infos = [(family, socket.SOCK_STREAM, 6, "", sockaddr)]
            with (
                patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False),
                patch("artemis.ssrf._getaddrinfo", return_value=fake_infos),
            ):
                with ssrf_fence(force=True):
                    with self.assertRaises(SSRFDetected):
                        socket.getaddrinfo(host, 80)

    def test_inner_fence_keeps_enclosing_forced_fence_on(self) -> None:
        fake_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 80))]
        for enabled in (True, False):
            with (
                patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", enabled),
                patch("artemis.ssrf._getaddrinfo", return_value=fake_infos),
            ):
                with ssrf_fence(force=True):
                    with ssrf_fence():
                        pass
                    with self.assertRaises(SSRFDetected):
                        socket.getaddrinfo("private.test", 80)
                self.assertEqual(socket.getaddrinfo("private.test", 80), fake_infos)


class TestHTTPRequestsSSRFProtection(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _TestHTTPHandler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_blocks_loopback_ip_when_enabled(self) -> None:
        with patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True):
            with self.assertRaises(SSRFDetected):
                http_requests.get(f"http://127.0.0.1:{self.port}/")

    def test_allows_loopback_ip_when_disabled(self) -> None:
        with patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False):
            response = http_requests.get(f"http://127.0.0.1:{self.port}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "local-ok")

    def test_blocks_localhost_when_enabled(self) -> None:
        with patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True):
            with self.assertRaises(SSRFDetected):
                http_requests.get(f"http://localhost:{self.port}/")

    def test_forced_fence_blocks_loopback_ip_when_disabled(self) -> None:
        with patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False):
            with ssrf_fence(force=True):
                with self.assertRaises(SSRFDetected):
                    http_requests.get(f"http://127.0.0.1:{self.port}/")

    def test_allows_localhost_when_disabled(self) -> None:
        with patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False):
            response = http_requests.get(f"http://localhost:{self.port}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.text, "local-ok")


class TestNucleiSSRFProtectionFlag(unittest.TestCase):
    def test_includes_restrict_local_network_access_when_enabled(self) -> None:
        with (
            patch.dict(os.environ, {}, clear=False),
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
        ):
            os.environ.pop("RUNNING_TESTS", None)
            command = build_common_nuclei_command()
        self.assertIn("-restrict-local-network-access", command)

    def test_omits_restrict_local_network_access_when_disabled(self) -> None:
        with (
            patch.dict(os.environ, {}, clear=False),
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False),
        ):
            os.environ.pop("RUNNING_TESTS", None)
            command = build_common_nuclei_command()
        self.assertNotIn("-restrict-local-network-access", command)
