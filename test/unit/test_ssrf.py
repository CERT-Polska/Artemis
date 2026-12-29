import ipaddress
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import MagicMock, patch

from karton.core import Task

from artemis import http_requests, ssrf
from artemis.binds import TaskType
from artemis.config import DEFAULTS, Config
from artemis.modules.nuclei import build_common_nuclei_command
from artemis.modules.port_scanner import PortScanner
from artemis.ssrf import SSRFDetected, resolve_for_connection, ssrf_fence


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


class TestPortScannerSSRFProtection(unittest.TestCase):
    @patch.object(Config.Modules.PortScanner, "ADD_PORTS_FROM_SHODAN_INTERNETDB", True)
    @patch("artemis.modules.port_scanner.requests.get")
    @patch("artemis.modules.port_scanner.subprocess.Popen")
    def test_rejects_non_ip_targets_even_with_protection_disabled(self, popen: MagicMock, get: MagicMock) -> None:
        invalid_targets = ["example.com", "8.8.8.8/32", "8.8.8.8?query=1", "2001:4860::1%eth0,127.0.0.1"]
        for enabled in (True, False):
            with (
                self.subTest(protection_enabled=enabled),
                patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", enabled),
            ):
                scanner = MagicMock()
                self.assertEqual(PortScanner._scan(scanner, invalid_targets), {})
                scanner.cache.get.assert_not_called()
                popen.assert_not_called()
                get.assert_not_called()

    @patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True)
    @patch("artemis.modules.port_scanner.subprocess.Popen")
    def test_blocks_local_targets_before_cache_or_network_access(self, popen: MagicMock) -> None:
        scanner = MagicMock()
        scanner._scan.side_effect = lambda targets: PortScanner._scan(scanner, targets)
        tasks = [
            Task({"type": TaskType.IP}, payload={TaskType.IP: ip})
            for ip in ("127.0.0.1", "::ffff:192.168.1.1", "fe80::1")
        ]
        tasks.append(Task({"type": TaskType.DOMAIN}, payload={TaskType.DOMAIN: "internal.example"}))

        with patch("artemis.modules.port_scanner.lookup", return_value={"10.0.0.1", "::1"}):
            PortScanner.run_multiple(scanner, tasks)

        scanner.cache.get.assert_not_called()
        popen.assert_not_called()
        scanner.tls_handshake.assert_not_called()
        scanner.add_task.assert_not_called()

    @patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True)
    @patch.object(Config.Modules.PortScanner, "ADD_PORTS_FROM_SHODAN_INTERNETDB", False)
    @patch("artemis.modules.port_scanner.subprocess.Popen")
    @patch("artemis.modules.port_scanner.check_output_log_on_error", return_value=b"")
    def test_scans_only_allowed_targets_in_mixed_batch(self, fingerprint: MagicMock, popen: MagicMock) -> None:
        scanner = MagicMock(requests_per_second_for_current_tasks=0)
        scanner.cache.get.return_value = None
        scanner.throttle_request.side_effect = lambda request: request()
        popen.return_value.communicate.return_value = (b"127.0.0.1:80\n8.8.8.8:443\n", b"")
        popen.return_value.returncode = 0

        blocked_network = ipaddress.ip_network("9.9.9.0/24")
        with patch.object(ssrf, "_BAD_NETS", ssrf._BAD_NETS + (blocked_network,)):
            PortScanner._scan(scanner, ["127.0.0.1", "9.9.9.9", "8.8.8.8"])

        scanner.cache.get.assert_called_once_with("8.8.8.8")
        command = popen.call_args.args[0]
        self.assertEqual(command[command.index("-host") + 1], "8.8.8.8")
        fingerprint.assert_called_once_with(["fingerprintx", "--json"], scanner.log, input=b"8.8.8.8:443")

    @patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False)
    def test_allows_cached_local_target_with_protection_disabled(self) -> None:
        scanner = MagicMock()
        scanner.cache.get.return_value = b'{"80": {"service": "http", "ssl": false, "version": "N/A"}}'

        result = PortScanner._scan(scanner, ["127.0.0.1"])

        scanner.cache.get.assert_called_once_with("127.0.0.1")
        self.assertIn("80", result["127.0.0.1"])


class TestResolveForConnection(unittest.TestCase):
    @staticmethod
    def _infos(*addresses: str) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 21)) for address in addresses]

    def test_returns_first_address_when_all_are_public(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch("artemis.ssrf._getaddrinfo", return_value=self._infos("9.9.9.9", "8.8.8.8")),
        ):
            self.assertEqual(resolve_for_connection("ftp.test", 21), "9.9.9.9")

    def test_blocks_when_any_address_is_private(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch("artemis.ssrf._getaddrinfo", return_value=self._infos("9.9.9.9", "10.0.0.1")),
        ):
            with self.assertRaises(SSRFDetected):
                resolve_for_connection("ftp.test", 21)

    def test_returns_first_address_when_protection_disabled(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False),
            patch("artemis.ssrf._getaddrinfo", return_value=self._infos("10.0.0.1", "9.9.9.9")),
        ):
            self.assertEqual(resolve_for_connection("ftp.test", 21), "10.0.0.1")

    def test_resolves_once(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch("artemis.ssrf._getaddrinfo", return_value=self._infos("9.9.9.9", "8.8.8.8")) as getaddrinfo,
        ):
            resolve_for_connection("ftp.test", 21)
        getaddrinfo.assert_called_once()

    def test_propagates_gaierror_unchanged(self) -> None:
        error = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch("artemis.ssrf._getaddrinfo", side_effect=error),
        ):
            with self.assertRaises(socket.gaierror) as context:
                resolve_for_connection("ftp.test", 21)
        self.assertIs(context.exception, error)
