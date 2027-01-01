import json
import unittest
from typing import Any, Callable, List
from unittest.mock import MagicMock, patch

from artemis.modules.port_scanner import PortScanner


class TestPortScannerServiceNames(unittest.TestCase):
    @patch("artemis.modules.port_scanner.check_output_log_on_error")
    @patch("artemis.modules.port_scanner.subprocess.Popen")
    def test_tls_service_names(self, mock_popen: MagicMock, mock_fingerprintx: MagicMock) -> None:
        """Only the names fingerprintx uses for the TLS variant of a service lose their "s"."""
        names = {
            "https": "http",
            "imaps": "imap",
            "ldaps": "ldap",
            "pop3s": "pop3",
            "smtps": "smtp",
            "redis": "redis",
        }

        mock_process = MagicMock()
        mock_process.communicate.return_value = (b"8.8.8.8:443\n", b"")
        mock_process.returncode = 0
        mock_popen.return_value = mock_process

        scanner = MagicMock()
        scanner.cache.get.return_value = None
        scanner.requests_per_second_for_current_tasks = 0
        scanner.PortResult = PortScanner.PortResult

        def throttle_request(f: Callable[[], Any]) -> Any:
            return f()

        scanner.throttle_request.side_effect = throttle_request

        for reported, expected in names.items():
            with self.subTest(service=reported):

                def fingerprintx(command: List[str], logger: Any, input: bytes) -> bytes:
                    return json.dumps({"port": 443, "tls": True, "protocol": reported}).encode()

                mock_fingerprintx.side_effect = fingerprintx
                result = PortScanner._scan(scanner, ["8.8.8.8"])
                self.assertEqual(result["8.8.8.8"]["443"]["service"], expected)
