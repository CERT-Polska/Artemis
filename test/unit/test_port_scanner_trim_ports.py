import json
import unittest
from typing import Any, Callable, List
from unittest.mock import MagicMock, patch

from artemis.config import Config
from artemis.modules.port_scanner import PortScanner


class TestPortScannerTrimPorts(unittest.TestCase):
    @patch.object(Config.Modules.PortScanner, "ADD_PORTS_FROM_SHODAN_INTERNETDB", False)
    @patch.object(Config.Modules.PortScanner, "PORT_SCANNER_MAX_NUM_PORTS", 3)
    @patch("artemis.modules.port_scanner.check_output_log_on_error")
    @patch("artemis.modules.port_scanner.subprocess.Popen")
    def test_too_many_open_ports_are_trimmed(self, mock_popen: MagicMock, mock_fingerprintx: MagicMock) -> None:
        """
        A host with too many open ports is trimmed to the most popular ones, and the other hosts from the same batch
        are still scanned. The tests run with CUSTOM_PORT_SCANNER_PORTS set (docker-compose.test.yaml).
        """
        mock_process = MagicMock()
        mock_process.communicate.return_value = (
            b"8.8.8.8:21\n8.8.8.8:80\n8.8.8.8:443\n8.8.8.8:6379\n8.8.4.4:6379\n",
            b"",
        )
        mock_process.returncode = 0
        mock_popen.return_value = mock_process

        def fingerprintx(command: List[str], logger: Any, input: bytes) -> bytes:
            port = int(input.decode("ascii").rsplit(":", 1)[1])
            return json.dumps({"port": port, "tls": False, "protocol": "http"}).encode()

        mock_fingerprintx.side_effect = fingerprintx

        scanner = MagicMock()
        scanner.cache.get.return_value = None
        scanner.requests_per_second_for_current_tasks = 0
        scanner.PortResult = PortScanner.PortResult

        def throttle_request(f: Callable[[], Any]) -> Any:
            return f()

        scanner.throttle_request.side_effect = throttle_request

        result = PortScanner._scan(scanner, ["8.8.8.8", "8.8.4.4"])

        self.assertEqual(list(result["8.8.8.8"].keys()), ["21", "80", "443"])
        self.assertEqual(list(result["8.8.4.4"].keys()), ["6379"])
