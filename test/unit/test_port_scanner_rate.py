import unittest
from unittest.mock import MagicMock, patch

from artemis.config import Config
from artemis.modules.port_scanner import PortScanner


class TestPortScannerRate(unittest.TestCase):
    @patch.object(Config.Modules.PortScanner, "ADD_PORTS_FROM_SHODAN_INTERNETDB", False)
    @patch("artemis.modules.port_scanner.subprocess.Popen")
    def test_naabu_rate(self, mock_popen: MagicMock) -> None:
        mock_popen.return_value.communicate.return_value = (b"", b"")
        mock_popen.return_value.returncode = 0

        for requests_per_second, target_ips, expected_rate in [
            (0, ["8.8.8.8"], None),
            (0.5, ["8.8.8.8"], "1"),
            (0.5, ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"], "2"),
            (2, ["8.8.8.8", "8.8.4.4"], "4"),
        ]:
            with self.subTest(requests_per_second=requests_per_second, target_ips=target_ips):
                scanner = MagicMock()
                scanner.cache.get.return_value = None
                scanner.requests_per_second_for_current_tasks = requests_per_second

                PortScanner._scan(scanner, target_ips)

                command = mock_popen.call_args.args[0]
                rate = command[command.index("-rate") + 1] if "-rate" in command else None
                self.assertEqual(rate, expected_rate)
