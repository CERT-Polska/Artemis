from socket import gethostbyname
from test.base import ArtemisModuleTestCase
from unittest.mock import Mock, patch

from karton.core import Task

from artemis.binds import TaskStatus, TaskType
from artemis.config import Config
from artemis.modules.port_scanner import PortScanner


class PortScannerTest(ArtemisModuleTestCase):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = PortScanner  # type: ignore

    @patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False)
    def test_simple(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN},
            payload={TaskType.DOMAIN: "test-redis"},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(call.kwargs["status_reason"], "Found ports: 6379 (service: redis ssl: False, version: N/A)")
        self.assertEqual(
            list(call.kwargs["data"].values()), [{"6379": {"service": "redis", "ssl": False, "version": "N/A"}}]
        )

    @patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False)
    def test_multiple(self) -> None:
        # Makes sure that the caching mechanism doesn't prevent returning correct results
        task = Task(
            {"type": TaskType.DOMAIN},
            payload={TaskType.DOMAIN: "test-redis"},
        )
        self.run_task(task)
        self.run_task(task)
        call1, call2 = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call1.kwargs["status_reason"], "Found ports: 6379 (service: redis ssl: False, version: N/A)")
        self.assertEqual(call2.kwargs["status_reason"], "Found ports: 6379 (service: redis ssl: False, version: N/A)")

    def test_no_ssl_against_sni(self) -> None:
        host = gethostbyname("test-nginx-with-sni-tls")
        task_ip = Task(
            {"type": TaskType.IP},
            payload={TaskType.IP: host},
        )
        task_domain = Task(
            {"type": TaskType.DOMAIN},
            payload={TaskType.DOMAIN: "test-nginx-with-sni-tls"},
        )
        self.run_task(task_ip)
        self.run_task(task_domain)
        call_ip, call_domain = self.mock_db.save_task_result.call_args_list
        self.assertEqual(
            call_ip.kwargs["status_reason"], "Found ports: 443 (service: http ssl: False, version: nginx/1.29.0)"
        )
        self.assertEqual(
            call_domain.kwargs["status_reason"], "Found ports: 443 (service: http ssl: True, version: nginx/1.29.0)"
        )

    def test_no_service_for_a_name_rejected_over_tls(self) -> None:
        # The same nginx, but under a name it doesn't serve over TLS. Plain HTTP requests to that port only get
        # an error, so no HTTP service should be created.
        task = Task(
            {"type": TaskType.DOMAIN},
            payload={TaskType.DOMAIN: "test-nginx-with-sni-tls-other-name"},
        )
        produced_tasks = self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(
            call.kwargs["status_reason"],
            "Found ports: 443 (service: http ssl: True, version: nginx/1.29.0, not scanned: TLS rejects this name)",
        )
        self.assertEqual([produced for produced in produced_tasks if produced.headers["type"] == TaskType.SERVICE], [])

    @patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False)
    @patch.object(Config.Modules.PortScanner, "ADD_PORTS_FROM_SHODAN_INTERNETDB", False)
    def test_duplicate_ips_are_scanned_once(self) -> None:
        # Several tasks (e.g. vhosts on one server) may resolve to the same IP: naabu must get it only once,
        # otherwise the rate limit is multiplied and every open port is reported (and fingerprinted) twice.
        with patch("artemis.modules.port_scanner.subprocess.Popen") as popen:
            popen.return_value.communicate.return_value = (b"", b"")
            popen.return_value.returncode = 0
            self.karton.cache = Mock()
            self.karton.cache.get.return_value = None
            self.karton._scan(["192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.1"])
        command = popen.call_args.args[0]
        self.assertEqual(command[command.index("-host") + 1], "192.0.2.1,192.0.2.2")
