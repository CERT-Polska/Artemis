import unittest
from typing import Any, Dict, List, Type
from unittest.mock import MagicMock, patch

import dns.resolver
import dns.zone
from karton.core import Task

from artemis.binds import TaskStatus, TaskType
from artemis.modules.dns_scanner import DnsScanner

GOOD_NAMESERVER = "ns1.example.com."
GOOD_NAMESERVER_IP = "192.0.2.1"
BAD_NAMESERVER = "ns2.example.com."

ZONE = dns.zone.from_text(
    """
@ 3600 IN SOA ns1.example.com. admin.example.com. 1 3600 600 86400 3600
@ 3600 IN NS ns1.example.com.
www 3600 IN A 192.0.2.10
""",
    origin="example.com.",
)


class TestDnsScannerNameserverResolution(unittest.TestCase):
    def _run(self, scanner: MagicMock, nameservers: List[str], resolution_error: Type[Exception]) -> Dict[str, Any]:
        def resolve(name: Any, record_type: str) -> List[Any]:
            if record_type == "SOA":
                return [MagicMock(mname=nameservers[0])]
            if record_type == "NS":
                return nameservers
            if name == BAD_NAMESERVER:
                raise resolution_error
            return [GOOD_NAMESERVER_IP]

        task = Task({"type": TaskType.DOMAIN}, payload={"domain": "example.com"})
        with (
            patch("artemis.modules.dns_scanner.dns.resolver.zone_for_name", return_value="example.com."),
            patch("artemis.modules.dns_scanner.dns.resolver.resolve", side_effect=resolve),
            patch("artemis.modules.dns_scanner.dns.query.udp"),
            patch("artemis.modules.dns_scanner.dns.query.xfr"),
            patch("artemis.modules.dns_scanner.dns.zone.from_xfr", return_value=ZONE),
        ):
            DnsScanner.run(scanner, task)
        scanner.save_task_result.assert_called_once()
        return dict(scanner.save_task_result.call_args.kwargs)

    def test_zone_transfer_found_when_other_nameserver_does_not_resolve(self) -> None:
        for error in [dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout]:
            # The order of the nameservers isn't fixed, and it shouldn't matter
            for nameservers in ([GOOD_NAMESERVER, BAD_NAMESERVER], [BAD_NAMESERVER, GOOD_NAMESERVER]):
                with self.subTest(error=error.__name__, nameservers=nameservers):
                    saved = self._run(MagicMock(), nameservers, error)
                    self.assertEqual(saved["status"], TaskStatus.INTERESTING)
                    self.assertEqual(saved["data"]["topmost_transferable_zone_name"], "example.com")
                    self.assertEqual(saved["data"]["zone_transfer_nameserver"], GOOD_NAMESERVER_IP)
                    self.assertEqual(saved["data"]["nameservers_not_resolved"], [BAD_NAMESERVER])

    def test_nonexistent_nameserver_is_still_reported(self) -> None:
        saved = self._run(MagicMock(), [GOOD_NAMESERVER, BAD_NAMESERVER], dns.resolver.NXDOMAIN)
        self.assertEqual(saved["status"], TaskStatus.INTERESTING)
        self.assertTrue(saved["data"]["ns_does_not_exist"])

    def test_task_fails_when_no_nameserver_resolves(self) -> None:
        scanner = MagicMock()
        with self.assertRaises(dns.resolver.NoNameservers):
            self._run(scanner, [BAD_NAMESERVER], dns.resolver.NoNameservers)
        scanner.save_task_result.assert_not_called()
