import unittest
from typing import Any, Dict, List, Optional, Set
from unittest.mock import MagicMock, patch

from karton.core import Task
from karton.core.test import ConfigMock
from whoisdomain import WhoisQuotaExceeded  # type: ignore

from artemis.binds import TaskStatus, TaskType
from artemis.modules.dns_unregistered_domains import (
    DnsUnregisteredDomains,
    spf_domain_terms,
)
from artemis.reporting.base.language import Language
from artemis.reporting.modules.dns_unregistered_domains.reporter import (
    DnsUnregisteredDomainsReporter,
)
from artemis.resolvers import ResolutionException

REGISTERED_DOMAINS = {"registered-example.pl", "scanned-example.pl"}


class _Record:
    def __init__(self, text: str, strings: Optional[List[bytes]] = None):
        self.text = text
        if strings is not None:
            self.strings = strings

    def to_text(self) -> str:
        return self.text


def _txt(*strings: str) -> _Record:
    return _Record(" ".join(f'"{s}"' for s in strings), [s.encode() for s in strings])


def _lookup(domain: str, query_type: str = "A") -> Set[str]:
    return {"192.0.2.1"} if domain in REGISTERED_DOMAINS else set()


class DnsUnregisteredDomainsTest(unittest.TestCase):
    module: DnsUnregisteredDomains

    @classmethod
    def setUpClass(cls) -> None:
        cls.module = DnsUnregisteredDomains(config=ConfigMock(), backend=MagicMock(), db=MagicMock())  # type: ignore[no-untyped-call]

    def _scan(
        self,
        records: Dict[str, List[_Record]],
        lookup: Any = _lookup,
        whois: Any = None,
        payload_persistent: Optional[Dict[str, Any]] = None,
    ) -> Any:
        task = Task(
            {"type": TaskType.DOMAIN},
            payload={"domain": "scanned-example.pl"},
            payload_persistent=payload_persistent or {},
        )
        whois_mock = MagicMock(side_effect=whois) if isinstance(whois, Exception) else MagicMock(return_value=whois)
        with (
            patch(
                "artemis.modules.dns_unregistered_domains._resolve",
                side_effect=lambda domain, record_type: records.get(record_type, []),
            ),
            patch("artemis.modules.dns_unregistered_domains.lookup", side_effect=lookup) as lookup_mock,
            patch("artemis.modules.dns_unregistered_domains.perform_whois", whois_mock),
            patch.object(self.module, "save_task_result") as save_task_result,
        ):
            self.module.run(task)
        self.lookup_mock = lookup_mock
        self.whois_mock = whois_mock
        return save_task_result.call_args.kwargs if save_task_result.called else None

    def test_ns_under_unregistered_domain_is_reported(self) -> None:
        result = self._scan({"NS": [_Record("ns1.registered-example.pl."), _Record("ns2.unregistered-dns.pl.")]})
        self.assertEqual(result["status"], TaskStatus.INTERESTING)
        self.assertEqual(
            result["data"],
            [
                {
                    "domain": "scanned-example.pl",
                    "unregistered_domain": "unregistered-dns.pl",
                    "record_type": "NS",
                    "host": "ns2.unregistered-dns.pl",
                }
            ],
        )
        self.assertEqual(
            result["status_reason"],
            "NS record of scanned-example.pl points to ns2.unregistered-dns.pl, and unregistered-dns.pl is not registered",
        )

    def test_mx_under_unregistered_domain_is_reported(self) -> None:
        result = self._scan({"MX": [_Record("10 mx.registered-example.pl."), _Record("20 MX.Unregistered-Mail.pl.")]})
        self.assertEqual(
            [(item["record_type"], item["host"]) for item in result["data"]], [("MX", "mx.unregistered-mail.pl")]
        )

    def test_null_mx_is_skipped(self) -> None:
        result = self._scan({"MX": [_Record("0 .")]})
        self.assertEqual(result["status"], TaskStatus.OK)
        self.lookup_mock.assert_not_called()

    def test_spf_terms_naming_unregistered_domains_are_reported(self) -> None:
        spf = (
            "v=spf1 include:_spf.registered-example.pl include:_spf.unregistered-a.pl a:mail.unregistered-b.pl/24 ~all"
        )
        result = self._scan({"TXT": [_txt("google-site-verification=abc"), _txt(spf[:40], spf[40:])]})
        self.assertEqual(
            [(item["record_type"], item["host"], item["spf_term"]) for item in result["data"]],
            [
                ("SPF", "_spf.unregistered-a.pl", "include:_spf.unregistered-a.pl"),
                ("SPF", "mail.unregistered-b.pl", "a:mail.unregistered-b.pl"),
            ],
        )
        self.assertEqual(
            [item["unregistered_domain"] for item in result["data"]], ["unregistered-a.pl", "unregistered-b.pl"]
        )

    def test_hosts_under_the_scanned_domain_are_not_checked(self) -> None:
        result = self._scan(
            {
                "NS": [_Record("ns1.scanned-example.pl.")],
                "MX": [_Record("10 mx.sub.scanned-example.pl.")],
                "TXT": [_txt("v=spf1 a:scanned-example.pl include:_spf.scanned-example.pl -all")],
            }
        )
        self.assertEqual(result["status"], TaskStatus.OK)
        self.lookup_mock.assert_not_called()
        self.whois_mock.assert_not_called()

    def test_registered_domain_is_not_reported_and_whois_is_not_asked(self) -> None:
        result = self._scan({"NS": [_Record("ns1.registered-example.pl.")]})
        self.assertEqual(result["status"], TaskStatus.OK)
        self.whois_mock.assert_not_called()

    def test_domain_found_in_whois_is_not_reported(self) -> None:
        result = self._scan({"NS": [_Record("ns1.not-delegated.pl.")]}, whois=MagicMock())
        self.assertEqual(result["status"], TaskStatus.OK)

    def test_whois_error_is_not_reported(self) -> None:
        result = self._scan({"NS": [_Record("ns1.unregistered-dns.pl.")]}, whois=RuntimeError("whois failed"))
        self.assertEqual(result["status"], TaskStatus.OK)

    def test_whois_quota_is_raised(self) -> None:
        with self.assertRaises(WhoisQuotaExceeded):
            self._scan({"NS": [_Record("ns1.unregistered-dns.pl.")]}, whois=WhoisQuotaExceeded())

    def test_dns_error_falls_back_to_whois(self) -> None:
        def lookup(domain: str, query_type: str = "A") -> Set[str]:
            raise ResolutionException("SERVFAIL")

        result = self._scan({"NS": [_Record("ns1.lame-dns.pl.")]}, lookup=lookup)
        self.assertEqual([item["unregistered_domain"] for item in result["data"]], ["lame-dns.pl"])

    def test_each_domain_is_checked_once(self) -> None:
        result = self._scan(
            {
                "NS": [_Record("ns1.unregistered-dns.pl."), _Record("ns2.unregistered-dns.pl.")],
                "MX": [_Record("10 mx.unregistered-dns.pl.")],
            }
        )
        self.assertEqual(len(result["data"]), 3)
        self.whois_mock.assert_called_once()

    def test_domains_from_ip_ranges_are_skipped(self) -> None:
        result = self._scan(
            {"NS": [_Record("ns1.unregistered-dns.pl.")]}, payload_persistent={"original_ip_range": "192.0.2.0/24"}
        )
        self.assertIsNone(result)


class SpfDomainTermsTest(unittest.TestCase):
    def test_terms(self) -> None:
        self.assertEqual(
            spf_domain_terms(
                "v=spf1 ip4:192.0.2.0/24 +include:A.example.com -a:b.example.com/24 mx:c.example.com//64 "
                "?exists:d.example.com redirect=e.example.com. ptr:f.example.com mx a ~all"
            ),
            [
                "include:a.example.com",
                "a:b.example.com",
                "mx:c.example.com",
                "exists:d.example.com",
                "redirect=e.example.com",
                "ptr:f.example.com",
            ],
        )

    def test_macros_and_non_spf_records_are_skipped(self) -> None:
        self.assertEqual(spf_domain_terms("v=spf1 exists:%{i}._spf.example.com include:example -all"), [])
        self.assertEqual(spf_domain_terms("v=spf10 include:example.com"), [])
        self.assertEqual(spf_domain_terms("verification include:example.com"), [])


class DnsUnregisteredDomainsReporterTest(unittest.TestCase):
    def _task_result(self, receiver: str, result: Any) -> Dict[str, Any]:
        return {
            "created_at": None,
            "headers": {"receiver": receiver},
            "payload": {"domain": "scanned-example.pl", "last_domain": "scanned-example.pl"},
            "payload_persistent": {"original_domain": "scanned-example.pl"},
            "status": "INTERESTING",
            "result": result,
        }

    def test_reports(self) -> None:
        item = {
            "domain": "scanned-example.pl",
            "unregistered_domain": "unregistered-a.pl",
            "record_type": "SPF",
            "host": "_spf.unregistered-a.pl",
            "spf_term": "include:_spf.unregistered-a.pl",
        }
        (report,) = DnsUnregisteredDomainsReporter.create_reports(
            self._task_result("dns_unregistered_domains", [item]), Language.en_US  # type: ignore[attr-defined]
        )
        self.assertEqual(report.target, "scanned-example.pl")
        self.assertEqual(report.report_type, "dns_record_unregistered_domain")
        self.assertEqual(
            report.additional_data,
            {
                "record_type": "SPF",
                "host": "_spf.unregistered-a.pl",
                "unregistered_domain": "unregistered-a.pl",
                "spf_term": "include:_spf.unregistered-a.pl",
            },
        )

    def test_other_receivers_are_ignored(self) -> None:
        self.assertEqual(
            DnsUnregisteredDomainsReporter.create_reports(
                self._task_result("mail_dns_scanner", []), Language.en_US  # type: ignore[attr-defined]
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
