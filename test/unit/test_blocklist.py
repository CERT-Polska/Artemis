import datetime
import ipaddress
import os
import tempfile
import unittest

from artemis.blocklist import (
    BlocklistItem,
    BlocklistMode,
    blocklist_reports,
    load_blocklist,
    should_block_scanning,
)
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType


class LoadBlocklistTest(unittest.TestCase):
    def _load(self, content: str) -> list[BlocklistItem]:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write(content)
        try:
            return load_blocklist(f.name)
        finally:
            os.unlink(f.name)

    def test_until_unquoted_date(self) -> None:
        (item,) = self._load("- mode: block_scanning_and_reporting\n  until: 2024-01-09\n")
        self.assertEqual(item.until, datetime.datetime(2024, 1, 9))

    def test_until_quoted_date(self) -> None:
        (item,) = self._load("- mode: block_scanning_and_reporting\n  until: '2024-01-09'\n")
        self.assertEqual(item.until, datetime.datetime(2024, 1, 9))

    def test_until_null(self) -> None:
        (item,) = self._load("- mode: block_scanning_and_reporting\n  until: null\n")
        self.assertIsNone(item.until)

    def test_until_unquoted_date_expiry(self) -> None:
        (item,) = self._load("- mode: block_scanning_and_reporting\n  until: 2023-01-09\n")
        self.assertEqual(should_block_scanning("domain.com", "1.1.1.1", "nuclei", [item]), False)

    def test_idn_domain_unicode_and_punycode_forms(self) -> None:
        for rule_domain in ["żabka.pl", "xn--abka-99a.pl"]:
            (item,) = self._load(f"- mode: block_scanning_and_reporting\n  domain_and_subdomains: {rule_domain}\n")
            for domain in ["żabka.pl", "xn--abka-99a.pl", "www.żabka.pl", "www.xn--abka-99a.pl"]:
                self.assertEqual(should_block_scanning(domain, None, "nuclei", [item]), True, (rule_domain, domain))
            self.assertEqual(should_block_scanning("zabka.pl", None, "nuclei", [item]), False)

            report = Report(
                target="http://żabka.pl/",
                top_level_target="xn--abka-99a.pl",
                last_domain="żabka.pl",
                report_type=ReportType("exposed_configuration_file"),
                additional_data={},
            )
            self.assertEqual(blocklist_reports([report], [item]), [])

    def test_idn_domain_regex_and_invalid_idna(self) -> None:
        (item,) = self._load("- mode: block_scanning_and_reporting\n  domain_regex: '.*żabka\\.pl'\n")
        self.assertEqual(should_block_scanning("www.żabka.pl", None, "nuclei", [item]), True)
        # Passes is_domain(), but is rejected by IDNA 2008.
        self.assertEqual(should_block_scanning("☃.net", None, "nuclei", [item]), False)

    def test_idn_domain_regex_in_either_form_and_labels_idna_rejects(self) -> None:
        for regex in [".*żabka\\.pl", ".*xn--abka-99a\\.pl"]:
            (item,) = self._load(f"- mode: block_scanning_and_reporting\n  domain_regex: '{regex}'\n")
            for domain in ["www.żabka.pl", "www.xn--abka-99a.pl"]:
                self.assertEqual(should_block_scanning(domain, None, "nuclei", [item]), True, (regex, domain))

        # A rule naming a label that IDNA 2008 rejects loads, and still matches that name.
        (item,) = self._load("- mode: block_scanning_and_reporting\n  domain_and_subdomains: ☃.net\n")
        self.assertEqual(should_block_scanning("www.☃.net", None, "nuclei", [item]), True)
        self.assertEqual(should_block_scanning("example.net", None, "nuclei", [item]), False)

        # Such a label in a subdomain does not stop the rest of the name from being normalized.
        (item,) = self._load("- mode: block_scanning_and_reporting\n  domain_and_subdomains: żabka.pl\n")
        self.assertEqual(should_block_scanning("☃.żabka.pl", None, "nuclei", [item]), True)


class ScanningBlocklistTest(unittest.TestCase):
    def test_ip_range_matching(self) -> None:
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            ip_range=ipaddress.ip_network("1.1.1.1/32", strict=False),
        )
        self.assertEqual(should_block_scanning(None, "1.1.1.2", "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning(None, "1.1.1.1", "karton-name", [blocklist_item1]), True)

    def test_domain_regex_matching(self) -> None:
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            domain_regex="server[0-9].example.com",
        )
        self.assertEqual(should_block_scanning("server1.com", None, "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning("server1.example.com", None, "karton-name", [blocklist_item1]), True)
        self.assertEqual(should_block_scanning("server12.example.com", None, "karton-name", [blocklist_item1]), False)

    def test_domain_only_matching(self) -> None:
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            domain_only="example.com",
        )
        self.assertEqual(should_block_scanning("other.com", None, "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning("example.com", None, "karton-name", [blocklist_item1]), True)
        self.assertEqual(should_block_scanning("www.example.com", None, "karton-name", [blocklist_item1]), False)

    def test_domain_matching(self) -> None:
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            domain_and_subdomains="example.com",
            allow_domains_and_subdomains=["shop.example.com"],
        )
        self.assertEqual(should_block_scanning("other.com", None, "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning("example.com", None, "karton-name", [blocklist_item1]), True)
        self.assertEqual(should_block_scanning("www.example.com", None, "karton-name", [blocklist_item1]), True)
        self.assertEqual(should_block_scanning("shop.example.com", None, "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning("www.shop.example.com", None, "karton-name", [blocklist_item1]), False)

    def test_subdomain_matching(self) -> None:
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            subdomains="example.com",
            allow_domains_and_subdomains=["shop.example.com"],
        )
        self.assertEqual(should_block_scanning("other.com", None, "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning("example.com", None, "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning("www.example.com", None, "karton-name", [blocklist_item1]), True)
        self.assertEqual(should_block_scanning("shop.example.com", None, "karton-name", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning("www.shop.example.com", None, "karton-name", [blocklist_item1]), False)

    def test_karton_name_matching(self) -> None:
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            karton_name="bruter",
        )
        self.assertEqual(should_block_scanning(None, None, "nuclei", [blocklist_item1]), False)
        self.assertEqual(should_block_scanning(None, None, "bruter", [blocklist_item1]), True)

    def test_expiry(self) -> None:
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            until=datetime.datetime(2023, 1, 9),
        )
        self.assertEqual(should_block_scanning("domain.com", "1.1.1.1", "nuclei", [blocklist_item1]), False)
        blocklist_item2 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            until=datetime.datetime(2999, 1, 9),
        )
        self.assertEqual(should_block_scanning("domain.com", "1.1.1.1", "nuclei", [blocklist_item2]), True)


class ReportBlocklistTest(unittest.TestCase):
    def test_target_matching(self) -> None:
        report1 = Report(
            target="http://example.com/url1/",
            report_type=ReportType("exposed_configuration_file"),
            top_level_target="example.com",
            additional_data={},
        )
        report2 = Report(
            target="http://example.com/url2/",
            report_type=ReportType("exposed_configuration_file"),
            top_level_target="example.com",
            additional_data={},
        )
        blocklist_item = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING, report_target_should_contain="/url1"
        )
        self.assertEqual(blocklist_reports([report1, report2], [blocklist_item]), [report2])

    def test_ip_range_matching(self) -> None:
        report1 = Report(
            target="http://example.com/",
            target_ip="1.1.1.1",
            target_ip_checked=True,
            report_type=ReportType("exposed_configuration_file"),
            top_level_target="example.com",
            additional_data={},
        )
        report2 = Report(
            target="http://example.com/",
            target_ip="1.1.1.2",
            target_ip_checked=True,
            report_type=ReportType("exposed_configuration_file"),
            top_level_target="example.com",
            additional_data={},
        )
        blocklist_item1 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            ip_range=ipaddress.ip_network("1.1.1.1/32", strict=False),
        )
        self.assertEqual(blocklist_reports([report1, report2], [blocklist_item1]), [report2])
        blocklist_item2 = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            ip_range=ipaddress.ip_network("1.0.0.0/8", strict=False),
        )
        self.assertEqual(blocklist_reports([report1, report2], [blocklist_item2]), [])

    def test_domain_matching(self) -> None:
        report1 = Report(
            target="http://example.com/",
            top_level_target="example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        report2 = Report(
            target="http://ftp.example.com/",
            top_level_target="ftp.example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        blocklist_item = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            domain_only="example.com",
        )
        self.assertEqual(blocklist_reports([report1, report2], [blocklist_item]), [report2])

        report1 = Report(
            target="http://example.com/",
            top_level_target="www.example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        report2 = Report(
            target="http://example.com/",
            top_level_target="ftp.example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        blocklist_item = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            domain_and_subdomains="www.example.com",
        )
        self.assertEqual(blocklist_reports([report1, report2], [blocklist_item]), [report2])

        report1 = Report(
            target="http://example.com/",
            last_domain="www.example.com",
            top_level_target="example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        report2 = Report(
            target="http://example.com/",
            last_domain="ftp.example.com",
            top_level_target="example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        report3 = Report(
            target="http://example.com/",
            last_domain="shop.www.example.com",
            top_level_target="example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        blocklist_item = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            domain_and_subdomains="www.example.com",
            allow_domains_and_subdomains=["shop.www.example.com"],
        )
        self.assertEqual(blocklist_reports([report1, report2, report3], [blocklist_item]), [report2, report3])

    def test_report_type_matching(self) -> None:
        report1 = Report(
            target="example.com",
            top_level_target="www.example.com",
            report_type=ReportType("zone_transfer_possible"),
            additional_data={},
        )
        report2 = Report(
            target="http://example.com/",
            top_level_target="ftp.example.com",
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        blocklist_item = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            report_type=ReportType("zone_transfer_possible"),
        )
        self.assertEqual(blocklist_reports([report1, report2], [blocklist_item]), [report2])

    def test_expiry(self) -> None:
        report1 = Report(
            target="http://example.com/1",
            top_level_target="example.com",
            timestamp=datetime.datetime(2023, 1, 1),
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        report2 = Report(
            target="http://example.com/2",
            top_level_target="example.com",
            timestamp=datetime.datetime(2023, 1, 10),
            report_type=ReportType("exposed_configuration_file"),
            additional_data={},
        )
        blocklist_item = BlocklistItem(
            mode=BlocklistMode.BLOCK_SCANNING_AND_REPORTING,
            report_type=ReportType("exposed_configuration_file"),
            until=datetime.datetime(2023, 1, 9),
        )
        self.assertEqual(blocklist_reports([report1, report2], [blocklist_item]), [report2])
