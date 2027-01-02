import datetime
import unittest
from typing import List

from artemis.reporting.base.report import Report
from artemis.reporting.export.deduplication import deduplicate_reports
from artemis.reporting.modules.directory_index.reporter import DirectoryIndexReporter
from artemis.reporting.utils import add_port_to_url


def _reports(top_level_target: str, url: str, days_ago: int = 0) -> List[Report]:
    return [
        Report(
            top_level_target=top_level_target,
            target=add_port_to_url(url),
            report_type=DirectoryIndexReporter.DIRECTORY_INDEX,
            additional_data={"score": 0},
            timestamp=datetime.datetime.now() - datetime.timedelta(days=days_ago),
            target_ip=None,
            target_ip_checked=True,
        )
    ]


def _targets(reports: List[Report]) -> List[str]:
    return sorted(report.target for report in reports)


class DirectoryIndexReportDeduplicationTest(unittest.TestCase):
    def test_different_path_style_buckets_are_not_deduplicated(self) -> None:
        for host in ["storage.googleapis.com", "s3.amazonaws.com", "s3.eu-central-1.amazonaws.com"]:
            with self.subTest(host=host):
                first = _reports("city-a.pl", f"https://{host}/city-a-backups/")
                second = _reports("hospital-b.pl", f"https://{host}/hospital-b-scans/")

                self.assertEqual(len(deduplicate_reports([], first + second)), 2)
                # A report about another bucket on the same host must not block this one.
                self.assertEqual(
                    _targets(deduplicate_reports(_reports("city-a.pl", f"https://{host}/city-a-backups/", 3), second)),
                    [f"https://{host}:443/hospital-b-scans/"],
                )

    def test_same_path_style_bucket_is_deduplicated(self) -> None:
        reports = _reports("city-a.pl", "https://storage.googleapis.com/shared-bucket/") + _reports(
            "hospital-b.pl", "https://storage.googleapis.com/shared-bucket/files/"
        )
        self.assertEqual(len(deduplicate_reports([], reports)), 1)

    def test_other_hosts_are_deduplicated_by_host(self) -> None:
        for host in ["city-a-backups.storage.googleapis.com", "example.com"]:
            with self.subTest(host=host):
                reports = _reports("city-a.pl", f"https://{host}/backup/") + _reports(
                    "city-a.pl", f"https://{host}/tmp/"
                )
                self.assertEqual(len(deduplicate_reports([], reports)), 1)


if __name__ == "__main__":
    unittest.main()
