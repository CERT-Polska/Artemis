import datetime
from unittest import TestCase

from artemis.config import Config
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.export.deduplication import deduplicate_reports
from artemis.reporting.severity import Severity, get_severity


class ReminderSeverityTest(TestCase):
    def test_interval_follows_report_severity(self) -> None:
        # technology_cve_found is "medium" in SEVERITY_MAP, but a CVSS 9.8 finding is high
        now = datetime.datetime(2026, 12, 15)
        days_ago = Config.Reporting.MIN_DAYS_BETWEEN_REMINDERS__SEVERITY_HIGH + 1

        def report(timestamp: datetime.datetime) -> Report:
            return Report(
                top_level_target="example.com",
                target="https://198.51.100.10:443/",
                report_type=ReportType("technology_cve_found"),
                additional_data={"technology_name": "nginx", "technology_version": "1.0", "max_cvss": 9.8},
                timestamp=timestamp,
            )

        reminders = deduplicate_reports([report(now - datetime.timedelta(days=days_ago))], [report(now)])
        self.assertEqual(len(reminders), 1)

    def test_unscored_cve_keeps_medium_interval(self) -> None:
        now = datetime.datetime(2026, 12, 15)
        days_ago = Config.Reporting.MIN_DAYS_BETWEEN_REMINDERS__SEVERITY_MEDIUM + 1

        def report(timestamp: datetime.datetime) -> Report:
            return Report(
                top_level_target="example.com",
                target="https://198.51.100.10:443/",
                report_type=ReportType("technology_cve_found"),
                additional_data={"technology_name": "nginx", "technology_version": "1.0", "max_cvss": None},
                timestamp=timestamp,
            )

        reminders = deduplicate_reports([report(now - datetime.timedelta(days=days_ago))], [report(now)])
        self.assertEqual(len(reminders), 1)

    def test_unscored_wordpress_plugin_cve_is_medium(self) -> None:
        def severity(cves: list[dict[str, float | None]]) -> Severity:
            return get_severity(
                Report(
                    top_level_target="example.com",
                    target="https://example.com/",
                    report_type=ReportType("wordpress_outdated_plugin_theme"),
                    additional_data={"cves": cves},
                    timestamp=datetime.datetime(2026, 12, 15),
                )
            )

        self.assertEqual(severity([{"cvss": None}]), Severity.MEDIUM)
        self.assertEqual(severity([{"cvss": None}, {"cvss": 3.1}]), Severity.LOW)
