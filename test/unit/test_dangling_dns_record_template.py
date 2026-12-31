import datetime
import json
import tempfile
import unittest
from pathlib import Path
from typing import List

from jinja2 import Environment, Template

from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.templating import build_message_template
from artemis.reporting.export.main import create_environment
from artemis.reporting.export.translations import install_translations

LIMIT_NOTE = "limited to 5"


def _report(report_type: str, target: str) -> Report:
    additional_data = {}
    if report_type == "closed_wordpress_plugin":
        additional_data = {"slug": target.rsplit("/", 1)[-1]}
    elif report_type == "dangling_dns_record":
        additional_data = {
            "message_en": "The defined domain has CNAME record configured but the CNAME does not resolve.",
            "target": "gone.azurewebsites.net",
        }
    return Report(
        top_level_target="example.com",
        target=target,
        report_type=ReportType(report_type),
        additional_data=additional_data,
        timestamp=datetime.datetime(2026, 12, 1),
    )


class DanglingDnsRecordTemplateTest(unittest.TestCase):
    environment: Environment
    template: Template

    @classmethod
    def setUpClass(cls) -> None:
        cls.environment = create_environment()
        with tempfile.TemporaryDirectory() as directory:
            install_translations(Language("en_US"), cls.environment, Path(directory) / "t.po", Path(directory) / "t.mo")
        cls.template = cls.environment.from_string(build_message_template())

    def _render(self, reports: List[Report]) -> str:
        # Same ordering and JSON round-trip as build_export_data / export main.
        reports = sorted(reports, key=lambda r: (r.report_type, r.target))
        data = json.loads(
            json.dumps(
                {
                    "custom_template_arguments": {},
                    "top_level_target": "example.com",
                    "top_level_target_is_domain": True,
                    "contains_type": sorted({r.report_type for r in reports}),
                    "reports": [r.__dict__ for r in reports],
                    "assets": [],
                },
                default=str,
            )
        )
        return self.template.render({"data": data})

    def test_earlier_reports_do_not_hide_dangling_records(self) -> None:
        reports = [_report("closed_wordpress_plugin", f"http://198.51.100.10/plugin-{i}") for i in range(5)]
        reports += [_report("dangling_dns_record", f"sub{i}.example.com") for i in range(2)]

        html = self._render(reports)

        self.assertIn("sub0.example.com", html)
        self.assertIn("sub1.example.com", html)
        self.assertNotIn(LIMIT_NOTE, html)

    def test_dangling_records_limited_to_five(self) -> None:
        html = self._render([_report("dangling_dns_record", f"sub{i}.example.com") for i in range(6)])

        self.assertEqual(sum(f"sub{i}.example.com" in html for i in range(6)), 5)
        self.assertIn(LIMIT_NOTE, html)

    def test_later_reports_do_not_trigger_limit_note(self) -> None:
        reports = [_report("dangling_dns_record", "sub0.example.com")]
        reports += [_report("exposed_sql_dump", f"https://example.com/backup{i}.sql") for i in range(6)]

        html = self._render(reports)

        self.assertIn("sub0.example.com", html)
        self.assertNotIn(LIMIT_NOTE, html)


if __name__ == "__main__":
    unittest.main()
