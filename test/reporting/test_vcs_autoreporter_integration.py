from pathlib import Path
from test.base import BaseReportingTest

from artemis.modules.vcs import VCSScanner
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result


class VCSAutoreporterIntegrationTest(BaseReportingTest):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = VCSScanner  # type: ignore

    def test_vcs_autoreporter(self) -> None:
        if not (Path(__file__).parent.parent / "data/svn/.svn/wc.db").is_file():
            self.fail(
                "test/data/svn/.svn/wc.db missing (gitignored fixture) - create it first: python3 test/data/svn/generate_wc_db.py"
            )

        data = self.obtain_http_task_result("vcs", "test-service-with-exposed-vcs")
        self.assertEqual(data["result"]["findings"], {"svn": {}, "git": {}})
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        # The remotes are not fetchable, so both repos get reported as non-public.
        self.assertEqual(len(reports), 2)
        self.assertEqual(set(report.report_type for report in reports), {"exposed_version_control_folder"})
        self.assertEqual(reports[0].target, "http://test-service-with-exposed-vcs:80/.svn/wc.db")
        self.assertEqual(reports[1].target, "http://test-service-with-exposed-vcs:80/.git/config")

        message = self.task_result_to_message(data)
        self.assertIn("http://test-service-with-exposed-vcs:80/.git/config", message)
        self.assertIn("http://test-service-with-exposed-vcs:80/.svn/wc.db", message)
