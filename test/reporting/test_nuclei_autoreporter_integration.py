import urllib.parse
from test.base import BaseReportingTest
from unittest.mock import patch

from artemis.binds import TaskType
from artemis.modules.nuclei import Nuclei
from artemis.reporting.base.asset import Asset
from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import (
    assets_from_task_result,
    reports_from_task_result,
)


class NucleiAutoreporterIntegrationTest(BaseReportingTest):
    karton_class = Nuclei  # type: ignore

    def setUp(self) -> None:
        # list of templates used in tests
        self.patcher = patch(
            "artemis.config.Config.Modules.Nuclei.OVERRIDE_STANDARD_NUCLEI_TEMPLATES_TO_RUN",
            [
                "http/exposed-panels/phpmyadmin-panel.yaml",
                "http/exposed-panels/wordpress-login.yaml",
                "dast/vulnerabilities/lfi/lfi-keyed.yaml",
                "dast/vulnerabilities/lfi/linux-lfi-fuzz.yaml",
                "dast/vulnerabilities/lfi/windows-lfi-fuzz.yaml",
                "http/vulnerabilities/generic/top-xss-params.yaml",
            ],
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        return super().setUp()

    def test_reporting(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "test-phpmyadmin-easy-password", filter={"type": TaskType.NUCLEI_TARGET}
        )
        message = self.task_result_to_message(data)
        self.assertIn(
            "The following addresses contain login panels, analytics services, management panels etc.", message
        )
        self.assertIn("http://test-phpmyadmin-easy-password:80: phpMyAdmin panel was detected.", message)

    def test_asset_discovery(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "test-old-wordpress", filter={"type": TaskType.NUCLEI_TARGET}
        )
        message = self.task_result_to_message(data)
        # this should not be reported as WordPress panel detection template is skipped from reporting (but not from running)
        self.assertNotIn("wp-login.php", message)
        assets = assets_from_task_result(data)
        self.assertEqual(
            assets,
            [
                Asset(
                    asset_type=AssetType.EXPOSED_PANEL,
                    name="http://test-old-wordpress:80/wp-login.php",
                    additional_type="wordpress-login",
                    # Taken from the info.classification.cpe field of the Nuclei template
                    cpe="cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*",
                    original_karton_name=None,
                    last_domain=None,
                )
            ],
        )

    def test_report_one_lfi_template(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "dast-vuln-app.test", 5000, filter={"type": TaskType.NUCLEI_TARGET}
        )
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore
        count = 0
        for report in reports:
            if "lfi" in report.additional_data["template_name"]:
                count += 1
        self.assertEqual(count, 1)

    def test_dast_matched_at_url_is_minimized(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "dast-vuln-app.test", 5000, filter={"type": TaskType.NUCLEI_TARGET}
        )
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        dast_reports = [
            r for r in reports if r.additional_data.get("matched_at") and "?" in r.additional_data["matched_at"]
        ]

        self.assertGreater(len(dast_reports), 0, "Expected at least one DAST report with a query-string URL")

        for report in dast_reports:
            matched_at = report.additional_data["matched_at"]
            params = urllib.parse.parse_qs(urllib.parse.urlparse(matched_at).query)
            self.assertLessEqual(
                len(params),
                1,
                f"matched_at URL was not minimized (has {len(params)} params): {matched_at}",
            )

    def test_path_overridden_from_request_when_matched_at_redirects(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "redirect-reflect-app.test", 5000, filter={"type": TaskType.NUCLEI_TARGET}
        )
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        xss_reports = [r for r in reports if r.additional_data.get("matched_at")]
        self.assertGreater(len(xss_reports), 0, "Expected at least one finding against the redirect-reflect app")

        for report in xss_reports:
            matched_at = report.additional_data["matched_at"]
            path_query_fragment = report.additional_data["path_query_fragment"]

            matched_at_parsed = urllib.parse.urlparse(matched_at)
            pqf_parsed = urllib.parse.urlparse(path_query_fragment)

            self.assertEqual(matched_at_parsed.path, "/search")
            self.assertEqual(pqf_parsed.path, "/")
            self.assertEqual(pqf_parsed.query, matched_at_parsed.query)

        message = self.task_result_to_message(data, custom_template_arguments={"always_show_full_poc": True})
        self.assertRegex(
            " ".join(message.split()),
            # The parameter name depends on which XSS template matched first (some names contain hyphens).
            r"http://redirect-reflect-app\.test:5000 under /\?[^=&\s]+=%27%3E%22%3Csvg",
        )

    def test_ollama_without_auth_reported_on_its_port(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "ollama-without-auth.test", filter={"type": TaskType.NUCLEI_TARGET}
        )
        reports = reports_from_task_result(data, Language.pl_PL)  # type: ignore
        (report,) = [r for r in reports if r.additional_data["template_name"] == "group:ollama-without-authentication"]
        self.assertEqual(report.target, "http://ollama-without-auth.test:11434/")
        self.assertEqual(report.additional_data["severity"], "high")
        self.assertTrue(
            report.additional_data["description_translated"].startswith(
                "Wykryto serwer Ollama dostępny bez uwierzytelniania."
            )
        )
