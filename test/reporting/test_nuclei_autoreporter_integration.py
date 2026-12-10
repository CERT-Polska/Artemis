import urllib.parse
from test.base import BaseReportingTest
from unittest.mock import patch

from artemis.binds import TaskType
from artemis.modules.nuclei import Nuclei
from artemis.modules.runtime_configuration.nuclei_configuration import SeverityThreshold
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
            "nuclei-module", "test-dast-vuln-app", 5000, filter={"type": TaskType.NUCLEI_TARGET}
        )
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore
        count = 0
        for report in reports:
            if "lfi" in report.additional_data["template_name"]:
                count += 1
        self.assertEqual(count, 1)

    def test_dast_matched_at_url_is_minimized(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "test-dast-vuln-app", 5000, filter={"type": TaskType.NUCLEI_TARGET}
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
            "nuclei-module", "test-redirect-reflect-app", 5000, filter={"type": TaskType.NUCLEI_TARGET}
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
            r"http://test-redirect-reflect-app:5000 under /\?[^=&\s]+=%27%3E%22%3Csvg",
        )


class NucleiHardcodedPortIntegrationTest(BaseReportingTest):
    karton_class = Nuclei  # type: ignore

    def setUp(self) -> None:
        self.template_patcher = patch(
            "artemis.config.Config.Modules.Nuclei.OVERRIDE_STANDARD_NUCLEI_TEMPLATES_TO_RUN",
            [
                "http/cves/2018/CVE-2018-8024.yaml",
                "network/exposures/exposed-redis.yaml",
            ],
        )
        self.template_patcher.start()
        self.addCleanup(self.template_patcher.stop)

        self.severity_patcher = patch(
            "artemis.config.Config.Modules.Nuclei.NUCLEI_SEVERITY_THRESHOLD",
            SeverityThreshold.MEDIUM_AND_ABOVE,
        )
        self.severity_patcher.start()
        self.addCleanup(self.severity_patcher.stop)

        return super().setUp()

    def test_http_template_with_hardcoded_port_and_path(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "test-spark-ui-mock", 80, filter={"type": TaskType.NUCLEI_TARGET}
        )
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        spark_reports = [
            r for r in reports if r.additional_data["template_name"] == "http/cves/2018/CVE-2018-8024.yaml"
        ]
        self.assertEqual(len(spark_reports), 1)
        report = spark_reports[0]

        self.assertEqual(report.target, "http://test-spark-ui-mock:4040")
        self.assertTrue(report.additional_data["matched_at"].startswith("http://test-spark-ui-mock:4040/jobs/"))

        self.assertNotIn("alert", report.target)
        self.assertTrue(report.additional_data["path_query_fragment"].startswith("/jobs/"))

        message = self.task_result_to_message(data)
        self.assertIn("http://test-spark-ui-mock:4040", message)
        self.assertNotIn("test-spark-ui-mock:80", message)
        self.assertNotIn("alert", message)

        message_full_poc = self.task_result_to_message(data, custom_template_arguments={"always_show_full_poc": True})
        self.assertIn("http://test-spark-ui-mock:4040 under /jobs/", " ".join(message_full_poc.split()))
        self.assertIn("alert", message_full_poc)

    def test_tcp_template_port_and_protocol(self) -> None:
        data = self.obtain_http_task_result(
            "nuclei-module", "test-unauth-redis", 80, filter={"type": TaskType.NUCLEI_TARGET}
        )
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        redis_reports = [
            r for r in reports if r.additional_data["template_name"] == "network/exposures/exposed-redis.yaml"
        ]
        self.assertEqual(len(redis_reports), 1)

        self.assertEqual(redis_reports[0].target, "redis://test-unauth-redis:6379")
