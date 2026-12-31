import datetime
from test.base import BaseReportingTest
from typing import Any, Dict, List
from unittest import TestCase

from artemis.binds import Service, TaskType
from artemis.modules.humble import Humble
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result
from artemis.reporting.modules.humble.reporter import HumbleReporter


def _task_result(message_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "created_at": datetime.datetime(2026, 12, 1),
        "target_string": "http://example.com:80",
        "headers": {"receiver": "humble", "type": TaskType.SERVICE.value, "service": Service.HTTP.value},
        "payload": {"host": "example.com", "port": 80},
        "payload_persistent": {"original_domain": "example.com"},
        "status": "INTERESTING",
        "result": {"message_data": message_data},
    }


class HumbleReportsTest(TestCase):
    def test_only_important_headers_are_reported(self) -> None:
        (report,) = reports_from_task_result(
            _task_result(
                [
                    {
                        "category": "Missing http security headers",
                        "problems": ["Clear-Site-Data", "X-Content-Type-Options", "Content-Security-Policy"],
                    },
                    # The module used to save other sections as well
                    {"category": "Enabled http security headers", "problems": ["Strict-Transport-Security"]},
                ]
            ),
            Language.en_US,  # type: ignore
        )
        self.assertEqual(report.report_type, HumbleReporter.MISSING_SECURITY_HEADERS)
        self.assertEqual(report.target, "http://example.com:80")
        self.assertEqual(report.top_level_target, "example.com")
        self.assertEqual(report.timestamp, datetime.datetime(2026, 12, 1))
        self.assertEqual(
            report.additional_data,
            {
                "message_data": [
                    {
                        "category": "Missing http security headers",
                        "problems": ["Content-Security-Policy", "X-Content-Type-Options"],
                    }
                ]
            },
        )

    def test_no_report_if_no_important_header_is_missing(self) -> None:
        for message_data in [
            [],
            [{"category": "Missing http security headers", "problems": ["Clear-Site-Data"]}],
            [{"category": "Enabled http security headers", "problems": ["Strict-Transport-Security"]}],
        ]:
            with self.subTest(message_data=message_data):
                self.assertEqual(
                    reports_from_task_result(_task_result(message_data), Language.en_US), []  # type: ignore
                )

    def test_no_report_if_module_failed(self) -> None:
        # If a module fails, the traceback is saved as the result
        task_result = {**_task_result([]), "status": "ERROR", "result": "Traceback (most recent call last):"}
        self.assertEqual(reports_from_task_result(task_result, Language.en_US), [])  # type: ignore


class HumbleAutoreporterIntegrationTest(BaseReportingTest):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = Humble  # type: ignore

    def test_message(self) -> None:
        message = self.task_result_to_message(self.obtain_http_task_result("humble", "test-nginx"))

        self.assertIn("We identified that the following security headers are not set correctly:", message)
        self.assertIn(
            "http://test-nginx:80: Missing http security headers: "
            "Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options\n",
            message,
        )
