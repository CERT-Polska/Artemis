import datetime
from typing import Any, Dict, List
from unittest import TestCase

from artemis.binds import Service, TaskType
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result


def _task_result(problems: List[str]) -> Dict[str, Any]:
    return {
        "created_at": datetime.datetime(2026, 12, 1),
        "target_string": "http://example.com:80",
        "headers": {"receiver": "humble", "type": TaskType.SERVICE.value, "service": Service.HTTP.value},
        "payload": {"host": "example.com", "port": 80},
        "payload_persistent": {"original_domain": "example.com"},
        "status": "INTERESTING",
        "result": {"message_data": [{"category": "Missing http security headers", "problems": problems}]},
    }


class HumbleReportsTest(TestCase):
    def test_only_important_headers_are_reported(self) -> None:
        (report,) = reports_from_task_result(
            _task_result(["Clear-Site-Data", "Content-Security-Policy"]), Language.en_US  # type: ignore
        )
        self.assertEqual(
            report.additional_data["message_data"],
            [{"category": "Missing http security headers", "problems": ["Content-Security-Policy"]}],
        )

    def test_no_report_if_no_important_header_is_missing(self) -> None:
        self.assertEqual(
            reports_from_task_result(_task_result(["Clear-Site-Data"]), Language.en_US), []  # type: ignore
        )
