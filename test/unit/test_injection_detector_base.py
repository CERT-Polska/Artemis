from test.base import ArtemisModuleTestCase
from typing import Any, Dict, List
from unittest.mock import patch

import requests
from karton.core import Task
from karton.core.task import TaskPriority

from artemis.binds import Service, TaskStatus, TaskType
from artemis.http_requests import HTTPResponse
from artemis.modules.base.injection_detector_base import InjectionDetectorBase
from artemis.modules.lfi_detector import LFIDetector, LFIFindings
from artemis.modules.sql_injection_detector import SqlInjectionDetector, Statements


class _DummyInjectionDetector(InjectionDetectorBase):
    identity = "dummy_injection_detector"

    def __init__(self, *args: Any, findings: List[Dict[str, Any]] | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._findings = findings or []

    def scan(self, urls: List[str], task: Task, session: requests.Session) -> List[Dict[str, Any]]:
        return list(self._findings)

    def create_data(self, messages: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {"result": self.deduplicate_messages(messages)}


class InjectionDetectorBaseTestCase(ArtemisModuleTestCase):
    karton_class = _DummyInjectionDetector

    def test_is_url_with_parameters(self) -> None:
        self.assertTrue(InjectionDetectorBase.is_url_with_parameters("http://example.com?id=1"))
        self.assertTrue(InjectionDetectorBase.is_url_with_parameters("http://example.com/page?flag"))
        self.assertFalse(InjectionDetectorBase.is_url_with_parameters("http://example.com/page"))

    def test_create_url_with_batch_payload(self) -> None:
        self.assertEqual(
            InjectionDetectorBase.create_url_with_batch_payload("http://example.com/page", ["a", "b"], "PAYLOAD"),
            "http://example.com/page?a=PAYLOAD&b=PAYLOAD",
        )
        self.assertEqual(
            InjectionDetectorBase.create_url_with_batch_payload("http://example.com/page?x=1", ("a", "b"), "PAYLOAD"),
            "http://example.com/page?x=1&a=PAYLOAD&b=PAYLOAD",
        )

    def test_build_parameters_to_scan_preserves_order_and_deduplicates(self) -> None:
        with (
            patch(
                "artemis.modules.base.injection_detector_base.get_injectable_parameters",
                return_value=["custom_param", "id", "custom_param"],
            ),
            patch("artemis.modules.base.injection_detector_base.URL_PARAMS", ["id", "page"]),
        ):
            params = self.karton.build_parameters_to_scan(TaskPriority.NORMAL, "http://example.com")

        self.assertEqual(params, ["custom_param", "id", "page"])

    def test_minimize_candidates_caps_and_falls_back(self) -> None:
        result = self.karton._minimize_candidates(
            candidates=["a", "b", "c", "d"],
            is_vulnerable=lambda item: item in {"a", "b", "c"},
            max_len=2,
            log_prefix="test",
        )
        self.assertEqual(result, ["a", "b"])

        fallback = self.karton._minimize_candidates(
            candidates=["a", "b"],
            is_vulnerable=lambda _item: False,
            max_len=2,
            log_prefix="test",
        )
        self.assertEqual(fallback, ["a", "b"])

    def test_deduplicate_messages(self) -> None:
        messages = [{"url": "http://a"}, {"url": "http://b"}, {"url": "http://a"}]
        self.assertEqual(
            InjectionDetectorBase.deduplicate_messages(messages),
            [{"url": "http://a"}, {"url": "http://b"}],
        )

    def test_run_saves_ok_and_interesting_results(self) -> None:
        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
            payload={"host": "example.com", "port": 80},
        )
        with patch(
            "artemis.modules.base.injection_detector_base.get_links_to_scan", return_value=["http://example.com"]
        ):
            self.karton._findings = []
            self.karton.run(task)
            self.assertEqual(self.mock_db.save_task_result.call_args.kwargs["status"], TaskStatus.OK)
            self.assertIsNone(self.mock_db.save_task_result.call_args.kwargs["status_reason"])

            self.karton._findings = [{"statement": "Found issue"}, {"statement": "Found issue"}]
            self.karton.run(task)
            self.assertEqual(self.mock_db.save_task_result.call_args.kwargs["status"], TaskStatus.INTERESTING)
            self.assertEqual(
                self.mock_db.save_task_result.call_args.kwargs["status_reason"], "Found issue, Found issue"
            )
            self.assertEqual(
                self.mock_db.save_task_result.call_args.kwargs["data"],
                {"result": [{"statement": "Found issue"}]},
            )

    def test_run_skips_scan_when_base_url_check_fails(self) -> None:
        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
            payload={"host": "example.com", "port": 80},
        )
        self.karton.check_base_url_before_scan = True
        try:
            with (
                patch.object(self.karton, "check_connection_to_base_url_and_save_error", return_value=False),
                patch.object(self.karton, "scan") as mocked_scan,
            ):
                self.karton.run(task)
                mocked_scan.assert_not_called()
        finally:
            self.karton.check_base_url_before_scan = False


class LFIDetectorUnitTestCase(ArtemisModuleTestCase):
    karton_class = LFIDetector

    def test_scan_detects_lfi_and_respects_stop_on_first_match(self) -> None:
        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
            payload={"host": "example.com", "port": 80},
        )
        clean_response = HTTPResponse(
            status_code=200,
            content_bytes=b"hello",
            encoding="utf-8",
            is_redirect=False,
            url="http://example.com/page.php?id=1",
            headers={},
        )
        lfi_response = HTTPResponse(
            status_code=200,
            content_bytes=b"root:x:0:0:root:/root:/bin/bash",
            encoding="utf-8",
            is_redirect=False,
            url="http://example.com/page.php?id=../../etc/passwd",
            headers={},
        )

        def fake_get(_session: requests.Session, url: str) -> HTTPResponse:
            if "id=../../etc/passwd" in url:
                return lfi_response
            return clean_response

        with (
            patch("artemis.modules.base.injection_detector_base.get_injectable_parameters", return_value=["id"]),
            patch("artemis.modules.base.injection_detector_base.URL_PARAMS", ["page"]),
            patch("artemis.modules.lfi_detector.LFI_PAYLOADS", ["../../etc/passwd"]),
            patch("artemis.modules.lfi_detector.RCE_PAYLOADS", ["%0aid"]),
            patch("artemis.config.Config.Modules.LFIDetector.LFI_STOP_ON_FIRST_MATCH", True),
            patch.object(self.karton, "session_clear_cookies_http_get", side_effect=fake_get),
            requests.Session() as session,
        ):
            findings = self.karton.scan(["http://example.com/page.php"], task, session)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["code"], LFIFindings.LFI_VULNERABILITY.value)
        self.assertEqual(findings[0]["url"], "http://example.com/page.php?id=../../etc/passwd")
        data = self.karton.create_data(findings)
        self.assertEqual(data["statements"]["lfi_vulnerability"], "LFI_VULNERABILITY")


class SqlInjectionDetectorUnitTestCase(ArtemisModuleTestCase):
    karton_class = SqlInjectionDetector

    def test_scan_and_reporting_helpers(self) -> None:
        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
            payload={"host": "example.com", "port": 80},
        )
        ok_response = HTTPResponse(
            status_code=200,
            content_bytes=b"ok",
            encoding="utf-8",
            is_redirect=False,
            url="http://example.com/item.php?id=1",
            headers={},
        )
        err_response = HTTPResponse(
            status_code=500,
            content_bytes=b"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
            encoding="utf-8",
            is_redirect=False,
            url="http://example.com/item.php?id='\"",
            headers={},
        )

        def fake_forgiving_get(
            _session: requests.Session, url: str, headers: Dict[str, str] | None = None
        ) -> HTTPResponse:
            if headers:
                return ok_response
            if "id='\"" in url:
                return err_response
            return ok_response

        with (
            patch("artemis.modules.base.injection_detector_base.get_injectable_parameters", return_value=["id"]),
            patch("artemis.modules.base.injection_detector_base.URL_PARAMS", ["page"]),
            patch("artemis.config.Config.Modules.SqlInjectionDetector.SQL_INJECTION_STOP_ON_FIRST_MATCH", True),
            patch("artemis.config.Config.Modules.SqlInjectionDetector.SQL_INJECTION_NUM_RETRIES_TIME_BASED", 1),
            patch.object(self.karton, "session_clear_cookies_forgiving_http_get", side_effect=fake_forgiving_get),
            requests.Session() as session,
        ):
            findings = self.karton.scan(["http://example.com/item.php?other=1"], task, session)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["code"], Statements.sql_injection.value)
        self.assertEqual(findings[0]["url"], "http://example.com/item.php?other='\"&id='\"")

        reason = self.karton.create_status_reason(findings)
        self.assertIn(
            "http://example.com/item.php?other='\"&id='\": It appears that this URL is vulnerable to SQL injection",
            reason,
        )

        data = self.karton.create_data(findings + findings)
        self.assertEqual(len(data["result"]), 1)
        self.assertEqual(data["statements"]["sql_injection"], "sql_injection")
