import json
import subprocess
import unittest
from pathlib import Path
from test.base import ArtemisModuleTestCase
from typing import Any, List, Optional
from unittest.mock import patch

from karton.core import Task

from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.modules import humble

# Files written by humble a758d70 for a local HTTP server; only the output path was changed.
# missing_headers.json: the server also sent an empty, a deprecated and an insecure header.
# no_missing_headers.json: the server sent all the headers humble looks for, but some with insecure values.
MISSING_HEADERS_OUTPUT = (Path(__file__).parents[1] / "data/humble/missing_headers.json").read_text()
NO_MISSING_HEADERS_OUTPUT = (Path(__file__).parents[1] / "data/humble/no_missing_headers.json").read_text()

MISSING_HEADERS = [
    "Clear-Site-Data",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Content-Security-Policy",
    "Integrity-Policy",
    "(*) NEL",
    "(*) Permissions-Policy",
    "Referrer-Policy",
    "X-Content-Type-Options",
    "X-Permitted-Cross-Domain-Policies",
    "X-Frame-Options",
]


class TestProcessJsonData(unittest.TestCase):
    def test_process_json_data(self) -> None:
        self.assertEqual(
            humble.process_json_data(json.loads(MISSING_HEADERS_OUTPUT)),
            [humble.Message(category="Missing http security headers", problems=MISSING_HEADERS)],
        )

    def test_process_json_data_no_missing_headers(self) -> None:
        self.assertEqual(humble.process_json_data(json.loads(NO_MISSING_HEADERS_OUTPUT)), [])


class HumbleTest(ArtemisModuleTestCase):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = humble.Humble  # type: ignore

    def _run_and_get_saved_result(self) -> Any:
        self.run_task(
            Task(
                {"type": TaskType.SERVICE, "service": Service.HTTP},
                payload={"host": "test-nginx", "port": 80},
            )
        )
        (call,) = self.mock_db.save_task_result.call_args_list
        return call.kwargs

    def _run_with_humble_output(self, output: Optional[str]) -> Any:
        def write_output(command: List[str], **kwargs: Any) -> bytes:
            if output is not None:
                (Path(command[command.index("-op") + 1]) / "humble.json").write_text(output)
            return b""

        with patch("artemis.modules.humble.subprocess.check_output", side_effect=write_output):
            return self._run_and_get_saved_result()

    def test_installed_humble(self) -> None:
        """Runs the version of humble that is installed in the image, so that changes of its output format get noticed."""
        for user_agent in ["", "Artemis test"]:
            with self.subTest(user_agent=user_agent):
                self.mock_db.reset_mock()
                with patch.object(Config.Miscellaneous, "CUSTOM_USER_AGENT", user_agent):
                    result = self._run_and_get_saved_result()

                self.assertEqual(result["status"], TaskStatus.INTERESTING)
                (message_data,) = result["data"]["message_data"]
                self.assertEqual(message_data["category"], "Missing http security headers")
                for header in Config.Modules.Humble.HUMBLE_HEADERS_TO_REPORT:
                    self.assertIn(header, message_data["problems"])
                # nginx sends these headers
                self.assertNotIn("Content-Type", message_data["problems"])
                self.assertNotIn("Server", message_data["problems"])

                message = "Missing http security headers: " + ", ".join(message_data["problems"])
                self.assertEqual(result["status_reason"], message)
                self.assertEqual(result["data"]["messages"], [message])

    def test_missing_headers(self) -> None:
        result = self._run_with_humble_output(MISSING_HEADERS_OUTPUT)

        message = (
            "Missing http security headers: Clear-Site-Data, Cross-Origin-Embedder-Policy, Cross-Origin-Opener-Policy, "
            "Cross-Origin-Resource-Policy, Content-Security-Policy, Integrity-Policy, (*) NEL, (*) Permissions-Policy, "
            "Referrer-Policy, X-Content-Type-Options, X-Permitted-Cross-Domain-Policies, X-Frame-Options"
        )
        self.assertEqual(result["status"], TaskStatus.INTERESTING)
        self.assertEqual(result["status_reason"], message)
        self.assertEqual(
            result["data"],
            {
                "original_result": json.loads(MISSING_HEADERS_OUTPUT),
                "message_data": [{"category": "Missing http security headers", "problems": MISSING_HEADERS}],
                "messages": [message],
            },
        )

    def test_no_missing_headers(self) -> None:
        result = self._run_with_humble_output(NO_MISSING_HEADERS_OUTPUT)

        self.assertEqual(result["status"], TaskStatus.OK)
        self.assertIsNone(result["status_reason"])
        self.assertEqual(
            result["data"],
            {"original_result": json.loads(NO_MISSING_HEADERS_OUTPUT), "message_data": [], "messages": []},
        )

    def test_empty_output(self) -> None:
        result = self._run_with_humble_output("")

        self.assertEqual(result["status"], TaskStatus.OK)
        self.assertIsNone(result["status_reason"])
        self.assertEqual(result["data"], {"original_result": {}, "message_data": [], "messages": []})

    def test_invalid_output(self) -> None:
        for output, exception in [
            (None, ValueError),  # no file
            (MISSING_HEADERS_OUTPUT[:100], json.JSONDecodeError),
        ]:
            with self.subTest(output=output):
                self.mock_db.reset_mock()
                with self.assertRaises(exception):
                    self._run_with_humble_output(output)
                self._assert_error_saved(exception.__name__)

    def test_humble_failure(self) -> None:
        # Humble exits with code 1 and doesn't write a file e.g. if the server returns HTTP 500
        with patch(
            "artemis.modules.humble.subprocess.check_output",
            side_effect=subprocess.CalledProcessError(1, ["python3", "humble.py"]),
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                self._run_and_get_saved_result()
        self._assert_error_saved("returned non-zero exit status 1")

    def _assert_error_saved(self, expected_traceback_fragment: str) -> None:
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.ERROR)
        self.assertIsNone(call.kwargs["status_reason"])
        self.assertIn(expected_traceback_fragment, call.kwargs["data"])


if __name__ == "__main__":
    unittest.main()
