import unittest
from test.base import ArtemisModuleTestCase
from unittest.mock import patch

from karton.core import Task

from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.modules import humble


class TestProcessJsonData(unittest.TestCase):
    def test_process_json_data_with_valid_input(self) -> None:
        # Setup
        input_data = {
            "[0. Info]": {"Date": "1970/01/01 - 12:12:12", "URL": "https://test.tld"},
            "[1. Enabled HTTP Security Headers]": ["Strict-Transport-Security"],
            "[2. Missing HTTP Security Headers]": ["Cache-Control", "Clear-Site-Data", "Cross-Origin-Embedder-Policy"],
            "[3. Fingerprint HTTP Response Headers]": [
                "Server",
            ],
            "[4. Deprecated HTTP Response Headers/Protocols and Insecure Values]": ["X-XSS-Protection (Unsafe Value)"],
            "[5. Empty HTTP Response Headers Values]": ["Content-Security-Policy"],
            "[6. Browser Compatibility for Enabled HTTP Security Headers]": [
                {
                    "Header": "Strict-Transport-Security",
                    "Reference": "https://caniuse.com/?search=Strict-Transport-Security",
                }
            ],
            "[7. Analysis Results]": {"Missing headers": "3 (First Analysis)"},
        }

        # Exercise
        result = humble.process_json_data(input_data)

        # Verify
        expected_result = [
            humble.Message(
                category="Missing http security headers",
                problems=["Cache-Control", "Clear-Site-Data", "Cross-Origin-Embedder-Policy"],
            )
        ]
        self.assertEqual(result, expected_result)

    def test_process_json_data_no_missing_headers(self) -> None:
        input_data = {"[2. Missing HTTP Security Headers]": ["Nothing to report, all seems OK!"]}
        self.assertEqual(humble.process_json_data(input_data), [])


class HumbleTest(ArtemisModuleTestCase):
    """Runs the version of humble that is installed in the image, so that changes of its output format get noticed."""

    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = humble.Humble  # type: ignore

    def test_missing_headers(self) -> None:
        for user_agent in ["", "Artemis test"]:
            with self.subTest(user_agent=user_agent):
                self.mock_db.reset_mock()
                task = Task(
                    {"type": TaskType.SERVICE, "service": Service.HTTP},
                    payload={"host": "test-nginx", "port": 80},
                )
                with patch.object(Config.Miscellaneous, "CUSTOM_USER_AGENT", user_agent):
                    self.run_task(task)
                (call,) = self.mock_db.save_task_result.call_args_list
                self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
                (message_data,) = call.kwargs["data"]["message_data"]
                self.assertEqual(message_data["category"], "Missing http security headers")
                self.assertIn("Content-Security-Policy", message_data["problems"])


if __name__ == "__main__":
    unittest.main()
