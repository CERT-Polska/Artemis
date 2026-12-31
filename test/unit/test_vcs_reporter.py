import unittest
from typing import Any

from artemis.reporting.base.language import Language
from artemis.reporting.modules.vcs.reporter import VCSReporter


class TestVCSReporter(unittest.TestCase):
    def setUp(self) -> None:
        self.task: dict[str, Any] = {
            "headers": {"receiver": "vcs"},
            "status": "INTERESTING",
            "payload": {"url": "http://192.0.2.1/"},
            "payload_persistent": {"original_target": "192.0.2.1"},
            "created_at": None,
            "result": {"git": True, "svn": True, "hg": False},
        }

    def test_legacy_detections_without_findings_are_skipped(self) -> None:
        self.assertEqual(VCSReporter.create_reports(self.task, Language("en_US")), [])

    def test_only_validated_findings_are_reported(self) -> None:
        credentials = {"username": "alice", "password_prefix": "sec"}
        self.task["result"]["findings"] = {
            "git": credentials,
            "svn": {"username": "alice", "password_prefix": "secret"},
        }
        (report,) = VCSReporter.create_reports(self.task, Language("en_US"))
        self.assertEqual(report.target, "http://192.0.2.1/.git/config")
        self.assertEqual(report.report_type, "exposed_version_control_folder_with_credentials")
        self.assertEqual(report.additional_data, credentials)
