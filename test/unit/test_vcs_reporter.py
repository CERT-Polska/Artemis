import subprocess
import unittest
from unittest.mock import patch

from artemis import vcs_checkout
from artemis.reporting.base.language import Language
from artemis.reporting.modules.vcs import reporter
from artemis.sandboxing import SandboxProfile

TARGET = "http://192.0.2.1/.git/config"
TASK_RESULT = {
    "headers": {"receiver": "vcs"},
    "status": "INTERESTING",
    "result": {"git": True, "svn": True},
    "payload": {},
    "payload_persistent": {"original_target": "example.test"},
    "created_at": None,
}


class VCSReporterTest(unittest.TestCase):
    def assert_checkout(self, system: str, url: str, rejection: bytes) -> None:
        with patch.object(vcs_checkout, "run_sandboxed", return_value=b"") as run:
            self.assertTrue(vcs_checkout.checkout_is_public(system, url))
            run.assert_called_once()
            (args,) = run.call_args.args
            self.assertEqual(args[:2], [system, "clone" if system == "git" else "checkout"])
            self.assertEqual(args[-3:], ["--", url, "checkout"])
            self.assertIs(run.call_args.kwargs["profile"], SandboxProfile.INTERNET)
            self.assertTrue(run.call_args.kwargs["capture_stderr"])

            run.side_effect = subprocess.CalledProcessError(1, args, stderr=rejection)
            self.assertFalse(vcs_checkout.checkout_is_public(system, url))

    def test_git_http(self) -> None:
        self.assert_checkout(
            "git",
            "http://example.test/repo.git",
            b"fatal: unable to access 'http://example.test/repo.git/': The requested URL returned error: 403",
        )

    def test_git_https(self) -> None:
        self.assert_checkout(
            "git",
            "https://example.test/repo.git",
            b"fatal: could not read Username for 'https://example.test': terminal prompts disabled",
        )

    def test_git_ssh(self) -> None:
        self.assert_checkout(
            "git", "ssh://git@example.test/repo.git", b"git@example.test: Permission denied (publickey)."
        )

    def test_git_scp(self) -> None:
        self.assert_checkout("git", "git@example.test:repo.git", b"git@example.test: Permission denied (publickey).")

    def test_git_native(self) -> None:
        self.assert_checkout(
            "git",
            "git://example.test/repo.git",
            b"fatal: remote error: access denied or repository not exported: /repo.git",
        )

    def test_svn_http(self) -> None:
        self.assert_checkout("svn", "http://example.test/repo", b"svn: E175013: Access to '/repo' forbidden")

    def test_svn_https(self) -> None:
        self.assert_checkout("svn", "https://example.test/repo", b"svn: E215004: Authentication failed")

    def test_svn_ssh(self) -> None:
        self.assert_checkout(
            "svn", "svn+ssh://svn@example.test/repo", b"svn@example.test: Permission denied (publickey)."
        )

    def test_svn_native(self) -> None:
        self.assert_checkout("svn", "svn://example.test/repo", b"svn: E170001: Authorization failed")

    def test_repositories_with_embedded_credentials_skip_checkout(self) -> None:
        for system, url, target in (
            ("git", "https://alice:secret@example.test/repo.git", TARGET),
            ("git", "https://token@example.test/repo.git", TARGET),
            ("svn", "svn://alice:ab@example.test/repo", "http://192.0.2.1/.svn/wc.db"),
        ):
            with self.subTest(system=system), patch.object(vcs_checkout, "run_sandboxed") as run:
                (report,) = reporter._reports_for_remote(TASK_RESULT, target, system, url)
                self.assertEqual(report.target, target)
                self.assertEqual(
                    report.report_type, reporter.VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS
                )
                self.assertEqual(report.additional_data, {})
                run.assert_not_called()

    def test_target_with_git_and_svn_runs_both_reporters(self) -> None:
        language = Language("en_US")
        with (
            patch.object(reporter.VCSReporter, "_create_reports_git", return_value=[]) as git,
            patch.object(reporter.VCSReporter, "_create_reports_svn", return_value=[]) as svn,
        ):
            self.assertEqual(reporter.VCSReporter.create_reports(TASK_RESULT, language), [])
            git.assert_called_once_with(TASK_RESULT, language)
            svn.assert_called_once_with(TASK_RESULT, language)

    def test_proxy_rejection_propagates(self) -> None:
        error = subprocess.CalledProcessError(
            128,
            ["git"],
            stderr=b"fatal: unable to access 'https://example.test/repo.git/': CONNECT tunnel failed, response 403",
        )
        with patch.object(vcs_checkout, "run_sandboxed", side_effect=error):
            with self.assertRaises(subprocess.CalledProcessError) as raised:
                vcs_checkout.checkout_is_public("git", "https://example.test/repo.git")
            self.assertIs(raised.exception, error)
