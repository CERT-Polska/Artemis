import subprocess
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import call, patch

from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.modules.vcs.reporter import VCSReporter
from artemis.sandboxing import SandboxProfile
from artemis.vcs_checkout import CheckoutFailed, _checkout

TARGET = "http://192.0.2.10"
METADATA = {"git": f"{TARGET}/.git/config", "svn": f"{TARGET}/.svn/wc.db"}
PUBLIC_GIT = "https://github.com/github-samples/.github"
SVN_HTTPS = "https://svn.example.test/repo"
SVN_NATIVE = "svn://svn.example.test/repo"
GIT_REJECTION = f"fatal: unable to access '{PUBLIC_GIT}/': The requested URL returned error: 403"


def failure(stderr: str) -> subprocess.CalledProcessError:
    return subprocess.CalledProcessError(1, "checkout", stderr=stderr.encode())


def reports(*systems: str) -> list[Report]:
    return VCSReporter.create_reports(
        {
            "headers": {"receiver": "vcs"},
            "payload": {"url": TARGET},
            "payload_persistent": {"original_target": TARGET},
            "status": "INTERESTING",
            "result": dict.fromkeys(systems, True),
            "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
        },
        Language("en_US"),
    )


class TestVCSReporter(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch(
                "artemis.reporting.modules.vcs.reporter.cached_get",
                return_value=SimpleNamespace(content_bytes=b"[core]\n"),
            )
        )
        self.metadata = self.enterContext(patch("artemis.reporting.modules.vcs.reporter.run_sandboxed"))
        self.checkout = self.enterContext(patch("artemis.reporting.modules.vcs.reporter.checkout_is_public"))

    def test_credentials_are_redacted_and_never_used_for_checkout(self) -> None:
        for system in METADATA:
            for userinfo in ("secret-user:pw", "token"):
                with self.subTest(system=system, userinfo=userinfo):
                    self.metadata.return_value = f"https://{userinfo}@origin.example.test/repo".encode()
                    (result,) = reports(system)
                    self.assertEqual(result.report_type, "exposed_version_control_folder_with_credentials")
                    self.assertEqual(result.target, METADATA[system])
                    self.assertEqual(result.additional_data, {})
                    self.checkout.assert_not_called()

    def test_git_and_svn_are_evaluated_independently(self) -> None:
        for svn_public, git_public, expected in (
            (True, True, []),
            (True, False, [METADATA["git"]]),
            (False, True, [METADATA["svn"]]),
            (False, False, [METADATA["svn"], METADATA["git"]]),
        ):
            with self.subTest(svn_public=svn_public, git_public=git_public):
                self.checkout.reset_mock()
                self.metadata.side_effect = [SVN_NATIVE.encode(), PUBLIC_GIT.encode()]
                self.checkout.side_effect = [svn_public, git_public]
                self.assertEqual(
                    [(report.report_type, report.target) for report in reports("svn", "git")],
                    [("exposed_version_control_folder", target) for target in expected],
                )
                self.assertEqual(self.checkout.call_args_list, [call("svn", SVN_NATIVE), call("git", PUBLIC_GIT)])

    def test_unavailable_checkout_requires_a_retry(self) -> None:
        for system, remote in (("git", PUBLIC_GIT), ("svn", SVN_NATIVE)):
            with self.subTest(system=system):
                self.metadata.return_value = remote.encode()
                self.checkout.side_effect = CheckoutFailed("inconclusive")
                with self.assertRaises(CheckoutFailed):
                    reports(system)
                self.checkout.assert_called_with(system, remote)

    def test_git_without_a_configured_remote_is_reported_without_cloning(self) -> None:
        self.metadata.side_effect = subprocess.CalledProcessError(1, "git config")
        (result,) = reports("git")
        self.assertEqual((result.report_type, result.target), ("exposed_version_control_folder", METADATA["git"]))
        self.checkout.assert_not_called()


class TestVCSCheckout(unittest.TestCase):
    def setUp(self) -> None:
        self.sandbox = self.enterContext(patch("artemis.vcs_checkout.run_sandboxed"))

    def test_supported_remotes_use_native_sandboxed_commands(self) -> None:
        for system, remotes in {
            "git": (
                "http://origin.example.test/repo",
                PUBLIC_GIT,
                "ssh://git@origin.example.test/repo",
                "git@origin.example.test:repo",
                "git://origin.example.test/repo",
            ),
            "svn": ("http://origin.example.test/repo", SVN_HTTPS, "svn+ssh://origin.example.test/repo", SVN_NATIVE),
        }.items():
            for remote in remotes:
                with self.subTest(system=system, remote=remote):
                    self.assertTrue(_checkout(system, remote))
                    args, kwargs = self.sandbox.call_args
                    self.assertEqual(args[0][0], system)
                    self.assertEqual(args[0][-2:], ["--", remote])
                    self.assertEqual(kwargs["profile"], SandboxProfile.INTERNET)
                    self.assertTrue(kwargs["capture_stderr"])
                    self.assertTrue(kwargs["use_scratch_dir"])
                    self.assertNotIn("proxy", repr((args, kwargs)).lower())

    def test_only_upstream_access_denial_is_classified_as_private(self) -> None:
        for system, remote, diagnostic in (
            ("git", PUBLIC_GIT, GIT_REJECTION),
            ("git", "git@origin.example.test:repo", "git@origin.example.test: Permission denied (publickey)."),
            ("git", "git://origin.example.test/repo", "fatal: remote error: access denied or repository not exported"),
            ("svn", SVN_HTTPS, "svn: E175013: Access to '/repo' forbidden"),
            ("svn", SVN_NATIVE, "svn: E170001: No access allowed to this repository"),
        ):
            with self.subTest(system=system, remote=remote):
                self.sandbox.side_effect = failure(diagnostic)
                self.assertFalse(_checkout(system, remote))

    def test_firewall_and_ambiguous_failures_propagate(self) -> None:
        for system, remote in (("git", PUBLIC_GIT), ("svn", SVN_NATIVE)):
            for error in (
                failure("connect: Operation not permitted"),
                failure("connect: Connection refused"),
                failure("Could not resolve host: origin.example.test"),
                failure("fatal: CONNECT tunnel failed, response 403"),
                failure(f"fatal: unable to access '{remote}/': The requested URL returned error: 404"),
                failure(f"remote: {GIT_REJECTION}"),
                failure("svn: E170001: Proxy authentication required"),
                subprocess.TimeoutExpired("checkout", 30),
            ):
                with self.subTest(system=system, error=error):
                    self.sandbox.side_effect = error
                    with self.assertRaises(type(error)) as raised:
                        _checkout(system, remote)
                    self.assertIs(raised.exception, error)

    def test_worker_rejects_local_paths_unknown_transports_and_credentials(self) -> None:
        for system, remote in (
            ("git", "file:///repo"),
            ("git", "./repo"),
            ("git", "unknown::repo"),
            ("svn", "file:///repo"),
            ("svn", "svn+unknown://origin.example.test/repo"),
            ("git", "https://secret-user:pw@origin.example.test/repo"),
        ):
            with self.subTest(system=system, remote=remote):
                with self.assertRaises(ValueError):
                    _checkout(system, remote)
                self.sandbox.assert_not_called()
