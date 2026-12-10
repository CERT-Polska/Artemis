from pathlib import Path
from test.base import BaseReportingTest

from artemis.modules.vcs import VCSScanner
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result
from artemis.sandboxing import SandboxProfile, run_sandboxed


class VCSAutoreporterIntegrationTest(BaseReportingTest):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = VCSScanner  # type: ignore

    # A sandbox network problem (e.g. broken DNS) will also leave the repo not reported.
    def test_vcs_autoreporter(self) -> None:
        if not (Path(__file__).parent.parent / "data/svn/.svn/wc.db").is_file():
            self.fail(
                "test/data/svn/.svn/wc.db missing (gitignored fixture) - create it first: python3 test/data/svn/generate_wc_db.py"
            )

        data = self.obtain_http_task_result("vcs", "test-service-with-exposed-vcs")
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        # The remotes are not fetchable, so both repos get reported as non-public.
        self.assertEqual(len(reports), 2)
        self.assertEqual(set(report.report_type for report in reports), {"exposed_version_control_folder"})
        self.assertEqual(reports[0].target, "http://test-service-with-exposed-vcs:80/.svn/wc.db")
        self.assertEqual(reports[1].target, "http://test-service-with-exposed-vcs:80/.git/config")

        message = self.task_result_to_message(data)
        self.assertIn("http://test-service-with-exposed-vcs:80/.git/config", message)
        self.assertIn("http://test-service-with-exposed-vcs:80/.svn/wc.db", message)

    def test_public_repo_ls_remote_sandboxed(self) -> None:
        # Verify that a public repo is reachable. Otherwise, if the firewall is misconfigured,
        # all repos are reported as private, when they could be public but unreachable.

        # Keep this test inline with `allow_git_public_repo` from `sandbox_checks.sh`

        output = run_sandboxed(
            ["git", "ls-remote", "https://github.com/github-samples/.github"],
            profile=SandboxProfile.INTERNET,
        ).decode()
        # A valid ref advertisement contains the pinned main tip.
        self.assertIn("d1534b8", output)
