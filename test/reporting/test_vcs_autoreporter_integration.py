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
        data = self.obtain_http_task_result("vcs", "test-service-with-exposed-vcs")
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        # The remotes are not fetchable, so both repos get reported as non-public.
        self.assertEqual(len(reports), 2)
        self.assertEqual(reports[0].target, "http://test-service-with-exposed-vcs:80/.svn/wc.db")
        self.assertEqual(reports[1].target, "http://test-service-with-exposed-vcs:80/.git/config")

        message = self.task_result_to_message(data)
        self.assertIn("http://test-service-with-exposed-vcs:80/.git/config", message)
        self.assertIn("http://test-service-with-exposed-vcs:80/.svn/wc.db", message)

    def test_public_repo_clone_sandboxed(self) -> None:
        # The clone-failure assertions of the other test would also pass with broken egress.
        log = run_sandboxed(
            [
                "sh",
                "-c",
                'git clone -q http://test-service-with-exposed-vcs:80/repo.git "$SANDBOX_TMP/sample-repo"'
                ' && git -C "$SANDBOX_TMP/sample-repo" log --format=%h',
            ],
            profile=SandboxProfile.INTERNET,
        ).decode()
        self.assertEqual(log.split(), ["d1534b8", "40fcbdd", "c786541"])
