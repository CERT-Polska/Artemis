from test.base import BaseReportingTest
from typing import Any
from unittest import mock

from artemis import config
from artemis.modules.vcs import VCSScanner
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result


class VCSAutoreporterEgressProxyTest(BaseReportingTest):
    """The exposed repository's remote points at a real public repository
    (https://github.com/github-samples/.github), so the reporter's sandboxed clone decides
    whether the repository gets reported: a successful clone means the repository is public."""

    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = VCSScanner  # type: ignore

    def _reports(self) -> list[Any]:
        data = self.obtain_http_task_result("vcs", "test-service-with-github-remote-vcs")
        return reports_from_task_result(data, Language.en_US)  # type: ignore

    def test_repository_reported_when_proxy_unreachable(self) -> None:
        # The reporter always passes the proxy settings; when the proxy they point at is not
        # attached on the docker level, the clone fails and the repository gets reported.
        with mock.patch.object(config, "PROXY_HOST", "unattached-proxy"):
            reports = self._reports()
        self.assertEqual(
            sorted(report.target for report in reports),
            ["http://test-service-with-github-remote-vcs:80/.git/config"],
        )
        self.assertEqual(set(report.report_type for report in reports), {"exposed_version_control_folder"})

    def test_public_repository_not_reported_when_clone_succeeds_through_proxy(self) -> None:
        self.assertEqual(self._reports(), [])
