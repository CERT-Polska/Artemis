from test.base import BaseReportingTest
from typing import Any

from artemis.modules.vcs import VCSScanner
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result


class VCSAutoreporterPositivePathTest(BaseReportingTest):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = VCSScanner  # type: ignore

    def _reports(self) -> list[Any]:
        data = self.obtain_http_task_result("vcs", "test-service-with-github-remote-vcs")
        self.assertEqual(data["status"], "INTERESTING")
        self.assertEqual(data["result"], {"git": True, "svn": False, "hg": False})
        return reports_from_task_result(data, Language.en_US)  # type: ignore

    def test_public_repository_not_reported(self) -> None:
        # The exposed .git/config points its remote at a real public repository
        # (https://github.com/github-samples/.github), so the reporter's clone succeeds and
        # the folder is not reported (the clone-failure path is covered by
        # VCSAutoreporterIntegrationTest).
        self.assertEqual(self._reports(), [])
