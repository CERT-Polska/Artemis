import socket
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from test.base import BaseReportingTest

from artemis.http_requests import get
from artemis.modules.vcs import VCSScanner
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result
from artemis.vcs_checkout import checkout_is_public
from artemis.vcs_checkout_worker import CheckoutFailed, checkout_via_worker

LOCAL_SERVER_TIMEOUT_SECONDS = 10


class VCSAutoreporterIntegrationTest(BaseReportingTest):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = VCSScanner  # type: ignore

    def test_vcs_autoreporter(self) -> None:
        if not (Path(__file__).parent.parent / "data/svn/.svn/wc.db").is_file():
            self.fail(
                "test/data/svn/.svn/wc.db missing (gitignored fixture) - create it first: python3 test/data/svn/generate_wc_db.py"
            )

        host = "test-service-with-exposed-vcs"
        self.assertEqual(get(f"http://{host}/repo.git/info/refs?service=git-upload-pack").status_code, 403)
        self.assertEqual(get(f"http://{host}/repo").status_code, 403)

        data = self.obtain_http_task_result("vcs", host)
        self.assertEqual(data["result"], {"git": True, "svn": True, "hg": False})
        reports = reports_from_task_result(data, Language.en_US)  # type: ignore

        self.assertEqual(len(reports), 2)
        self.assertEqual(set(report.report_type for report in reports), {"exposed_version_control_folder"})
        self.assertEqual(reports[0].target, "http://test-service-with-exposed-vcs:80/.svn/wc.db")
        self.assertEqual(reports[1].target, "http://test-service-with-exposed-vcs:80/.git/config")

        message = self.task_result_to_message(data)
        self.assertIn("http://test-service-with-exposed-vcs:80/.git/config", message)
        self.assertIn("http://test-service-with-exposed-vcs:80/.svn/wc.db", message)

    def test_public_repo_checkout(self) -> None:
        self.assertTrue(checkout_via_worker("git", "https://github.com/github-samples/.github"))

    def test_checkout_connection_failure_propagates(self) -> None:
        with self.assertRaises(CheckoutFailed):
            checkout_via_worker("git", "http://test-service-with-exposed-vcs:1/repo.git")
        with self.assertRaises(CheckoutFailed):
            checkout_via_worker("svn", "http://test-service-with-exposed-vcs:1/repo")


class VCSTransportIntegrationTest(unittest.TestCase):
    def _checkout_via_local_server(self, system: str, scheme: str, path: str, server_command: list[str]) -> bool:
        with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(max_workers=1) as pool:
            listener.settimeout(LOCAL_SERVER_TIMEOUT_SECONDS)
            url = f"{scheme}://127.0.0.1:{listener.getsockname()[1]}/{path}"
            checkout = pool.submit(checkout_is_public, system, url)
            connection, _ = listener.accept()
            with connection:
                fd = connection.fileno()
                subprocess.run(server_command, stdin=fd, stdout=fd, timeout=LOCAL_SERVER_TIMEOUT_SECONDS)
            return checkout.result()

    def test_git_native_reaches_the_server(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            self.assertFalse(
                self._checkout_via_local_server(
                    "git", "git", "unexported.git", ["git", "daemon", "--inetd", f"--base-path={root}", root]
                )
            )

    def test_svn_native_checks_out_public_repository(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            subprocess.run(["svnadmin", "create", str(Path(root) / "repo")], check=True)
            self.assertTrue(
                self._checkout_via_local_server("svn", "svn", "repo", ["svnserve", "--inetd", "--root", root])
            )

    def test_git_ssh_reaches_the_server(self) -> None:
        self.assertFalse(checkout_is_public("git", "ssh://root@test-ssh-with-bad-key/repo.git"))

    def test_git_scp_reaches_the_server(self) -> None:
        self.assertFalse(checkout_is_public("git", "root@test-ssh-with-bad-key:repo.git"))

    def test_svn_ssh_reaches_the_server(self) -> None:
        self.assertFalse(checkout_is_public("svn", "svn+ssh://root@test-ssh-with-bad-key/repo"))
