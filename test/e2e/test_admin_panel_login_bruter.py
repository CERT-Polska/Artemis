import socket
from test.e2e.base import BaseE2ETestCase

from artemis.binds import TaskStatus
from artemis.db import DB


class AdminPanelLoginBruterE2ETestCase(BaseE2ETestCase):
    def _check_login(
        self, host: str, port: int, path: str, credentials: tuple[str, str], *, allow_next: bool = False
    ) -> None:
        target = f"{socket.gethostbyname(host)}:{port}"
        self.submit_tasks_with_modules_enabled(
            [target], host, ["classifier", "port_scanner", "admin_panel_login_bruter"]
        )
        self.wait_for_tasks_finished()

        scans = [
            row
            for row in DB().get_paginated_task_results(0, 1000, []).data
            if row["tag"] == host and row["receiver"] == "admin_panel_login_bruter"
        ]
        self.assertEqual(len(scans), 1)
        scan = scans[0]
        self.assertEqual(scan["status"], TaskStatus.INTERESTING, scan["status_reason"])
        results = scan["result"]["results"]
        expected_url = f"http://{target}{path}"
        urls = [login["url"] for login in results]
        self.assertIn(expected_url, urls)
        self.assertEqual(len(urls), len(set(urls)), urls)
        for login in results:
            with self.subTest(url=login["url"]):
                url = login["url"]
                if allow_next:
                    url = url.partition("?next=")[0]
                self.assertEqual(url, expected_url)
                self.assertEqual((login["username"], login["password"]), credentials)
                self.assertIn("session_cookie", login["indicators"])
                self.assertIn("logout_link", login["indicators"])
                self.assertIn("no_failure_messages", login["indicators"])

    def test_django_admin(self) -> None:
        self._check_login("test-django", 8000, "/admin/login/", ("admin", "admin123!"), allow_next=True)

    def test_gitea(self) -> None:
        self._check_login("test-gitea", 3000, "/user/login", ("administrator", "password"))
