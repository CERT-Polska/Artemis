import socket
from test.e2e.base import BaseE2ETestCase
from typing import Any

import requests

from artemis.binds import TaskStatus
from artemis.db import DB


class AdminPanelLoginBruterE2ETestCase(BaseE2ETestCase):
    def _scan(self, host: str, port: int, tag: str | None = None) -> tuple[str, dict[str, Any]]:
        tag = tag or host
        target = f"{socket.gethostbyname(host)}:{port}"
        self.submit_tasks_with_modules_enabled(
            [f"http://{target}"], tag, ["classifier", "port_scanner", "admin_panel_login_bruter"]
        )
        self.wait_for_tasks_finished()

        scans = [
            row
            for row in DB().get_paginated_task_results(0, 1000, []).data
            if row["tag"] == tag and row["receiver"] == "admin_panel_login_bruter"
        ]
        self.assertEqual(len(scans), 1)
        return target, scans[0]

    def test_no_login_attempts_after_cross_origin_redirect(self) -> None:
        """Requests intentionally strips Authorization on this redirect.
        Never rely on it surviving or reattach it to the new origin.
        """
        log_url = "http://test-redirect:8000/_requests"
        for status in (404, 401):
            with self.subTest(destination_status=status):
                requests.put(log_url, json=status, timeout=5).raise_for_status()
                _, scan = self._scan("test-redirect", 8000, f"redirect-{status}")
                received = requests.get(log_url, timeout=5)
                received.raise_for_status()
                self.assertEqual(
                    received.json(),
                    [["http", 301, False], ["https", status, False]],
                    "Expected one HTTP redirect and one HTTPS response, both without Authorization. "
                    "A third entry (429) means the scanner retried /login.",
                )
                self.assertEqual(scan["status"], TaskStatus.OK, scan["status_reason"])
                # Rate-limited scans also report OK despite stopping early.
                self.assertIsNone(scan["status_reason"])
                self.assertEqual(scan["result"]["detected_logins"], [])
                self.assertEqual(scan["result"]["results"], [])

    def _check_login(
        self, host: str, port: int, path: str, credentials: tuple[str, str], *, allow_next: bool = False
    ) -> None:
        target, scan = self._scan(host, port)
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
