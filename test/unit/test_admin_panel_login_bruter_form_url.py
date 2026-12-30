import unittest
from unittest.mock import MagicMock

import requests_mock

from artemis.modules.admin_panel_login_bruter import AdminPanelLoginBruter

BASE_URL = "http://panel.example:80"
FORM = '<form method="post"{}><input name="username"><input type="password" name="password"></form>'


class TestAdminPanelLoginBruterFormURL(unittest.TestCase):
    def _posted_to(self, page_url: str, action: str, login_path: str = "/admin") -> str | None:
        """Returns the URL the credentials were sent to if the login path redirects to page_url."""
        module = MagicMock()
        module.throttle_request.side_effect = lambda f: f()
        module._is_basic_auth_challenge.return_value = False
        module.detect_redirect.return_value = False

        with requests_mock.Mocker() as mocker:
            mocker.post(requests_mock.ANY, text="Invalid password")
            mocker.get(BASE_URL + login_path, status_code=302, headers={"Location": page_url})
            mocker.get(page_url, text=FORM.format(action))

            AdminPanelLoginBruter.brute_force_login_path(module, BASE_URL, login_path, "admin", "admin")

        posts = [item for item in mocker.request_history if item.method == "POST"]
        if not posts:
            return None
        (request,) = posts
        return str(request.url)

    def test_no_redirect(self) -> None:
        self.assertEqual(self._posted_to(BASE_URL + "/admin", ' action="login.php"'), BASE_URL + "/login.php")

    def test_relative_action_after_redirect(self) -> None:
        self.assertEqual(self._posted_to(BASE_URL + "/panel/", ' action="login.php"'), BASE_URL + "/panel/login.php")

    def test_no_action_after_redirect(self) -> None:
        self.assertEqual(self._posted_to(BASE_URL + "/panel/login.php", ""), BASE_URL + "/panel/login.php")

    def test_absolute_action_after_redirect(self) -> None:
        self.assertEqual(self._posted_to(BASE_URL + "/panel/", ' action="/auth/login"'), BASE_URL + "/auth/login")

    def test_redirect_to_https(self) -> None:
        self.assertEqual(
            self._posted_to("https://panel.example/panel/", ' action="login.php"'),
            "https://panel.example/panel/login.php",
        )

    def test_redirect_stripping_authorization_skips_login(self) -> None:
        for url in ("http://other.example/panel/", "http://panel.example:8000/"):
            with self.subTest(url=url):
                self.assertIsNone(self._posted_to(url, ' action="login.php"'))

    def test_fragment_of_the_login_path_is_dropped(self) -> None:
        self.assertEqual(
            self._posted_to(BASE_URL + "/panel/login.php", "", login_path="/#/login"), BASE_URL + "/panel/login.php"
        )


if __name__ == "__main__":
    unittest.main()
