import socket
import unittest
from typing import Any, List, Optional, Tuple
from unittest.mock import MagicMock, patch

from artemis.config import Config
from artemis.modules.admin_panel_login_bruter import (
    AdminPanelLoginBruter,
    AdminPanelLoginBruterResult,
)
from artemis.ssrf import SSRFDetected

LOGIN_URL = "https://panel.example/api/login"


def _addrinfo(address: str) -> List[Tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))]


class TestAdminPanelLoginBruterJSONLoginSSRFFence(unittest.TestCase):

    def setUp(self) -> None:
        # What http_requests reads from the requests.Response returned by the session.
        self.response = MagicMock()
        self.response.status_code = 200
        self.response.headers = {"Content-Type": "application/json"}
        self.response.encoding = "utf-8"
        self.response.url = LOGIN_URL
        self.response.history = []
        self.response.iter_content.return_value = [b'{"jwt": "x"}']

        self.session = MagicMock()
        self.session.post.side_effect = self._post

        self.module = MagicMock()
        self.module.throttle_request.side_effect = lambda f: f()

    def _post(self, *args: Any, **kwargs: Any) -> MagicMock:
        # Resolve the target name the way urllib3 does when it opens a connection.
        socket.getaddrinfo("panel.example", 443)
        return self.response

    def _try_json_login(self) -> Tuple[bool, Optional[AdminPanelLoginBruterResult]]:
        return AdminPanelLoginBruter._try_json_login(self.module, self.session, LOGIN_URL, "admin", "admin")

    def _assert_posted_first_payload(self) -> None:
        self.session.post.assert_called_once()
        self.assertEqual(self.session.post.call_args.args[0], LOGIN_URL)
        self.assertEqual(self.session.post.call_args.kwargs["json"], {"user": "admin", "password": "admin"})

    def _assert_successful_login(self, result: Tuple[bool, Optional[AdminPanelLoginBruterResult]]) -> None:
        self.assertEqual(
            result,
            (
                True,
                AdminPanelLoginBruterResult(
                    url=LOGIN_URL, username="admin", password="admin", indicators=["json_api_token"]
                ),
            ),
        )

    def test_blocks_name_resolving_to_private_address(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch("artemis.ssrf._getaddrinfo", return_value=_addrinfo("10.0.0.1")),
        ):
            with self.assertRaises(SSRFDetected):
                self._try_json_login()

        self._assert_posted_first_payload()

    def test_allows_name_resolving_to_public_address(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch("artemis.ssrf._getaddrinfo", return_value=_addrinfo("9.9.9.9")) as getaddrinfo,
        ):
            result = self._try_json_login()

        self._assert_successful_login(result)
        self._assert_posted_first_payload()
        self.assertEqual(getaddrinfo.call_args.args[:2], ("panel.example", 443))

    def test_allows_private_address_when_protection_disabled(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False),
            patch("artemis.ssrf._getaddrinfo", return_value=_addrinfo("10.0.0.1")) as getaddrinfo,
        ):
            result = self._try_json_login()

        self._assert_successful_login(result)
        self._assert_posted_first_payload()
        self.assertEqual(getaddrinfo.call_args.args[:2], ("panel.example", 443))
