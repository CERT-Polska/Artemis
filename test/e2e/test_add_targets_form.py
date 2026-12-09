from test.e2e.base import BACKEND_URL, BaseE2ETestCase

import requests
from bs4 import BeautifulSoup


class AddTargetsFormTestCase(BaseE2ETestCase):
    def test_blank_lines_in_targets_are_ignored(self) -> None:
        with requests.Session() as s:
            self._login_frontend(s)
            soup = BeautifulSoup(s.get(BACKEND_URL + "add").content, "html.parser")
            csrf_token = soup.find("input", {"name": "csrf_token"})["value"]  # type: ignore

            response = s.post(
                BACKEND_URL + "add",
                data={
                    "csrf_token": csrf_token,
                    "priority": "normal",
                    "targets": "test-smtp-server.artemis\n\n  \ntest-ftp-server.artemis\n",
                    "tag": "blank-lines",
                },
            )
            response.raise_for_status()

        self.assertNotIn("is not supported", response.text)
