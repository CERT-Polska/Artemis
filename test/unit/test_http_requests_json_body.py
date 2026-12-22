import unittest
from unittest.mock import MagicMock

from artemis import http_requests

URL = "http://example.com/api/login"
PAYLOAD = {"user": "admin", "password": "admin"}


class TestHTTPRequestsJSONBody(unittest.TestCase):
    def setUp(self) -> None:
        response = MagicMock()
        response.status_code = 200
        response.headers = {"Content-Type": "application/json"}
        response.encoding = "utf-8"
        response.url = URL
        response.history = []
        response.iter_content.return_value = [b"{}"]

        self.session = MagicMock()
        self.session.post.return_value = response

    def test_request_passes_json_body_to_session_as_json(self) -> None:
        http_requests.request("post", URL, session=self.session, json_body=PAYLOAD, requests_per_second=0)

        self.session.post.assert_called_once()
        self.assertEqual(self.session.post.call_args.kwargs["json"], PAYLOAD)

    def test_post_passes_json_body_through(self) -> None:
        http_requests.post(URL, session=self.session, json_body=PAYLOAD, requests_per_second=0)

        self.session.post.assert_called_once()
        self.assertEqual(self.session.post.call_args.kwargs["json"], PAYLOAD)
