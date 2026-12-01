import io
import unittest
from typing import Any

import requests_mock

from artemis import http_requests

START_URL = "http://redirect-body.test/start"
FINAL_URL = "http://redirect-body.test/final"
REDIRECT_BODY = b"x" * 1024


class _TrackingBody(io.BytesIO):

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size: Any = -1) -> bytes:
        data = super().read(size)
        self.bytes_read += len(data)
        return data

    def read1(self, size: Any = -1) -> bytes:
        data = super().read1(size)
        self.bytes_read += len(data)
        return data

    def readinto(self, buffer: Any) -> int:
        count = super().readinto(buffer)
        self.bytes_read += count
        return count


class RedirectBodyTest(unittest.TestCase):

    def test_intermediate_redirect_body_is_not_read(self) -> None:
        redirect_body = _TrackingBody(REDIRECT_BODY)
        with requests_mock.Mocker() as m:
            m.get(START_URL, status_code=302, headers={"Location": "/final"}, body=redirect_body)
            m.get(FINAL_URL, text="final page")

            response = http_requests.get(START_URL, requests_per_second=0)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, "final page")
        self.assertTrue(response.is_redirect)
        self.assertEqual(response.url, FINAL_URL)
        self.assertEqual(redirect_body.bytes_read, 0)

    def test_redirect_body_is_returned_when_not_following_redirects(self) -> None:
        with requests_mock.Mocker() as m:
            m.get(START_URL, status_code=302, headers={"Location": "/final"}, body=_TrackingBody(REDIRECT_BODY))

            response = http_requests.get(START_URL, allow_redirects=False, requests_per_second=0)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.content_bytes, REDIRECT_BODY)
