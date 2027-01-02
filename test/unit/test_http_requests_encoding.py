import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

from artemis import http_requests
from artemis.config import Config
from artemis.http_requests import HTTPResponse


class _UnknownCharsetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = "zażółć gęślą jaźń".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf8mb4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


def _make_response(content_bytes: bytes, encoding: str) -> HTTPResponse:
    return HTTPResponse(
        status_code=200,
        content_bytes=content_bytes,
        encoding=encoding,
        is_redirect=False,
        url="http://example.com/",
        headers={},
    )


class TestHTTPResponseEncoding(unittest.TestCase):
    def test_unknown_encoding_falls_back_to_chardet_and_utf8(self) -> None:
        text = "zażółć gęślą jaźń"
        for unknown_encoding in ("utf8mb4", "unknown-charset", "x-nonexistent-encoding"):
            with self.subTest(encoding=unknown_encoding):
                response = _make_response(text.encode("utf-8"), unknown_encoding)
                self.assertEqual(response.content, text)
                self.assertEqual(response.text, text)

    def test_unusable_encoding_falls_back_to_chardet_and_utf8(self) -> None:
        # Python has codecs named "undefined" and "idna", but they raise UnicodeError here.
        # A name with a NUL character raises ValueError.
        text = "zażółć gęślą jaźń"
        for unusable_encoding in ("undefined", "idna", "utf-8\x00"):
            with self.subTest(encoding=unusable_encoding):
                response = _make_response(text.encode("utf-8"), unusable_encoding)
                self.assertEqual(response.content, text)
                self.assertEqual(response.text, text)

    def test_unknown_encoding_uses_chardet_detected_encoding(self) -> None:
        text = "zażółć gęślą jaźń"
        payload = text.encode("iso-8859-2")
        response = _make_response(payload, "utf8mb4")
        with patch("artemis.http_requests.chardet.detect", return_value={"encoding": "iso-8859-2"}) as mock_detect:
            self.assertEqual(response.content, text)
        mock_detect.assert_called_once_with(payload)

    def test_valid_encoding_decodes_without_chardet(self) -> None:
        text = "zażółć gęślą jaźń"
        response = _make_response(text.encode("iso-8859-2"), "iso-8859-2")
        with patch("artemis.http_requests.chardet.detect") as mock_detect:
            self.assertEqual(response.content, text)
        mock_detect.assert_not_called()

    def test_binary_and_empty_encoding_use_chardet_fallback(self) -> None:
        text = "hello world"
        for encoding in ("binary", ""):
            with self.subTest(encoding=encoding):
                response = _make_response(text.encode("utf-8"), encoding)
                with patch("artemis.http_requests.chardet.detect", return_value={"encoding": "utf-8"}) as mock_detect:
                    self.assertEqual(response.content, text)
                mock_detect.assert_called_once()

    def test_chardet_returning_none_falls_back_to_utf8(self) -> None:
        text = "zażółć"
        response = _make_response(text.encode("utf-8"), "utf8mb4")
        with patch("artemis.http_requests.chardet.detect", return_value={"encoding": None}):
            self.assertEqual(response.content, text)

    def test_chardet_returning_unknown_encoding_falls_back_to_utf8(self) -> None:
        text = "zażółć"
        response = _make_response(text.encode("utf-8"), "utf8mb4")
        # Not "ISO-8859-8-I": Python 3.14+ knows it as an alias of iso8859_8 (CPython gh-62824).
        with patch("artemis.http_requests.chardet.detect", return_value={"encoding": "x-nonexistent-encoding"}):
            self.assertEqual(response.content, text)

    def test_empty_bytes_with_unknown_and_valid_encodings(self) -> None:
        for encoding in ("utf-8", "binary", "", "utf8mb4"):
            with self.subTest(encoding=encoding):
                response = _make_response(b"", encoding)
                self.assertEqual(response.content, "")

    def test_invalid_utf8_bytes_are_ignored_safely(self) -> None:
        raw = b"hello\xff\xfeworld"
        for encoding in ("utf-8", "utf8mb4"):
            with self.subTest(encoding=encoding):
                response = _make_response(raw, encoding)
                with patch("artemis.http_requests.chardet.detect", return_value={"encoding": None}):
                    self.assertEqual(response.content, "helloworld")

    def test_content_is_cached_and_idempotent_after_fallback(self) -> None:
        payload = b'{"ok": true, "text": "za\xc5\xbc\xc3\xb3\xc5\x82\xc4\x87"}'
        response = _make_response(payload, "utf8mb4")
        with patch("artemis.http_requests.chardet.detect", return_value={"encoding": "utf-8"}) as mock_detect:
            first = response.content
            second = response.content
            as_text = response.text
            as_json = response.json()

        self.assertEqual(first, '{"ok": true, "text": "zażółć"}')
        self.assertIs(first, second)
        self.assertIs(first, as_text)
        self.assertEqual(as_json, {"ok": True, "text": "zażółć"})
        self.assertIn("content", response.__dict__)
        mock_detect.assert_called_once_with(payload)


class TestHTTPGetWithUnknownCharset(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _UnknownCharsetHandler)
        self.addCleanup(self.server.server_close)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

        ssrf_protection = patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", False)
        ssrf_protection.start()
        self.addCleanup(ssrf_protection.stop)

    def test_get_response_with_utf8mb4_charset_header(self) -> None:
        response = http_requests.get(self.base_url, requests_per_second=0)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.encoding, "utf8mb4")
        self.assertEqual(response.content, "zażółć gęślą jaźń")
        self.assertEqual(response.text, "zażółć gęślą jaźń")


if __name__ == "__main__":
    unittest.main()
