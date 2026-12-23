from unittest import TestCase

from artemis.reporting.modules.nuclei.reporter import extract_request_target


class ExtractRequestTargetTest(TestCase):
    def test_webdav_method(self) -> None:
        request = "PROPFIND /.well-known/caldav HTTP/1.1\r\nHost: example.com\r\n\r\n"
        self.assertEqual(extract_request_target("example.com", request), ("/.well-known/caldav", ""))

    def test_options_asterisk(self) -> None:
        self.assertIsNone(extract_request_target("example.com", "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"))

    def test_unexpected_request_line_does_not_raise(self) -> None:
        self.assertIsNone(extract_request_target("example.com", "MKCOL /x HTTP/1.1\r\n\r\n"))
        self.assertIsNone(extract_request_target("example.com", "GET /x RTSP/1.0\r\n\r\n"))

    def test_absolute_url_to_other_host(self) -> None:
        self.assertIsNone(extract_request_target("example.com", "GET http://other.example.org/x HTTP/1.1\r\n\r\n"))
        self.assertEqual(
            extract_request_target("example.com", "GET http://example.com/x?y=1 HTTP/1.1\r\n\r\n"), ("/x", "y=1")
        )

    def test_get(self) -> None:
        self.assertEqual(extract_request_target("example.com", "GET /a?b=c HTTP/1.1\r\n\r\n"), ("/a", "b=c"))
