import unittest

from artemis.reporting.modules.nuclei.reporter import extract_request_target


class TestExtractRequestTarget(unittest.TestCase):
    def test_propfind_request_target(self) -> None:
        request = "PROPFIND /caldav/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
        self.assertEqual(extract_request_target("example.com", request), ("/caldav/", ""))

    def test_propfind_root_with_query(self) -> None:
        request = "PROPFIND /?depth=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
        self.assertEqual(extract_request_target("example.com", request), ("/", "depth=1"))

    def test_options_asterisk_returns_none(self) -> None:
        request = "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"
        self.assertIsNone(extract_request_target("example.com", request))

    def test_webdav_methods_accepted(self) -> None:
        for method in ("PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"):
            request = f"{method} /dav/item HTTP/1.1\r\nHost: example.com\r\n\r\n"
            self.assertEqual(extract_request_target("example.com", request), ("/dav/item", ""))

    def test_existing_methods_and_custom_verbs(self) -> None:
        self.assertEqual(
            extract_request_target("example.com", "GET /login?next=/ HTTP/1.1\r\n\r\n"),
            ("/login", "next=/"),
        )
        self.assertEqual(
            extract_request_target("example.com", "NONEXISTENT /admin HTTP/1.1\r\n\r\n"),
            ("/admin", ""),
        )
        self.assertEqual(
            extract_request_target("example.com", "DEBUG /trace HTTP/1.1\r\n\r\n"),
            ("/trace", ""),
        )

    def test_unknown_method_still_fails(self) -> None:
        with self.assertRaises(AssertionError):
            extract_request_target("example.com", "BOGUSVERB / HTTP/1.1\r\n\r\n")

    def test_absolute_url(self) -> None:
        self.assertIsNone(extract_request_target("example.com", "GET http://other.example.org/x HTTP/1.1\r\n\r\n"))
        self.assertEqual(
            extract_request_target("example.com", "GET http://example.com/x?y=1 HTTP/1.1\r\n\r\n"), ("/x", "y=1")
        )
