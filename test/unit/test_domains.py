import unittest

from artemis.domains import is_domain, is_main_domain, is_subdomain, to_ascii_domain


class TestDomainUtils(unittest.TestCase):
    def test_is_main_domain(self) -> None:
        self.assertTrue(is_main_domain("google.com"))
        self.assertFalse(is_main_domain("www.google.com"))
        self.assertTrue(is_main_domain("google.poznan.pl"))
        self.assertFalse(is_main_domain("www.google.poznan.pl"))

    def test_is_subdomain(self) -> None:
        self.assertTrue(is_subdomain("www.google.com", "google.com"))
        self.assertTrue(is_subdomain("google.com", "google.com"))
        self.assertTrue(is_subdomain(".google.com.", "google.com"))
        self.assertFalse(is_subdomain("a.google.com.", "b.google.com."))
        self.assertFalse(is_subdomain("a.google.com.", "wp.pl."))

    def test_to_ascii_domain(self) -> None:
        self.assertEqual(to_ascii_domain("example.com"), "example.com")
        self.assertEqual(to_ascii_domain("Example.COM"), "example.com")
        self.assertEqual(to_ascii_domain("bücher.example.com"), "xn--bcher-kva.example.com")
        self.assertEqual(to_ascii_domain("BÜCHER.example.com"), "xn--bcher-kva.example.com")
        self.assertEqual(to_ascii_domain("xn--bcher-kva.example.com"), "xn--bcher-kva.example.com")

    def test_is_domain_accepts_underscore_labels(self) -> None:
        self.assertTrue(is_domain("_dmarc.example.com"))
        self.assertTrue(is_domain("my_host.example.com"))

    def test_to_ascii_domain_keeps_underscore_labels(self) -> None:
        # idna.encode() raises InvalidCodepoint on such names, although is_domain() accepts them.
        self.assertEqual(to_ascii_domain("_dmarc.example.com"), "_dmarc.example.com")
        self.assertEqual(to_ascii_domain("my_host.example.com"), "my_host.example.com")
        self.assertEqual(to_ascii_domain("_sip._tcp.bücher.example.com"), "_sip._tcp.xn--bcher-kva.example.com")
