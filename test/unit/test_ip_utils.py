import unittest

from artemis.ip_utils import is_ip_in_range, to_ip_range


class TestIpUtils(unittest.TestCase):
    def test_is_ip_in_range_matches_to_ip_range(self) -> None:
        ranges = [
            "10.0.0.0/30",
            "10.0.0.1/32",
            "10.0.0.5/30",
            "10.0.0.1-10.0.0.3",
            "10.0.0.1 - 10.0.0.3",
            "10.0.0.3-10.0.0.1",
            "10.0.0.1",
        ]
        ips = ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "9.255.255.255"]
        for ip_range in ranges:
            expected = to_ip_range(ip_range) or []
            for ip in ips:
                with self.subTest(ip_range=ip_range, ip=ip):
                    self.assertEqual(is_ip_in_range(ip, ip_range), ip in expected)

    def test_is_ip_in_range_rejects_unsupported_inputs(self) -> None:
        cases = [
            ("abc", "10.0.0.0/30"),
            ("::1", "10.0.0.0/30"),
            ("10.0.0.1", "::1/128"),
            ("10.0.0.1", "::1-::3"),
            ("10.0.0.1", "10.0.0.0/33"),
            ("10.0.0.1", "10.0.0.0/abc"),
            ("10.0.0.1", "abc-10.0.0.3"),
            ("10.0.0.1", "abc/24"),
            ("10.0.0.1", " 10.0.0.0 / 30 "),
        ]
        for ip, ip_range in cases:
            with self.subTest(ip=ip, ip_range=ip_range):
                with self.assertRaises(ValueError):
                    is_ip_in_range(ip, ip_range)

    def test_is_ip_in_range_large_range(self) -> None:
        self.assertTrue(is_ip_in_range("10.255.255.255", "10.0.0.0/8"))
        self.assertFalse(is_ip_in_range("11.0.0.0", "10.0.0.0/8"))
        self.assertTrue(is_ip_in_range("10.128.0.1", "10.0.0.0-10.255.255.255"))
