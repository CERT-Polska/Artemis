import unittest
from urllib.parse import urlparse

from karton.core import Task

from artemis.binds import Service, TaskType
from artemis.direct_url_scanning import parse_url
from artemis.ip_utils import host_for_url
from artemis.task_utils import get_target_url


class TestHostForUrl(unittest.TestCase):
    def test_brackets_ipv6(self) -> None:
        for host in ("2001:db8::1", "::1", "::ffff:192.0.2.1", "fe80::1%eth0"):
            with self.subTest(host=host):
                self.assertEqual(host_for_url(host), f"[{host}]")

    def test_leaves_other_hosts_unchanged(self) -> None:
        for host in ("192.0.2.1", "example.com", "[2001:db8::1]", ""):
            with self.subTest(host=host):
                self.assertEqual(host_for_url(host), host)


class TestGetTargetUrl(unittest.TestCase):
    @staticmethod
    def _service_task(host: str, port: int, ssl: bool) -> Task:
        return Task(
            {"type": TaskType.SERVICE, "service": Service.HTTP},
            payload={"host": host, "port": port, "ssl": ssl},
        )

    def test_ipv6_host(self) -> None:
        # A SERVICE task for an IPv6 host, such as the classifier creates for
        # http://[2001:db8::1]:8080/, must give a URL with the host in brackets.
        self.assertEqual(get_target_url(self._service_task("2001:db8::1", 8080, False)), "http://[2001:db8::1]:8080")
        self.assertEqual(get_target_url(self._service_task("::1", 443, True)), "https://[::1]:443")

    def test_direct_url_round_trip(self) -> None:
        # The classifier turns a direct URL target into a SERVICE task with the
        # host and port from parse_url, which drops the brackets.
        parsed = parse_url("http://[2001:db8::1]:8080/")
        assert parsed is not None
        self.assertEqual(parsed.host, "2001:db8::1")

        url = urlparse(get_target_url(self._service_task(parsed.host, parsed.port, parsed.ssl)))
        self.assertEqual(url.hostname, "2001:db8::1")
        self.assertEqual(url.port, 8080)

    def test_ipv4_and_domain_hosts(self) -> None:
        self.assertEqual(get_target_url(self._service_task("192.0.2.1", 80, False)), "http://192.0.2.1:80")
        self.assertEqual(get_target_url(self._service_task("example.com", 8443, True)), "https://example.com:8443")


if __name__ == "__main__":
    unittest.main()
