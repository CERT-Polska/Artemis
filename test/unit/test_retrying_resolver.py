import socket
import unittest
from typing import Any, List
from unittest.mock import patch

import dns.rdatatype
import dns.resolver

from artemis.retrying_resolver import WrappedResolver


def _getaddrinfo_result(*addresses: str) -> List[Any]:
    return [
        (socket.AF_INET6, kind, 0, "", (address, 0, 0, 0))
        for address in addresses
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)
    ]


class TestWrappedResolver(unittest.TestCase):
    def test_a_query_returns_the_ipv4_address(self) -> None:
        with patch("artemis.retrying_resolver.socket.gethostbyname", return_value="192.0.2.1"):
            answer = WrappedResolver().resolve("example.test", "A")  # type: ignore[no-untyped-call]

        assert answer.rrset is not None
        self.assertEqual(answer.rrset.rdtype, dns.rdatatype.A)
        self.assertEqual([rdata.to_text() for rdata in answer], ["192.0.2.1"])

    def test_aaaa_query_returns_ipv6_addresses(self) -> None:
        for rdtype in ("AAAA", dns.rdatatype.AAAA):
            with self.subTest(rdtype=rdtype):
                with (
                    patch("artemis.retrying_resolver.socket.gethostbyname", return_value="192.0.2.1"),
                    patch(
                        "artemis.retrying_resolver.socket.getaddrinfo",
                        return_value=_getaddrinfo_result("2001:db8::1", "2001:db8::2"),
                    ) as getaddrinfo,
                ):
                    answer = WrappedResolver().resolve("example.test", rdtype)  # type: ignore[no-untyped-call]

                getaddrinfo.assert_called_once_with("example.test", None, socket.AF_INET6)
                assert answer.rrset is not None
                self.assertEqual(answer.rrset.rdtype, dns.rdatatype.AAAA)
                self.assertEqual(sorted(rdata.to_text() for rdata in answer), ["2001:db8::1", "2001:db8::2"])

    def test_aaaa_query_drops_the_scope_of_link_local_addresses(self) -> None:
        with (
            patch("artemis.retrying_resolver.socket.gethostbyname", return_value="192.0.2.1"),
            patch("artemis.retrying_resolver.socket.getaddrinfo", return_value=_getaddrinfo_result("fe80::1%eth0")),
        ):
            answer = WrappedResolver().resolve("example.test", "AAAA")  # type: ignore[no-untyped-call]

        self.assertEqual([rdata.to_text() for rdata in answer], ["fe80::1"])

    def test_aaaa_query_falls_back_to_dns_when_the_system_resolver_has_no_ipv6_address(self) -> None:
        sentinel = object()
        with (
            patch("artemis.retrying_resolver.socket.gethostbyname", return_value="192.0.2.1"),
            patch("artemis.retrying_resolver.socket.getaddrinfo", side_effect=socket.gaierror),
            patch.object(WrappedResolver.__mro__[1], "resolve", return_value=sentinel) as resolve,
        ):
            self.assertIs(WrappedResolver().resolve("example.test", "AAAA"), sentinel)  # type: ignore[no-untyped-call]

        resolve.assert_called_once_with("example.test", "AAAA")


if __name__ == "__main__":
    unittest.main()
