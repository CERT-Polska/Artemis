import unittest

from artemis.reporting.base.asset import Asset
from artemis.reporting.base.asset_type import AssetType


class AssetTest(unittest.TestCase):
    def test_bare_ip_addresses_are_preserved(self) -> None:
        for ip in ("192.0.2.1", "2001:db8::1", "::1"):
            with self.subTest(ip=ip):
                self.assertEqual(Asset(asset_type=AssetType.IP, name=ip).domain_ips, [ip])

    def test_ip_hosts_are_extracted_from_endpoints(self) -> None:
        for name, ip in (("192.0.2.1:443", "192.0.2.1"), ("https://[2001:db8::1]:443/", "2001:db8::1")):
            with self.subTest(name=name):
                self.assertEqual(Asset(asset_type=AssetType.OPEN_PORT, name=name).domain_ips, [ip])
