import unittest

from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.modules.port_scanner.reporter import PortScannerReporter


class PortScannerAssetsTest(unittest.TestCase):
    def test_service_inventory(self) -> None:
        ip = "192.0.2.1"
        services = {"22": "SSH", "445": "smb", "1234": "redis", "80": "http", "111": "rdp", "99": "unknown"}
        assets = PortScannerReporter.get_assets(
            {
                "headers": {"receiver": "port_scanner"},
                "payload": {"ip": ip},
                "result": {ip: {port: {"service": service, "version": "N/A"} for port, service in services.items()}},
            }
        )
        self.assertCountEqual(
            [(a.name, a.additional_type, a.version) for a in assets if a.asset_type == AssetType.TECHNOLOGY],
            [(f"{ip}:22", "ssh", None), (f"{ip}:445", "smb", None), (f"{ip}:1234", "redis", None)],
        )
        self.assertEqual(sum(a.asset_type == AssetType.OPEN_PORT for a in assets), len(services))
