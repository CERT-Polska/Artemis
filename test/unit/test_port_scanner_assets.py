import unittest

from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.base.language import Language
from artemis.reporting.modules.port_scanner.reporter import PortScannerReporter


class PortScannerAssetsTest(unittest.TestCase):
    def test_service_inventory(self) -> None:
        ip = "192.0.2.1"
        services = {"22": "SSH", "445": "smb", "1234": "redis", "80": "http", "99": "unknown"}
        assets = PortScannerReporter.get_assets(
            {
                "headers": {"receiver": "port_scanner"},
                "payload": {"ip": ip},
                "result": {ip: {port: {"service": service, "version": "N/A"} for port, service in services.items()}},
            },
            false_positives=frozenset(),
        )
        self.assertCountEqual(
            [(a.name, a.additional_type, a.version) for a in assets if a.asset_type == AssetType.TECHNOLOGY],
            [(f"{ip}:22", "ssh", None), (f"{ip}:445", "smb", None), (f"{ip}:1234", "redis", None)],
        )
        self.assertEqual(sum(a.asset_type == AssetType.OPEN_PORT for a in assets), len(services))

    def test_false_positive_filtering(self) -> None:
        task_result = {
            "headers": {"receiver": "port_scanner"},
            "payload": {"ip": "192.0.2.1"},
            "result": {"192.0.2.1": {"22": {"service": "ssh"}}},
        }

        assets = PortScannerReporter.get_assets(task_result, false_positives=frozenset())
        self.assertEqual([a.additional_type for a in assets if a.asset_type == AssetType.TECHNOLOGY], ["ssh"])

        assets = PortScannerReporter.get_assets(task_result, false_positives=frozenset({("22", "ssh")}))
        self.assertEqual([a.additional_type for a in assets if a.asset_type == AssetType.TECHNOLOGY], [])
        self.assertEqual([a.additional_type for a in assets if a.asset_type == AssetType.OPEN_PORT], ["ssh"])

    def test_report_false_positive_filtering(self) -> None:
        ip = "192.0.2.1"
        for service in ("RDP", "VNC"):
            with self.subTest(service=service):
                task_result = {
                    "headers": {"receiver": "port_scanner"},
                    "payload": {"ip": ip},
                    "payload_persistent": {"original_target": ip},
                    "created_at": None,
                    "result": {ip: {"111": {"service": service}, "445": {"service": "smb"}}},
                }
                reports = PortScannerReporter.create_reports(task_result, Language.en_US)  # type: ignore
                self.assertEqual([report.target for report in reports], [f"smb://{ip}:445"])

                reports = PortScannerReporter.create_reports(
                    task_result, Language.en_US, false_positives=frozenset({("445", "smb")})  # type: ignore
                )
                self.assertEqual([report.target for report in reports], [f"{service.lower()}://{ip}:111"])
