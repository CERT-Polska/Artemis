from socket import gethostbyname
from test.e2e.base import BaseE2ETestCase

from artemis.db import DB
from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.base.language import Language
from artemis.reporting.export.db import DataLoader


class PortScannerE2ETestCase(BaseE2ETestCase):
    def test_redis_technology(self) -> None:
        ip = gethostbyname("test-redis")
        tag = "redis-technology"
        self.submit_tasks_with_modules_enabled([ip], tag, ["classifier", "port_scanner"])
        self.wait_for_tasks_finished()

        assets = DataLoader(DB(), blocklist=[], language=Language("en_US"), tag=tag, silent=True).assets
        self.assertIn(
            (f"{ip}:6379", "redis", None),
            [(a.name, a.additional_type, a.version) for a in assets if a.asset_type == AssetType.TECHNOLOGY],
        )
