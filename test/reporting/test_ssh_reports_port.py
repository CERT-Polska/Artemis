import datetime
from typing import Any, Dict
from unittest import TestCase

from artemis.binds import Service, TaskType
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result


def _task_result(receiver: str, port: int, result: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "created_at": datetime.datetime(2026, 12, 1),
        "target_string": f"198.51.100.10:{port}",
        "headers": {"receiver": receiver, "type": TaskType.SERVICE.value, "service": Service.SSH.value},
        "payload": {"host": "198.51.100.10", "port": port},
        "payload_persistent": {"original_ip": "198.51.100.10", "original_target": "198.51.100.10"},
        "status": "INTERESTING",
        "result": result,
    }


class SSHReportsPortTest(TestCase):
    def test_non_default_port_is_kept(self) -> None:
        for receiver, result in [
            ("ssh_bruter", {"credentials": [["root", "root"]]}),
            ("ssh_bad_keys", {"bad_keys": []}),
        ]:
            (report,) = reports_from_task_result(_task_result(receiver, 2222, result), Language.en_US)  # type: ignore
            self.assertEqual(report.target, "ssh://198.51.100.10:2222/")
