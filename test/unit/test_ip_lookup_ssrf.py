import unittest
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

from karton.core import Task

from artemis.binds import TaskStatus, TaskType
from artemis.config import Config
from artemis.modules.ip_lookup import IPLookup


class IPLookupSSRFProtectionTest(unittest.TestCase):
    def _run(self, found_ips: List[str], ssrf_protection_enabled: bool) -> MagicMock:
        module = MagicMock()
        module._process.side_effect = lambda current_task, domain: IPLookup._process(module, current_task, domain)
        task = Task({"type": TaskType.DOMAIN}, payload={TaskType.DOMAIN.value: "test.example"})

        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", ssrf_protection_enabled),
            patch("artemis.modules.ip_lookup.lookup", return_value=set(found_ips)) as mock_lookup,
        ):
            IPLookup.run(module, task)

        mock_lookup.assert_called_once_with("test.example")
        return module

    @staticmethod
    def _created_task_ips(module: MagicMock) -> List[str]:
        ips = []
        for call in module.add_task.call_args_list:
            _, new_task = call.args
            assert new_task.headers["type"] == TaskType.NEW
            ips.append(new_task.payload["data"])
        return ips

    @staticmethod
    def _saved_data(module: MagicMock) -> Dict[str, Any]:
        module.save_task_result.assert_called_once()
        kwargs = module.save_task_result.call_args.kwargs
        assert kwargs["status"] == TaskStatus.OK
        data: Dict[str, Any] = kwargs["data"]
        return data

    def test_blocked_ip_gets_no_task(self) -> None:
        module = self._run(["9.9.9.9", "10.0.0.1"], ssrf_protection_enabled=True)

        self.assertEqual(self._created_task_ips(module), ["9.9.9.9"])
        data = self._saved_data(module)
        self.assertEqual(sorted(data["ips"]), ["10.0.0.1", "9.9.9.9"])
        self.assertEqual(data["skipped_due_to_ssrf_protection"], ["10.0.0.1"])

    def test_protection_disabled_creates_tasks_for_all_ips(self) -> None:
        module = self._run(["9.9.9.9", "10.0.0.1"], ssrf_protection_enabled=False)

        self.assertEqual(sorted(self._created_task_ips(module)), ["10.0.0.1", "9.9.9.9"])
        data = self._saved_data(module)
        self.assertEqual(sorted(data["ips"]), ["10.0.0.1", "9.9.9.9"])
        self.assertEqual(data["skipped_due_to_ssrf_protection"], [])


if __name__ == "__main__":
    unittest.main()
