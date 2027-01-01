import socket
from test.base import ArtemisModuleTestCase
from unittest.mock import MagicMock, patch

from karton.core import Task

from artemis.binds import TaskStatus, TaskType
from artemis.config import Config
from artemis.modules.reverse_dns_lookup import ReverseDNSLookup


class ReverseDNSLookupTest(ArtemisModuleTestCase):
    karton_class = ReverseDNSLookup  # type: ignore

    @patch(
        "artemis.modules.reverse_dns_lookup.gethostbyaddr", return_value=("students.mimuw.edu.pl", [], ["193.0.96.129"])
    )
    def test_simple(self, mock_gethostbyaddr) -> None:  # type: ignore
        task = Task(
            {"type": TaskType.IP},
            payload={TaskType.IP: "193.0.96.129"},
            payload_persistent={"original_domain": "mimuw.edu.pl"},
        )
        results = self.run_task(task)

        expected_task = Task(
            {"type": TaskType.NEW, "origin": ReverseDNSLookup.identity},
            payload={"data": "students.mimuw.edu.pl"},
            payload_persistent={"original_domain": "mimuw.edu.pl"},
        )
        del results[0].payload["created_at"]
        self.assertTasksEqual(results, [expected_task])
        mock_gethostbyaddr.assert_called_once_with("193.0.96.129")

    @patch("artemis.modules.reverse_dns_lookup.gethostbyaddr", side_effect=socket.herror(1, "Unknown host"))
    @patch("artemis.modules.reverse_dns_lookup.requests.get")
    def test_ip_without_ptr_record_keeps_hosts_from_apis(self, mock_get, mock_gethostbyaddr) -> None:  # type: ignore
        mock_get.return_value = MagicMock(json=lambda: {"hostnames": ["students.mimuw.edu.pl", "193.0.96.129"]})
        task = Task(
            {"type": TaskType.IP},
            payload={TaskType.IP: "193.0.96.129"},
            payload_persistent={"original_domain": "mimuw.edu.pl"},
        )
        with patch.object(Config.Modules.ReverseDNSLookup, "REVERSE_DNS_APIS", ["https://api.example.com/"]):
            results = self.run_task(task)

        expected_task = Task(
            {"type": TaskType.NEW, "origin": ReverseDNSLookup.identity},
            payload={"data": "students.mimuw.edu.pl"},
            payload_persistent={"original_domain": "mimuw.edu.pl"},
        )
        del results[0].payload["created_at"]
        self.assertTasksEqual(results, [expected_task])
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.OK)
        self.assertEqual(call.kwargs["data"]["found_domains"], ["students.mimuw.edu.pl"])

    @patch("artemis.modules.reverse_dns_lookup.gethostbyaddr", side_effect=socket.herror(4, "No address associated"))
    def test_ip_without_ptr_record_no_data(self, mock_gethostbyaddr) -> None:  # type: ignore
        self.assertEqual(self.karton._lookup("193.0.96.129"), [])

    @patch("artemis.modules.reverse_dns_lookup.gethostbyaddr", side_effect=socket.herror(2, "Host name lookup failure"))
    def test_temporary_resolver_failure_is_not_swallowed(self, mock_gethostbyaddr) -> None:  # type: ignore
        with self.assertRaises(socket.herror):
            self.karton._lookup("193.0.96.129")
