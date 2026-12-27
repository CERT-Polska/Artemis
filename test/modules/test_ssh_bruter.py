import socket
from test.base import ArtemisModuleTestCase
from unittest.mock import patch

from karton.core import Task

from artemis.binds import Service, TaskStatus, TaskType
from artemis.modules.ssh_bruter import SSHBruter


class TestSSHBruter(ArtemisModuleTestCase):
    karton_class = SSHBruter  # type: ignore

    def test_simple(self) -> None:
        ip = socket.gethostbyname("test-ssh-with-easy-password")

        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.SSH},
            payload={"host": ip, "port": 2222},
        )

        # Keep the integration test independent of the generated password list and its order.
        with patch(
            "artemis.modules.ssh_bruter.password_utils.get_service_credentials",
            return_value=[("user", "incorrect"), ("user", "password")],
        ), patch("artemis.modules.ssh_bruter.Config.Modules.SSHBruter.ADDITIONAL_BRUTE_FORCE_SLEEP_SECONDS", 0):
            self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(call.kwargs["status_reason"], "Found working credentials for SSH connection: user:password")
        self.assertEqual(call.kwargs["data"].credentials, [("user", "password")])
