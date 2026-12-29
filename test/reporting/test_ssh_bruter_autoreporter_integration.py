import socket
from test.base import BaseReportingTest
from unittest.mock import patch

from karton.core import Task

from artemis.binds import Service, TaskType
from artemis.modules.ssh_bruter import SSHBruter
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import reports_from_task_result


class SSHBruterAutoreporterIntegrationTest(BaseReportingTest):
    karton_class = SSHBruter  # type: ignore

    def test_ssh_with_easy_access(self) -> None:
        host = socket.gethostbyname("test-ssh-with-easy-password")
        port = 2222
        message = self._run_task_and_get_message(host, port)
        self.assertIn(
            "The following addresses contain SSH servers where simple login/password pair allows logging in:",
            message,
        )
        self.assertIn(
            "the following credentials allow logging in",
            message,
        )
        self.assertIn(f"ssh://{host}", message)

    def _run_task_and_get_message(self, host: str, port: int) -> str:
        task = Task(
            {"type": TaskType.SERVICE, "service": Service.SSH},
            payload={"host": host, "port": port},
            payload_persistent={"original_domain": host},
        )

        # Keep the integration test independent of the generated password list and its order.
        with patch(
            "artemis.modules.ssh_bruter.password_utils.get_service_credentials",
            return_value=[("user", "password")],
        ), patch("artemis.modules.ssh_bruter.Config.Modules.SSHBruter.ADDITIONAL_BRUTE_FORCE_SLEEP_SECONDS", 0):
            self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        data = {
            "created_at": None,
            "headers": {
                "receiver": "ssh_bruter",
            },
            "payload": {
                "last_domain": host,
                "host": host,
                "port": port,
            },
            "payload_persistent": {
                "original_domain": host,
            },
            "status": "INTERESTING",
            "result": call.kwargs["data"],
        }

        reports = reports_from_task_result(data, Language.en_US)  # type: ignore
        message_template = self.generate_message_template()
        return message_template.render(
            {
                "data": {
                    "custom_template_arguments": {},
                    "contains_type": set([report.report_type for report in reports]),
                    "reports": reports,
                }
            }
        )
