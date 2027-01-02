import socket
import unittest
from typing import Any
from unittest.mock import MagicMock, patch

import pymysql
from karton.core import Task

from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.modules.mysql_bruter import MySQLBruter


class MySQLBruterSSRFProtectionTest(unittest.TestCase):
    HOST = "mysql.test"
    PORT = 3306

    def _infos(self, *addresses: str) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, self.PORT)) for address in addresses]

    def _run(self, getaddrinfo: MagicMock) -> tuple[Task, MagicMock, MagicMock]:
        module = MagicMock()
        module.throttle_request.side_effect = lambda f: f()
        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.MYSQL.value},
            payload={"host": self.HOST, "port": self.PORT},
        )

        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch("artemis.password_utils.scanned_assets_api.get_assets", return_value=[]),
            patch("artemis.ssrf._getaddrinfo", getaddrinfo),
            patch("artemis.modules.mysql_bruter.pymysql.connect", side_effect=pymysql.err.OperationalError) as connect,
        ):
            MySQLBruter.run(module, task)

        return task, module, connect

    def test_blocked_address_is_not_scanned(self) -> None:
        task, module, connect = self._run(MagicMock(return_value=self._infos("10.0.0.1")))

        connect.assert_not_called()
        module.save_task_result.assert_called_once_with(
            task=task, status=TaskStatus.ERROR, status_reason="Not scanned due to SSRF protection"
        )

    def test_unresolvable_host_is_not_scanned(self) -> None:
        error = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        task, module, connect = self._run(MagicMock(side_effect=error))

        connect.assert_not_called()
        module.save_task_result.assert_called_once_with(
            task=task, status=TaskStatus.OK, status_reason="Unable to resolve host"
        )

    def test_invalid_host_name_is_not_scanned(self) -> None:
        # socket.getaddrinfo raises this for a host name with a label that is too long
        error = UnicodeEncodeError("idna", "a" * 64, 0, 64, "label too long")
        task, module, connect = self._run(MagicMock(side_effect=error))

        connect.assert_not_called()
        module.save_task_result.assert_called_once_with(
            task=task, status=TaskStatus.OK, status_reason="Unable to resolve host"
        )

    def test_all_login_attempts_connect_to_the_address_resolved_once(self) -> None:
        getaddrinfo = MagicMock(return_value=self._infos("9.9.9.9"))
        _, module, connect = self._run(getaddrinfo)

        getaddrinfo.assert_called_once()
        self.assertGreater(connect.call_count, 1)
        for call in connect.call_args_list:
            self.assertEqual(call.kwargs["host"], "9.9.9.9")
            self.assertEqual(call.kwargs["port"], self.PORT)
        module.save_task_result.assert_called_once()
        self.assertEqual(module.save_task_result.call_args.kwargs["status"], TaskStatus.OK)
