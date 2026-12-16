#!/usr/bin/env python3
import itertools
from typing import List, Tuple

import pymysql
from karton.core import Task
from pydantic import BaseModel

from artemis import load_risk_class, scanned_assets_api, task_utils
from artemis.binds import Service, TaskStatus, TaskType
from artemis.module_base import ArtemisBase
from artemis.modules.data.common_sql_credentials import COMMON_SQL_CREDENTIALS
from artemis.task_utils import get_target_host

BRUTE_CREDENTIALS = COMMON_SQL_CREDENTIALS + [
    ("mysql", "mysql"),
    ("root", "MyNewPass"),
]


class MySQLBruterResult(BaseModel):
    credentials: List[Tuple[str, str]] = []


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class MySQLBruter(ArtemisBase):
    """
    Performs a brute force attack on MySQL servers to guess login and password.
    """

    identity = "mysql_bruter"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.MYSQL.value},
    ]

    def run(self, current_task: Task) -> None:
        host = get_target_host(current_task)
        port = current_task.get_payload("port")

        result = MySQLBruterResult()

        usernames = scanned_assets_api.get_assets(
            current_task.priority, "get_usernames", task_utils.get_target_url(current_task, require_http=False)
        )
        passwords = [password for _, password in BRUTE_CREDENTIALS]

        for username, password in set(BRUTE_CREDENTIALS + list(itertools.product(usernames, passwords))):
            conn = None
            try:
                conn = self.throttle_request(
                    lambda: pymysql.connect(host=host, port=port, user=username, password=password)
                )
                result.credentials.append((username, password))
            except pymysql.err.OperationalError:
                pass
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        if result.credentials:
            status = TaskStatus.INTERESTING
            status_reason = "Found working credentials for the MySQL server: " + ", ".join(
                sorted([username + ":" + password for username, password in result.credentials])
            )
        else:
            status = TaskStatus.OK
            status_reason = None
        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=result)


if __name__ == "__main__":
    MySQLBruter.parallel_loop()
