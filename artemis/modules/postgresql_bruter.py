#!/usr/bin/env python3
import socket
from typing import List, Tuple

import psycopg2
from karton.core import Task
from pydantic import BaseModel

from artemis import load_risk_class, password_utils
from artemis.binds import Service, TaskStatus, TaskType
from artemis.module_base import ArtemisBase
from artemis.modules.data.common_sql_credentials import COMMON_SQL_CREDENTIALS
from artemis.ssrf import SSRFDetected, resolve_for_connection
from artemis.task_utils import get_target_host

BRUTE_CREDENTIALS = COMMON_SQL_CREDENTIALS + [
    ("postgresql", "postgresql"),
    ("postgres", "postgres"),
]


class PostgreSQLBruterResult(BaseModel):
    credentials: List[Tuple[str, str]] = []


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class PostgreSQLBruter(ArtemisBase):
    """
    Performs a brute force attack on PostgreSQL servers to guess login and password.
    """

    identity = "postgresql_bruter"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.POSTGRESQL.value},
    ]

    def run(self, current_task: Task) -> None:
        host = get_target_host(current_task)
        port = current_task.get_payload("port")

        try:
            address = resolve_for_connection(host, port)
        except SSRFDetected:
            self.save_task_result(
                task=current_task, status=TaskStatus.ERROR, status_reason="Not scanned due to SSRF protection"
            )
            return
        except socket.gaierror:
            self.save_task_result(task=current_task, status=TaskStatus.OK, status_reason="Unable to resolve host")
            return

        result = PostgreSQLBruterResult()

        for username, password in password_utils.get_service_credentials(current_task, BRUTE_CREDENTIALS):
            conn = None
            try:
                conn = self.throttle_request(
                    lambda: psycopg2.connect(host=host, hostaddr=address, port=port, user=username, password=password)
                )
                result.credentials.append((username, password))
            except psycopg2.OperationalError:
                pass
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        if result.credentials:
            status = TaskStatus.INTERESTING
            status_reason = "Found working credentials for the PostgreSQL server: " + ", ".join(
                sorted([username + ":" + password for username, password in result.credentials])
            )
        else:
            status = TaskStatus.OK
            status_reason = None
        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=result)


if __name__ == "__main__":
    PostgreSQLBruter.parallel_loop()
