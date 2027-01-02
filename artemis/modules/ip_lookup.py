#!/usr/bin/env python3
from typing import List, Tuple

from karton.core import Task

from artemis import load_risk_class
from artemis.binds import TaskStatus, TaskType
from artemis.config import Config
from artemis.module_base import ArtemisBase
from artemis.resolvers import lookup
from artemis.ssrf import ip_bad


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.LOW)
class IPLookup(ArtemisBase):
    """
    Resolves IP addresses of domains so that HTTP-related modules can be run on the IPs directly.
    """

    identity = "IPLookup"
    filters = [
        {"type": TaskType.DOMAIN.value},
    ]

    def _process(self, current_task: Task, domain: str) -> Tuple[List[str], List[str]]:
        found_ips = lookup(domain)
        skipped: List[str] = []
        for found_ip in found_ips:
            if Config.SSRF.SSRF_PROTECTION_ENABLED and ip_bad(found_ip):
                self.log.info("Not creating a task for %s due to SSRF protection", found_ip)
                skipped.append(found_ip)
                continue

            new_task = Task({"type": TaskType.NEW}, payload={"data": found_ip})
            self.add_task(current_task, new_task)
        return list(found_ips), skipped

    def run(self, current_task: Task) -> None:
        domain = current_task.get_payload(TaskType.DOMAIN)
        ips, skipped = self._process(current_task, domain)
        self.save_task_result(
            task=current_task,
            status=TaskStatus.OK,
            data={"ips": ips, "skipped_due_to_ssrf_protection": skipped},
        )


if __name__ == "__main__":
    IPLookup.parallel_loop()
