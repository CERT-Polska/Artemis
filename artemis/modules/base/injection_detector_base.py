from typing import Any, Callable, Dict, List, Optional, Sequence

import requests
from karton.core import Task
from karton.core.task import TaskPriority

from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.crawling import get_injectable_parameters, get_links_to_scan
from artemis.module_base import ArtemisBase
from artemis.modules.data.parameters import URL_PARAMS
from artemis.task_utils import get_target_url


class InjectionDetectorBase(ArtemisBase):
    """Base class for HTTP parameter/header injection detector modules."""

    num_retries = Config.Miscellaneous.SLOW_MODULE_NUM_RETRIES
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
    ]
    check_base_url_before_scan: bool = False

    @staticmethod
    def is_url_with_parameters(url: str) -> bool:
        return "?" in url

    @classmethod
    def create_url_with_batch_payload(cls, url: str, param_batch: Sequence[str], payload: str) -> str:
        assignments = {key: payload for key in param_batch}
        concatenation = "&" if cls.is_url_with_parameters(url) else "?"
        return f"{url}{concatenation}" + "&".join(f"{key}={value}" for key, value in assignments.items())

    def build_parameters_to_scan(self, priority: TaskPriority, url: str) -> List[str]:
        parameters = get_injectable_parameters(priority, url)
        self.log.info("Obtained parameters: %s for url %s", parameters, url)
        # Preserve order so discovered parameters are tested before generic wordlist parameters.
        return list(dict.fromkeys(parameters + URL_PARAMS))

    def _minimize_candidates(
        self,
        candidates: Sequence[str],
        is_vulnerable: Callable[[str], bool],
        max_len: int,
        log_prefix: str,
    ) -> List[str]:
        minimal: List[str] = []
        for candidate in candidates:
            if is_vulnerable(candidate):
                minimal.append(candidate)
            if len(minimal) >= max_len:
                break

        if minimal:
            self.log.info("%s: %s -> %s", log_prefix, list(candidates), minimal)
            return minimal

        return list(candidates)

    @staticmethod
    def deduplicate_messages(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        deduplicated: List[Dict[str, Any]] = []
        for item in messages:
            if item not in deduplicated:
                deduplicated.append(item)
        return deduplicated

    def scan(self, urls: List[str], task: Task, session: requests.Session) -> List[Dict[str, Any]]:
        raise NotImplementedError()

    def create_status_reason(self, messages: List[Dict[str, Any]]) -> str:
        return ", ".join(m["statement"] for m in messages)

    def create_data(self, messages: List[Dict[str, Any]]) -> Dict[str, Any]:
        raise NotImplementedError()

    def run(self, current_task: Task) -> None:
        if self.check_base_url_before_scan and not self.check_connection_to_base_url_and_save_error(current_task):
            return

        url = get_target_url(current_task)
        links = get_links_to_scan(url)

        with requests.Session() as session:
            messages = self.scan(urls=links, task=current_task, session=session)

        if messages:
            status = TaskStatus.INTERESTING
            status_reason: Optional[str] = self.create_status_reason(messages)
        else:
            status = TaskStatus.OK
            status_reason = None

        data = self.create_data(messages)
        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=data)
