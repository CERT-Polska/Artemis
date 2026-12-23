from typing import Any

from karton.core import Task
from pydantic import BaseModel

from artemis.binds import TaskStatus
from artemis.db_proxy_client import DBProxy


class KartonWorkerDB:
    def __init__(self) -> None:
        self._proxy = DBProxy("scanner-db")

    def analysis_stopped(self, analysis_id: str) -> bool:
        return self._proxy.call_bool("analysis-stopped", analysis_id=analysis_id)

    def analysis_target(self, analysis_id: str) -> str | None:
        target = self._proxy.call("analysis-target", analysis_id=analysis_id)
        if target is not None and not isinstance(target, str):
            raise ValueError("Invalid analysis target")
        return target

    def task_failed(self, task_id: str) -> bool:
        return self._proxy.call_bool("task-failed", task_id=task_id)

    def save_module_started_task(self, module_identity: str, task: Task) -> bool:
        return self._proxy.call_bool("start", module_identity=module_identity, task=task.to_dict())

    def save_task_result(
        self, task: Task, *, status: TaskStatus, status_reason: str | None = None, data: Any = None
    ) -> None:
        if isinstance(data, BaseModel):
            data = data.dict()
        elif isinstance(data, Exception):
            data = str(data)
        self._proxy.call("result", task=task.to_dict(), status=status, status_reason=status_reason, data=data)

    def save_task_logs(self, task_id: str, logs: bytes) -> None:
        self._proxy.call("logs", task_id=task_id, logs=logs.decode("utf-8", errors="replace"))
