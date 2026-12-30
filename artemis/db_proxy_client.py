import json
from typing import Any, Literal

import requests
from karton.core import Task
from pydantic import BaseModel

from artemis.binds import TaskStatus
from artemis.json_utils import JSONEncoderAdditionalTypes


class DBProxy:
    CONNECT_TIMEOUT_SECONDS = 5
    READ_TIMEOUT_SECONDS = 120

    # Internal calls must stream complete responses and never use a scanner's HTTP proxy.
    def __init__(self, service: str) -> None:
        self.url = f"http://{service}:8000"
        self.session = requests.Session()
        self.session.trust_env = False

    def call(self, method: Literal["GET", "POST"], operation: str, **payload: Any) -> Any:
        is_read = method == "GET"
        with self.session.request(
            method,
            f"{self.url}/{operation}",
            params=payload if is_read else None,
            data=None if is_read else json.dumps(payload, cls=JSONEncoderAdditionalTypes).encode(),
            headers=None if is_read else {"Content-Type": "application/json"},
            timeout=(self.CONNECT_TIMEOUT_SECONDS, self.READ_TIMEOUT_SECONDS),
            allow_redirects=False,
            stream=True,
        ) as response:
            if response.status_code != 200:
                raise requests.HTTPError(f"{operation} returned HTTP {response.status_code}", response=response)
            return response.json()

    def call_bool(self, method: Literal["GET", "POST"], operation: str, **payload: Any) -> bool:
        result = self.call(method, operation, **payload)
        if not isinstance(result, bool):
            raise ValueError(f"Expected a boolean from {operation}")
        return result


class KartonWorkerDBClient:
    def __init__(self) -> None:
        self._proxy = DBProxy("karton-db-proxy")

    def analysis_stopped(self, analysis_id: str) -> bool:
        return self._proxy.call_bool("GET", "analysis-stopped", analysis_id=analysis_id)

    def analysis_target(self, analysis_id: str) -> str | None:
        target = self._proxy.call("GET", "analysis-target", analysis_id=analysis_id)
        if target is not None and not isinstance(target, str):
            raise ValueError("Invalid analysis target")
        return target

    def task_failed(self, task_id: str) -> bool:
        return self._proxy.call_bool("GET", "task-failed", task_id=task_id)

    def save_module_started_task(self, module_identity: str, task: Task) -> bool:
        return self._proxy.call_bool(
            "POST", "save-module-started-task", module_identity=module_identity, task=task.to_dict()
        )

    def save_task_result(
        self, task: Task, *, status: TaskStatus, status_reason: str | None = None, data: Any = None
    ) -> None:
        if isinstance(data, BaseModel):
            data = data.dict()
        elif isinstance(data, Exception):
            data = str(data)
        self._proxy.call("POST", "result", task=task.to_dict(), status=status, status_reason=status_reason, data=data)

    def save_task_logs(self, task_id: str, logs: bytes) -> None:
        self._proxy.call("POST", "logs", task_id=task_id, logs=logs.decode("utf-8", errors="replace"))
