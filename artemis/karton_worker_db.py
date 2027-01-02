from typing import Any

from karton.core import Task

from artemis.binds import TaskStatus
from artemis.db import DB, Analysis, TaskResult


class KartonWorkerDB:
    def __init__(self) -> None:
        self._db = DB()

    def analysis_stopped(self, analysis_id: str) -> bool:
        with self._db.session() as session:
            row = session.query(Analysis.stopped).filter(Analysis.id == analysis_id).one_or_none()
            # A deleted analysis (POST /api/stop-and-delete-analysis) counts as stopped.
            return row is None or bool(row.stopped)

    def analysis_target(self, analysis_id: str) -> str | None:
        with self._db.session() as session:
            target: str | None = session.query(Analysis.target).filter(Analysis.id == analysis_id).scalar()
            return target

    def task_failed(self, task_id: str) -> bool:
        with self._db.session() as session:
            status: str | None = session.query(TaskResult.status).filter(TaskResult.id == task_id).scalar()
            return status == TaskStatus.ERROR

    def save_module_started_task(self, module_identity: str, task: Task) -> bool:
        return self._db.save_module_started_task(module_identity, task)

    def save_task_result(
        self, task: Task, *, status: TaskStatus, status_reason: str | None = None, data: Any = None
    ) -> None:
        self._db.save_task_result(task, status=status, status_reason=status_reason, data=data)

    def save_task_logs(self, task_id: str, logs: bytes) -> None:
        self._db.save_task_logs(task_id, logs)
