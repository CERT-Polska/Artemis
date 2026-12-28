from typing import Any

from fastapi import Body, FastAPI, HTTPException
from karton.core import Task
from karton.core.task import TaskData

from artemis.binds import TaskStatus
from artemis.karton_worker_db import KartonWorkerDB

karton = FastAPI(openapi_url=None)
db = KartonWorkerDB()


@karton.post("/analysis-stopped")
def analysis_stopped(analysis_id: str = Body(embed=True)) -> bool:
    return db.analysis_stopped(analysis_id)


@karton.post("/analysis-target")
def analysis_target(analysis_id: str = Body(embed=True)) -> str | None:
    return db.analysis_target(analysis_id)


@karton.post("/task-failed")
def task_failed(task_id: str = Body(embed=True)) -> bool:
    return db.task_failed(task_id)


def parse_task(task: TaskData) -> Task:
    headers = task["headers"]
    if not headers.get("type") or not all(isinstance(value, str) for value in headers.values()):
        raise HTTPException(422, "Invalid task headers")
    try:
        return Task.from_dict(task)
    except ValueError as exc:
        raise HTTPException(422, "Invalid task state or priority") from exc


@karton.post("/start")
def start(module_identity: str = Body(), task: TaskData = Body()) -> bool:
    return db.save_module_started_task(module_identity, parse_task(task))


@karton.post("/result")
def result(
    task: TaskData = Body(),
    status: TaskStatus = Body(),
    status_reason: str | None = Body(None),
    data: Any = Body(None),
) -> None:
    db.save_task_result(parse_task(task), status=status, status_reason=status_reason, data=data)


@karton.post("/logs")
def logs(task_id: str = Body(), logs: str = Body()) -> None:
    db.save_task_logs(task_id, logs.encode())
