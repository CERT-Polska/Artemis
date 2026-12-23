import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from karton.core import Task
from karton.core.task import TaskData

from artemis.autoreporter_db import ReportJob
from artemis.binds import TaskStatus
from artemis.db import (
    DB,
    Analysis,
    ReportGenerationTask,
    ReportGenerationTaskStatus,
    TaskResult,
)
from artemis.json_utils import JSONEncoderAdditionalTypes
from artemis.reporting.export.common import OUTPUT_LOCATION
from artemis.utils import tag_to_filename

karton = FastAPI(openapi_url=None)
db = DB()


@karton.post("/analysis-stopped")
def analysis_stopped(analysis_id: str = Body(embed=True)) -> bool:
    with db.session() as session:
        return bool(session.query(Analysis.stopped).filter(Analysis.id == analysis_id).scalar())


@karton.post("/analysis-target")
def analysis_target(analysis_id: str = Body(embed=True)) -> str | None:
    with db.session() as session:
        target: str | None = session.query(Analysis.target).filter(Analysis.id == analysis_id).scalar()
        return target


@karton.post("/task-failed")
def task_failed(task_id: str = Body(embed=True)) -> bool:
    with db.session() as session:
        status: str | None = session.query(TaskResult.status).filter(TaskResult.id == task_id).scalar()
        return status == TaskStatus.ERROR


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


reporting = FastAPI(openapi_url=None)


@reporting.post("/pending-job", response_model=ReportJob | None)
def pending_job() -> ReportGenerationTask | None:
    return db.take_single_report_generation_task()


@reporting.post("/previous-outputs")
def previous_outputs() -> list[str]:
    return [task.output_location for task in db.list_report_generation_tasks() if task.output_location]


@reporting.post("/results")
def results(time_from: datetime = Body(), tag: str | None = Body(None)) -> StreamingResponse:
    def rows() -> Iterator[str]:
        for row in db.get_task_results_since(time_from, tag):
            yield json.dumps(dict(row), cls=JSONEncoderAdditionalTypes) + "\n"

    return StreamingResponse(rows(), media_type="application/x-ndjson")


@reporting.post("/complete")
def complete(task_id: int = Body(), output_location: str = Body(), alerts: list[str] = Body()) -> None:
    job = db.get_report_generation_task(task_id)
    if job is None:
        raise HTTPException(404, "Report job not found")
    try:
        timestamp = datetime.fromisoformat(Path(output_location).name)
    except ValueError as exc:
        raise HTTPException(422, "Invalid export timestamp") from exc
    expected = OUTPUT_LOCATION / tag_to_filename(str(job.tag)) / timestamp.isoformat(timespec="microseconds")
    if output_location != str(expected):
        raise HTTPException(422, "Invalid export path")
    db.save_report_generation_task_results(
        task_id, ReportGenerationTaskStatus.DONE, output_location=output_location, alerts=alerts
    )


@reporting.post("/fail")
def fail(task_id: int = Body(), error: str = Body()) -> None:
    db.save_report_generation_task_results(task_id, ReportGenerationTaskStatus.FAILED, error=error)
