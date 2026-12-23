import json
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from pydantic import BaseModel, StrictBool

from artemis.db_proxy_client import DBProxy


class ReportJob(BaseModel, frozen=True):
    id: int
    tag: str | None
    language: str
    custom_template_arguments: dict[str, Any] | None
    skip_previously_exported: StrictBool
    skip_hooks: StrictBool
    skip_suspicious_reports: StrictBool
    include_only_results_since: datetime | None


class AutoreporterDB:
    def __init__(self) -> None:
        self._proxy = DBProxy("reporting-db")

    def take_single_report_generation_task(self) -> ReportJob | None:
        job = self._proxy.call("pending-job")
        return ReportJob(**job) if job is not None else None

    def previous_output_locations(self) -> list[str]:
        paths = self._proxy.call("previous-outputs")
        if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
            raise ValueError("Invalid previous output paths")
        return paths

    def get_task_results_since(self, time_from: datetime, tag: str | None = None) -> Iterator[dict[str, Any]]:
        with self._proxy.post("results", time_from=time_from, tag=tag) as response:
            for line in response.iter_lines():
                row = json.loads(line)
                row["created_at"] = datetime.fromisoformat(row["created_at"])
                yield row

    def complete_task(self, task_id: int, output_location: str, alerts: list[str]) -> None:
        self._proxy.call("complete", task_id=task_id, output_location=output_location, alerts=alerts)

    def fail_task(self, task_id: int, error: str) -> None:
        self._proxy.call("fail", task_id=task_id, error=error)
