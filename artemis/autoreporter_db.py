from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from artemis.db import DB, ReportGenerationTaskStatus


@dataclass(frozen=True)
class ReportJob:
    id: int
    tag: str | None
    language: str
    custom_template_arguments: dict[str, Any] | None
    skip_previously_exported: bool
    skip_hooks: bool
    skip_suspicious_reports: bool
    include_only_results_since: datetime | None


class AutoreporterDB:
    def __init__(self) -> None:
        self._db = DB()

    def take_single_report_generation_task(self) -> ReportJob | None:
        task = self._db.take_single_report_generation_task()
        if task is None:
            return None
        return ReportJob(
            id=task.id,
            tag=task.tag,
            language=task.language,
            custom_template_arguments=cast(dict[str, Any] | None, task.custom_template_arguments),
            skip_previously_exported=task.skip_previously_exported,
            skip_hooks=task.skip_hooks,
            skip_suspicious_reports=task.skip_suspicious_reports,
            include_only_results_since=task.include_only_results_since,
        )

    def previous_output_locations(self) -> list[str]:
        return [task.output_location for task in self._db.list_report_generation_tasks() if task.output_location]

    def get_task_results_since(self, time_from: datetime, tag: str | None = None) -> Iterator[dict[str, Any]]:
        return self._db.get_task_results_since(time_from, tag=tag)

    def complete_task(self, task_id: int, output_location: str, alerts: list[str]) -> None:
        self._db.save_report_generation_task_results(
            task_id, ReportGenerationTaskStatus.DONE, output_location=output_location, alerts=alerts
        )

    def fail_task(self, task_id: int, error: str) -> None:
        self._db.save_report_generation_task_results(task_id, ReportGenerationTaskStatus.FAILED, error=error)
