import asyncio
import dataclasses
import datetime
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Type

import aiohttp
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from karton.core.backend import KartonBackend, KartonServiceInfo
from karton.core.config import Config as KartonConfig
from karton.core.task import TaskPriority as KartonTaskPriority
from pydantic import BaseModel
from redis import Redis

from artemis.api_auth import verify_api_token
from artemis.blocklist import (
    BlocklistItem,
    load_blocklist,
    should_block_scanning,
)
from artemis.cleanup import OLD_MODULES
from artemis.config import Config
from artemis.db import DB, ColumnOrdering, TaskFilter
from artemis.frontend import build_export_zip_response
from artemis.karton_utils import get_binds_that_can_be_disabled, get_num_pending_tasks
from artemis.modules.base.module_runtime_configuration import (
    ModuleRuntimeConfiguration,
)
from artemis.modules.classifier import Classifier
from artemis.modules.runtime_configuration.mail_dns_scanner_configuration import (
    MailDNSScannerConfiguration,
)
from artemis.modules.runtime_configuration.nuclei_configuration import (
    NucleiConfiguration,
)
from artemis.producer import create_tasks
from artemis.reporting.base.language import Language
from artemis.task_utils import (
    get_analysis_num_finished_tasks,
    get_analysis_num_in_progress_tasks,
)
from artemis.templating import (
    dedent,
    render_markdown,
)
from artemis.utils import TAG_WITHOUT_PATH_SEPARATORS

router = APIRouter()
db = DB()
redis = Redis.from_url(Config.Data.REDIS_CONN_STR)

RUNTIME_CONFIGURATION_CLASSES: Dict[str, Type[ModuleRuntimeConfiguration]] = {
    "mail_dns_scanner": MailDNSScannerConfiguration,
    "nuclei": NucleiConfiguration,
}


if Config.Miscellaneous.BLOCKLIST_FILE:
    BLOCKLIST = load_blocklist(Config.Miscellaneous.BLOCKLIST_FILE)
else:
    BLOCKLIST = []

API_SERVICE_INFO = KartonServiceInfo.create(identity="artemis.api")


def _add_scan_progress(analysis: Dict[str, Any], num_pending_tasks_by_id: Dict[str, int]) -> None:
    """Fill the same progress counters that the analyses table shows in the UI."""
    analysis_id = analysis["id"]
    num_pending_tasks = num_pending_tasks_by_id.get(analysis_id, 0)
    num_finished_tasks = get_analysis_num_finished_tasks(redis, analysis_id)
    num_in_progress_tasks = get_analysis_num_in_progress_tasks(redis, analysis_id)
    num_all_tasks = num_finished_tasks + num_in_progress_tasks + num_pending_tasks

    analysis["num_pending_tasks"] = num_pending_tasks
    analysis["num_finished_tasks"] = num_finished_tasks
    analysis["num_in_progress_tasks"] = num_in_progress_tasks
    analysis["num_all_tasks"] = num_all_tasks
    analysis["percentage_finished_tasks"] = 100.0 * num_finished_tasks / num_all_tasks if num_all_tasks else None


def _count_queued_tasks(karton_names: Optional[list[str]]) -> int:
    # We check the backend redis queue length directly to avoid the long runtimes of
    # KartonState.get_all_tasks()
    backend = KartonBackend(config=KartonConfig(), service_info=API_SERVICE_INFO)

    if karton_names:
        sum_all = 0
        for karton_name in karton_names:
            sum_all += sum([backend.redis.llen(key) for key in backend.redis.keys(f"karton.queue.*:{karton_name}")])
        return sum_all
    return sum([backend.redis.llen(key) for key in backend.redis.keys("karton.queue.*")])


async def _karton_names_from_legacy_json_body(request: Request) -> Optional[list[str]]:
    """Keep accepting a JSON list body, which GET /api/num-queued-tasks used historically."""
    raw_body = await request.body()
    if not raw_body:
        return None

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from exc

    if not isinstance(payload, list) or not all(isinstance(item, str) for item in payload):
        raise HTTPException(status_code=400, detail="karton_names must be a list of strings")
    return payload


class ReportGenerationTaskModel(BaseModel):
    id: int
    created_at: datetime.datetime
    comment: Optional[str]
    tag: Optional[str]
    status: str
    language: str
    skip_previously_exported: bool
    zip_url: Optional[str]
    error: Optional[str]
    alerts: Any
    include_only_results_since: Optional[datetime.datetime]


@router.post("/add", dependencies=[Depends(verify_api_token)])
def add(
    targets: list[str],
    tag: Optional[str] = Body(default=None, pattern=TAG_WITHOUT_PATH_SEPARATORS),
    disabled_modules: Optional[list[str]] = Body(default=None),
    enabled_modules: Optional[list[str]] = Body(default=None),
    requests_per_second_override: Optional[float] = Body(default=None),
    priority: str = Body(default="normal"),
    module_runtime_configurations: Optional[Dict[str, Dict[str, Any]]] = Body(default=None),
) -> Dict[str, Any]:
    """Add targets to be scanned.

    You can provide per-task module configurations through the module_runtime_configurations parameter.
    These configurations control runtime behavior (like scan aggressiveness) for each module.
    """
    if disabled_modules and enabled_modules:
        raise HTTPException(
            status_code=400, detail="It's not possible to set both disabled_modules and enabled_modules."
        )

    for task in targets:
        if not Classifier.is_supported(task):
            return {"error": f"Invalid task: {task}"}

    identities_that_can_be_disabled = set([bind.identity for bind in get_binds_that_can_be_disabled()])

    for field, modules in (("enabled_modules", enabled_modules), ("disabled_modules", disabled_modules)):
        invalid = set(modules or []) - identities_that_can_be_disabled
        if invalid:
            raise HTTPException(
                status_code=400,
                detail=f"The following modules from {field} either don't exist or must always be enabled: {','.join(invalid)}",
            )

    if enabled_modules:
        # Let's disable all modules that can be disabled and aren't included in enabled_modules
        disabled_modules = list(identities_that_can_be_disabled - set(enabled_modules))
    elif not disabled_modules:
        disabled_modules = Config.Miscellaneous.MODULES_DISABLED_BY_DEFAULT

    # Validate module configurations if provided
    if module_runtime_configurations:
        for module_name, config in module_runtime_configurations.items():
            config_class = RUNTIME_CONFIGURATION_CLASSES.get(module_name)
            if config_class:
                try:
                    config_instance = config_class.deserialize(config)
                    if not config_instance.validate():
                        raise ValueError(f"Invalid configuration for module {module_name}")
                except Exception as e:
                    raise HTTPException(status_code=400, detail=f"Invalid configuration for {module_name}: {str(e)}")
            else:
                raise HTTPException(status_code=400, detail=f"No runtime configuration class for {module_name}")
    else:
        module_runtime_configurations = {}

    try:
        karton_priority = KartonTaskPriority(priority)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid priority: {priority}. Supported priorities: {', '.join(supported.value for supported in KartonTaskPriority)}",
        )

    task_ids = create_tasks(
        targets,
        tag,
        disabled_modules=disabled_modules,
        priority=karton_priority,
        requests_per_second_override=requests_per_second_override,
        module_runtime_configurations=module_runtime_configurations,
    )

    return {"ok": True, "ids": task_ids}


@router.get("/analyses", dependencies=[Depends(verify_api_token)])
def list_analysis(tag: Optional[str] = None) -> list[Dict[str, Any]]:
    """Returns the list of analysed targets. Any scanned target would be listed here."""
    num_pending_tasks = get_num_pending_tasks(KartonBackend(config=KartonConfig(), service_info=API_SERVICE_INFO))
    if tag:
        analyses = db.get_analyses_by_tag(tag)
    else:
        analyses = db.list_analysis()
    for analysis in analyses:
        _add_scan_progress(analysis, num_pending_tasks)
    return analyses


@router.get("/analyses/{analysis_id}", dependencies=[Depends(verify_api_token)])
def get_analysis(analysis_id: str) -> Dict[str, Any]:
    """Returns a single analysis identified by the ID returned from POST /api/add."""
    analysis = db.get_analysis_by_id(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    num_pending_tasks = get_num_pending_tasks(KartonBackend(config=KartonConfig(), service_info=API_SERVICE_INFO))
    _add_scan_progress(analysis, num_pending_tasks)
    # Same rule as the UI: an analysis is finished when it has no pending Karton tasks.
    analysis["finished"] = analysis["num_pending_tasks"] == 0
    return analysis


@router.get("/get-modules-that-can-be-disabled", dependencies=[Depends(verify_api_token)])
def get_binds_that_can_be_disabled_endpoint() -> list[dict[str, str]]:
    """Returns the list of modules that can be disabled when adding a new scanning task."""
    return [
        {
            "identity": bind.identity,
            "info": render_markdown(dedent(bind.info or "")),
        }
        for bind in get_binds_that_can_be_disabled()
        if bind.identity not in OLD_MODULES
    ]


@router.get("/num-queued-tasks", dependencies=[Depends(verify_api_token)])
async def num_queued_tasks(
    request: Request,
    karton_names: Optional[list[str]] = Query(default=None),
) -> int:
    """Return the number of queued tasks for all or only some kartons.

    Filter modules with repeated query parameters, for example
    ``?karton_names=nuclei&karton_names=port_scanner``. A JSON list body is still
    accepted for compatibility with older clients.
    """
    names = karton_names
    if names is None:
        names = await _karton_names_from_legacy_json_body(request)
    return _count_queued_tasks(names)


@router.get("/task-results", dependencies=[Depends(verify_api_token)])
def get_task_results(
    only_interesting: bool = True,
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=1000),
    analysis_id: Optional[str] = None,
    search: Optional[str] = None,
) -> list[Dict[str, Any]]:
    """Return raw results of the scanning tasks."""
    return db.get_paginated_task_results(
        start=(page - 1) * page_size,
        length=page_size,
        ordering=[ColumnOrdering(column_name="created_at", ascending=True)],
        search_query=search,
        analysis_id=analysis_id,
        task_filter=TaskFilter.INTERESTING if only_interesting else None,
    ).data


@router.get("/task-results/{task_id}", dependencies=[Depends(verify_api_token)])
def get_task_result(task_id: str) -> Dict[str, Any]:
    """Returns a single scanning task result identified by its ID."""
    task = db.get_task_by_id(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return task


@router.post("/stop-and-delete-analysis", dependencies=[Depends(verify_api_token)])
def stop_and_delete_analysis(analysis_id: str) -> Dict[str, bool]:
    backend = KartonBackend(config=KartonConfig(), service_info=API_SERVICE_INFO)

    for task in backend.get_all_tasks():
        if task.root_uid == analysis_id:
            backend.delete_task(task)

    if db.get_analysis_by_id(analysis_id):
        db.delete_analysis(analysis_id)

    return {"ok": True}


@router.post("/archive-tag", dependencies=[Depends(verify_api_token)])
def archive_tag(
    tag: str = Query(pattern=TAG_WITHOUT_PATH_SEPARATORS), time_to: datetime.datetime | None = None
) -> Dict[str, bool]:
    """Archive eligible results created strictly before the optional timestamp."""
    if time_to is not None and time_to.tzinfo is not None:
        time_to = time_to.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    db.create_tag_archive_request(tag, time_to)
    return {"ok": True}


def _is_completed_archive(path: Path) -> bool:
    return (
        path.name.endswith(".json.gz")
        and not path.name.startswith(("tmp_", "."))
        and not path.is_symlink()
        and path.is_file()
    )


def _get_archive_path(filename: str) -> Path:
    if Path(filename).name != filename or "\\" in filename or "/" in filename or ".." in filename:
        raise HTTPException(status_code=404, detail="Archive not found")
    path = Path(Config.Data.Autoarchiver.AUTOARCHIVER_OUTPUT_PATH) / filename
    if not _is_completed_archive(path):
        raise HTTPException(status_code=404, detail="Archive not found")
    return path


@router.get("/archived-task-results", dependencies=[Depends(verify_api_token)])
def list_archived_task_results() -> list[str]:
    """List completed archive filenames in alphabetical order. In-progress archives are excluded."""
    output_dir = Path(Config.Data.Autoarchiver.AUTOARCHIVER_OUTPUT_PATH)
    if not output_dir.exists():
        return []
    return sorted(path.name for path in output_dir.iterdir() if _is_completed_archive(path))


@router.get("/archived-task-results/{filename}", dependencies=[Depends(verify_api_token)])
def download_archived_task_results(filename: str) -> FileResponse:
    """Download a completed archive as a gzip-compressed JSON attachment."""
    return FileResponse(_get_archive_path(filename), media_type="application/gzip", filename=filename)


@router.delete("/archived-task-results/{filename}", dependencies=[Depends(verify_api_token)])
def delete_archived_task_results(filename: str) -> Dict[str, bool]:
    """Permanently remove a completed archive."""
    path = _get_archive_path(filename)
    try:
        path.unlink()
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Archive not found")
    return {"ok": True}


@router.get("/exports", dependencies=[Depends(verify_api_token)])
def get_exports(tag_prefix: Optional[str] = None) -> list[ReportGenerationTaskModel]:
    """list all exports. An export is a request to create human-readable messages that may be sent to scanned entities."""
    return [
        ReportGenerationTaskModel(
            id=task.id,
            created_at=task.created_at,
            comment=task.comment,
            tag=task.tag,
            status=task.status,
            language=task.language,
            include_only_results_since=task.include_only_results_since,
            skip_previously_exported=task.skip_previously_exported,
            zip_url=f"/api/export/download-zip/{task.id}" if task.output_location else None,
            error=task.error,
            alerts=task.alerts,
        )
        for task in db.list_report_generation_tasks(tag_prefix=tag_prefix)
    ]


@router.get("/is-domain-blocklisted/{domain}", dependencies=[Depends(verify_api_token)])
def is_domain_blocklisted(domain: str) -> bool:
    """Returns True if scanning of a given domain is blocklisted"""
    return should_block_scanning(domain=domain, ip=None, karton_name=None, blocklist=BLOCKLIST)


@router.get("/blocklisted-modules", dependencies=[Depends(verify_api_token)])
def blocklisted_modules() -> Dict[str, List[str]]:
    """Returns a list of modules that are blocklisted."""
    ignored_fields = {"mode", "karton_name", "until"}
    filter_fields = [field.name for field in dataclasses.fields(BlocklistItem) if field.name not in ignored_fields]
    blocklisted_modules = []
    now = datetime.datetime.now()
    for item in BLOCKLIST:
        if item.karton_name and all(getattr(item, field_name) is None for field_name in filter_fields):
            if (item.until and now <= item.until) or item.until is None:
                blocklisted_modules.append(item.karton_name)

    return {"blocklisted_modules": blocklisted_modules}


@router.get("/export/download-zip/{id}", dependencies=[Depends(verify_api_token)])
def download_zip(id: int) -> Response:
    """Download a zip file containing an export - all messages that can be sent to scanned entities + additional data such as statistics."""
    return build_export_zip_response(id)


@router.post("/export/delete/{id}", dependencies=[Depends(verify_api_token)])
async def post_export_delete(id: int) -> Dict[str, Any]:
    """Delete an export."""
    await asyncio.to_thread(db.delete_report_generation_task, id)
    return {
        "ok": True,
    }


@router.post("/build-html-message", dependencies=[Depends(verify_api_token)])
async def post_build_html_message(language: str = Body(), data: Dict[str, Any] = Body()) -> str:
    """Renders a custom list of vulnerabilities as HTML."""
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        async with session.post(
            "http://autoreporter:5000/api/build-html-message",
            json={
                "language": language,
                "data": data,
            },
        ) as response:
            response.raise_for_status()
            return await response.json()  # type: ignore


@router.post("/export", dependencies=[Depends(verify_api_token)])
async def post_export(
    language: str = Body(),
    skip_previously_exported: bool = Body(),
    tag: Optional[str] = Body(None, pattern=TAG_WITHOUT_PATH_SEPARATORS),
    comment: Optional[str] = Body(None),
    custom_template_arguments: Dict[str, Any] = Body({}),
    include_only_results_since: Optional[datetime.datetime] = Body(None),
    skip_hooks: bool = Body(False),
    skip_suspicious_reports: bool = Body(False),
) -> Dict[str, Any]:
    """Create a new export. An export is a request to create human-readable messages that may be sent to scanned entities."""
    try:
        export_language = Language(language)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported language: {language}. Supported languages: {', '.join(supported.value for supported in Language)}",
        )

    await asyncio.to_thread(
        db.create_report_generation_task,
        skip_previously_exported=skip_previously_exported,
        tag=tag,
        comment=comment,
        custom_template_arguments=custom_template_arguments,
        language=export_language,
        skip_hooks=skip_hooks,
        include_only_results_since=include_only_results_since,
        skip_suspicious_reports=skip_suspicious_reports,
    )
    return {
        "ok": True,
    }
