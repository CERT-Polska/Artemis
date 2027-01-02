import datetime
import json
import time

from karton.core.backend import KartonBackend, KartonServiceInfo
from karton.core.config import Config as KartonConfig
from karton.core.task import TaskState
from redis import Redis

from artemis import utils
from artemis.config import Config
from artemis.db import DB
from artemis.task_utils import delete_orphaned_analysis_counters

logger = utils.build_logger(__name__)

CLEANUP_SERVICE_INFO = KartonServiceInfo.create(identity="artemis.cleanup")
DONT_CLEANUP_TASKS_FRESHER_THAN__DAYS = 3
DELAY_BETWEEN_CLEANUPS__SECONDS = 4 * 3600
OLD_MODULES = ["dalfox", "http_service_to_url", "nuclei", "api_scanner", "crtsh", "gau"]

db = DB()
REDIS = Redis.from_url(Config.Data.REDIS_CONN_STR)


def _migrate_nuclei_queues() -> None:
    backend = KartonBackend(config=KartonConfig(), service_info=CLEANUP_SERVICE_INFO)

    for source_queue in backend.redis.scan_iter(match="karton.queue.*:nuclei"):
        destination_queue = source_queue[: -len(":nuclei")] + ":nuclei-router"

        moved_in_queue = 0
        while backend.redis.rpoplpush(source_queue, destination_queue):  # type: ignore
            moved_in_queue += 1

        if moved_in_queue > 0:
            logger.info(
                "Migrated %d task(s) from %s to %s",
                moved_in_queue,
                source_queue,
                destination_queue,
            )


def _cleanup_disabled_module_tasks() -> None:
    backend = KartonBackend(config=KartonConfig(), service_info=CLEANUP_SERVICE_INFO)
    num_tasks_cleaned_up = 0
    for task in backend.iter_all_tasks(parse_resources=False):
        disabled_modules = task.payload_persistent.get("disabled_modules") or ""
        if task.receiver and task.receiver in disabled_modules.split(","):
            backend.delete_task(task)
            num_tasks_cleaned_up += 1
    logger.info("Tasks for disabled modules cleaned up: %d", num_tasks_cleaned_up)


def _cleanup_tasks_not_in_queues() -> None:
    # Until https://github.com/CERT-Polska/karton/issues/262 gets fixed, let's have our own cleanup routine
    backend = KartonBackend(config=KartonConfig(), service_info=CLEANUP_SERVICE_INFO)

    # Karton UIDs contain a colon between the root and task IDs.
    tasks = {key.removeprefix("karton.task:") for key in backend.redis.scan_iter(match="karton.task:*")}

    queued_tasks = set()
    for key in backend.redis.scan_iter(match="karton.queue*"):
        for task in backend.redis.lrange(key, 0, -1):
            queued_tasks.add(task)

    num_tasks_cleaned_up = 0
    for item in tasks - queued_tasks:
        key = "karton.task:" + item
        value = backend.redis.get(key)
        if not value:
            continue

        task = json.loads(value)
        # Interrupted tasks stay off the queue until startup recovery requeues them.
        if task.get("status") == TaskState.STARTED.value:
            continue
        if (
            datetime.datetime.utcfromtimestamp(task["last_update"])
            < datetime.datetime.utcnow() - datetime.timedelta(days=DONT_CLEANUP_TASKS_FRESHER_THAN__DAYS)
            or task.get("headers", {}).get("receiver", "") in OLD_MODULES
        ):
            num_tasks_cleaned_up += 1
            backend.redis.delete(key)
    logger.info("Tasks cleaned up: %d", num_tasks_cleaned_up)


def _cleanup_queues() -> None:
    for old_module in OLD_MODULES:
        backend = KartonBackend(config=KartonConfig(), service_info=CLEANUP_SERVICE_INFO)
        backend.mark_bind_for_deletion(old_module)
        logger.info("Queue for %s is cleaned up", old_module)


def _cleanup_module_started_tasks() -> None:
    karton_backend = KartonBackend(config=KartonConfig(), service_info=CLEANUP_SERVICE_INFO)

    # First we take the set of all analyses, and then remove the ones that have tasks (i.e. unfinished). That way we result in the set of finished analyses.
    finished_analyses_ids_set = set()
    has_unfinished_analyses = False
    for analysis in db.list_analysis():
        finished_analyses_ids_set.add(analysis["id"])

    logger.info("Found %d analyses", len(finished_analyses_ids_set))

    kept_analyses = 0
    karton_existing_tasks = 0
    for task in karton_backend.iter_all_tasks():
        karton_existing_tasks += 1
        if task.root_uid in finished_analyses_ids_set:
            finished_analyses_ids_set.remove(task.root_uid)
            has_unfinished_analyses = True
            kept_analyses += 1

    if not has_unfinished_analyses and Config.Miscellaneous.CLEANUP_RAISE_ERROR_ON_NON_UNFINISHED_ANALYSES:
        raise AssertionError("Did not found unfinished analyses during cleanup.")

    logger.info("Iterated over %d karton tasks", karton_existing_tasks)
    finished_analyses_ids = list(finished_analyses_ids_set)
    if finished_analyses_ids:
        # introducing batches to not overwhelm database
        BATCH = 100
        removed_rows = 0
        for i in range(0, len(finished_analyses_ids), BATCH):
            analysis_ids = finished_analyses_ids[i : i + BATCH]
            removed_rows += db.delete_module_started_tasks_for_analyses(analysis_ids)

            logger.debug("Cleaned up ModuleStartedTask table for analyses: %s", ",".join(analysis_ids))
        logger.info(
            "Removed %d rows in ModuleStartedTask table for %d finished analyses. "
            "Number of remaining unfinished analyses: %d.",
            removed_rows,
            len(finished_analyses_ids),
            kept_analyses,
        )


def _cleanup_module_started_tasks_of_deleted_analyses() -> None:
    # _cleanup_module_started_tasks() goes through the existing analyses, so it never reaches these rows. An analysis is
    # saved before its first task is sent, so the rows of a new analysis aren't matched.
    analysis_ids = db.get_deleted_analysis_ids_with_module_started_tasks()

    # The same batches as in _cleanup_module_started_tasks()
    BATCH = 100
    removed_rows = 0
    for i in range(0, len(analysis_ids), BATCH):
        removed_rows += db.delete_module_started_tasks_for_analyses(analysis_ids[i : i + BATCH])
    logger.info("Removed %d rows in ModuleStartedTask table for %d deleted analyses", removed_rows, len(analysis_ids))


def _cleanup_orphaned_analysis_counters() -> None:
    num_deleted = delete_orphaned_analysis_counters(REDIS, db.get_analysis_ids)
    logger.info("Deleted %d task counters of analyses that no longer exist", num_deleted)


def cleanup() -> None:
    # this needs to be firstafter so that old Nuclei queue gets migrated before it gets removed
    _migrate_nuclei_queues()
    _cleanup_tasks_not_in_queues()
    _cleanup_queues()
    _cleanup_module_started_tasks()


if __name__ == "__main__":
    while True:
        try:
            _cleanup_disabled_module_tasks()
        except Exception:
            logger.exception("Error during disabled-module task cleanup")

        try:
            cleanup()
        except Exception:
            logger.exception("Error during cleanup")

        try:
            _cleanup_module_started_tasks_of_deleted_analyses()
        except Exception:
            logger.exception("Error during cleanup of started tasks of deleted analyses")

        try:
            _cleanup_orphaned_analysis_counters()
        except Exception:
            logger.exception("Error during orphaned analysis counter cleanup")
        time.sleep(DELAY_BETWEEN_CLEANUPS__SECONDS)
