import datetime
import json
import time
from collections import defaultdict

from karton.core import Consumer
from karton.core.backend import KARTON_TASK_NAMESPACE, KartonBackend
from karton.core.config import Config as KartonConfig
from karton.core.task import TaskPriority
from redis.exceptions import WatchError

from artemis import utils
from artemis.config import Config
from artemis.db import DB

logger = utils.build_logger(__name__)

DONT_CLEANUP_TASKS_FRESHER_THAN__DAYS = 3
DELAY_BETWEEN_CLEANUPS__SECONDS = 4 * 3600
OLD_MODULES = ["dalfox", "http_service_to_url", "nuclei", "api_scanner"]

db = DB()


def _migrate_nuclei_queues() -> None:
    backend = KartonBackend(config=KartonConfig())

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
    backend = KartonBackend(config=KartonConfig())

    task_queues: dict[str, set[str]] = defaultdict(set)
    for queue in backend.redis.scan_iter(match="karton.queue.*"):
        for uid in backend.redis.lrange(queue, 0, -1):
            task_queues[uid].add(queue)

    task_key_prefix = f"{KARTON_TASK_NAMESPACE}:"
    num_tasks_cleaned_up = 0
    for key in backend.redis.scan_iter(match=f"{task_key_prefix}*"):
        value = backend.redis.get(key)
        if not value:
            continue

        uid = key[len(task_key_prefix) :]
        task = json.loads(value)
        receiver = task.get("headers", {}).get("receiver")
        disabled_modules = task.get("payload_persistent", {}).get("disabled_modules") or ""
        if not receiver or receiver not in disabled_modules.split(","):
            continue

        queues = task_queues.get(uid, set())

        try:
            with backend.redis.pipeline() as pipe:
                pipe.watch(key)
                if pipe.get(key) != value:
                    continue
                # The task may have been queued after the scan above.
                priority = TaskPriority(task.get("priority", TaskPriority.NORMAL.value))
                queues = queues | {backend.get_queue_name(receiver, priority)}
                # Karton also supports a legacy queue named after the consumer.
                if pipe.type(receiver) == "list":
                    queues.add(receiver)
                pipe.multi()
                for queue in queues:
                    pipe.lrem(queue, 0, uid)
                pipe.delete(key)
                num_tasks_cleaned_up += pipe.execute()[-1]
        except WatchError:
            continue
    logger.info("Tasks for disabled modules cleaned up: %d", num_tasks_cleaned_up)


def _cleanup_tasks_not_in_queues() -> None:
    # Until https://github.com/CERT-Polska/karton/issues/262 gets fixed, let's have our own cleanup routine
    backend = KartonBackend(config=KartonConfig())

    tasks = set()
    for key in backend.redis.scan_iter(match="karton.task*"):
        if ":" in key:
            tasks.add(key.split(":")[1])
        else:
            logger.error("Invalid key: %s", key)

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

        class KartonDummy(Consumer):
            identity = old_module

            def process(self, *args, **kwargs):  # type: ignore
                pass

        karton = KartonDummy(config=KartonConfig())
        karton.backend.unregister_bind(old_module)
        karton.backend.delete_consumer_queues(old_module)
        logger.info("Queue for %s is cleaned up", old_module)


def _cleanup_module_started_tasks() -> None:
    karton_backend = KartonBackend(config=KartonConfig())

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


def cleanup() -> None:
    # this needs to be firstafter so that old Nuclei queue gets migrated before it gets removed
    _migrate_nuclei_queues()
    _cleanup_disabled_module_tasks()
    _cleanup_tasks_not_in_queues()
    _cleanup_queues()
    _cleanup_module_started_tasks()


if __name__ == "__main__":
    while True:
        try:
            cleanup()
        except Exception:
            logger.exception("Error during cleanup")
        time.sleep(DELAY_BETWEEN_CLEANUPS__SECONDS)
