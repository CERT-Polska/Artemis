from typing import Dict, List

from artemis.db import DB
from karton.core.backend import KartonBackend, KartonBind, KartonServiceInfo
from karton.core.config import Config as KartonConfig
from karton.core.inspect import KartonState
from karton.core.task import TaskState

BINDS_THAT_CANNOT_BE_DISABLED = ["classifier", "webapp_identifier", "IPLookup"]

db = DB()

UTILS_SERVICE_INFO = KartonServiceInfo.create("artemis.karton_utils")

# Root task uid -> unix timestamp of the moment karton-system noticed that the analysis
# (root task tree) has no running tasks anymore. After karton's finished_root_tasks_report_timeout
# the entry gets moved to KARTON_ROOT_TASKS_REMOVAL_READY_HSET. Keep in sync with the
# KARTON_*ROOT_TASKS*_HSET constants in karton.core.backend.direct.
# TODO: import the constants from karton.core.backend.direct (and bump the karton-core pin
# in requirements.txt) once a karton release providing the hashes exists.
KARTON_FINISHED_ROOT_TASKS_HSET = "karton.finished-root-tasks"
KARTON_ROOT_TASKS_REMOVAL_READY_HSET = "karton.root-tasks-removal-ready"


def get_binds_that_can_be_disabled() -> List[KartonBind]:
    backend = KartonBackend(config=KartonConfig(), service_info=UTILS_SERVICE_INFO)

    binds = []
    for bind in backend.get_binds():
        if bind.identity in BINDS_THAT_CANNOT_BE_DISABLED:
            # Not allowing to disable as it's a core module
            continue

        binds.append(bind)

    return binds


def restart_crashed_tasks() -> None:
    backend = KartonBackend(config=KartonConfig(), service_info=UTILS_SERVICE_INFO)
    state = KartonState(backend=backend)

    for queue in state.queues.values():
        for task in queue.crashed_tasks:
            backend.restart_task(task)


def remove_finished_analyses(backend: KartonBackend, only_removal_ready: bool = False) -> int:
    """Removes analyses that karton-system reported as finished (task trees with no running
    tasks - the report lives in the KARTON_FINISHED_ROOT_TASKS_HSET /
    KARTON_ROOT_TASKS_REMOVAL_READY_HSET Redis hashes, maintained by karton-system's GC).
    The hashes are the source of truth - callers must not re-derive the finished state.

    With only_removal_ready only the analyses karton reported as finished longer than
    finished_root_tasks_report_timeout ago get removed. Returns the number of removed analyses.
    """
    reported_hsets = [KARTON_ROOT_TASKS_REMOVAL_READY_HSET]
    if not only_removal_ready:
        reported_hsets.append(KARTON_FINISHED_ROOT_TASKS_HSET)

    analysis_ids_to_remove: List[str] = []
    for reported_hset in reported_hsets:
        analysis_ids_to_remove.extend(uid.decode() for uid in backend.redis.hgetall(reported_hset))

    # introducing batches to not overwhelm database
    BATCH = 100
    removed_analyses = 0
    for i in range(0, len(analysis_ids_to_remove), BATCH):
        analysis_ids = analysis_ids_to_remove[i : i + BATCH]
        removed_analyses += db.delete_analyses_by_ids(analysis_ids)

        # ModuleStartedTask rows are deduplication markers: "this module already dispatched this
        # task for this analysis". They're of no use once the analysis is gone, and nobody else
        # removes them (_cleanup_module_started_tasks() handles only the existing analyses).
        db.delete_module_started_tasks_for_analyses(analysis_ids)

        # Drain the consumed entries, so the hashes don't grow forever.
        for reported_hset in reported_hsets:
            backend.redis.hdel(reported_hset, *analysis_ids)

    return removed_analyses


def get_num_pending_tasks(karton_backend: KartonBackend) -> Dict[str, int]:
    result: Dict[str, int] = {}
    for task in karton_backend.iter_all_tasks():
        if task.status in [TaskState.STARTED, TaskState.SPAWNED, TaskState.DECLARED]:
            result[task.root_uid] = result.get(task.root_uid, 0) + 1
        else:
            assert task.status in [TaskState.FINISHED, TaskState.CRASHED], "Unknown task status: " + str(task.status)
    return result
