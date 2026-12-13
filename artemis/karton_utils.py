import time
from datetime import datetime, timezone
from typing import Dict, List

from artemis.config import Config
from artemis.db import DB
from karton.core.backend import KartonBackend, KartonBind, KartonServiceInfo
from karton.core.config import Config as KartonConfig
from karton.core.exceptions import TaskRestartError
from karton.core.inspect import KartonState

BINDS_THAT_CANNOT_BE_DISABLED = ["classifier", "webapp_identifier", "IPLookup"]

db = DB()

UTILS_SERVICE_INFO = KartonServiceInfo.create("artemis.karton_utils")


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
            try:
                backend.restart_task(task)
            except TaskRestartError:
                # The task got removed by GC in the meantime (its tree got sealed)
                continue


def _delete_analyses(analysis_ids: List[str]) -> int:
    """Deletes Analysis rows together with their ModuleStartedTask rows. The markers
    ("this module already dispatched this task for this analysis") are of no use once
    the analysis is gone, and nobody else removes them (_cleanup_module_started_tasks()
    handles only the existing analyses).
    """
    # introducing batches to not overwhelm database
    BATCH = 100
    removed_analyses = 0
    for i in range(0, len(analysis_ids), BATCH):
        analysis_ids_batch = analysis_ids[i : i + BATCH]
        removed_analyses += db.delete_analyses_by_ids(analysis_ids_batch)
        db.delete_module_started_tasks_for_analyses(analysis_ids_batch)
    return removed_analyses


def remove_finished_analyses(backend: KartonBackend) -> int:
    """
    Remove analyses that are done according to Karton's definition

    Costly: O(number of analyses) due to `.is_done` function usage

    What gets removed:
    - the Analysis row in Postgres
    - together with its ModuleStartedTask rows.

    What doesn't get removed:
    - TaskResult rows stay in Postgres until they get autoarchived,
    - Karton-specific state in Redis is managed by karton GC.

    Returns the number of removed analyses.
    """
    karton_state = KartonState(backend=backend)
    done_analysis_ids = [
        analysis["id"] for analysis in db.list_analysis() if karton_state.get_analysis(analysis["id"]).is_done
    ]
    return _delete_analyses(done_analysis_ids)


def _naive_utc_to_unix(timestamp: datetime) -> float:
    # Analysis.created_at comes from Postgres NOW() stored in a naive DateTime column.
    return timestamp.replace(tzinfo=timezone.utc).timestamp()


def remove_analyses_ready_for_removal(backend: KartonBackend) -> int:
    """
    Remove analyses that had no activity since X days.

    If a sub-task of an analysis is running, Karton refreshes its activity timestamp
    once every GC run. When a sub-task gets finished, updates stop. When a sub-task
    gets crashed, it also stops, but user might restart it for a few days.
    If user restarts the crashed task, it gets pending and updates the timestamp.
    If there is no update for X days, we suppose there will be no more updates and
    delete whole analysis here in this function.

    Cheap; runs periodically in Artemis' cleanup function
    """
    now = time.time()
    last_activity = backend.get_analyses_last_activity()
    ready_for_removal_ids = [
        analysis["id"]
        for analysis in db.list_analysis()
        if now - last_activity.get(analysis["id"], _naive_utc_to_unix(analysis["created_at"]))
        >= Config.Data.Cleanup.FINISHED_ROOT_TASKS_REMOVAL_TIMEOUT
    ]
    return _delete_analyses(ready_for_removal_ids)


def get_num_pending_tasks(karton_backend: KartonBackend) -> Dict[str, int]:
    result: Dict[str, int] = {}
    for task in karton_backend.iter_all_tasks():
        if task.is_pending():
            result[task.root_uid] = result.get(task.root_uid, 0) + 1
    return result
