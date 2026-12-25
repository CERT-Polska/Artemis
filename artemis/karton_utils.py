from typing import Dict, List

from karton.core.backend import KartonBackend, KartonBind, KartonServiceInfo
from karton.core.config import Config as KartonConfig
from karton.core.inspect import KartonState
from karton.core.task import TaskState

from artemis import utils
from artemis.task_utils import mark_task_for_recovery

BINDS_THAT_CANNOT_BE_DISABLED = ["classifier", "webapp_identifier", "IPLookup"]

LOGGER = utils.build_logger(__name__)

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
            # Same as backend.restart_task(), but the copy must bypass the started-task deduplication:
            # it hashes to the row the crashed run saved, so modules would skip it.
            new_task = task.fork_task()
            new_task.orig_uid = task.orig_uid
            new_task.status = TaskState.SPAWNED
            mark_task_for_recovery(new_task)

            pipe = backend.make_pipeline(transaction=True)
            backend.register_task(new_task, pipe=pipe)
            backend.produce_routed_task(new_task.headers["receiver"], new_task, pipe=pipe)
            backend.set_task_status(task, status=TaskState.FINISHED, pipe=pipe)
            pipe.execute()


def get_num_pending_tasks(karton_backend: KartonBackend) -> Dict[str, int]:
    result: Dict[str, int] = {}
    for task in karton_backend.iter_all_tasks():
        if task.status in [TaskState.STARTED, TaskState.SPAWNED, TaskState.DECLARED]:
            result[task.root_uid] = result.get(task.root_uid, 0) + 1
        else:
            assert task.status in [TaskState.FINISHED, TaskState.CRASHED], "Unknown task status: " + str(task.status)
    return result
