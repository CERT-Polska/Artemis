"""Requeue interrupted Karton tasks at Compose startup."""

import time

from karton.core.backend import KartonBackend, KartonServiceInfo
from karton.core.backend.direct import KARTON_TASK_NAMESPACE
from karton.core.config import Config
from karton.core.task import Task, TaskState
from redis.client import Pipeline

from artemis.task_utils import mark_task_for_recovery


def recover_started_tasks(backend: KartonBackend) -> int:
    started_at = time.time()
    print("Scanning Karton for interrupted STARTED tasks.", flush=True)
    recovered = 0
    for candidate in backend.iter_all_tasks(parse_resources=False):
        if candidate.status != TaskState.STARTED:
            continue

        key = f"{KARTON_TASK_NAMESPACE}:{candidate.uid}"

        def requeue(pipe: Pipeline) -> bool:  # type: ignore
            data = pipe.get(key)
            if not data:
                return False
            task = Task.unserialize(data, resource_unserializer=backend.unserialize_resource)  # type: ignore
            if task.status != TaskState.STARTED or task.last_update > started_at:
                return False
            mark_task_for_recovery(task)
            pipe.multi()
            backend.produce_routed_task(task.headers["receiver"], task, pipe=pipe)
            backend.set_task_status(task, TaskState.SPAWNED, pipe=pipe)
            return True

        if backend.redis.transaction(requeue, key, value_from_callable=True):  # type: ignore
            recovered += 1
            print(
                f"Requeued task {candidate.uid} (analysis_id={candidate.root_uid}, "
                f"receiver={candidate.headers['receiver']}, priority={candidate.priority.value}, "
                f"seconds_since_update={started_at - candidate.last_update:.0f}).",
                flush=True,
            )
    return recovered


if __name__ == "__main__":
    backend = KartonBackend(config=Config(), service_info=KartonServiceInfo.create(identity="artemis.recovery"))
    print(f"Requeued {recover_started_tasks(backend)} STARTED tasks.")
