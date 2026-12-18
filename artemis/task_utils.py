import urllib
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Callable, List, Optional, Set

from karton.core import Task
from karton.core.backend import KartonBackend
from karton.core.task import TaskState
from redis import Redis

from artemis.binds import Service, TaskType
from artemis.ip_utils import to_ip_range

if TYPE_CHECKING:
    from artemis.db import DB

# Hash of module identity to Unix consumption time, shared by workers and /health.
# Use a separate key from the legacy global string timestamp for safe upgrades.
LAST_CONSUMED_TASK_TIME_KEY = "artemis:last_consumed_task_time_by_module"


_RECOVERY_UID = "_artemis_recovery_uid"


def dequeue_task(backend: KartonBackend, queue: str, task: Task) -> None:
    # A worker killed during batch collection must leave the task queued or recoverable.
    task.payload["start_time"] = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
    with backend.make_pipeline(transaction=True) as pipe:
        backend.set_task_status(task, TaskState.STARTED, pipe=pipe)
        pipe.lrem(queue, 1, task.uid)
        pipe.execute()


def mark_task_for_recovery(task: Task) -> None:
    task.payload[_RECOVERY_UID] = task.uid


def should_process_task(db: "DB", module_identity: str, task: Task) -> bool:
    # Remove the marker before hashing the payload or passing it to the module.
    recovered = task.payload.pop(_RECOVERY_UID, None) == task.uid
    # STARTED can precede the original insert, so always try to record the task.
    return db.save_module_started_task(module_identity, task) or recovered


def get_target_host(task: Task) -> str:
    """
    Extract the target host (domain, ip) from a Karton task based on its type.

    :param task: A Karton task object
    :type task: Task

    :return: A string representing the target host (domain name, or IP address)
    :rtype: str

    :raises ValueError: If the task type is unknown
    :raises AssertionError: If the extracted payload is not of the supported type
    """
    task_type = task.headers["type"]

    if task_type == TaskType.SERVICE or task_type == TaskType.NUCLEI_TARGET:
        payload = task.get_payload("host")
        assert isinstance(payload, str)
        return payload

    if task_type == TaskType.SUSPECTED_DANGLING_IP:
        payload = task.get_payload(TaskType.IP)
        if not payload:
            # fallback to last_domain
            payload = task.get_payload("last_domain")
        assert isinstance(payload, str)
        return payload

    if task_type == TaskType.DOMAIN or task_type == TaskType.DOMAIN_THAT_MAY_NOT_EXIST:
        payload = task.get_payload(TaskType.DOMAIN)
        assert isinstance(payload, str)
        return payload

    if task_type == TaskType.NEW:
        payload = task.get_payload("data")
        assert isinstance(payload, str)
        return payload

    if task_type == TaskType.IP:
        payload = task.get_payload(TaskType.IP)
        assert isinstance(payload, str)
        return payload

    if task_type == TaskType.WEBAPP or task_type == TaskType.URL:
        url = task.get_payload("url")
        hostname = urllib.parse.urlparse(url).hostname
        assert isinstance(hostname, str)
        return hostname

    if task_type == TaskType.NEW:
        payload = task.get_payload("data")
        assert isinstance(payload, str)

        if ":" in payload:  # host:port
            return payload.split(":")[0]
        return payload

    if task_type == TaskType.DEVICE:
        payload = task.get_payload("host")
        assert isinstance(payload, str)
        return payload

    raise ValueError(f"Unknown target found: {task_type}")


def get_target_url(task: Task, require_http: bool = True) -> str:
    """
    Build or extract a complete URL from a Karton task.

    If the task already contains an URL, it is returned directly, otherwise it's constructed.

    :param task: A Karton task object
    :type task: Task

    :return: A complete URL string
    :rtype: str

    :raises NotImplementedError: If the service is not HTTP
    :raises AssertionError: If the extracted URL is not a string
    """
    url = task.get_payload("url")

    if url:
        assert isinstance(url, str)
        return url

    if require_http:
        if task.headers.get("service") != Service.HTTP and task.headers.get("type") != TaskType.NUCLEI_TARGET:
            raise NotImplementedError
        protocol = "http"
    else:
        if task.headers.get("type") == TaskType.NUCLEI_TARGET:
            protocol = "http"
        elif task.headers.get("service") == Service.HTTP:
            protocol = "http"
        elif task.headers.get("service") == Service.FTP:
            protocol = "ftp"
        elif task.headers.get("service") == Service.SSH:
            protocol = "ssh"
        elif task.headers.get("service") == Service.MYSQL:
            protocol = "mysql"
        elif task.headers.get("service") == Service.POSTGRESQL:
            protocol = "postgres"
        else:
            raise NotImplementedError

    target = get_target_host(task)
    port = task.get_payload("port")
    if task.get_payload("ssl"):
        protocol += "s"

    return f"{protocol}://{target}:{port}"


ANALYSIS_NUM_FINISHED_TASKS_KEY_PREFIX = b"analysis-num-finished-tasks-"
ANALYSIS_NUM_IN_PROGRESS_TASKS_KEY_PREFIX = b"analysis-num-in-progress-tasks-"
ARTEMIS_INTERESTING_TASKS_KEY_PREFIX = "artemis-tasks-interesting:"
INTERESTING_TASKS_REDIS_TTL_SECONDS = 7 * 24 * 60 * 60


def increase_analysis_num_finished_tasks(redis: Redis, root_uid: str, by: int = 1) -> None:  # type: ignore[type-arg]
    redis.incrby(ANALYSIS_NUM_FINISHED_TASKS_KEY_PREFIX + root_uid.encode("ascii"), by)


def get_analysis_num_finished_tasks(redis: Redis, root_uid: str) -> int:  # type: ignore[type-arg]
    return int(redis.get(ANALYSIS_NUM_FINISHED_TASKS_KEY_PREFIX + root_uid.encode("ascii")) or 0)


def increase_analysis_num_in_progress_tasks(redis: Redis, root_uid: str, by: int = 1) -> None:  # type: ignore[type-arg]
    redis.incrby(ANALYSIS_NUM_IN_PROGRESS_TASKS_KEY_PREFIX + root_uid.encode("ascii"), by)


def get_analysis_num_in_progress_tasks(redis: Redis, root_uid: str) -> int:  # type: ignore[type-arg]
    return int(redis.get(ANALYSIS_NUM_IN_PROGRESS_TASKS_KEY_PREFIX + root_uid.encode("ascii")) or 0)


def _get_analysis_counter_root_uid(key: bytes) -> Optional[str]:
    for prefix in (ANALYSIS_NUM_FINISHED_TASKS_KEY_PREFIX, ANALYSIS_NUM_IN_PROGRESS_TASKS_KEY_PREFIX):
        if key.startswith(prefix):
            return key[len(prefix) :].decode("ascii", errors="replace")
    return None


def _delete_counters_of_deleted_analyses(
    redis: Redis,  # type: ignore[type-arg]
    keys: List[bytes],
    analysis_ids: Set[str],
) -> int:
    orphaned_keys = []
    for key in keys:
        root_uid = _get_analysis_counter_root_uid(key)
        if root_uid is not None and root_uid not in analysis_ids:
            orphaned_keys.append(key)

    num_deleted = 0
    # Small chunks, so that deleting a large backlog doesn't block Redis for other clients
    for i in range(0, len(orphaned_keys), 1000):
        num_deleted += int(redis.unlink(*orphaned_keys[i : i + 1000]))
    return num_deleted


def delete_orphaned_analysis_counters(
    redis: Redis,  # type: ignore[type-arg]
    get_analysis_ids: Callable[[], Set[str]],
    batch_size: int = 10_000,
) -> int:
    """Deletes the task counters of analyses that no longer exist. Returns the number of deleted keys.

    Deleting an analysis doesn't delete its counters, and a task of a deleted analysis that was
    already running recreates them when it finishes, so the counters are swept periodically.

    The analysis IDs are read after each batch of keys is scanned. An analysis is saved to the
    database before its first task is sent, so a counter returned by the scan always belongs to
    an analysis present in that read, unless the analysis has been deleted.
    """
    num_deleted = 0
    batch: List[bytes] = []
    for key in redis.scan_iter(match=b"analysis-num-*", count=1000):
        batch.append(key)
        if len(batch) >= batch_size:
            num_deleted += _delete_counters_of_deleted_analyses(redis, batch, get_analysis_ids())
            batch = []

    if batch:
        num_deleted += _delete_counters_of_deleted_analyses(redis, batch, get_analysis_ids())
    return num_deleted


def increment_interesting_tasks_number(redis: Redis, receiver: str) -> None:  # type: ignore[type-arg]
    key = ARTEMIS_INTERESTING_TASKS_KEY_PREFIX + datetime.now(timezone.utc).date().isoformat()
    redis.hincrby(key, receiver, 1)
    redis.expire(key, INTERESTING_TASKS_REDIS_TTL_SECONDS)


def get_task_target(task: Task) -> str:
    result = None
    if task.headers["type"] == TaskType.NEW:
        result = task.payload.get("data", None)
    elif task.headers["type"] == TaskType.IP:
        result = task.payload.get("ip", None)
    elif task.headers["type"] == TaskType.SUSPECTED_DANGLING_IP:
        result = task.payload.get("ip", None)
        if not result:
            # fallback to last_domain
            result = task.payload.get("last_domain", None)
    elif task.headers["type"] == TaskType.DOMAIN or task.headers["type"] == TaskType.DOMAIN_THAT_MAY_NOT_EXIST:
        result = task.payload.get("domain", None)
    elif task.headers["type"] == TaskType.WEBAPP:
        result = task.payload.get("url", None)
    elif task.headers["type"] == TaskType.URL:
        result = task.payload.get("url", None)
    elif task.headers["type"] == TaskType.SERVICE:
        if "host" in task.payload and "port" in task.payload:
            result = task.payload["host"] + ":" + str(task.payload["port"])
    elif task.headers["type"] == TaskType.DEVICE:
        if "host" in task.payload and "port" in task.payload:
            result = task.payload["host"] + ":" + str(task.payload["port"])
    elif task.headers["type"] == TaskType.NUCLEI_TARGET:
        if "host" in task.payload and "port" in task.payload:
            result = task.payload["host"] + ":" + str(task.payload["port"])

    if not result:
        result = task.headers["type"] + ": " + task.uid

    assert isinstance(result, str)
    return result


def has_ip_range(task: Task) -> bool:
    return "original_ip" in task.payload_persistent or "original_ip_range" in task.payload_persistent


def get_ip_range(task: Task) -> List[str]:
    if not has_ip_range(task):
        return []

    # The ordering here is important - we want to return the full IP range, not a single IP
    if "original_ip_range" in task.payload_persistent:
        ip_range = to_ip_range(task.payload_persistent["original_ip_range"])
        if not ip_range:
            ip_range = []
        return ip_range
    elif "original_ip" in task.payload_persistent:
        return [task.payload_persistent["original_ip"]]
    else:
        assert False
