from artemis.task_backends.base import BaseTaskBackend
from artemis.utils import build_logger

REDIS = Redis.from_url(Config.Data.REDIS_CONN_STR)

class RedisTaskBackend(BaseTaskBackend):
    def __init__(self, identity: str, queue_location_max_age_seconds: float, lock_target: bool):
        self.log = build_logger(__name__)
        self.identity = identity
        self.lock_target = lock_target
        self.queue_location_max_age_seconds = queue_location_max_age_seconds
        self.taking_tasks_from_queue_lock = ResourceLock(res_name=f"taking-tasks-from-queue-{self.identity}")
        self.karton_backend = KartonBackend(config=KartonConfig(), service_info=KartonServiceInfo.create(identity=self.identity))

        if Config.Miscellaneous.BLOCKLIST_FILE:
            self._blocklist = load_blocklist(Config.Miscellaneous.BLOCKLIST_FILE)
        else:
            self._blocklist = []

    def take_and_lock_tasks(self, num_tasks: int) -> Tuple[List[Task], List[Optional[ResourceLock]], int]:
        self.log.debug("[taking tasks] Acquiring lock to take tasks from queue")
        try:
            self.taking_tasks_from_queue_lock.acquire()
        except FailedToAcquireLockException:
            self.log.info("[taking tasks] Failed to acquire lock to take tasks from queue")
            return [], [], 0

        try:
            tasks: list[Task] = []
            locks: List[Optional[ResourceLock]] = []
            # batch group key is used in order to group tasks with runtime configuration that needs to be applied per each
            # task in group, we want to pick the tasks with same configuration in order to lock them efficientely
            selected_batch_group_key: str | None = None
            skipped_not_belongs_to_batch = 0

            if (
                float(REDIS.get(f"queue_location_timestamp-{self.identity}") or 0)
                < time.time() - self.queue_location_max_age_seconds
            ):
                REDIS.set(f"queue_id-{self.identity}", 0)
                REDIS.set(f"queue_position-{self.identity}", 0)
                REDIS.set(f"queue_location_timestamp-{self.identity}", time.time())

            queue_id = int(REDIS.get(f"queue_id-{self.identity}") or 0)

            for i, queue in list(enumerate(self.karton_backend.get_queue_names(self.identity)))[queue_id:]:  # type: ignore
                if i > queue_id:
                    REDIS.set(f"queue_position-{self.identity}", 0)

                original_queue_position = int(REDIS.get(f"queue_position-{self.identity}") or 0)
                self.log.debug(f"[taking tasks] Taking tasks from queue {queue} from task {original_queue_position}")
                if self.lock_target:
                    REDIS.set(f"queue_id-{self.identity}", i)
                for i_from_queue_position, item in enumerate(
                    self.karton_backend.redis.lrange(queue, original_queue_position, -1)  # type: ignore
                ):
                    i = i_from_queue_position + original_queue_position

                    if self.lock_target:
                        REDIS.set(f"queue_position-{self.identity}", i)

                    task = self.karton_backend.get_task(item)

                    if task is None:
                        self.karton_backend.redis.lrem(queue, 1, item)  # type: ignore
                        continue

                    task_batch_group_key = self.get_batch_group_key(task)
                    task_belongs_to_current_processed_batch_tasks = (
                        task_batch_group_key == selected_batch_group_key or len(tasks) == 0
                    )
                    if not task_belongs_to_current_processed_batch_tasks:
                        skipped_not_belongs_to_batch += 1
                        continue

                    scan_destination = self._get_scan_destination(task)

                    if self.lock_target:
                        lock = ResourceLock(
                            f"lock-{scan_destination}", max_tries=Config.Locking.SCAN_DESTINATION_LOCK_MAX_TRIES
                        )

                        try:
                            if lock.is_acquired():
                                continue
                            else:
                                lock.acquire()
                                tasks.append(task)
                                locks.append(lock)
                                if len(tasks) == 1:
                                    selected_batch_group_key = task_batch_group_key
                                    self.log.info("[taking tasks] selected batch key: %s", selected_batch_group_key)
                                self.log.info(
                                    "[taking tasks] Succeeded to lock task %s (orig_uid=%s destination=%s, %d in queue %s), %d/%d locked",
                                    task.uid,
                                    task.orig_uid,
                                    scan_destination,
                                    i,
                                    queue,
                                    len(tasks),
                                    num_tasks,
                                )
                                self.backend.redis.lrem(queue, 1, item)  # type: ignore
                                if len(tasks) >= num_tasks:
                                    break
                        except (TimeoutError, FailedToAcquireLockException):
                            self.log.warning(
                                "Failed to lock task %s (orig_uid=%s destination=%s)",
                                task.uid,
                                task.orig_uid,
                                scan_destination,
                            )
                            continue
                    else:
                        tasks.append(task)
                        locks.append(None)
                        if len(tasks) == 1:
                            selected_batch_group_key = task_batch_group_key
                        self.backend.redis.lrem(queue, 1, item)  # type: ignore
                        if len(tasks) >= num_tasks:
                            break
                if len(tasks) > 0:
                    self.log.info(
                        "[taking tasks] %d tasks, skipped due to batching %d, after checking queue %s",
                        len(tasks),
                        skipped_not_belongs_to_batch,
                        queue,
                    )
                if len(tasks) >= num_tasks:
                    break

            if len(tasks) < num_tasks:
                REDIS.set(f"queue_id-{self.identity}", 0)
                REDIS.set(f"queue_position-{self.identity}", 0)
                REDIS.set(f"queue_location_timestamp-{self.identity}", time.time())
        except Exception:
            for already_acquired_lock in locks:
                if already_acquired_lock:
                    already_acquired_lock.release()
            raise
        finally:
            self.taking_tasks_from_queue_lock.release()

        if tasks:
            REDIS.hset(LAST_CONSUMED_TASK_TIME_KEY, self.identity, time.time())

        self.log.debug("[taking tasks] Tasks from queue taken")

        tasks_not_blocklisted = []
        locks_for_tasks_not_blocklisted: List[Optional[ResourceLock]] = []
        for task, lock_for_task in zip(tasks, locks):
            skip = False
            if self._is_blocklisted(task):
                self.log.info("Task %s is blocklisted for module %s", task, self.identity)
                skip = True
            elif self.identity in task.payload_persistent.get("disabled_modules", "").split(","):
                self.log.info("Module %s disabled for task %s", self.identity, task)
                skip = True
            if skip:
                increase_analysis_num_finished_tasks(REDIS, task.root_uid)
                self.backend.increment_metrics(KartonMetrics.TASK_CONSUMED, self.identity)
                self.backend.set_task_status(task, KartonTaskState.FINISHED)
                if lock_for_task:
                    lock_for_task.release()
            else:
                tasks_not_blocklisted.append(task)
                locks_for_tasks_not_blocklisted.append(lock_for_task)
        self.log.debug(
            "[taking tasks] Tasks from queue taken and filtered, %d left after filtering", len(tasks_not_blocklisted)
        )
        return tasks_not_blocklisted, locks_for_tasks_not_blocklisted, len(tasks)

    def _is_blocklisted(self, task: Task) -> bool:
        host = get_target_host(task)

        if is_domain(host):
            try:
                ip_addresses = list(lookup(host))
            except Exception:
                self.log.error(f"Exception while trying to obtain IP for host {host}")
                ip_addresses = []

            if ip_addresses:
                for ip in ip_addresses:
                    if should_block_scanning(domain=host, ip=ip, karton_name=self.identity, blocklist=self._blocklist):
                        return True
            else:
                if should_block_scanning(domain=host, ip=None, karton_name=self.identity, blocklist=self._blocklist):
                    return True
        elif is_ip_address(host):
            domain = task.payload.get("last_domain", None)
            if should_block_scanning(domain=domain, ip=host, karton_name=self.identity, blocklist=self._blocklist):
                return True
        else:
            if self.identity == "classifier":
                # for classifier, the input may be of various types, so we blocklist on a best-effort basis
                return False

            assert False, f"expected {host} to be either domain or an IP address"
        return False
