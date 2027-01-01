import time
import unittest
from typing import Any, Callable, Optional
from unittest.mock import MagicMock, patch

from karton.core import Task

from artemis.module_base import ArtemisBase


class _FakeListRedis:
    def __init__(
        self,
        items: list[str],
        on_lrange: Optional[Callable[[int, list[str]], None]] = None,
    ) -> None:
        self.items = list(items)
        self.lrange_calls: list[tuple[str, int, int]] = []
        self._on_lrange = on_lrange

    def lrange(self, key: str, start: int, end: int) -> list[str]:
        self.lrange_calls.append((key, start, end))
        if end == -1:
            result = self.items[start:]
        else:
            result = self.items[start : end + 1]
        if self._on_lrange is not None:
            self._on_lrange(len(self.lrange_calls), self.items)
        return list(result)

    def lrem(self, _key: str, count: int, value: str) -> int:
        if count != 1 or value not in self.items:
            return 0
        self.items.remove(value)
        return 1


def _make_worker(
    fake_redis: _FakeListRedis,
    tasks_by_uid: dict[str, Task],
    *,
    lock_target: bool = False,
) -> MagicMock:
    worker = MagicMock()
    worker.identity = "test-worker"
    worker.queue_location_max_age_seconds = 60
    worker.lock_target = lock_target
    worker.backend.get_queue_names.return_value = ["test-queue"]
    worker.backend.redis = fake_redis
    worker.backend.get_task.side_effect = lambda uid: tasks_by_uid.get(uid)
    worker.get_batch_group_key.side_effect = lambda task: task.payload["group"]
    worker._get_scan_destination.side_effect = lambda task: task.payload["domain"]
    worker._is_blocklisted.return_value = False

    def fake_make_pipeline(transaction: bool = True) -> MagicMock:
        pipe = MagicMock()
        pending: list[tuple[str, int, str]] = []
        pipe.__enter__.return_value = pipe
        pipe.__exit__.return_value = False
        pipe.lrem.side_effect = lambda key, count, value: pending.append((key, count, value))
        pipe.execute.side_effect = lambda: [fake_redis.lrem(k, c, v) for k, c, v in pending]
        return pipe

    worker.backend.make_pipeline.side_effect = fake_make_pipeline
    return worker


def _make_task(domain: str, group: str = "a") -> Task:
    return Task({"type": "domain"}, payload={"domain": domain, "group": group})


class QueuePaginationTest(unittest.TestCase):
    def test_single_take_reads_only_first_page(self) -> None:
        first = _make_task("first.example")
        uids = [first.uid] + [f"queued-{i}" for i in range(1004)]
        fake_redis = _FakeListRedis(uids)
        worker = _make_worker(fake_redis, {first.uid: first})

        with patch("artemis.module_base.REDIS") as redis:
            redis.get.return_value = None
            returned, _, consumed = ArtemisBase._take_and_lock_tasks(worker, 1)

        self.assertEqual(consumed, 1)
        self.assertEqual([t.uid for t in returned], [first.uid])
        self.assertEqual(fake_redis.lrange_calls, [("test-queue", 0, 999)])

    def test_batch_take_across_pages_accounts_for_removals_and_batch_skips(self) -> None:
        a1, a2, a3 = _make_task("a1.example", "a"), _make_task("a2.example", "a"), _make_task("a3.example", "a")
        b1, b2 = _make_task("b1.example", "b"), _make_task("b2.example", "b")
        missing_uid = "missing-uid"
        fake_redis = _FakeListRedis([missing_uid, a1.uid, b1.uid, a2.uid, b2.uid, a3.uid])
        tasks_by_uid = {t.uid: t for t in (a1, b1, a2, b2, a3)}
        worker = _make_worker(fake_redis, tasks_by_uid)

        with (
            patch("artemis.module_base.QUEUE_READ_PAGE_SIZE", 2),
            patch("artemis.module_base.REDIS") as redis,
        ):
            redis.get.return_value = None
            returned, _, consumed = ArtemisBase._take_and_lock_tasks(worker, 3)

        self.assertEqual(consumed, 3)
        self.assertEqual([t.uid for t in returned], [a1.uid, a2.uid, a3.uid])
        self.assertEqual(fake_redis.items, [b1.uid, b2.uid])

    def test_lock_target_preserves_queue_position_across_pages(self) -> None:
        l0, l1, a1, l2, a2 = (
            _make_task("l0.example"),
            _make_task("l1.example"),
            _make_task("a1.example"),
            _make_task("l2.example"),
            _make_task("a2.example"),
        )
        fake_redis = _FakeListRedis([l0.uid, l1.uid, a1.uid, l2.uid, a2.uid])
        worker = _make_worker(fake_redis, {t.uid: t for t in (l0, l1, a1, l2, a2)}, lock_target=True)

        def fake_lock(name: str, **_kwargs: Any) -> MagicMock:
            lock = MagicMock()
            lock.is_acquired.return_value = name.startswith("lock-l")
            return lock

        with (
            patch("artemis.module_base.QUEUE_READ_PAGE_SIZE", 2),
            patch("artemis.module_base.ResourceLock", side_effect=fake_lock),
            patch("artemis.module_base.REDIS") as redis,
        ):
            now = str(time.time())
            redis.get.side_effect = lambda key: {
                "queue_position-test-worker": "1",
                "queue_location_timestamp-test-worker": now,
            }.get(key)
            returned, _, consumed = ArtemisBase._take_and_lock_tasks(worker, 2)

        self.assertEqual(consumed, 2)
        self.assertEqual([t.uid for t in returned], [a1.uid, a2.uid])
        position_writes = [
            call.args[1] for call in redis.set.call_args_list if call.args[0] == "queue_position-test-worker"
        ]
        self.assertEqual(position_writes, [1, 2, 3, 4])

    def test_duplicate_uid_shifted_into_next_page_is_skipped(self) -> None:
        a1, b1, c1, a2, x1 = (
            _make_task("a1.example", "a"),
            _make_task("b1.example", "b"),
            _make_task("c1.example", "b"),
            _make_task("a2.example", "a"),
            _make_task("x1.example", "b"),
        )

        def prepend_after_first_read(call_num: int, items: list[str]) -> None:
            if call_num == 1:
                items.insert(0, x1.uid)

        fake_redis = _FakeListRedis([a1.uid, b1.uid, c1.uid, a2.uid], on_lrange=prepend_after_first_read)
        worker = _make_worker(fake_redis, {t.uid: t for t in (a1, b1, c1, a2, x1)})

        with (
            patch("artemis.module_base.QUEUE_READ_PAGE_SIZE", 2),
            patch("artemis.module_base.REDIS") as redis,
        ):
            redis.get.return_value = None
            returned, _, consumed = ArtemisBase._take_and_lock_tasks(worker, 2)

        self.assertEqual(consumed, 2)
        self.assertEqual([t.uid for t in returned], [a1.uid, a2.uid])
        get_task_uids = [call.args[0] for call in worker.backend.get_task.call_args_list]
        self.assertEqual(get_task_uids.count(b1.uid), 1)

    def test_exact_page_multiple_stops_cleanly(self) -> None:
        a1, b1 = _make_task("a1.example", "a"), _make_task("b1.example", "b")
        fake_redis = _FakeListRedis([a1.uid, b1.uid])
        worker = _make_worker(fake_redis, {a1.uid: a1, b1.uid: b1})

        with (
            patch("artemis.module_base.QUEUE_READ_PAGE_SIZE", 2),
            patch("artemis.module_base.REDIS") as redis,
        ):
            redis.get.return_value = None
            returned, _, consumed = ArtemisBase._take_and_lock_tasks(worker, 2)

        self.assertEqual(consumed, 1)
        self.assertEqual([t.uid for t in returned], [a1.uid])
        self.assertEqual(fake_redis.lrange_calls, [("test-queue", 0, 1), ("test-queue", 1, 2)])
