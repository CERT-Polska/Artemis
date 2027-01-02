import os
import unittest
from typing import Set

from redis import Redis

from artemis.task_utils import (
    delete_orphaned_analysis_counters,
    get_analysis_num_finished_tasks,
    get_analysis_num_in_progress_tasks,
    increase_analysis_num_finished_tasks,
    increase_analysis_num_in_progress_tasks,
)


class TestDeleteOrphanedAnalysisCounters(unittest.TestCase):
    def setUp(self) -> None:
        # A database of its own, so that the sweep doesn't delete keys of tests running in parallel
        self.redis = Redis(host=os.environ["TEST_REDIS_HOST"], port=int(os.environ["TEST_REDIS_PORT"]), db=15)
        self.redis.flushdb()

    def tearDown(self) -> None:
        self.redis.flushdb()

    def _add_counters(self, root_uid: str) -> None:
        increase_analysis_num_in_progress_tasks(self.redis, root_uid, by=1)
        increase_analysis_num_finished_tasks(self.redis, root_uid)

    def test_deletes_only_counters_of_deleted_analyses(self) -> None:
        self._add_counters("existing")
        self._add_counters("deleted")

        self.assertEqual(delete_orphaned_analysis_counters(self.redis, lambda: {"existing"}), 2)

        self.assertEqual(get_analysis_num_finished_tasks(self.redis, "existing"), 1)
        self.assertEqual(get_analysis_num_in_progress_tasks(self.redis, "existing"), 1)
        self.assertEqual(self.redis.dbsize(), 2)

    def test_keeps_unrelated_keys(self) -> None:
        self.redis.set("analysis-num-other-deleted", 1)
        self.redis.set("cache:deleted", 1)

        self.assertEqual(delete_orphaned_analysis_counters(self.redis, lambda: set()), 0)

        self.assertEqual(self.redis.dbsize(), 2)

    def test_reads_analysis_ids_for_each_batch(self) -> None:
        for i in range(5):
            self._add_counters(f"deleted-{i}")
        num_analysis_id_reads = 0

        def get_analysis_ids() -> Set[str]:
            nonlocal num_analysis_id_reads
            num_analysis_id_reads += 1
            return set()

        self.assertEqual(delete_orphaned_analysis_counters(self.redis, get_analysis_ids, batch_size=4), 10)

        self.assertEqual(self.redis.dbsize(), 0)
        # 10 keys in batches of 4
        self.assertEqual(num_analysis_id_reads, 3)

    def test_does_not_read_analysis_ids_without_counters(self) -> None:
        def get_analysis_ids() -> Set[str]:
            raise AssertionError("analysis IDs should only be read after counters are found")

        self.assertEqual(delete_orphaned_analysis_counters(self.redis, get_analysis_ids), 0)


if __name__ == "__main__":
    unittest.main()
