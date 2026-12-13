import datetime
import unittest
import uuid
from unittest.mock import patch

from artemis.config import Config
from artemis.db import DB, Analysis
from artemis.karton_utils import remove_analyses_ready_for_removal
from karton.core.backend import KartonBackend, KartonServiceInfo
from karton.core.backend.direct import KARTON_UNFINISHED_ROOT_TASKS_HSET
from karton.core.config import Config as KartonConfig

REMOVAL_TIMEOUT_SECONDS = 60


class RemoveAnalysesReadyForRemovalTest(unittest.TestCase):
    # Rows are scoped by unique ids so that parallel test workers don't interfere.
    ids = [f"analysis-{uuid.uuid4()}" for _ in range(4)]

    def setUp(self) -> None:
        self.db = DB()
        self.backend = KartonBackend(config=KartonConfig(), service_info=KartonServiceInfo.create("artemis.test"))
        self.backend.redis.hdel(KARTON_UNFINISHED_ROOT_TASKS_HSET, *self.ids)

    def tearDown(self) -> None:
        with self.db.session() as session:
            session.query(Analysis).filter(Analysis.id.in_(self.ids)).delete()
        self.backend.redis.hdel(KARTON_UNFINISHED_ROOT_TASKS_HSET, *self.ids)

    def _add_analysis(self, analysis_id: str, created_at: datetime.datetime) -> None:
        with self.db.session() as session:
            session.add(Analysis(id=analysis_id, target=analysis_id, created_at=created_at))

    def _set_last_activity(self, analysis_id: str, seconds_ago: int) -> None:
        self.backend.redis.hset(
            KARTON_UNFINISHED_ROOT_TASKS_HSET, analysis_id, int(datetime.datetime.now().timestamp() - seconds_ago)
        )

    def test_removal_decisions_follow_the_activity_index_and_creation_time(self) -> None:
        now = datetime.datetime.utcnow()
        stale_entry, fresh_entry, old_never_seen, young_never_seen = self.ids
        self._add_analysis(stale_entry, now)
        self._add_analysis(fresh_entry, now)
        self._add_analysis(old_never_seen, now - datetime.timedelta(seconds=2 * REMOVAL_TIMEOUT_SECONDS))
        self._add_analysis(young_never_seen, now)
        self._set_last_activity(stale_entry, 2 * REMOVAL_TIMEOUT_SECONDS)
        self._set_last_activity(fresh_entry, 0)

        with patch.object(Config.Data.Cleanup, "FINISHED_ROOT_TASKS_REMOVAL_TIMEOUT", REMOVAL_TIMEOUT_SECONDS):
            remove_analyses_ready_for_removal(self.backend)

        remaining = {analysis["id"] for analysis in self.db.list_analysis()}
        self.assertEqual(remaining & set(self.ids), {fresh_entry, young_never_seen})
