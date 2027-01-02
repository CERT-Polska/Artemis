import unittest
import uuid

from artemis.db import DB, Analysis
from artemis.karton_worker_db import KartonWorkerDB


class TestAnalysisStopped(unittest.TestCase):
    def setUp(self) -> None:
        self.db = DB()
        self.worker_db = KartonWorkerDB()
        # Other tests use the same database in parallel
        self.prefix = f"test-analysis-stopped-{uuid.uuid4()}-"

    def tearDown(self) -> None:
        with self.db.session() as session:
            session.query(Analysis).filter(Analysis.id.startswith(self.prefix)).delete(synchronize_session=False)
            session.commit()

    def _add_analysis(self, name: str, stopped: bool = False) -> str:
        with self.db.session() as session:
            session.add(Analysis(id=self.prefix + name, target="example.com", stopped=stopped))
            session.commit()
        return self.prefix + name

    def test_running_analysis_is_not_stopped(self) -> None:
        self.assertFalse(self.worker_db.analysis_stopped(self._add_analysis("running")))

    def test_stopped_analysis_is_stopped(self) -> None:
        self.assertTrue(self.worker_db.analysis_stopped(self._add_analysis("stopped", stopped=True)))

    def test_deleted_analysis_is_stopped(self) -> None:
        # POST /api/stop-and-delete-analysis deletes the row while some of its tasks still run;
        # they must not add child tasks afterwards.
        analysis_id = self._add_analysis("deleted")
        self.db.delete_analysis(analysis_id)
        self.assertTrue(self.worker_db.analysis_stopped(analysis_id))


if __name__ == "__main__":
    unittest.main()
