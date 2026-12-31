import unittest
import uuid
from typing import Set

from karton.core import Task

from artemis import cleanup
from artemis.db import DB, Analysis, ModuleStartedTask


class TestCleanupModuleStartedTasksOfDeletedAnalyses(unittest.TestCase):
    def setUp(self) -> None:
        self.db = DB()
        # Other tests use the same database in parallel
        self.prefix = f"test-cleanup-{uuid.uuid4()}-"

    def tearDown(self) -> None:
        with self.db.session() as session:
            for model, column in ((ModuleStartedTask, ModuleStartedTask.analysis_id), (Analysis, Analysis.id)):
                session.query(model).filter(column.startswith(self.prefix)).delete(synchronize_session=False)
            session.commit()

    def _add_analysis(self, name: str) -> None:
        with self.db.session() as session:
            session.add(Analysis(id=self.prefix + name, target="example.com", stopped=False))
            session.commit()

    def _start_tasks(self, name: str, number: int = 1) -> None:
        for i in range(number):
            task = Task(headers={"type": "new"}, payload={"data": f"{i}.example.com"}, root_uid=self.prefix + name)
            self.assertTrue(self.db.save_module_started_task("test-module", task))

    def _analyses_with_rows(self) -> Set[str]:
        with self.db.session() as session:
            rows = session.query(ModuleStartedTask.analysis_id).filter(
                ModuleStartedTask.analysis_id.startswith(self.prefix)
            )
            return {analysis_id.removeprefix(self.prefix) for (analysis_id,) in rows}

    def test_removes_only_rows_of_deleted_analyses(self) -> None:
        for name in ("existing", "deleted"):
            self._add_analysis(name)
            self._start_tasks(name, number=2)
        self.db.delete_analysis(self.prefix + "deleted")
        self.assertEqual(self._analyses_with_rows(), {"existing", "deleted"})

        cleanup._cleanup_module_started_tasks_of_deleted_analyses()

        self.assertEqual(self._analyses_with_rows(), {"existing"})

    def test_removes_more_analyses_than_one_batch(self) -> None:
        for i in range(101):
            self._start_tasks(f"deleted-{i}")

        cleanup._cleanup_module_started_tasks_of_deleted_analyses()

        self.assertEqual(self._analyses_with_rows(), set())


if __name__ == "__main__":
    unittest.main()
