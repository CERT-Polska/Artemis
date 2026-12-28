import unittest

from sqlalchemy import create_engine, inspect

from artemis.config import Config
from artemis.db import TaskResult


class TestTaskResultIndexes(unittest.TestCase):
    def test_migrations_create_the_task_result_indexes(self) -> None:
        engine = create_engine(Config.Data.POSTGRES_CONN_STR)
        try:
            indexes = {index["name"]: index["column_names"] for index in inspect(engine).get_indexes("task_result")}
        finally:
            engine.dispose()

        # The autoarchiver, the results list and /api/task-results order task_result by created_at.
        self.assertEqual(indexes.get("ix_task_result_created_at"), ["created_at"])
        self.assertEqual(indexes.get("ix_task_result_status_created_at"), ["status", "created_at"])

        # The migrations must create every index the model declares.
        for index in TaskResult.__table__.indexes:
            self.assertEqual(indexes.get(index.name), [column.name for column in index.columns], index.name)
