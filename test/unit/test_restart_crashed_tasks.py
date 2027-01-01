import os
import unittest
import uuid
from typing import List
from unittest.mock import MagicMock, Mock, patch

from karton.core.backend import KartonBackend
from karton.core.config import Config as KartonConfig
from karton.core.task import Task, TaskState

from artemis import karton_utils
from artemis.binds import TaskStatus, TaskType
from artemis.db import DB
from artemis.karton_utils import restart_crashed_tasks
from artemis.module_base import ArtemisBase
from artemis.task_utils import should_process_task


class TestRestartCrashedTasks(unittest.TestCase):
    def setUp(self) -> None:
        self.crashed_task = Task(headers={"type": "domain", "receiver": "worker"}, payload={"domain": "example.com"})
        self.crashed_task.status = TaskState.CRASHED
        self.backend = object.__new__(KartonBackend)
        self.pipeline = MagicMock()
        state = Mock()
        state.queues = {"worker": Mock(crashed_tasks=[self.crashed_task])}
        for p in (
            patch("artemis.karton_utils.KartonBackend", return_value=self.backend),
            patch("artemis.karton_utils.KartonState", return_value=state),
            patch.object(self.backend, "make_pipeline", return_value=self.pipeline),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.register_task = self.start_mock("register_task")
        self.produce_routed_task = self.start_mock("produce_routed_task")
        self.set_task_status = self.start_mock("set_task_status")

    def start_mock(self, method: str) -> Mock:
        p = patch.object(self.backend, method)
        self.addCleanup(p.stop)
        return p.start()

    def test_restarted_task_is_requeued_and_original_finished(self) -> None:
        restart_crashed_tasks()

        restarted = self.produce_routed_task.call_args.args[1]
        self.assertNotEqual(restarted.uid, self.crashed_task.uid)
        self.assertEqual(restarted.status, TaskState.SPAWNED)
        self.register_task.assert_called_once()
        self.produce_routed_task.assert_called_once_with("worker", restarted, pipe=self.pipeline)
        self.set_task_status.assert_called_once_with(self.crashed_task, status=TaskState.FINISHED, pipe=self.pipeline)

    def test_restarted_task_bypasses_started_task_deduplication(self) -> None:
        # The crashed run already recorded the task as started, so the database reports a duplicate.
        db = Mock()
        db.save_module_started_task.return_value = False

        restart_crashed_tasks()

        restarted = Task.unserialize(self.produce_routed_task.call_args.args[1].serialize())
        self.assertTrue(should_process_task(db, "worker", restarted))
        self.assertEqual(restarted.payload, self.crashed_task.payload)
        self.assertFalse(should_process_task(db, "worker", restarted))


class FailsOnceModule(ArtemisBase):
    identity = "test_restart_crashed_tasks_fails_once"
    filters = [{"type": TaskType.IP.value}]
    num_retries = 1
    should_fail = True
    run_calls: List[str] = []

    def run(self, current_task: Task) -> None:
        FailsOnceModule.run_calls.append(current_task.uid)
        if FailsOnceModule.should_fail:
            raise RuntimeError("transient failure")
        self.save_task_result(task=current_task, status=TaskStatus.OK)


class TestRestartCrashedTasksEndToEnd(unittest.TestCase):
    """Real Karton backend on test-redis, real database and the real module loop, nothing mocked."""

    def setUp(self) -> None:
        # A Redis database of its own: restart_crashed_tasks() restarts every crashed task it finds.
        env = patch.dict(os.environ, {"KARTON_REDIS_HOST": os.environ["TEST_REDIS_HOST"], "KARTON_REDIS_DB": "14"})
        env.start()
        self.addCleanup(env.stop)
        self.backend = KartonBackend(config=KartonConfig(), service_info=karton_utils.UTILS_SERVICE_INFO)
        self.backend.redis.flushdb()
        self.addCleanup(self.backend.redis.flushdb)

    def test_restarted_task_is_processed_again(self) -> None:
        db = DB()
        module = FailsOnceModule(db=db)
        module.backend.register_bind(module._bind)

        task = Task({"type": TaskType.IP, "receiver": module.identity}, payload={"ip": "127.0.0.1"})
        task.root_uid = f"test-restart-{uuid.uuid4()}"
        task.status = TaskState.SPAWNED
        self.backend.register_task(task)
        self.backend.produce_routed_task(module.identity, task)

        module._single_iteration()
        self.assertEqual(FailsOnceModule.run_calls, [task.uid])
        self.assertEqual(self.backend.get_task(task.uid).status, TaskState.CRASHED)  # type: ignore[union-attr]

        FailsOnceModule.should_fail = False
        restart_crashed_tasks()
        (restarted,) = [task for task in self.backend.get_all_tasks() if task.status == TaskState.SPAWNED]
        module._single_iteration()

        self.assertEqual(FailsOnceModule.run_calls, [task.uid, restarted.uid])
        result = db.get_task_by_id(restarted.uid)
        self.assertIsNotNone(result)
        self.assertEqual(result["status"], TaskStatus.OK)  # type: ignore[index]
