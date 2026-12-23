import io
import unittest
from contextlib import redirect_stdout
from copy import copy
from unittest.mock import MagicMock, Mock, call, patch

from karton.core.backend.direct import KARTON_TASK_NAMESPACE, KartonBackend
from karton.core.task import Task, TaskState

from artemis.module_base import ArtemisBase
from artemis.recover_started_tasks import recover_started_tasks
from artemis.task_utils import dequeue_task


class TestRecoverStartedTasks(unittest.TestCase):
    def setUp(self) -> None:
        self.task = Task(headers={"receiver": "worker"})
        self.task.status = TaskState.STARTED
        self.task.last_update = 90.0
        self.backend = Mock()
        self.backend.iter_all_tasks.return_value = [self.task]
        self.pipe = Mock()
        self.backend.redis.transaction.side_effect = lambda callback, key, value_from_callable: callback(self.pipe)

    def test_requeues_interrupted_task_for_original_receiver(self) -> None:
        self.pipe.get.return_value = self.task.serialize()

        output = io.StringIO()
        with redirect_stdout(output), patch("artemis.recover_started_tasks.time.time", return_value=100.0):
            self.assertEqual(recover_started_tasks(self.backend), 1)

        self.assertIn(
            f"Requeued task {self.task.uid} (analysis_id={self.task.root_uid}, receiver=worker, "
            f"priority={self.task.priority.value}, seconds_since_update=10).",
            output.getvalue(),
        )

        key = f"{KARTON_TASK_NAMESPACE}:{self.task.uid}"
        self.assertEqual(self.backend.redis.transaction.call_args.args[1], key)
        self.pipe.get.assert_called_once_with(key)
        self.pipe.multi.assert_called_once_with()
        routed = self.backend.produce_routed_task.call_args.args[1]
        self.assertEqual(routed.uid, self.task.uid)
        self.backend.produce_routed_task.assert_called_once_with("worker", routed, pipe=self.pipe)
        self.backend.set_task_status.assert_called_once_with(routed, TaskState.SPAWNED, pipe=self.pipe)

    def test_recovery_allows_only_the_interrupted_task_through_deduplication(self) -> None:
        self.pipe.get.return_value = self.task.serialize()
        recover_started_tasks(self.backend)
        routed = self.backend.produce_routed_task.call_args.args[1]
        recovered = Task.unserialize(routed.serialize())
        duplicate = Task(headers=self.task.headers, payload=recovered.payload)
        worker = Mock(identity="worker")
        worker.db.save_module_started_task.return_value = False

        self.assertFalse(ArtemisBase._should_process_task(worker, duplicate))
        self.assertTrue(ArtemisBase._should_process_task(worker, recovered))
        self.assertEqual(recovered.payload, self.task.payload)
        worker.db.save_module_started_task.assert_called_with("worker", recovered)
        self.assertFalse(ArtemisBase._should_process_task(worker, recovered))

    def test_skips_tasks_that_changed_during_scan(self) -> None:
        finished = copy(self.task)
        finished.status = TaskState.FINISHED
        updated = copy(self.task)
        updated.last_update = 101.0

        for data in (None, finished.serialize(), updated.serialize()):
            with self.subTest(data=data), patch("artemis.recover_started_tasks.time.time", return_value=100.0):
                self.pipe.get.return_value = data
                self.assertEqual(recover_started_tasks(self.backend), 0)
                self.pipe.multi.assert_not_called()
                self.backend.produce_routed_task.assert_not_called()
                self.backend.set_task_status.assert_not_called()

    def test_dequeued_task_is_recoverable_before_batch_processing(self) -> None:
        self.task.status = TaskState.SPAWNED
        backend = object.__new__(KartonBackend)
        pipeline = MagicMock()
        with patch.object(backend, "make_pipeline", return_value=pipeline) as make_pipeline:
            dequeue_task(backend, "normal", self.task)

        make_pipeline.assert_called_once_with(transaction=True)
        self.assertEqual(self.task.status, TaskState.STARTED)
        self.assertIn("start_time", self.task.payload)
        key = f"{KARTON_TASK_NAMESPACE}:{self.task.uid}"
        self.assertEqual(
            pipeline.__enter__.return_value.method_calls,
            [call.set(key, self.task.serialize()), call.lrem("normal", 1, self.task.uid), call.execute()],
        )
        self.pipe.get.return_value = self.task.serialize()
        self.assertEqual(recover_started_tasks(self.backend), 1)
        self.assertEqual(self.backend.produce_routed_task.call_args.args[1].uid, self.task.uid)

    def test_skips_already_queued_task(self) -> None:
        self.task.status = TaskState.SPAWNED
        self.assertEqual(recover_started_tasks(self.backend), 0)
        self.backend.redis.transaction.assert_not_called()
