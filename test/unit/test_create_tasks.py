import unittest
from unittest.mock import MagicMock, patch

from artemis import producer


class CreateTasksTestCase(unittest.TestCase):
    def test_returns_analysis_ids(self) -> None:
        db = MagicMock()
        with patch.object(producer, "db", db), patch.object(producer, "producer"):
            returned_ids = producer.create_tasks(["example.com", "example.org"])

        # DB.create_analysis stores the analysis under the task's root_uid, and the API endpoints
        # (task-results?analysis_id=, stop-and-delete) look analyses up by that id.
        analysis_ids = [call.args[0].root_uid for call in db.create_analysis.call_args_list]
        self.assertEqual(len(analysis_ids), 2)
        self.assertCountEqual(returned_ids, analysis_ids)


if __name__ == "__main__":
    unittest.main()
