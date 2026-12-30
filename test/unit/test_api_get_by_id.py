import unittest
from unittest.mock import MagicMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from artemis.api import router
from artemis.config import Config

API_TOKEN = "get-by-id-test-token"
ANALYSIS_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
TASK_ID = "result-uuid"


def _analysis() -> dict:
    return {
        "id": ANALYSIS_ID,
        "target": "example.com",
        "tag": "monthly-scan",
        "created_at": "2025-01-15T10:30:00",
        "stopped": False,
        "disabled_modules": "nuclei",
        "priority": "normal",
        "desired_priority": "normal",
    }


class ApiGetByIdTestCase(unittest.TestCase):
    def setUp(self) -> None:
        token = patch.object(Config.Miscellaneous, "API_TOKEN", API_TOKEN)
        token.start()
        self.addCleanup(token.stop)
        app = FastAPI()
        app.include_router(router, prefix="/api")
        self.client = TestClient(app, headers={"X-API-Token": API_TOKEN}, raise_server_exceptions=False)
        self.addCleanup(self.client.close)

    def test_get_analysis_returns_analysis_with_scan_progress(self) -> None:
        analysis = _analysis()
        with patch("artemis.api.db") as db, patch("artemis.api.KartonBackend"), patch(
            "artemis.api.get_num_pending_tasks", return_value={ANALYSIS_ID: 3}
        ), patch("artemis.api.get_analysis_num_finished_tasks", return_value=6), patch(
            "artemis.api.get_analysis_num_in_progress_tasks", return_value=1
        ):
            db.get_analysis_by_id.return_value = analysis
            response = self.client.get(f"/api/analyses/{ANALYSIS_ID}")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                **_analysis(),
                "num_pending_tasks": 3,
                "num_finished_tasks": 6,
                "num_in_progress_tasks": 1,
                "num_all_tasks": 10,
                "percentage_finished_tasks": 60.0,
                "finished": False,
            },
        )
        db.get_analysis_by_id.assert_called_once_with(ANALYSIS_ID)

    def test_get_analysis_finished_when_no_pending_tasks(self) -> None:
        analysis = _analysis()
        with patch("artemis.api.db") as db, patch("artemis.api.KartonBackend"), patch(
            "artemis.api.get_num_pending_tasks", return_value={}
        ), patch("artemis.api.get_analysis_num_finished_tasks", return_value=4), patch(
            "artemis.api.get_analysis_num_in_progress_tasks", return_value=0
        ):
            db.get_analysis_by_id.return_value = analysis
            response = self.client.get(f"/api/analyses/{ANALYSIS_ID}")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["num_pending_tasks"], 0)
        self.assertEqual(response.json()["num_finished_tasks"], 4)
        self.assertEqual(response.json()["num_all_tasks"], 4)
        self.assertEqual(response.json()["percentage_finished_tasks"], 100.0)
        self.assertTrue(response.json()["finished"])

    def test_get_analysis_percentage_is_null_when_there_are_no_tasks(self) -> None:
        analysis = _analysis()
        with patch("artemis.api.db") as db, patch("artemis.api.KartonBackend"), patch(
            "artemis.api.get_num_pending_tasks", return_value={}
        ), patch("artemis.api.get_analysis_num_finished_tasks", return_value=0), patch(
            "artemis.api.get_analysis_num_in_progress_tasks", return_value=0
        ):
            db.get_analysis_by_id.return_value = analysis
            response = self.client.get(f"/api/analyses/{ANALYSIS_ID}")

        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json()["percentage_finished_tasks"])
        self.assertTrue(response.json()["finished"])

    def test_get_analysis_returns_404_when_missing(self) -> None:
        with patch("artemis.api.db") as db, patch("artemis.api.KartonBackend"), patch(
            "artemis.api.get_num_pending_tasks"
        ) as get_num_pending_tasks:
            db.get_analysis_by_id.return_value = None
            response = self.client.get("/api/analyses/missing-analysis")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"], "Analysis not found")
        get_num_pending_tasks.assert_not_called()

    def test_get_task_result_returns_task(self) -> None:
        task = {
            "id": TASK_ID,
            "created_at": "2025-01-15T10:35:00",
            "tag": "monthly-scan",
            "receiver": "nuclei",
            "target_string": "example.com",
            "status": "INTERESTING",
            "status_reason": "Found vulnerability",
            "analysis_id": ANALYSIS_ID,
            "task": {},
            "result": {},
            "logs": None,
            "additional_info": None,
        }
        with patch("artemis.api.db") as db:
            db.get_task_by_id.return_value = task
            response = self.client.get(f"/api/task-results/{TASK_ID}")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), task)
        db.get_task_by_id.assert_called_once_with(TASK_ID)

    def test_get_task_result_returns_404_when_missing(self) -> None:
        with patch("artemis.api.db") as db:
            db.get_task_by_id.return_value = None
            response = self.client.get("/api/task-results/missing-task")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"], "Task not found")

    def test_list_analyses_includes_scan_progress(self) -> None:
        with patch("artemis.api.db") as db, patch("artemis.api.KartonBackend"), patch(
            "artemis.api.get_num_pending_tasks", return_value={ANALYSIS_ID: 2}
        ), patch("artemis.api.get_analysis_num_finished_tasks", return_value=3), patch(
            "artemis.api.get_analysis_num_in_progress_tasks", return_value=1
        ):
            db.list_analysis.return_value = [_analysis()]
            response = self.client.get("/api/analyses")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            [
                {
                    **_analysis(),
                    "num_pending_tasks": 2,
                    "num_finished_tasks": 3,
                    "num_in_progress_tasks": 1,
                    "num_all_tasks": 6,
                    "percentage_finished_tasks": 50.0,
                }
            ],
        )

    def test_list_endpoints_are_not_captured_by_id_routes(self) -> None:
        with patch("artemis.api.db") as db, patch("artemis.api.KartonBackend"), patch(
            "artemis.api.get_num_pending_tasks", return_value={}
        ):
            db.list_analysis.return_value = []
            db.get_paginated_task_results.return_value.data = []

            analyses_response = self.client.get("/api/analyses")
            results_response = self.client.get("/api/task-results")

        self.assertEqual(analyses_response.status_code, 200)
        self.assertEqual(analyses_response.json(), [])
        self.assertEqual(results_response.status_code, 200)
        self.assertEqual(results_response.json(), [])
        db.get_analysis_by_id.assert_not_called()
        db.get_task_by_id.assert_not_called()

    def test_num_queued_tasks_filters_by_query_param(self) -> None:
        backend = MagicMock()
        queue_lengths = {
            "karton.queue.default:nuclei": 4,
            "karton.queue.default:classifier": 2,
        }
        backend.redis.keys.side_effect = lambda pattern: {
            "karton.queue.*": list(queue_lengths),
            "karton.queue.*:nuclei": ["karton.queue.default:nuclei"],
            "karton.queue.*:classifier": ["karton.queue.default:classifier"],
        }.get(pattern, [])
        backend.redis.llen.side_effect = queue_lengths.__getitem__

        with patch("artemis.api.KartonBackend", return_value=backend):
            all_response = self.client.get("/api/num-queued-tasks")
            filtered_response = self.client.get("/api/num-queued-tasks", params=[("karton_names", "nuclei")])
            multi_response = self.client.get(
                "/api/num-queued-tasks",
                params=[("karton_names", "nuclei"), ("karton_names", "classifier")],
            )

        self.assertEqual(all_response.status_code, 200)
        self.assertEqual(all_response.json(), 6)
        self.assertEqual(filtered_response.json(), 4)
        self.assertEqual(multi_response.json(), 6)

    def test_num_queued_tasks_still_accepts_legacy_json_body(self) -> None:
        backend = MagicMock()
        backend.redis.keys.return_value = ["karton.queue.default:nuclei"]
        backend.redis.llen.return_value = 4

        with patch("artemis.api.KartonBackend", return_value=backend):
            response = self.client.request("GET", "/api/num-queued-tasks", json=["nuclei"])

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), 4)
        backend.redis.keys.assert_called_with("karton.queue.*:nuclei")


if __name__ == "__main__":
    unittest.main()
