import unittest
from unittest.mock import MagicMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from artemis.api import router
from artemis.config import Config
from artemis.db import ColumnOrdering

API_TOKEN = "pagination-test-token"
ANALYSIS_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


class ApiPaginationTestCase(unittest.TestCase):
    def setUp(self) -> None:
        token = patch.object(Config.Miscellaneous, "API_TOKEN", API_TOKEN)
        token.start()
        self.addCleanup(token.stop)
        app = FastAPI()
        app.include_router(router, prefix="/api")
        self.client = TestClient(app, headers={"X-API-Token": API_TOKEN}, raise_server_exceptions=False)
        self.addCleanup(self.client.close)

    def test_list_analyses_returns_total_and_page(self) -> None:
        analysis = {
            "id": ANALYSIS_ID,
            "target": "example.com",
            "tag": "monthly-scan",
            "created_at": "2025-01-15T10:30:00",
            "stopped": False,
            "disabled_modules": "nuclei",
            "priority": "normal",
            "desired_priority": "normal",
        }
        paginated = MagicMock(records_count_filtered=3, data=[analysis])
        with patch("artemis.api.db") as db, patch("artemis.api.KartonBackend"), patch(
            "artemis.api.get_num_pending_tasks", return_value={ANALYSIS_ID: 2}
        ):
            db.get_paginated_analyses.return_value = paginated
            response = self.client.get("/api/analyses", params={"page": 2, "page_size": 1, "tag": "monthly-scan"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                "total": 3,
                "items": [{**analysis, "num_pending_tasks": 2}],
            },
        )
        db.get_paginated_analyses.assert_called_once_with(
            start=1,
            length=1,
            ordering=[ColumnOrdering(column_name="created_at", ascending=False)],
            tag="monthly-scan",
        )

    def test_list_analyses_rejects_invalid_pagination(self) -> None:
        with patch("artemis.api.db") as db:
            for params in ({"page": 0}, {"page": -1}, {"page_size": 0}, {"page_size": 1001}):
                with self.subTest(params=params):
                    self.assertEqual(self.client.get("/api/analyses", params=params).status_code, 422)

            db.get_paginated_analyses.assert_not_called()

    def test_task_results_include_total(self) -> None:
        task = {"id": "result-uuid", "status": "INTERESTING"}
        with patch("artemis.api.db") as db:
            db.get_paginated_task_results.return_value = MagicMock(records_count_filtered=7, data=[task])
            response = self.client.get("/api/task-results")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"total": 7, "items": [task]})


if __name__ == "__main__":
    unittest.main()
