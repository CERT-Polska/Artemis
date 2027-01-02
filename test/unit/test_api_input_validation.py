import unittest
from unittest.mock import MagicMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from artemis.api import router
from artemis.config import Config

API_TOKEN = "input-validation-test-token"


class ApiInputValidationTestCase(unittest.TestCase):
    def setUp(self) -> None:
        token = patch.object(Config.Miscellaneous, "API_TOKEN", API_TOKEN)
        token.start()
        self.addCleanup(token.stop)
        app = FastAPI()
        app.include_router(router, prefix="/api")
        # Don't re-raise server errors, so that a 500 is reported as a status code
        self.client = TestClient(app, headers={"X-API-Token": API_TOKEN}, raise_server_exceptions=False)
        self.addCleanup(self.client.close)

    def test_add_rejects_unsupported_target(self) -> None:
        with patch("artemis.api.create_tasks") as create_tasks:
            response = self.client.post("/api/add", json={"targets": ["example.com", "not a valid target"]})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["detail"], "Invalid task: not a valid target")
        create_tasks.assert_not_called()

    def test_add_rejects_unknown_priority(self) -> None:
        with patch("artemis.api.create_tasks") as create_tasks:
            response = self.client.post("/api/add", json={"targets": ["example.com"], "priority": "urgent"})

        self.assertEqual(response.status_code, 400)
        self.assertIn("Invalid priority", response.json()["detail"])
        create_tasks.assert_not_called()

    def test_add_accepts_known_priority(self) -> None:
        with patch("artemis.api.create_tasks", return_value=["id"]) as create_tasks:
            response = self.client.post("/api/add", json={"targets": ["example.com"], "priority": "high"})

        self.assertEqual(response.status_code, 200)
        create_tasks.assert_called_once()

    def test_add_rejects_unknown_disabled_modules(self) -> None:
        binds = [MagicMock(identity="ssh_bruter")]
        with patch("artemis.api.get_binds_that_can_be_disabled", return_value=binds), patch(
            "artemis.api.create_tasks", return_value=["id"]
        ) as create_tasks:
            response = self.client.post(
                "/api/add", json={"targets": ["example.com"], "disabled_modules": ["ssh_brute"]}
            )
            self.assertEqual(response.status_code, 400)
            self.assertIn("ssh_brute", response.json()["detail"])
            create_tasks.assert_not_called()

            response = self.client.post(
                "/api/add", json={"targets": ["example.com"], "disabled_modules": ["ssh_bruter"]}
            )
            self.assertEqual(response.status_code, 200)

    def test_export_rejects_unknown_language(self) -> None:
        with patch("artemis.api.db") as db:
            response = self.client.post("/api/export", json={"language": "xx_XX", "skip_previously_exported": False})

        self.assertEqual(response.status_code, 400)
        self.assertIn("Unsupported language", response.json()["detail"])
        db.create_report_generation_task.assert_not_called()

    def test_export_accepts_known_language(self) -> None:
        with patch("artemis.api.db") as db:
            response = self.client.post("/api/export", json={"language": "en_US", "skip_previously_exported": False})

        self.assertEqual(response.status_code, 200)
        db.create_report_generation_task.assert_called_once()

    def test_task_results_rejects_invalid_pagination(self) -> None:
        with patch("artemis.api.db") as db:
            for params in ({"page": 0}, {"page": -1}, {"page_size": 0}, {"page_size": -5}):
                with self.subTest(params=params):
                    self.assertEqual(self.client.get("/api/task-results", params=params).status_code, 422)

            db.get_paginated_task_results.assert_not_called()

    def test_task_results_pagination_offset(self) -> None:
        with patch("artemis.api.db") as db:
            db.get_paginated_task_results.return_value.data = []
            response = self.client.get("/api/task-results", params={"page": 3, "page_size": 10})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(db.get_paginated_task_results.call_args.kwargs["start"], 20)
        self.assertEqual(db.get_paginated_task_results.call_args.kwargs["length"], 10)


if __name__ == "__main__":
    unittest.main()
