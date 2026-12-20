import time
from collections import namedtuple
from typing import Any, Dict, List
from unittest import TestCase

import requests
from bs4 import BeautifulSoup
from karton.core.backend import KartonBackend, KartonServiceInfo
from karton.core.config import Config as KartonConfig

from artemis.db import (
    DB,
    Analysis,
    ModuleStartedTask,
    ReportGenerationTask,
    TaskResult,
)
from artemis.utils import build_logger

BACKEND_URL = "http://web:5000/"
FRONTEND_USERNAME = "testuser"
FRONTEND_PASSWORD = "testpass"
NUM_RETRIES = 100
RETRY_TIME_SECONDS = 5

# Without a timeout a hung backend makes a test wait until the job's timeout-minutes runs out, which
# GitHub shows as a cancelled job instead of a failure with a traceback. Patching Session.request also
# covers requests.get() / requests.post(), as they use a Session under the hood.
REQUEST_TIMEOUT_SECONDS = 120
_original_session_request = requests.Session.request


def _session_request_with_timeout(
    self: requests.Session, method: str | bytes, url: str | bytes, **kwargs: Any
) -> requests.Response:
    kwargs.setdefault("timeout", REQUEST_TIMEOUT_SECONDS)
    return _original_session_request(self, method, url, **kwargs)


requests.Session.request = _session_request_with_timeout  # type: ignore[method-assign,assignment]


TaskListRow = namedtuple("TaskListRow", ["created_at", "tag", "receiver", "task_link", "headers_html", "message"])


class BaseE2ETestCase(TestCase):
    def __init__(self, *args, **kwargs):  # type: ignore
        super().__init__(*args, **kwargs)

        self._logger = build_logger(__name__)

    def setUp(self) -> None:
        self._wait_for_backend()
        self._clean_db_and_redis()

    def _clean_db_and_redis(self) -> None:
        db = DB()
        session = db.session()
        session.query(ModuleStartedTask).delete()
        session.query(Analysis).delete()
        session.query(ReportGenerationTask).delete()
        session.query(TaskResult).delete()
        session.commit()

        backend = KartonBackend(config=KartonConfig(), service_info=KartonServiceInfo.create("artemis.e2e"))

        for key in backend.redis.keys("karton.task*"):
            backend.redis.delete(key)

        for key in backend.redis.keys("karton.queue*"):
            backend.redis.delete(key)

    def _login_frontend(self, session: requests.Session) -> None:
        session.post(
            BACKEND_URL + "login",
            data={"username": FRONTEND_USERNAME, "password": FRONTEND_PASSWORD},
        )

    def submit_tasks(self, tasks: List[str], tag: str) -> None:
        with requests.Session() as s:
            self._login_frontend(s)
            response = s.get(BACKEND_URL + "add")
            data = response.content
            soup = BeautifulSoup(data, "html.parser")
            csrf_token = soup.find("input", {"name": "csrf_token"})["value"]  # type: ignore
            response = s.post(
                BACKEND_URL + "add",
                data={
                    "csrf_token": csrf_token,
                    "priority": "normal",
                    "targets": "\n".join(tasks),
                    "tag": tag,
                },
            )
            response.raise_for_status()

    def submit_tasks_with_modules_enabled(self, tasks: List[str], tag: str, modules_enabled: List[str]) -> None:
        with requests.Session() as s:
            self._login_frontend(s)
            data = s.get(BACKEND_URL + "add").content
            soup = BeautifulSoup(data, "html.parser")
            csrf_token = soup.find("input", {"name": "csrf_token"})["value"]  # type: ignore

            response = s.post(
                BACKEND_URL + "add",
                data={
                    "csrf_token": csrf_token,
                    "priority": "normal",
                    "targets": "\n".join(tasks),
                    "tag": tag,
                    "choose_modules_to_enable": True,
                    **{f"module_enabled_{module}": True for module in modules_enabled},
                },
            )
            response.raise_for_status()

    def wait_for_tasks_finished(
        self, retry_time_seconds: float = RETRY_TIME_SECONDS, num_retries: int = NUM_RETRIES
    ) -> None:
        with requests.Session() as s:
            self._login_frontend(s)
            # The poll interval matches Uvicorn's keep-alive timeout. Avoid reusing a socket as it closes.
            s.headers["Connection"] = "close"
            for retry in range(num_retries):
                if "pending tasks: 0\n" in s.get(BACKEND_URL).content.decode("utf-8"):
                    return
                self._logger.info("There are still pending tasks, retrying")
                time.sleep(retry_time_seconds)
        self.fail(f"Tasks didn't finish in {num_retries * retry_time_seconds:.0f}s")

    def get_task_results(self) -> Dict[str, Any]:
        with requests.Session() as s:
            s.post(
                BACKEND_URL + "login",
                data={"username": FRONTEND_USERNAME, "password": FRONTEND_PASSWORD},
            )
            return s.get(  # type: ignore
                BACKEND_URL
                + "frontend-api/task-results-table?draw=1&start=0&length=100&order%5B0%5D%5Bcolumn%5D=0&order%5B0%5D%5Bdir%5D=asc&search[regex]=false&search[value]="
            ).json()

    def get_task_messages(self, tag: str) -> List[str]:
        task_results = self.get_task_results()["data"]
        messages = []
        for task_result in task_results:
            task_result = TaskListRow(*task_result)
            if task_result.tag == tag and task_result.message:
                messages.append(task_result.message)
        return messages

    # These methods have camelCase names for consistency with other unittest methods
    def assertMessagesContain(self, tag: str, message: str) -> None:
        messages = self.get_task_messages(tag)
        self.assertIn(message, messages)

    def assertMessagesEmpty(self, tag: str) -> None:
        messages = self.get_task_messages(tag)
        self.assertFalse(messages)

    def _wait_for_backend(self, retry_time_seconds: float = RETRY_TIME_SECONDS, num_retries: int = NUM_RETRIES) -> None:
        # The login page bypasses the session check, so it's reachable without
        # having to first authenticate - perfect for a liveness probe.
        for retry in range(num_retries):
            try:
                response = requests.get(BACKEND_URL + "login")

                if response.status_code == 200:
                    return
                else:
                    self._logger.error(
                        "Non-200 response code: %d when trying to access backend: try %d/%d",
                        response.status_code,
                        retry + 1,
                        num_retries,
                    )
            except Exception as e:
                self._logger.error("Error when trying to access backend: %s try %d/%d", e, retry + 1, num_retries)
            time.sleep(retry_time_seconds)
        self.fail(f"Backend didn't come up in {num_retries * retry_time_seconds:.0f}s")
