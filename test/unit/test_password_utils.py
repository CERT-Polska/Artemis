import unittest
from unittest.mock import patch

from freezegun import freeze_time
from karton.core import Task

from artemis.binds import TaskType, WebApplication
from artemis.password_utils import PASSWORDS, get_passwords, get_service_credentials


class PasswordUtilsTest(unittest.TestCase):
    @freeze_time("2023-02-21")
    def test_getting_passwords_domain(self) -> None:
        passwords = get_passwords(
            Task(
                headers={"type": TaskType.WEBAPP, "webapp": WebApplication.WORDPRESS},
                payload={"url": "http://www.projectname.example.com"},
            )
        )
        self.assertEqual(
            set(passwords),
            set(
                PASSWORDS
                | {
                    "projectname123",
                    "projectname1",
                    "projectname",
                    "projectname2023",
                    "projectname2022",
                    "projectname2021",
                    "projectname2020",
                }
            ),
        )

    def test_getting_passwords_ip(self) -> None:
        passwords = get_passwords(
            Task(
                headers={"type": TaskType.WEBAPP, "webapp": WebApplication.WORDPRESS},
                payload={"url": "http://127.0.0.1"},
            )
        )
        self.assertEqual(set(passwords), set(PASSWORDS))

    def test_username_passwords(self) -> None:
        task = Task(
            headers={"type": TaskType.WEBAPP, "webapp": WebApplication.WORDPRESS},
            payload={"url": "http://127.0.0.1"},
        )
        passwords = get_passwords(task, username="alice")
        variants = set(passwords) - PASSWORDS
        self.assertEqual(len(variants), 20)
        self.assertTrue(all(password.startswith("alice") for password in variants))
        self.assertTrue({"alice", "alice123", "alice01", "alice777"} <= variants)
        self.assertEqual(get_passwords(task, username="admin").count("admin"), 1)

    def test_service_credentials(self) -> None:
        task = Task(headers={"type": TaskType.WEBAPP}, payload={"url": "http://127.0.0.1"})
        with patch("artemis.password_utils.scanned_assets_api.get_assets", return_value=["alice"]):
            credentials = get_service_credentials(task, [("root", "")])
        self.assertEqual(len(credentials), 42)
        self.assertTrue({("root", ""), ("alice", ""), ("root", "root123"), ("alice", "alice123")} <= credentials)
        self.assertNotIn(("root", "alice123"), credentials)
