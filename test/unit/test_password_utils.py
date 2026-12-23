import unittest
from unittest.mock import patch

from freezegun import freeze_time
from karton.core import Task

from artemis.binds import TaskType, WebApplication
from artemis.password_utils import (
    PASSWORDS,
    get_passwords,
    get_service_credentials,
    username_passwords,
)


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

    def test_get_passwords_deduplicates(self) -> None:
        task = Task(headers={"type": TaskType.WEBAPP}, payload={"url": "http://admin.example.com"})
        self.assertEqual(get_passwords(task).count("admin"), 1)

    @freeze_time("2026-01-01")
    def test_username_passwords(self) -> None:
        variants = set(username_passwords("alice"))
        self.assertEqual(len(variants), 32)
        self.assertTrue(all(password.startswith("alice") for password in variants))
        self.assertTrue({"alice", "alice123", "alice01", "alice777"} <= variants)
        self.assertTrue({"alice!", "alice1!", "alice123!", "alice@123"} <= variants)
        self.assertTrue({"alice123456", "alice1234!", "alice01!", "alice007"} <= variants)
        self.assertTrue({"alice2026", "alice2025", "alice2024", "alice2023"} <= variants)

    @freeze_time("2026-01-01")
    def test_email_username_passwords(self) -> None:
        variants = username_passwords("alice@example.org")
        self.assertIn("alice@example.org123", variants)
        self.assertTrue({"alice", "alice1", "alice123", "alice!", "alice2026", "alice2023"} <= set(variants))
        self.assertEqual(len(variants), 40)
        self.assertEqual(len(variants), len(set(variants)))
        for username in ("@example.org", "alice@", "alice@@example.org"):
            self.assertTrue(all(password.startswith(username) for password in username_passwords(username)))

    @freeze_time("2012-01-01")
    def test_username_year_overlap(self) -> None:
        self.assertEqual(username_passwords("alice").count("alice2012"), 1)

    @freeze_time("2026-01-01")
    def test_service_credentials(self) -> None:
        task = Task(headers={"type": TaskType.WEBAPP}, payload={"url": "http://127.0.0.1"})
        with patch("artemis.password_utils.scanned_assets_api.get_assets", return_value=["alice"]):
            credentials = get_service_credentials(task, [("root", "")])
        self.assertEqual(len(credentials), 66)
        self.assertTrue({("root", ""), ("alice", ""), ("root", "root123"), ("alice", "alice123")} <= credentials)
        self.assertNotIn(("root", "alice123"), credentials)
