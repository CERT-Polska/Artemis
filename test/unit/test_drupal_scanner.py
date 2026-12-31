import datetime
import unittest
from typing import Any, Dict, Optional
from unittest.mock import MagicMock, patch

from freezegun import freeze_time
from karton.core import Task

from artemis.binds import TaskStatus, TaskType, WebApplication
from artemis.modules.drupal_scanner import DrupalScanner, DrupalScannerException

# Copied and adapted from MIT-licensed https://github.com/endoflife-date/endoflife.date
ENDOFLIFE_DATA = {
    "releases": [
        {"releaseCycle": "11.5", "eol": datetime.date(2027, 8, 18), "latest": "11.5.1"},
        {"releaseCycle": "11.4", "eol": datetime.date(2027, 4, 21), "latest": "11.4.15"},
        {"releaseCycle": "11.3", "eol": datetime.date(2026, 12, 11), "latest": "11.3.23"},
        {"releaseCycle": "10.6", "eol": datetime.date(2026, 12, 11), "latest": "10.6.24"},
        {"releaseCycle": "9.5", "eol": datetime.date(2023, 11, 1), "latest": "9.5.11"},
        {"releaseCycle": "7", "eol": datetime.date(2025, 1, 5), "latest": "7.103"},
    ]
}


@freeze_time("2026-12-31")
class DrupalScannerVersionTest(unittest.TestCase):
    def _run(self, head: str, endoflife_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        scanner = object.__new__(DrupalScanner)
        scanner.endoflife_data = endoflife_data or ENDOFLIFE_DATA
        response = MagicMock(content=f"<html><head>{head}</head><body></body></html>".encode())
        task = Task(
            {"type": TaskType.WEBAPP, "webapp": WebApplication.DRUPAL}, payload={"url": "http://drupal.example/"}
        )
        with (
            patch.object(DrupalScanner, "http_get", return_value=response),
            patch.object(DrupalScanner, "save_task_result") as save_task_result,
        ):
            scanner.run(task)
        save_task_result.assert_called_once()
        return dict(save_task_result.call_args.kwargs)

    def test_version_from_drupal_js(self) -> None:
        saved = self._run('<script src="/core/misc/drupal.js?v=11.4.15"></script>')
        self.assertEqual(saved["status"], TaskStatus.OK)
        self.assertEqual(saved["data"], {"version": "11.4.15", "is_version_obsolete": False})

    def test_obsolete_major_version_from_generator(self) -> None:
        for generator, version in [
            ("Drupal 7 (http://drupal.org)", "7"),
            ("Drupal 9 (https://www.drupal.org)", "9"),
            ("Drupal 10 (https://www.drupal.org)", "10"),
        ]:
            with self.subTest(generator=generator):
                saved = self._run(f'<meta name="Generator" content="{generator}" />')
                self.assertEqual(saved["status"], TaskStatus.INTERESTING)
                self.assertEqual(saved["data"], {"version": version, "is_version_obsolete": True})

    def test_supported_major_version_from_generator(self) -> None:
        for generator, version in [
            # Some 11.x release cycles are end-of-life, but 11.4 and 11.5 are not
            ("Drupal 11 (https://www.drupal.org)", "11"),
            ("Drupal 11 (https://www.drupal.org); Commerce 3", "11"),
            # A major version not yet in the endoflife data
            ("Drupal 12 (https://www.drupal.org)", "12"),
        ]:
            with self.subTest(generator=generator):
                saved = self._run(f'<meta name="Generator" content="{generator}" />')
                self.assertEqual(saved["status"], TaskStatus.OK)
                self.assertEqual(saved["data"], {"version": version, "is_version_obsolete": False})

    def test_major_version_with_boolean_eol(self) -> None:
        # endoflife.date uses "eol: false" for a release cycle without an end-of-life date yet
        endoflife_data = {
            "releases": [
                {"releaseCycle": "10.6", "eol": False, "latest": "10.6.0"},
                {"releaseCycle": "10.5", "eol": datetime.date(2026, 7, 1), "latest": "10.5.12"},
                {"releaseCycle": "8.9", "eol": True, "latest": "8.9.20"},
            ]
        }
        for generator, version, is_version_obsolete in [
            ("Drupal 10 (https://www.drupal.org)", "10", False),
            ("Drupal 8 (https://www.drupal.org)", "8", True),
        ]:
            with self.subTest(generator=generator):
                saved = self._run(f'<meta name="Generator" content="{generator}" />', endoflife_data)
                self.assertEqual(saved["data"], {"version": version, "is_version_obsolete": is_version_obsolete})

    def test_generator_not_in_drupal_core_format(self) -> None:
        # No Drupal 8+ release emits the Drupal 7 URL, so this was set by hand and may be stale
        with self.assertRaises(DrupalScannerException):
            self._run('<meta name="generator" content="Drupal 8 (http://drupal.org)" />')

    def test_multiple_generator_tags(self) -> None:
        # As on energy.gov: a tag set by hand, then the one from Drupal core
        saved = self._run(
            '<meta name="generator" content="Drupal 8 (http://drupal.org)" />'
            '<meta name="Generator" content="Drupal 11 (https://www.drupal.org)" />'
        )
        self.assertEqual(saved["status"], TaskStatus.OK)
        self.assertEqual(saved["data"], {"version": "11", "is_version_obsolete": False})

        # Tags in Drupal core's format that disagree are not trusted
        with self.assertRaises(DrupalScannerException):
            self._run(
                '<meta name="Generator" content="Drupal 9 (https://www.drupal.org)" />'
                '<meta name="Generator" content="Drupal 11 (https://www.drupal.org)" />'
            )
