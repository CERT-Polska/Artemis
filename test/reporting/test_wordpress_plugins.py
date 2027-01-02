import datetime
import os
import unittest
from unittest import TestCase

from artemis.reporting.base.language import Language
from artemis.reporting.modules.wordpress_plugins.reporter import (
    WordpressPluginsReporter,
)


class WordpressPluginsReporterTest(TestCase):
    @unittest.skipIf(
        "RUNNING_ON_GITHUB" in os.environ,
        reason="We skip the test on GitHub as sometimes wordpress.org is banned/blocklisted from GitHub",
    )
    def test_is_version_known_to_wordpress(self) -> None:
        self.assertTrue(WordpressPluginsReporter.is_version_known_to_wordpress("sitepress-multilingual-cms", "2.0.4.0"))
        self.assertTrue(WordpressPluginsReporter.is_version_known_to_wordpress("sitepress-multilingual-cms", "2.0.4.1"))
        self.assertFalse(
            WordpressPluginsReporter.is_version_known_to_wordpress("sitepress-multilingual-cms", "2.0.4.2")
        )

    def test_cves_without_cvss_are_sorted_last(self) -> None:
        cves = [
            {"id": "a", "title": "CSRF", "cve": None, "cvss": None, "copyrights": None, "patched_versions": ["1.2"]},
            {
                "id": "b",
                "title": "XSS",
                "cve": "CVE-2025-0001",
                "cvss": 6.1,
                "copyrights": None,
                "patched_versions": ["1.2"],
            },
        ]
        task_result = {
            "headers": {"receiver": "wordpress_plugins", "type": "webapp", "webapp": "wordpress"},
            "payload": {"url": "https://example.com/"},
            "payload_persistent": {"original_domain": "example.com"},
            "status": "INTERESTING",
            "result": {
                "plugins": {},
                "closed_plugins": [],
                "outdated": [{"type": "plugin", "slug": "some-plugin", "version": "1.0", "cves": cves}],
            },
            "created_at": datetime.datetime.now(),
            "target_string": "https://example.com/",
        }

        (report,) = WordpressPluginsReporter.create_reports(task_result, Language.en_US)  # type: ignore
        self.assertEqual([cve["id"] for cve in report.additional_data["cves"]], ["b", "a"])
