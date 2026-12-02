import unittest

from artemis.reporting.base.asset import Asset
from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.base.language import Language
from artemis.reporting.base.reporters import (
    assets_from_task_result,
    reports_from_task_result,
)
from artemis.reporting.base.templating import build_message_template


class AdminPanelLoginAssetsTest(unittest.TestCase):
    def test_detected_logins_are_exposed_panels_without_a_vulnerability_report(self) -> None:
        html_url = "http://127.0.0.1/login"
        basic_url = "http://127.0.0.2/admin/"
        task_result = {
            "headers": {"receiver": "admin_panel_login_bruter"},
            "status": "OK",
            "result": {
                "results": [],
                "detected_logins": [
                    {"url": html_url, "method": "html_login_form"},
                    {"url": basic_url, "method": "http_basic_auth"},
                ],
            },
        }

        self.assertEqual(
            assets_from_task_result(task_result),
            [
                Asset(asset_type=AssetType.EXPOSED_PANEL, name=html_url, additional_type="html_login_form"),
                Asset(asset_type=AssetType.EXPOSED_PANEL, name=basic_url, additional_type="http_basic_auth"),
            ],
        )
        self.assertEqual(reports_from_task_result(task_result, Language.en_US), [])  # type: ignore

    def test_only_the_shortest_path_per_site_is_reported(self) -> None:
        shortest_url = "http://127.0.0.1:80/a?next=long-query-string"
        other_site_url = "http://127.0.0.1:8080/admin/login"
        task_result = {
            "headers": {"receiver": "admin_panel_login_bruter"},
            "status": "OK",
            "result": {
                "results": [],
                "detected_logins": [
                    {"url": "http://127.0.0.1/login", "method": "html_login_form"},
                    {"url": shortest_url, "method": "http_basic_auth"},
                    {"url": other_site_url, "method": "html_login_form"},
                    {"url": "http://127.0.0.1/other/login", "method": "html_login_form"},
                ],
            },
        }

        self.assertEqual(
            assets_from_task_result(task_result),
            [
                Asset(asset_type=AssetType.EXPOSED_PANEL, name=shortest_url, additional_type="http_basic_auth"),
                Asset(asset_type=AssetType.EXPOSED_PANEL, name=other_site_url, additional_type="html_login_form"),
            ],
        )

    def test_legacy_task_result_has_no_detected_login_assets(self) -> None:
        task_result = {
            "headers": {"receiver": "admin_panel_login_bruter"},
            "status": "OK",
            "result": {"results": []},
        }

        self.assertEqual(assets_from_task_result(task_result), [])

    def test_unsupported_or_incomplete_login_entries_are_ignored(self) -> None:
        task_result = {
            "headers": {"receiver": "admin_panel_login_bruter"},
            "status": "OK",
            "result": {
                "results": [],
                "detected_logins": [
                    {"url": "http://127.0.0.1/api/login", "method": "unknown"},
                    {"method": "http_basic_auth"},
                    None,
                ],
            },
        }

        self.assertEqual(assets_from_task_result(task_result), [])

    def test_email_template_does_not_list_detected_logins(self) -> None:
        template = build_message_template(with_custom_definitions=False)

        self.assertNotIn("Detected authentication assets", template)
        self.assertIn("weak_admin_credentials", template)
