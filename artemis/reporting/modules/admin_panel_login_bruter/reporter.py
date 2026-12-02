import os
import urllib.parse
from typing import Any, Dict, List

from artemis.reporting.base.asset import Asset
from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import get_top_level_target


def _site_and_path_length(url: str) -> tuple[tuple[str, str, int], int] | None:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return None

    if parsed.hostname is None or parsed.scheme not in ("http", "https"):
        return None
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return (parsed.scheme, parsed.hostname, port), len(parsed.path or "/")


class WeakAdminCredentialsReporter(Reporter):
    WEAK_ADMIN_CREDENTIALS = ReportType("weak_admin_credentials")

    @staticmethod
    def create_reports(task_result: Dict[str, Any], language: Language) -> List[Report]:
        if task_result["headers"]["receiver"] != "admin_panel_login_bruter":
            return []

        if task_result["status"] != "INTERESTING":
            return []

        if not isinstance(task_result.get("result", {}).get("results"), list):
            return []

        reports = []
        for result in task_result["result"]["results"]:
            reports.append(
                Report(
                    top_level_target=get_top_level_target(task_result),
                    target=result["url"],
                    report_type=WeakAdminCredentialsReporter.WEAK_ADMIN_CREDENTIALS,
                    additional_data={
                        "credentials": [result["username"], result["password"]],
                    },
                    timestamp=task_result["created_at"],
                )
            )
        return reports

    @staticmethod
    def get_assets(task_result: Dict[str, Any]) -> List[Asset]:
        if task_result["headers"]["receiver"] != "admin_panel_login_bruter":
            return []

        data = task_result.get("result")
        detected_logins = data.get("detected_logins") if isinstance(data, dict) else None
        if not isinstance(detected_logins, list):
            return []

        shortest_by_site: dict[tuple[str, str, int], tuple[int, str, str]] = {}
        for login in detected_logins:
            if not isinstance(login, dict):
                continue
            method = login.get("method")
            url = login.get("url")
            if method not in ("html_login_form", "http_basic_auth") or not isinstance(url, str):
                continue

            location = _site_and_path_length(url)
            if location is None:
                continue
            site, path_length = location
            candidate = (path_length, url, method)
            shortest_by_site[site] = min(candidate, shortest_by_site.get(site, candidate))

        return [
            Asset(asset_type=AssetType.EXPOSED_PANEL, name=url, additional_type=method)
            for _, url, method in shortest_by_site.values()
        ]

    @staticmethod
    def get_email_template_fragments() -> List[ReportEmailTemplateFragment]:
        return [
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_weak_admin_credentials.jinja2"),
                priority=10,
            ),
        ]
