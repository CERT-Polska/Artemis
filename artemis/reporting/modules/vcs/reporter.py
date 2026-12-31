import os
import urllib.parse
from typing import Any, Dict, List

from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import get_target_url, get_top_level_target


class VCSReporter(Reporter):
    EXPOSED_VERSION_CONTROL_FOLDER = ReportType("exposed_version_control_folder")
    EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS = ReportType("exposed_version_control_folder_with_credentials")

    @staticmethod
    def create_reports(task_result: Dict[str, Any], language: Language) -> List[Report]:
        if task_result["headers"]["receiver"] != "vcs":
            return []

        if not task_result["status"] == "INTERESTING":
            return []

        # Older scans only recorded detection flags. Never fetch repositories during export.
        result = task_result["result"]
        if not isinstance(result, dict) or not isinstance(findings := result.get("findings"), dict):
            return []

        reports = []
        for vcs, path in (("svn", ".svn/wc.db"), ("git", ".git/config")):
            credentials = findings.get(vcs)
            if not isinstance(credentials, dict):
                continue
            if credentials and (
                credentials.keys() != {"username", "password_prefix"}
                or not isinstance(credentials["username"], str)
                or not isinstance(credentials["password_prefix"], str)
                or len(credentials["password_prefix"]) > 3
            ):
                continue
            reports.append(
                Report(
                    top_level_target=get_top_level_target(task_result),
                    target=urllib.parse.urljoin(get_target_url(task_result), path),
                    report_type=(
                        VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS
                        if credentials
                        else VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER
                    ),
                    additional_data=credentials,
                    timestamp=task_result["created_at"],
                )
            )
        return reports

    @staticmethod
    def get_email_template_fragments() -> List[ReportEmailTemplateFragment]:
        return [
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_version_control_folder.jinja2"), priority=7
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(
                    os.path.dirname(__file__), "template_exposed_version_control_folder_with_credentials.jinja2"
                ),
                priority=8,
            ),
        ]
