import os
import urllib.parse
from typing import Any, Dict, List

from artemis import utils
from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import get_target_url, get_top_level_target

logger = utils.build_logger(__name__)


def _validated_finding(value: object) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    if not value:
        return {}
    if (
        value.keys() == {"username", "password_prefix"}
        and isinstance(value["username"], str)
        and isinstance(value["password_prefix"], str)
        and len(value["password_prefix"]) <= 3
    ):
        return value
    return None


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
        findings = result.get("findings") if isinstance(result, dict) else None
        if not isinstance(findings, dict):
            return []

        svn = _validated_finding(findings.get("svn"))
        git = _validated_finding(findings.get("git"))
        if svn is None and git is None:
            return []
        target_url = get_target_url(task_result)

        if svn is not None and git is not None:
            logger.warning(
                "Both SVN and Git repositories detected for the same target (%s); reporting both.",
                target_url,
            )

        return [
            Report(
                top_level_target=get_top_level_target(task_result),
                target=urllib.parse.urljoin(target_url, path),
                report_type=(
                    VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS
                    if credentials
                    else VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER
                ),
                additional_data=credentials,
                timestamp=task_result["created_at"],
            )
            for path, credentials in ((".svn/wc.db", svn), (".git/config", git))
            if credentials is not None
        ]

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
