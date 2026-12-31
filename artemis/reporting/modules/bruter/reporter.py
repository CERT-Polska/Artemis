import os
from typing import Any, Dict, List

from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import get_top_level_target


class BruterReporter(Reporter):
    EXPOSED_ARCHIVE = ReportType("exposed_archive")
    EXPOSED_CONFIGURATION_FILE = ReportType("exposed_configuration_file")
    EXPOSED_DEAD_LETTER = ReportType("exposed_dead_letter")
    EXPOSED_FILE_WITH_LISTING = ReportType("exposed_file_with_listing")
    EXPOSED_KEYS = ReportType("exposed_keys")
    EXPOSED_LOG_FILE = ReportType("exposed_log_file")
    EXPOSED_PASSWORD_FILE = ReportType("exposed_password_file")
    EXPOSED_PHPINFO = ReportType("exposed_phpinfo")
    EXPOSED_PHP_SOURCE = ReportType("exposed_php_source")
    EXPOSED_PHP_VAR_DUMP = ReportType("exposed_php_var_dump")
    EXPOSED_SQL_DUMP = ReportType("exposed_sql_dump")

    # These two are not reported anymore, as they're found by Nuclei. We leave them here so that
    # already existing, old reports will be supported.
    EXPOSED_BASH_HISTORY = ReportType("exposed_bash_history")
    EXPOSED_HTTP_SERVER_INFO_STATUS = ReportType("exposed_http_server_info_status")

    @staticmethod
    def create_reports(task_result: Dict[str, Any], language: Language) -> List[Report]:
        if task_result["headers"]["receiver"] != "bruter":
            return []

        if not isinstance(task_result["result"], dict):
            return []

        reports = []
        report_types = BruterReporter.get_report_types()
        classifications = task_result["result"].get("classifications", {})
        for found_url in task_result["result"].get("found_urls", []):
            report_type = classifications.get(found_url["url"])
            if report_type not in report_types:
                continue

            reports.append(
                Report(
                    top_level_target=get_top_level_target(task_result),
                    target=found_url["url"],
                    report_type=ReportType(report_type),
                    additional_data={},
                    timestamp=task_result["created_at"],
                )
            )

        return reports

    @staticmethod
    def get_email_template_fragments() -> List[ReportEmailTemplateFragment]:
        return [
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_password_file.jinja2"), priority=10
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_sql_dump.jinja2"), priority=10
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_keys.jinja2"), priority=10
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_configuration_file.jinja2"), priority=10
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_archive.jinja2"), priority=7
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_dead_letter.jinja2"), priority=7
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_log_file.jinja2"), priority=5
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_file_with_listing.jinja2"), priority=4
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_php_source.jinja2"), priority=4
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_php_var_dump.jinja2"), priority=4
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_phpinfo.jinja2"), priority=3
            ),
        ]
