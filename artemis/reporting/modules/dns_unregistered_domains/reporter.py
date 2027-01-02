import os
from typing import Any, Callable, Dict, List

from artemis.reporting.base.language import Language
from artemis.reporting.base.normal_form import NormalForm, get_domain_normal_form
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import get_top_level_target


class DnsUnregisteredDomainsReporter(Reporter):
    DNS_RECORD_UNREGISTERED_DOMAIN = ReportType("dns_record_unregistered_domain")

    @staticmethod
    def create_reports(task_result: Dict[str, Any], language: Language) -> List[Report]:
        if task_result["headers"]["receiver"] != "dns_unregistered_domains":
            return []

        if not isinstance(task_result["result"], list):
            return []

        return [
            Report(
                top_level_target=get_top_level_target(task_result),
                target=item["domain"],
                report_type=DnsUnregisteredDomainsReporter.DNS_RECORD_UNREGISTERED_DOMAIN,
                additional_data={
                    "record_type": item["record_type"],
                    "host": item["host"],
                    "unregistered_domain": item["unregistered_domain"],
                    "spf_term": item.get("spf_term"),
                },
                timestamp=task_result["created_at"],
            )
            for item in task_result["result"]
        ]

    @staticmethod
    def get_email_template_fragments() -> List[ReportEmailTemplateFragment]:
        return [
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_dns_record_unregistered_domain.jinja2"), 9
            ),
        ]

    @staticmethod
    def get_normal_form_rules() -> Dict[ReportType, Callable[[Report], NormalForm]]:
        """See the docstring in the Reporter class."""
        return {
            DnsUnregisteredDomainsReporter.DNS_RECORD_UNREGISTERED_DOMAIN: lambda report: Reporter.dict_to_tuple(
                {
                    "type": report.report_type,
                    "target": get_domain_normal_form(report.target),
                    "record_type": report.additional_data["record_type"],
                    "unregistered_domain": report.additional_data["unregistered_domain"],
                }
            ),
        }
