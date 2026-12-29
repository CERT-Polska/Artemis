import collections
import json
import os
import urllib.parse
from http import HTTPMethod
from typing import Any, Callable, Counter, Dict, List, Optional

from artemis.config import Config
from artemis.domains import is_domain
from artemis.modules.nuclei import (
    EXPOSED_PANEL_TEMPLATE_PATH_PREFIX,
    TECHNOLOGY_TEMPLATE_PATH_PREFIX,
)
from artemis.reporting.base.asset import Asset
from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.base.cpe import extract_cpe
from artemis.reporting.base.language import Language
from artemis.reporting.base.normal_form import NormalForm, get_domain_normal_form
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.exceptions import TranslationNotFoundException
from artemis.reporting.utils import (
    add_protocol_if_needed,
    get_target_url,
    get_top_level_target,
)
from artemis.utils import build_logger, get_host_from_url

from .translations.nuclei_messages import pl_PL as translations_nuclei_messages_pl_PL

logger = build_logger(__name__)


TECHNOLOGY_NAME_MAPPINGS = {
    "Apache": "Apache HTTP Server",
}

SEVERITY_OVERRIDES = {
    "http/exposures/logs/": "medium",
    "http/misconfiguration/server-status.yaml": "medium",
    # Unauthenticated Ollama allows anyone not only to use the models, but also to pull and delete them.
    "http/misconfiguration/ollama-improper-authorization.yaml": "high",
    # An unauthenticated MCP server allows anyone to call the tools it exposes.
    "http/exposures/apis/mcp-streamable-http-exposure.yaml": "high",
}

ADDITIONAL_REFERENCES: dict[tuple[Language, str], list[str]] = {
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/sqli/sqli-error-based.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/sql-injection/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/sqli/time-based-sqli.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/sql-injection/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/cmdi/python-code-injection.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/command-injection/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/cmdi/ruby-open-rce.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/command-injection/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/cmdi/blind-oast-polyglots.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/command-injection/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/xss/reflected-xss.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/cross-site-scripting/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/lfi/linux-lfi-fuzz.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/file-inclusion/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/lfi/windows-lfi-fuzz.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/file-inclusion/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/lfi/lfi-keyed.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/file-inclusion/"],
    (
        Language.pl_PL,  # type: ignore
        "dast/vulnerabilities/redirect/open-redirect-bypass.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/open-redir/"],
    (
        Language.pl_PL,  # type: ignore
        "artemis/modules/data/nuclei_templates_custom/open-redirect-simplified.yaml",
    ): ["https://wiedza.cert.pl/odpornosc-infrastruktury/bezpieczenstwo-webowe/open-redir/"],
}


def _get_cpe(vulnerability: Dict[str, Any]) -> Optional[str]:
    """Returns the CPE of the software the Nuclei template matched, if the template provides one.

    Nuclei templates may contain it in the info.classification.cpe field, e.g.:

        info:
          classification:
            cpe: cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*

    When a template doesn't describe a concrete piece of software, None is returned.
    """
    info = vulnerability.get("info", None)

    if not isinstance(info, dict):
        return None

    classification = info.get("classification", None)

    if not isinstance(classification, dict):
        return None

    return extract_cpe(classification.get("cpe", None))


def extract_request_target(host: str, request: str | None) -> tuple[str, str] | None:
    """Extract path and query from the request-line of a raw HTTP request."""
    if not isinstance(request, str):
        return None

    try:
        method, target, protocol = request.splitlines()[0].split(" ", 3)
    except (IndexError, ValueError):
        logger.error("Unable to extract request URL for: %s", request)
        return None

    if target.startswith("sip:"):
        return None

    # NONEXISTENT is used in some 403 circumvention templates; WebDAV verbs are
    # used by CalDAV/WebDAV templates such as radicale-unauth-access.
    assert method in [method.value for method in HTTPMethod] or method in [
        "NONEXISTENT",
        "DEBUG",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    ], f"{method} is not a standard HTTP verb"
    if target == "*":
        return None
    assert (
        target.startswith("http://")
        or target.startswith("https://")
        or target.startswith("/")
        or target.startswith("./")
    ), f"{target} should start with proto or /"
    assert protocol.startswith("HTTP/"), f"{protocol} should start with HTTP/"

    if target.startswith("/"):
        path, _, query = target.partition("?")
        return path, query

    parsed = urllib.parse.urlsplit(target)
    if not parsed.path:
        return None

    if not parsed.hostname:
        return None

    if get_host_from_url(target) != host:
        logger.error("Request URL host doesn't match %s, not extracting request URL: %s", host, target)
        return None
    return parsed.path, parsed.query


class NucleiReporter(Reporter):
    NUCLEI_VULNERABILITY = ReportType("nuclei_vulnerability")
    NUCLEI_EXPOSED_PANEL = ReportType("nuclei_exposed_panel")

    with open(Config.Modules.Nuclei.NUCLEI_TEMPLATE_GROUPS_FILE) as f:
        GROUPS = json.load(f)

    @staticmethod
    def get_alerts(all_reports: List[Report], false_positive_threshold: int = 3) -> List[str]:
        result = []

        reports_by_target_counter: Counter[str] = collections.Counter()
        for report in all_reports:
            if report.report_type in [NucleiReporter.NUCLEI_VULNERABILITY, NucleiReporter.NUCLEI_EXPOSED_PANEL]:
                reports_by_target_counter[report.target] += 1

                if (
                    report.additional_data["template_name"] in Config.Modules.Nuclei.NUCLEI_SUSPICIOUS_TEMPLATES
                    or report.additional_data["original_template_name"]
                    in Config.Modules.Nuclei.NUCLEI_SUSPICIOUS_TEMPLATES
                ):
                    report.is_suspicious = True
                    result.append(
                        f"Suspicious template: {report.additional_data['template_name']} in {report.target} "
                        f"(curl_command: {report.additional_data['curl_command']}) - please review whether it's indeed "
                        "a true positive."
                    )

        for key, value in reports_by_target_counter.items():
            if value >= false_positive_threshold:
                result.append(f"Found {value} Nuclei reports for {key}. Please make sure they are not false positives.")
        return result

    @staticmethod
    def create_reports(task_result: Dict[str, Any], language: Language) -> List[Report]:
        def _is_url_without_path_query_fragment(url: str) -> bool:
            url_parsed = urllib.parse.urlparse(url)
            return url_parsed.path.strip("/") == "" and not url_parsed.query and not url_parsed.fragment

        def _is_url_without_query_fragment(url: str) -> bool:
            url_parsed = urllib.parse.urlparse(url)
            return not url_parsed.query and not url_parsed.fragment

        if task_result["headers"]["receiver"] != "nuclei" and task_result["headers"]["receiver"] != "nuclei-module":
            return []

        if not isinstance(task_result["result"], list):
            return []

        result = []

        templates_seen = set()

        for vulnerability in task_result["result"]:
            if not isinstance(vulnerability, dict):
                continue

            if "template" in vulnerability:
                template = vulnerability["template"]
            else:
                template = "custom:" + vulnerability["template-id"]

            original_template_name = template

            if template in NucleiReporter.GROUPS:
                template = "group:" + NucleiReporter.GROUPS[template]

            # Some templates are slightly broken and are returned multiple times, let's skip subsequent ones.
            if template in templates_seen:
                continue

            if template.startswith(TECHNOLOGY_TEMPLATE_PATH_PREFIX):
                # Report this only as assets
                continue

            templates_seen.add(template)

            if (
                template
                in Config.Modules.Nuclei.NUCLEI_TEMPLATES_TO_SKIP
                + Config.Modules.Nuclei.NUCLEI_TEMPLATES_TO_SKIP_WHEN_REPORTING
            ):
                continue

            if "description" in vulnerability["info"]:
                description = vulnerability["info"]["description"]
            else:
                description = "[no description] " + template

            if template.startswith(EXPOSED_PANEL_TEMPLATE_PATH_PREFIX):
                result.append(
                    Report(
                        top_level_target=get_top_level_target(task_result),
                        target=vulnerability["matched-at"],
                        report_type=NucleiReporter.NUCLEI_EXPOSED_PANEL,
                        additional_data={
                            "description_en": description,
                            "description_translated": NucleiReporter._translate_description(
                                template, description, language
                            ),
                            "matched_at": vulnerability["matched-at"],
                            "template_name": template,
                            "original_template_name": original_template_name,
                            "curl_command": vulnerability.get("curl-command", None),
                        },
                        timestamp=task_result["created_at"],
                    )
                )
            else:
                target = get_target_url(task_result)

                # Sometimes matched_at differs from the target: has the same host, but different port. This happens e.g.
                # when an unsecured Redis instance has been found (in that case, the port is 6379).
                #
                # In such cases, we want the target to be the actual port the problem has been found on, not a random one.
                #
                # We want to restrict this behavior only to services on empty path (e.g. redis://some-domain:6379) because
                # if the path is nonempty, it may contain an exploit that may get filtered by e-mail filters.
                matched_at = add_protocol_if_needed(vulnerability.get("matched-at", target))
                if _is_url_without_path_query_fragment(matched_at) and get_host_from_url(target) == get_host_from_url(
                    matched_at
                ):
                    target = matched_at

                matched_at_parsed = urllib.parse.urlparse(matched_at)

                severity = vulnerability["info"]["severity"]

                for prefix, severity_override in SEVERITY_OVERRIDES.items():
                    if original_template_name.startswith(prefix):
                        severity = severity_override

                additional_references: list[str] = ADDITIONAL_REFERENCES.get((language, original_template_name), [])

                path_query_fragment = (
                    matched_at_parsed.path
                    + (("?" + matched_at_parsed.query) if matched_at_parsed.query else "")
                    + (("#" + matched_at_parsed.fragment) if matched_at_parsed.fragment else "")
                )

                # This is to support the case of e.g. XSS detected after redirect. The request contains
                # the final path.
                request_target = extract_request_target(get_host_from_url(matched_at), vulnerability.get("request"))
                if request_target is not None:
                    request_path, request_query = request_target
                    if request_path != matched_at_parsed.path:
                        path_query_fragment = request_path + (f"?{request_query}" if request_query else "")

                if len(path_query_fragment) >= 4096:
                    path_query_fragment = None  # type: ignore

                result.append(
                    Report(
                        top_level_target=get_top_level_target(task_result),
                        target=target,
                        report_type=NucleiReporter.NUCLEI_VULNERABILITY,
                        additional_data={
                            "is_url_without_query_fragment": _is_url_without_query_fragment(matched_at),
                            "hostname": matched_at_parsed.hostname,
                            "path_query_fragment": path_query_fragment,
                            "description_en": description,
                            "description_translated": NucleiReporter._translate_description(
                                template, description, language
                            ),
                            "reference": vulnerability["info"].get("reference", []) + additional_references,
                            "severity": severity,
                            "matched_at": matched_at,
                            "template_name": template,
                            "original_template_name": original_template_name,
                            "curl_command": vulnerability.get("curl-command", None),
                        },
                        timestamp=task_result["created_at"],
                    )
                )
        return result

    @staticmethod
    def get_email_template_fragments() -> List[ReportEmailTemplateFragment]:
        return [
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_nuclei_vulnerability.jinja2"), priority=10
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_nuclei_exposed_panel.jinja2"), priority=0
            ),
        ]

    @staticmethod
    def get_normal_form_rules() -> Dict[ReportType, Callable[[Report], NormalForm]]:
        """See the docstring in the Reporter class."""

        def normal_form_rule(report: Report) -> NormalForm:
            hostname = urllib.parse.urlparse(report.target).hostname
            return Reporter.dict_to_tuple(
                {
                    "type": report.report_type,
                    "target": get_domain_normal_form(hostname) if hostname and is_domain(hostname) else hostname,
                    "template_name": report.additional_data["template_name"],
                }
            )

        return {report_type: normal_form_rule for report_type in NucleiReporter.get_report_types()}

    @staticmethod
    def _translate_description(template_name: str, description: str, language: Language) -> str:
        if language == Language.en_US:  # type: ignore
            return description
        elif language == Language.pl_PL:  # type: ignore
            # See the comment in the artemis.reporting.modules.nuclei.translations.nuclei_messsages.pl_PL
            # module for the rationale of using Python dictionaries instead of .po files.
            description = description.strip()

            # We allow both matching by description and template name. Matching by description allows
            # easier translation and code review, matching by template name needs to be supported
            # in case multiple templates have the same description.
            if description in translations_nuclei_messages_pl_PL.TRANSLATIONS:
                return translations_nuclei_messages_pl_PL.TRANSLATIONS[description]
            if template_name in translations_nuclei_messages_pl_PL.TRANSLATIONS:
                return translations_nuclei_messages_pl_PL.TRANSLATIONS[template_name]
            raise TranslationNotFoundException(
                f"Unable to find translation for message '{description}' (template_name: {template_name}). "
                f"You may add in in artemis/reporting/modules/nuclei/translations/nuclei_messages/"
            )
        else:
            raise NotImplementedError()

    @staticmethod
    def get_assets(task_result: Dict[str, Any]) -> List[Asset]:
        if task_result["headers"]["receiver"] != "nuclei" and task_result["headers"]["receiver"] != "nuclei-module":
            return []

        if not isinstance(task_result["result"], list):
            return []

        result = []

        for vulnerability in task_result["result"]:
            if not isinstance(vulnerability, dict):
                continue

            if "template" not in vulnerability:
                continue

            template = vulnerability["template"]

            if template in Config.Modules.Nuclei.NUCLEI_TEMPLATES_TO_SKIP:
                continue

            if not template.startswith(EXPOSED_PANEL_TEMPLATE_PATH_PREFIX) and not template.startswith(
                TECHNOLOGY_TEMPLATE_PATH_PREFIX
            ):
                continue

            if template.startswith(EXPOSED_PANEL_TEMPLATE_PATH_PREFIX):
                panel = template.removeprefix(EXPOSED_PANEL_TEMPLATE_PATH_PREFIX).removesuffix(".yaml")
                asset_type = AssetType.EXPOSED_PANEL
            else:
                assert template.startswith(TECHNOLOGY_TEMPLATE_PATH_PREFIX)
                asset_type = AssetType.TECHNOLOGY
                panel = (
                    vulnerability["info"]["name"]
                    .removesuffix(" Detect")
                    .removesuffix(" Detection")
                    .removesuffix(" -")
                    .removesuffix(" End-of-Life")
                )
                panel = TECHNOLOGY_NAME_MAPPINGS.get(panel, panel)

            result.append(
                Asset(
                    asset_type=asset_type,
                    name=vulnerability["matched-at"],
                    additional_type=panel,
                    cpe=_get_cpe(vulnerability),
                )
            )
        return result
