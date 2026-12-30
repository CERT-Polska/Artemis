import dataclasses
import datetime
import enum
import ipaddress
import re
from typing import List, Optional, Union

import idna
import yaml

from artemis import utils
from artemis.domains import (
    is_domain,
    is_subdomain,
    to_ascii_domain,
    to_unicode_domain,
)
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.widely_used_ip_ranges import is_widely_used_ip

logger = utils.build_logger(__name__)


class UnsupportedBlocklistItem(Exception):
    pass


class BlocklistMode(str, enum.Enum):
    BLOCK_SCANNING_AND_REPORTING = "block_scanning_and_reporting"
    BLOCK_REPORTING_ONLY = "block_reporting_only"


@dataclasses.dataclass
class BlocklistItem:
    # each BlocklistItem is a filter that:
    # - if `mode` is block_scanning_and_reporting, blocks scanning as well as reporting. If `mode` is
    #   block_reporting_only, blocks only reporting,
    # - matches all the non-null items: domain_and_subdomains, ip_range, ...
    # - if all match, report/scanning is skipped.
    # The same is repeated for all BlocklistItems - if at least one matches, report/scanning is skipped.
    mode: BlocklistMode
    domain_only: Optional[str] = None
    domain_and_subdomains: Optional[str] = None
    allow_domains_and_subdomains: Optional[list[str]] = None
    subdomains: Optional[str] = None
    domain_regex: Optional[str] = None
    ip_range: Optional[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = None
    until: Optional[datetime.datetime] = None
    karton_name: Optional[str] = None
    report_target_should_contain: Optional[str] = None
    report_type: Optional[ReportType] = None
    nuclei_template_names: Optional[List[str]] = None


class BlocklistError(Exception):
    pass


def load_blocklist(file_path: Optional[str]) -> List[BlocklistItem]:
    if not file_path:
        return []

    with open(file_path, "r") as file:
        data = yaml.safe_load(file) or []

    expected_keys = {
        "mode",
        "domain_and_subdomains",
        "allow_domains_and_subdomains",
        "domain_only",
        "domain_regex",
        "subdomains",
        "ip_range",
        "until",
        "karton_name",
        "report_target_should_contain",
        "report_type",
        "nuclei_template_names",
    }

    for item in data:
        # Assert there are no additional keys
        unexpected_keys = set(item.keys()) - expected_keys
        if unexpected_keys:
            raise BlocklistError(f"Unexpected keys in entry: {','.join(unexpected_keys)}")

        if "karton_name" in item and item["karton_name"] == "classifier":
            raise BlocklistError(
                "It's not possible to blocklist classifier, as blocklists block IPs or domains, "
                "and classifier supports various input types (e.g. IP ranges converting them to IPs)."
            )

    blocklist_items = [
        BlocklistItem(
            mode=BlocklistMode(item["mode"]),
            domain_and_subdomains=_to_ascii_domain_if_set(item.get("domain_and_subdomains", None)),
            allow_domains_and_subdomains=(
                [_to_ascii_domain(domain) for domain in item["allow_domains_and_subdomains"]]
                if item.get("allow_domains_and_subdomains", None)
                else None
            ),
            domain_only=_to_ascii_domain_if_set(item.get("domain_only", None)),
            domain_regex=item.get("domain_regex", None),
            subdomains=_to_ascii_domain_if_set(item.get("subdomains", None)),
            ip_range=ipaddress.ip_network(item["ip_range"], strict=False) if item.get("ip_range", None) else None,
            until=datetime.datetime.strptime(str(item["until"]), "%Y-%m-%d") if item.get("until", None) else None,
            karton_name=item.get("karton_name", None),
            report_target_should_contain=item.get("report_target_should_contain", None),
            report_type=item.get("report_type", None),
            nuclei_template_names=item.get("nuclei_template_names", None),
        )
        for item in data
    ]

    return blocklist_items


def _to_ascii_domain(domain: str) -> str:
    # Rules and targets may name the same IDN domain as Unicode or punycode - compare A-labels only.
    # A label IDNA rejects (e.g. "☃") is kept as written, so it neither raises nor stops the rest of the name
    # from being converted.
    labels = []
    for label in domain.lower().split("."):
        try:
            labels.append(label if label.isascii() else to_ascii_domain(label))
        except idna.IDNAError:
            labels.append(label)
    return ".".join(labels)


def _to_ascii_domain_if_set(domain: Optional[str]) -> Optional[str]:
    return _to_ascii_domain(domain) if domain else None


def _domain_forms(domain: Optional[str]) -> List[str]:
    # The checked domain may be in either form - rules are compared with its A-label form,
    # and domain_regex with each form, as a regex may be written in either.
    if not domain:
        return []
    ascii_domain = _to_ascii_domain(domain)
    # dict.fromkeys drops repeated forms (e.g. for an ASCII domain all three are equal) and keeps their order.
    return list(dict.fromkeys([ascii_domain, to_unicode_domain(ascii_domain), domain.lower()]))


def should_block_scanning(
    domain: Optional[str], ip: Optional[str], karton_name: Optional[str], blocklist: List[BlocklistItem]
) -> bool:
    logger.info("checking whether scanning of domain=%s ip=%s by %s is filtered", domain, ip, karton_name)
    domain_forms = _domain_forms(domain)
    domain = domain_forms[0] if domain_forms else None
    if not domain and ip and is_widely_used_ip(ip):
        logger.info("Directly scanning CDN IPs is blocked.")
        return True

    for item in blocklist:
        if item.mode != BlocklistMode.BLOCK_SCANNING_AND_REPORTING:
            continue

        # allow_domains_and_subdomains allows the rule user to forcefully exclude domains
        # and their subdomains from blocklist rule (e.g. "Don't scan example.com, but scan shop.example.com")
        if (
            item.allow_domains_and_subdomains
            and domain
            and any([is_subdomain(domain, allow_domain) for allow_domain in item.allow_domains_and_subdomains])
        ):
            continue

        if item.domain_regex:
            if not domain:
                continue
            if not any(re.fullmatch(item.domain_regex, form) for form in domain_forms):
                continue

        if item.domain_only:
            if not domain:
                continue
            if domain.lower() != item.domain_only.lower():
                continue

        if item.domain_and_subdomains:
            if not domain:
                continue
            if not is_subdomain(domain, item.domain_and_subdomains):
                continue

        if item.subdomains:
            if not domain:
                continue
            if not is_subdomain(domain, item.subdomains, allow_equal=False):
                continue

        if item.ip_range:
            if not ip:
                continue
            if ipaddress.ip_address(ip) not in item.ip_range:
                continue

        if item.until:
            if datetime.datetime.now() >= item.until:
                continue

        if item.karton_name and karton_name != item.karton_name:
            continue

        if item.report_target_should_contain:
            raise UnsupportedBlocklistItem(
                "If a blocklist item is set to block scanning, report_target_should_contain "
                "cannot be provided, as the report targets are determined during e-mail report generation "
                "(https://artemis-scanner.readthedocs.io/en/latest/generating-emails.html) and "
                "a single scanning module can cause different targets to be generated (e.g. "
                "for files found by the bruter module, the target would be their url, such as "
                "https://example.com/wp-config.php.bak)."
            )

        if item.report_type:
            raise UnsupportedBlocklistItem(
                "If a blocklist item is set to block scanning, report type cannot be provided, as "
                "report types are determined during e-mail report generation "
                "(https://artemis-scanner.readthedocs.io/en/latest/generating-emails.html) and "
                "a single scanning module can cause different report types to be generated."
            )

        if item.nuclei_template_names:
            raise NotImplementedError()

        logger.info(
            "scanning of domain=%s ip=%s by %s filtered due to blocklist rule %s", domain, ip, karton_name, item
        )
        return True
    return False


def blocklist_reports(reports: List[Report], blocklist: List[BlocklistItem]) -> List[Report]:
    result = []
    for report in reports:
        filtered = False
        domain = report.top_level_target if is_domain(report.top_level_target) else None
        if report.last_domain:
            domain = report.last_domain
        domain_forms = _domain_forms(domain)
        domain = domain_forms[0] if domain_forms else None
        for item in blocklist:
            # allow_domains_and_subdomains allows the rule user to forcefully exclude domains
            # and their subdomains from blocklist rule (e.g. "Don't scan example.com, but scan shop.example.com")
            if (
                item.allow_domains_and_subdomains
                and domain
                and any([is_subdomain(domain, allow_domain) for allow_domain in item.allow_domains_and_subdomains])
            ):
                continue

            if item.domain_only:
                if not domain:
                    continue
                if domain.lower() != item.domain_only.lower():
                    continue

            if item.domain_regex:
                if not domain:
                    continue
                if not any(re.fullmatch(item.domain_regex, form) for form in domain_forms):
                    continue

            if item.domain_and_subdomains:
                if not domain:
                    continue
                if not is_subdomain(domain, item.domain_and_subdomains):
                    continue

            if item.subdomains:
                if not domain:
                    continue
                if not is_subdomain(domain, item.subdomains, allow_equal=False):
                    continue

            if item.ip_range:
                if not report.target_ip:
                    continue
                if ipaddress.ip_address(report.target_ip) not in item.ip_range:
                    continue

            if item.until:
                if not report.timestamp:
                    continue
                if report.timestamp >= item.until:
                    continue

            if item.karton_name and report.original_karton_name != item.karton_name:
                continue

            if item.report_target_should_contain and item.report_target_should_contain not in report.target:
                continue

            if item.report_type and report.report_type != item.report_type:
                continue

            if item.nuclei_template_names:
                if report.report_type not in ["nuclei_vulnerability", "nuclei_exposed_panel"]:
                    continue
                if (
                    report.additional_data["template_name"] not in item.nuclei_template_names
                    and report.additional_data["original_template_name"] not in item.nuclei_template_names
                ):
                    continue

            filtered = True
            logger.info(
                "report from %s (type=%s) in %s filtered due to blocklist rule %s",
                report.original_karton_name,
                report.report_type,
                report.target,
                item,
            )

        if not filtered:
            result.append(report)
    return result
