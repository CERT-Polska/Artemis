#!/usr/bin/env python3
from typing import Any, Dict, List, Optional

import dns.resolver
from karton.core import Task
from publicsuffixlist import PublicSuffixList
from whoisdomain import WhoisQuotaExceeded  # type: ignore

from artemis import load_risk_class
from artemis.binds import TaskStatus, TaskType
from artemis.domains import is_subdomain
from artemis.module_base import ArtemisBase
from artemis.resolvers import ResolutionException, lookup
from artemis.task_utils import has_ip_range
from artemis.utils import perform_whois

PUBLIC_SUFFIX_LIST = PublicSuffixList()

# SPF mechanisms and modifiers that name a domain. Whoever holds that domain decides which servers
# may send e-mail on behalf of the scanned one.
SPF_DOMAIN_TERMS = ("include:", "redirect=", "a:", "mx:", "exists:", "ptr:")

# A sane SPF record names a handful of domains; this only stops a broken one from costing many whois queries.
MAX_SPF_DOMAINS = 20


def spf_domain_terms(record: str) -> List[str]:
    """
    Returns the terms of an SPF record that name a domain, e.g. ``include:_spf.example.com`` or ``a:mail.example.com``
    (the CIDR suffix of ``a:`` and ``mx:`` is dropped). Terms with macros (``%{i}``) are skipped, as they don't name
    one domain.
    """
    words = record.split()
    if not words or words[0].lower() != "v=spf1":
        return []

    terms = []
    for word in words[1:]:
        word = word.lower().lstrip("+-~?")
        for prefix in SPF_DOMAIN_TERMS:
            if not word.startswith(prefix):
                continue
            domain = word[len(prefix) :]
            if prefix in ("a:", "mx:"):
                domain = domain.split("/", 1)[0]
            domain = domain.strip(".")
            if domain and "%" not in domain and "." in domain:
                terms.append(prefix + domain)
            break
    return terms


def spf_term_domain(term: str) -> str:
    for prefix in SPF_DOMAIN_TERMS:
        if term.startswith(prefix):
            return term[len(prefix) :]
    raise ValueError(f"Not an SPF term naming a domain: {term}")


def _resolve(domain: str, record_type: str) -> List[Any]:
    try:
        return list(dns.resolver.resolve(domain, record_type))
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.LOW)
class DnsUnregisteredDomains(ArtemisBase):
    """
    Checks whether the NS records, MX records or SPF record of a domain point to domains that are not registered
    (and therefore can be registered by anyone).
    """

    identity = "dns_unregistered_domains"
    filters = [{"type": TaskType.DOMAIN.value}]
    lock_target = False

    # As the logic sometimes requires waiting 24 hours for the whois quota to be renewed, let's
    # set the timeout for 24 hours + 1 hour.
    timeout_seconds = (24 + 1) * 3600

    def _is_domain_registered(self, domain: str) -> Optional[bool]:
        """
        Returns True if the domain is registered, False if it isn't, None if that can't be told.

        A domain is reported as unregistered only if DNS doesn't know it and whois doesn't find it: a whois
        error means "don't know", as a false positive here would be a high-severity report.
        """
        try:
            if lookup(domain) or lookup(domain, "NS"):
                return True
        except ResolutionException as e:
            # E.g. SERVFAIL for a lame delegation - let whois decide.
            self.log.info("Unable to resolve %s: %s", domain, e)

        try:
            return perform_whois(domain, self.log) is not None
        except WhoisQuotaExceeded:
            raise
        except Exception as e:
            self.log.warning("Unable to check whether %s is registered: %s", domain, e)
            return None

    @staticmethod
    def _records_naming_domains(domain: str) -> List[Dict[str, str]]:
        """Returns the hosts the domain's NS, MX and SPF records point to."""
        records: List[Dict[str, str]] = []

        for answer in _resolve(domain, "NS"):
            records.append({"record_type": "NS", "host": answer.to_text().strip(".").lower()})

        for answer in _resolve(domain, "MX"):
            # MX: "<preference> <exchange>"; a null MX (RFC 7505) has "." as the exchange.
            host = answer.to_text().split()[-1].strip(".").lower()
            if host:
                records.append({"record_type": "MX", "host": host})

        spf_terms: List[str] = []
        for answer in _resolve(domain, "TXT"):
            text = b"".join(getattr(answer, "strings", [])).decode("utf-8", errors="ignore")
            spf_terms.extend(spf_domain_terms(text))
        for term in list(dict.fromkeys(spf_terms))[:MAX_SPF_DOMAINS]:
            records.append({"record_type": "SPF", "host": spf_term_domain(term), "spf_term": term})

        return records

    def scan(self, domain: str) -> List[Dict[str, str]]:
        domain = domain.strip(".").lower()
        scanned_private_suffix = PUBLIC_SUFFIX_LIST.privatesuffix(domain) or domain

        result: List[Dict[str, str]] = []
        registered: Dict[str, Optional[bool]] = {}
        for record in self._records_naming_domains(domain):
            host = record["host"]
            private_suffix = PUBLIC_SUFFIX_LIST.privatesuffix(host)

            # A host that is a public suffix itself can't be registered; a host under the scanned
            # domain's own registered domain exists as long as the scanned domain does.
            if not private_suffix or is_subdomain(host, scanned_private_suffix):
                continue

            if private_suffix not in registered:
                registered[private_suffix] = self._is_domain_registered(private_suffix)

            if registered[private_suffix] is False:
                self.log.info(
                    "%s %s record: %s, and %s is not registered", domain, record["record_type"], host, private_suffix
                )
                result.append({"domain": domain, "unregistered_domain": private_suffix, **record})

        return result

    def run(self, current_task: Task) -> None:
        # If the task originated from an IP-based one, the domain came from a reverse DNS search, and
        # its DNS configuration is not related to the scanned IP ranges.
        if has_ip_range(current_task):
            return

        domain = current_task.get_payload(TaskType.DOMAIN)
        result = self.scan(domain)

        if result:
            status = TaskStatus.INTERESTING
            status_reason = ", ".join(
                f"{item['record_type']} record of {item['domain']} points to {item['host']}, "
                f"and {item['unregistered_domain']} is not registered"
                for item in result
            )
        else:
            status = TaskStatus.OK
            status_reason = None

        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=result)


if __name__ == "__main__":
    DnsUnregisteredDomains.parallel_loop()
