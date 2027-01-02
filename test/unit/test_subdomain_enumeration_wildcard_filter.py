from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

from artemis.modules.subdomain_enumeration import SubdomainEnumeration
from artemis.resolvers import ResolutionException

WILDCARD_IPS = {"192.0.2.1"}


def _run_filter(
    subdomains: set[str], dns_results: dict[str, set[str]], wildcard_ips: set[str] = WILDCARD_IPS
) -> set[str]:
    with patch("artemis.modules.subdomain_enumeration.lookup") as mock_lookup:

        def _lookup(domain: str) -> set[str]:
            if domain not in dns_results:
                raise ResolutionException(f"no result for {domain}")
            return dns_results[domain]

        mock_lookup.side_effect = _lookup
        stub = SimpleNamespace(log=MagicMock())
        return SubdomainEnumeration._filter_wildcard_subdomains(stub, wildcard_ips, subdomains, "example.com")  # type: ignore[arg-type]


class WildcardFilterTest(TestCase):
    def test_www_subdomain_is_kept_when_everything_resolves_to_wildcard_ips(self) -> None:
        # All subdomains resolve only to wildcard IPs, so all are filtered out - but the
        # www subdomain should be kept as the single representative of the wildcard config.
        subdomains = {"api.example.com", "www.example.com"}
        dns_results = {subdomain: set(WILDCARD_IPS) for subdomain in subdomains}

        result = _run_filter(subdomains, dns_results)

        assert result == {"www.example.com"}

    def test_first_subdomain_alphabetically_is_kept_when_no_www(self) -> None:
        subdomains = {"b.example.com", "a.example.com"}
        dns_results = {subdomain: set(WILDCARD_IPS) for subdomain in subdomains}

        result = _run_filter(subdomains, dns_results)

        assert result == {"a.example.com"}

    def test_subdomains_with_non_wildcard_ips_are_kept(self) -> None:
        subdomains = {"api.example.com", "www.example.com"}
        dns_results = {
            "api.example.com": {"203.0.113.5"},
            "www.example.com": set(WILDCARD_IPS),
        }

        result = _run_filter(subdomains, dns_results)

        # api.example.com has non-wildcard IPs, so it is kept. www.example.com resolved only to
        # wildcard IPs, so it is filtered out - but it is re-added as the representative of the
        # wildcard config.
        assert result == {"api.example.com", "www.example.com"}

    def test_unresolvable_subdomains_are_filtered_out_but_www_is_kept(self) -> None:
        # www.example.com no longer resolves (lookup raises ResolutionException), so it gets
        # filtered out - the www-keep fallback should still keep it as the representative.
        subdomains = {"www.example.com"}
        dns_results: dict[str, set[str]] = {}

        result = _run_filter(subdomains, dns_results)

        assert result == {"www.example.com"}

    def test_nothing_is_kept_from_an_empty_subdomain_set(self) -> None:
        result = _run_filter(set(), {})

        assert result == set()

    def test_all_subdomains_are_kept_when_no_wildcard_exists(self) -> None:
        # No wildcard DNS for the domain, so there is nothing to filter against: a subdomain with no
        # A record (NXDOMAIN, NoAnswer, a dangling CNAME) has to survive so that it can become a
        # DOMAIN_THAT_MAY_NOT_EXIST task and reach the dangling DNS detector.
        subdomains = {"api.example.com", "dangling.example.com", "gone.example.com", "old.example.com"}
        dns_results = {"api.example.com": {"203.0.113.5"}}

        result = _run_filter(subdomains, dns_results, wildcard_ips=set())

        assert result == subdomains

    def test_non_resolving_subdomain_is_kept_when_a_wildcard_exists(self) -> None:
        # lookup() returns an empty set for NXDOMAIN and NoAnswer, so an empty candidate set is not a
        # wildcard artifact: a dangling CNAME under a wildcard domain has to survive the filter too.
        subdomains = {"api.example.com", "dangling.example.com", "gone.example.com"}
        dns_results = {
            "api.example.com": {"203.0.113.5"},
            "dangling.example.com": set(),
            "gone.example.com": set(),
        }

        result = _run_filter(subdomains, dns_results)

        assert result == subdomains
