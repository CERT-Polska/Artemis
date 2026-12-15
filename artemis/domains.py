import idna
import validators
from publicsuffixlist import PublicSuffixList

PUBLIC_SUFFIX_LIST = PublicSuffixList()


def is_domain(candidate: str) -> bool:
    result = validators.domain(candidate, rfc_2782=True)
    # validators returns True if correct, else raisable Error obj
    if isinstance(result, validators.ValidationError):
        return False
    else:
        assert result is True
        return True


def to_ascii_domain(domain: str) -> str:
    """
    IDNA-encodes the non-ASCII labels of a domain. ASCII labels are kept as they are, because is_domain() accepts
    names such as _dmarc.example.com (RFC 2782) that idna.encode() rejects because of the underscore.
    """
    labels = idna.uts46_remap(domain, std3_rules=False, transitional=False).split(".")
    return ".".join(label if label.isascii() else idna.encode(label).decode("ascii") for label in labels)


def is_main_domain(domain: str) -> bool:
    """
    Main domain (e.g. of an institution) is one that is registered directly under a public suffix.
    """
    return PUBLIC_SUFFIX_LIST.privatesuffix(domain) == domain


def get_main_domain(domain: str) -> str | None:
    return PUBLIC_SUFFIX_LIST.privatesuffix(domain)


def is_subdomain(candidate: str, parent_domain: str, allow_equal: bool = True) -> bool:
    candidate = candidate.strip(".").lower()
    parent_domain = parent_domain.strip(".").lower()

    if allow_equal and candidate == parent_domain:
        return True

    if not candidate.endswith(parent_domain):
        return False

    tmp = candidate[: -len(parent_domain)]
    return tmp.endswith(".") and len(tmp) > 1
