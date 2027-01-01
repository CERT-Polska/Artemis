# The recommended resolver in Artemis resided in artemis.resolvers and uses DoH. It is recommended
# in case later a decision is made to allow full proxying. In case some libraries (e.g. checkdmarc)
# don't use that resolver now, we also patch dns.resolver.

import socket
from typing import Any, Callable, Dict, Tuple

import dns
import dns.flags
import dns.rdatatype
import dns.rdtypes.IN.A
import dns.rdtypes.IN.AAAA
import dns.resolver

from artemis.config import Config
from artemis.utils import build_logger

logger = build_logger(__name__)


def retry(function: Callable[..., Any], function_args: Tuple[Any, ...], function_kwargs: Dict[str, Any]) -> Any:
    result = None
    last_exception = None
    num_exceptions = 0

    for _ in range(Config.Miscellaneous.NUM_DNS_RESOLVER_RETRIES):
        try:
            result = function(*function_args, **function_kwargs)
            break
        except Exception as e:
            num_exceptions += 1
            last_exception = e

    flaky = num_exceptions > 0 and num_exceptions < Config.Miscellaneous.NUM_DNS_RESOLVER_RETRIES

    if flaky:
        logger.info(
            "flaky DNS query: %s, %s",
            function_args,
            function_kwargs,
        )

    if last_exception is not None and result is None:
        raise last_exception

    return result


class WrappedResolver(dns.resolver.Resolver):
    def resolve(self, qname, rdtype=dns.rdatatype.RdataType.A, *args, **kwargs):  # type: ignore
        if rdtype in ["A", dns.rdatatype.RdataType.A, "AAAA", dns.rdatatype.RdataType.AAAA]:
            try:
                qname_str = str(qname).rstrip(".")
                # First try the system resolver, so that names from the hosts file are found as well

                rdatas: list[dns.rdata.Rdata]
                if rdtype in ["A", dns.rdatatype.RdataType.A]:
                    host = socket.gethostbyname(qname_str)
                    rdatas = [dns.rdtypes.IN.A.A(dns.rdataclass.IN, dns.rdatatype.A, host)]  # type: ignore
                    answer_rdtype = dns.rdatatype.A
                else:
                    # socket.gethostbyname() is IPv4-only, so AAAA queries need getaddrinfo() with AF_INET6
                    # (the split drops the "%<interface>" scope of link-local addresses).
                    hosts = dict.fromkeys(
                        str(sockaddr[0]).split("%")[0]
                        for *_, sockaddr in socket.getaddrinfo(qname_str, None, socket.AF_INET6)
                    )
                    rdatas = [
                        dns.rdtypes.IN.AAAA.AAAA(dns.rdataclass.IN, dns.rdatatype.AAAA, host)  # type: ignore
                        for host in hosts
                    ]
                    answer_rdtype = dns.rdatatype.AAAA

                rrset = dns.rrset.from_rdata_list(qname_str, 300, rdatas)
                response = dns.message.make_query(qname_str, answer_rdtype, dns.rdataclass.IN)
                response.flags |= dns.flags.QR
                response.answer.append(rrset)
                answer = dns.resolver.Answer(qname, rdtype, dns.rdataclass.IN, response, "127.0.0.1", 53)
                answer.rrset = rrset
                return answer
            except socket.gaierror:
                pass

        return retry(super().resolve, (qname, rdtype) + tuple(args), kwargs)


def setup_retrying_resolver() -> None:
    if dns.resolver.Resolver != WrappedResolver:
        dns.resolver.Resolver = WrappedResolver  # type: ignore
