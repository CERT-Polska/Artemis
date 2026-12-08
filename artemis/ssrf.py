import contextlib
import ipaddress
import os
import socket
import threading
from pathlib import Path
from typing import Any, Iterator

from artemis.config import PROXY_HOST, Config


class SSRFDetected(Exception):
    pass


def _blocked_networks() -> list[str]:
    # blocked_networks.txt is shared with the egress proxy container (docker-compose.yaml mounts it
    # into squid as an ACL file), so the chokepoint and the in-process checks can't drift apart.
    # 240.0.0.0/4 can't live there: the e2e fixtures sit on 240.0.0.0/24 (docker-compose.test.yaml),
    # so the range is added here outside test runs (env.test sets RUNNING_TESTS). The proxy hardcodes
    # it into its ACL regardless - the e2e services that must reach the fixtures bypass the proxy.
    return (
        Path(__file__).with_name("blocked_networks.txt").read_text().split()
        + ([] if "RUNNING_TESTS" in os.environ else ["240.0.0.0/4"])
        + Config.SSRF.SSRF_ADDITIONAL_BLOCKED_NETWORKS
    )


_BAD_NETS = tuple(ipaddress.ip_network(n) for n in _blocked_networks())


def ip_bad(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return any(ip in net for net in _BAD_NETS)
    except ValueError:
        return True


_fence = threading.local()
_getaddrinfo = socket.getaddrinfo


def _fenced_getaddrinfo(host: str, port: int, family: int = 0, type: int = 0, proto: int = 0, flags: int = 0) -> Any:
    # Resolving the egress proxy itself is not an SSRF attempt: with http_proxy set (the services on
    # the `backend` compose network), targets are resolved by the proxy, which enforces the same
    # blocked-networks list - and its address is private, so the check below must not apply to it.
    if host and host.lower() == PROXY_HOST:
        return _getaddrinfo(host, port, family, type, proto, flags)
    if Config.SSRF.SSRF_PROTECTION_ENABLED and getattr(_fence, "on", False) and isinstance(host, str):
        infos = _getaddrinfo(host, port, family, type, proto, flags)
        if not infos or any(ip_bad(i[4][0]) for i in infos):  # type: ignore
            raise SSRFDetected()
        return infos
    return _getaddrinfo(host, port, family, type, proto, flags)


socket.getaddrinfo = _fenced_getaddrinfo  # type: ignore


@contextlib.contextmanager
def ssrf_fence() -> Iterator[None]:
    if not Config.SSRF.SSRF_PROTECTION_ENABLED:
        yield
        return
    _fence.on = True
    try:
        yield
    finally:
        _fence.on = False
