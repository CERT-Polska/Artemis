import contextlib
import ipaddress
import os
import socket
import threading
from pathlib import Path
from typing import Any, Iterator

from artemis.config import Config


class SSRFDetected(Exception):
    pass


def _blocked_networks() -> list[str]:
    # blocked_networks.txt is shared with the egress proxy container (docker-compose.yaml mounts it
    # into squid as an ACL file), so the chokepoint and the in-process checks can't drift apart.
    # 240.0.0.0/4 can't go there: the e2e compose runs the prod squid, whose ACL would deny the test
    # fixture targets (240.0.0.0/24). Squid has no test mode, but this check does - so it blocks
    # 240.0.0.0/4 in-process, outside tests only.
    networks = Path(__file__).with_name("blocked_networks.txt").read_text().split()
    if "RUNNING_TESTS" not in os.environ:
        networks.append("240.0.0.0/4")
    return networks + Config.SSRF.SSRF_ADDITIONAL_BLOCKED_NETWORKS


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
