import socket
import sys
from errno import ENETUNREACH
from pathlib import Path

PUBLIC_IP = "1.1.1.1"
HTTPS_PORT = 443
REDIS_PORT = 6379
GRAFANA_PORT = 3000
CONNECT_TIMEOUT_SECONDS = 3


def check_isolation() -> None:
    # A timeout could just mean the public endpoint is unavailable.
    with socket.socket() as connection:
        connection.settimeout(CONNECT_TIMEOUT_SECONDS)
        if connection.connect_ex((PUBLIC_IP, HTTPS_PORT)) != ENETUNREACH:
            raise SystemExit("Expected an isolated network with no route to the internet")


def check_host_blocked() -> None:
    # The internal bridges have no default route, so the gateway belongs to karton-egress.
    for route in Path("/proc/net/route").read_text().splitlines()[1:]:
        _, destination, gateway, *_ = route.split()
        if destination == "00000000":
            host = socket.inet_ntoa(bytes.fromhex(gateway)[::-1])
            break
    else:
        raise SystemExit("Missing karton-egress default route")

    # Even a connection refusal is a reply from the host. The input rule must silently drop it.
    with socket.socket() as connection:
        connection.settimeout(CONNECT_TIMEOUT_SECONDS)
        try:
            connection.connect((host, HTTPS_PORT))
        except TimeoutError:
            return
        except ConnectionRefusedError:
            pass
    raise SystemExit("Docker host responded via karton-egress. Check docker/karton.nft")


def check_firewall(profile: str) -> None:
    if profile in ("backend", "test-fixture"):
        check_isolation()
        return

    from artemis import http_requests

    redis = "test-redis" if profile == "test-runner" else "redis"
    with socket.create_connection((redis, REDIS_PORT), CONNECT_TIMEOUT_SECONDS):
        pass
    if profile in ("test-runner", "karton-test"):
        with socket.create_connection(("test-grafana", GRAFANA_PORT), CONNECT_TIMEOUT_SECONDS):
            pass
    if profile in ("karton", "karton-test"):
        check_host_blocked()

    response = http_requests.get(f"https://{PUBLIC_IP}", allow_redirects=False)
    if not 200 <= response.status_code < 400:
        raise SystemExit(f"Public HTTPS check returned {response.status_code}")


if __name__ == "__main__":
    check_firewall(sys.argv[1])
