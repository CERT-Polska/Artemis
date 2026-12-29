"""Check the container's outbound route and required TCP connections before startup."""

import argparse
import errno
import socket
import time


def check_route(egress: bool) -> None:
    # UDP connect asks the kernel to select a route without sending a packet.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 80))
        except OSError as error:
            if error.errno != errno.ENETUNREACH or egress:
                raise
            print("No outbound IPv4 route")
        else:
            if not egress:
                raise SystemExit(f"Unexpected outbound IPv4 route via {probe.getsockname()[0]}")
            print(f"Outbound IPv4 route via {probe.getsockname()[0]}")


def require_tcp(endpoint: str) -> None:
    host, port = endpoint.split(":")
    deadline = time.monotonic() + 60
    while True:
        try:
            with socket.create_connection((host, int(port)), timeout=2) as connection:
                print(f"Connected to {endpoint} ({connection.getpeername()[0]})")
                return
        except OSError as error:
            if time.monotonic() >= deadline:
                raise SystemExit(f"Cannot connect to {endpoint}: {error}") from error
            time.sleep(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("route", choices=["internal", "egress"])
    parser.add_argument("endpoints", nargs="*")
    args = parser.parse_args()
    check_route(args.route == "egress")
    for endpoint in args.endpoints:
        require_tcp(endpoint)
