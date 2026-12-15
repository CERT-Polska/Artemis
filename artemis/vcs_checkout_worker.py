import json
import logging
import socket
import socketserver
import subprocess
from pathlib import Path

from artemis.vcs_checkout import CHECKOUT_TIMEOUT_SECONDS, checkout_is_public

SOCKET_PATH = Path("/run/artemis-vcs/worker.sock")
WORKER_TIMEOUT_SECONDS = CHECKOUT_TIMEOUT_SECONDS + 5


class CheckoutFailed(RuntimeError):
    pass


def checkout_via_worker(system: str, url: str) -> bool:
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(WORKER_TIMEOUT_SECONDS)
        connection.connect(str(SOCKET_PATH))
        connection.sendall(json.dumps([system, url]).encode() + b"\n")
        match connection.recv(1):
            case b"1":
                return True
            case b"0":
                return False
    raise CheckoutFailed(f"{system} checkout failed without an upstream access denial")


class CheckoutRequest(socketserver.StreamRequestHandler):
    timeout = CHECKOUT_TIMEOUT_SECONDS

    def handle(self) -> None:
        try:
            system, url = json.loads(self.rfile.readline())
            public = checkout_is_public(system, url)
        except (subprocess.SubprocessError, OSError, ValueError) as error:
            logging.getLogger(__name__).warning("VCS checkout failed (%s)", type(error).__name__)
            return
        self.wfile.write(b"1" if public else b"0")


if __name__ == "__main__":
    SOCKET_PATH.unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(SOCKET_PATH), CheckoutRequest) as server:
        SOCKET_PATH.chmod(0o600)
        server.serve_forever()
