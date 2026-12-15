import json
import logging
import re
import socket
import socketserver
import subprocess
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

from artemis.sandboxing import SandboxProfile, run_sandboxed

SOCKET_PATH = Path("/run/artemis-vcs/worker.sock")
CHECKOUT_TIMEOUT_SECONDS = 30
WORKER_TIMEOUT_SECONDS = CHECKOUT_TIMEOUT_SECONDS + 5
URL_PATTERN = re.compile(r"(?:%[0-9A-Fa-f]{2}|[-A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=])+")
SCP_REMOTE = re.compile(r"(?:[\w.-]+@)?(?:[\w][\w.-]*|\[[0-9a-fA-F:]+\]):[^:].*")
SCHEMES = {"git": {"http", "https", "ssh", "git"}, "svn": {"http", "https", "svn", "svn+ssh"}}
SSH_COMMAND = "ssh -F /dev/null -o BatchMode=yes -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no"
GIT_HTTP_REJECTION = re.compile(
    rb"fatal: (?:unable to access 'https?://[^\r\n]+': The requested URL returned error: (?:401|403)"
    rb"|Authentication failed for 'https?://[^\r\n]+'"
    rb"|could not read (?:Username|Password) for 'https?://[^\r\n]+': terminal prompts disabled)"
)
SVN_REJECTION = re.compile(
    rb"svn: (?:E170001: (?:(?:Authentication|Authorization) failed\.?|No access allowed to this repository)|"
    rb"E175013: Access to '[^\r\n]+' forbidden|E215004: Authentication failed(?: and .+)?)"
)
SSH_REJECTION = re.compile(rb"[^\s]+: Permission denied \([a-z,-]+\)\.")


class CheckoutFailed(RuntimeError):
    pass


def parse_remote(system: str, url: str) -> SplitResult:
    if system in SCHEMES and URL_PATTERN.fullmatch(url):
        remote = urlsplit(url) if "://" in url else urlsplit("")
        if remote.scheme in SCHEMES[system] and remote.hostname:
            return remote
        if not remote.scheme and system == "git" and SCP_REMOTE.fullmatch(url):
            return remote
    raise ValueError("Unsupported VCS remote")


def has_credentials(remote: SplitResult) -> bool:
    return remote.password is not None or (remote.scheme in {"http", "https"} and remote.username is not None)


def _remote_rejected(system: str, remote: SplitResult, stderr: bytes) -> bool:
    lines = stderr.splitlines()
    if system == "git" and remote.scheme in {"http", "https"}:
        return any(GIT_HTTP_REJECTION.fullmatch(line) for line in lines)
    if system == "svn" and any(SVN_REJECTION.fullmatch(line) for line in lines):
        return True
    if remote.scheme == "git":
        return b"fatal: remote error: access denied or repository not exported" in lines
    if remote.scheme in {"", "ssh", "svn+ssh"}:
        return any(SSH_REJECTION.fullmatch(line) for line in lines)
    return False


def _checkout(system: str, url: str) -> bool:
    remote = parse_remote(system, url)
    if has_credentials(remote):
        raise ValueError("VCS checkout cannot use credentials from the remote URL")

    env = {"LC_ALL": "C"}
    if system == "git":
        args = ["git", "clone", "--depth", "1", "--filter=blob:none", "--no-checkout", "--", url]
        env.update(
            GIT_SSH_COMMAND=SSH_COMMAND,
            GIT_TERMINAL_PROMPT="0",
            GIT_ALLOW_PROTOCOL="http:https:git:ssh",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL="/dev/null",
        )
    else:
        args = [
            "svn",
            "checkout",
            "--config-dir",
            ".svn-config",
            "--non-interactive",
            "--no-auth-cache",
            "--depth",
            "empty",
            "--",
            url,
        ]
        env["SVN_SSH"] = SSH_COMMAND
    try:
        run_sandboxed(
            args,
            profile=SandboxProfile.INTERNET,
            timeout=CHECKOUT_TIMEOUT_SECONDS,
            env=env,
            capture_stderr=True,
            use_scratch_dir=True,
        )
    except subprocess.CalledProcessError as error:
        if _remote_rejected(system, remote, error.stderr or b""):
            return False
        raise
    return True


def checkout_is_public(system: str, url: str) -> bool:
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
        system, url = json.loads(self.rfile.readline())
        try:
            public = _checkout(system, url)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
            logging.getLogger(__name__).warning("Inconclusive VCS checkout (%s)", type(error).__name__)
            return
        self.wfile.write(b"1" if public else b"0")


if __name__ == "__main__":
    SOCKET_PATH.unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(SOCKET_PATH), CheckoutRequest) as server:
        SOCKET_PATH.chmod(0o600)
        server.serve_forever()
