import re
import subprocess
from urllib.parse import SplitResult, urlsplit

from artemis.sandboxing import SandboxProfile, run_sandboxed

URL_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}" r"|[-A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=])+")
SCP_REMOTE_RE = re.compile(r"(?:[^/@:]+@)?(?:\[[^\]]+\]|[^/:]+):[^:].*")
REMOTE_SCHEMES = {"git": {"http", "https", "ssh", "git"}, "svn": {"http", "https", "svn", "svn+ssh"}}
CHECKOUT_TIMEOUT_SECONDS = 30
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


def parse_remote(system: str, url: str) -> SplitResult:
    if system in REMOTE_SCHEMES and URL_RE.fullmatch(url):
        if "://" not in url and system == "git" and SCP_REMOTE_RE.fullmatch(url):
            return urlsplit("")._replace(scheme="ssh")
        remote = urlsplit(url)
        if remote.scheme in REMOTE_SCHEMES[system] and remote.hostname and remote.port != 0:
            return remote
    raise ValueError("Unsupported VCS remote")


def has_credentials(remote: SplitResult) -> bool:
    return remote.password is not None or (remote.scheme in {"http", "https"} and remote.username is not None)


def _remote_rejected(system: str, scheme: str, stderr: bytes) -> bool:
    lines = stderr.splitlines()
    if system == "git" and scheme in {"http", "https"}:
        return any(GIT_HTTP_REJECTION.fullmatch(line) for line in lines)
    if system == "svn" and any(SVN_REJECTION.fullmatch(line) for line in lines):
        return True
    if scheme == "git":
        return any(
            line.startswith(b"fatal: remote error: access denied or repository not exported: ") for line in lines
        )
    if scheme in {"ssh", "svn+ssh"}:
        return any(SSH_REJECTION.fullmatch(line) for line in lines)
    return False


def checkout_is_public(system: str, url: str) -> bool:
    remote = parse_remote(system, url)
    if has_credentials(remote):
        raise ValueError("VCS checkout cannot use credentials from the remote URL")

    env = {"LC_ALL": "C"}
    if system == "git":
        args = ["git", "clone", "--depth", "1", "--filter=blob:none", "--no-checkout", "--no-tags"]
        env.update(
            GIT_SSH_COMMAND=SSH_COMMAND,
            GIT_TERMINAL_PROMPT="0",
            GIT_ALLOW_PROTOCOL=":".join(sorted(REMOTE_SCHEMES["git"])),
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
        ]
        env["SVN_SSH"] = SSH_COMMAND
    try:
        run_sandboxed(
            [*args, "--", url, "checkout"],
            profile=SandboxProfile.INTERNET,
            timeout=CHECKOUT_TIMEOUT_SECONDS,
            env=env,
            capture_stderr=True,
        )
    except subprocess.CalledProcessError as error:
        if _remote_rejected(system, remote.scheme, error.stderr or b""):
            return False
        raise
    return True
