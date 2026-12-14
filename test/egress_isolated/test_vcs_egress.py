import subprocess
import unittest

from artemis import config
from artemis.reporting.modules.vcs.reporter import (
    GIT_CLONE_COMMAND,
    GIT_SSH_COMMAND,
    SVN_CHECKOUT_COMMAND,
)
from artemis.sandboxing import SandboxProfile, run_sandboxed

GIT_REMOTE_URL = "https://github.com/github-samples/.github"
SVN_REMOTE_URL = "https://svn.apache.org/repos/asf/"

# The reporter's commands minus the proxy settings, whose absence is what gets tested here.
GIT_CLONE_COMMAND_WITHOUT_PROXY = 'git clone --depth 1 --filter=blob:none --no-checkout -- "$REMOTE_URL" "$SANDBOX_TMP"'
SVN_CHECKOUT_COMMAND_WITHOUT_PROXY = 'svn co --depth empty -- "$REMOTE_URL" "$SANDBOX_TMP"'


class VCSCloneThroughProxyTest(unittest.TestCase):
    """Run only in the network-isolated test-egress-isolated container (docker-compose.test.yaml),
    which has no route to the internet except through the egress proxy."""

    def _clone(self, command: str, env: dict[str, str]) -> bytes:
        return run_sandboxed(["sh", "-c", command], profile=SandboxProfile.INTERNET, timeout=60, env=env)

    def _assert_clone_fails(self, command: str, env: dict[str, str]) -> None:
        with self.assertRaises(subprocess.SubprocessError):
            self._clone(command, env)

    def _proxy_env(self) -> dict[str, str]:
        return {"HTTP_PROXY_HOST": config.PROXY_HOST, "HTTP_PROXY_PORT": str(config.PROXY_PORT)}

    def test_git_clone_without_proxy_env_fails(self) -> None:
        self._assert_clone_fails(
            GIT_CLONE_COMMAND_WITHOUT_PROXY, {"REMOTE_URL": GIT_REMOTE_URL, "GIT_TERMINAL_PROMPT": "0"}
        )

    def test_svn_checkout_without_proxy_config_options_fails(self) -> None:
        self._assert_clone_fails(SVN_CHECKOUT_COMMAND_WITHOUT_PROXY, {"REMOTE_URL": SVN_REMOTE_URL})

    def test_git_clone_through_proxy_succeeds(self) -> None:
        # git clone prints its progress to stderr, which run_sandboxed drops - mark success on stdout.
        output = self._clone(
            GIT_CLONE_COMMAND + " && echo CLONED",
            {"REMOTE_URL": GIT_REMOTE_URL, "GIT_TERMINAL_PROMPT": "0", **self._proxy_env()},
        )
        self.assertIn(b"CLONED", output)

    def test_svn_checkout_with_proxy_config_options_succeeds(self) -> None:
        output = self._clone(SVN_CHECKOUT_COMMAND, {"REMOTE_URL": SVN_REMOTE_URL, **self._proxy_env()})
        self.assertIn(b"Checked out revision", output)

    def test_git_protocol_transport_goes_through_proxy(self) -> None:
        # git has no proxy support for git:// remotes either - GIT_CLONE_COMMAND routes them
        # through the proxy with core.gitProxy, whose port the ACL whitelists for this container.
        output = self._clone(
            GIT_CLONE_COMMAND + " && echo CLONED",
            {"REMOTE_URL": "git://test-git-daemon:9418/repo", "GIT_TERMINAL_PROMPT": "0", **self._proxy_env()},
        )
        self.assertIn(b"CLONED", output)

    def test_ssh_transport_goes_through_proxy(self) -> None:
        """git has no proxy support for ssh:// remotes - GIT_SSH_COMMAND tunnels them through the
        proxy with netcat's HTTP CONNECT. A publickey denial means the SSH handshake succeeded
        through the proxy; run directly, not via run_sandboxed, which drops the stderr the
        assertion reads."""
        result = subprocess.run(
            ["sh", "-c", f"{GIT_SSH_COMMAND} -T git@test-sshd"],
            env={
                "PATH": "/usr/bin:/bin",
                "HTTP_PROXY_HOST": config.PROXY_HOST,
                "HTTP_PROXY_PORT": str(config.PROXY_PORT),
            },
            capture_output=True,
            timeout=60,
        )
        self.assertIn(b"Permission denied (publickey)", result.stderr)

    def test_ssh_transport_without_proxy_fails(self) -> None:
        """Without the proxy env the ssh transport has no route to the remote (the runner is on the
        internal egress-proxy network only), so the handshake must not succeed."""
        result = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "ConnectTimeout=10",
                "-T",
                "git@test-sshd",
            ],
            env={"PATH": "/usr/bin:/bin"},
            capture_output=True,
            timeout=60,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"Permission denied (publickey)", result.stderr)
