import subprocess
import unittest

from artemis.sandboxing import SandboxProfile, run_sandboxed

GIT_REMOTE_URL = "https://github.com/github-samples/.github"
SVN_REMOTE_URL = "https://svn.apache.org/repos/asf/"

# The commands from artemis/reporting/modules/vcs/reporter.py, minus the proxy settings
# (--config-option for svn, http_proxy/https_proxy env for git) whose absence is what gets tested.
GIT_CLONE_COMMAND = 'git clone --depth 1 --filter=blob:none --no-checkout -- "$REMOTE_URL" "$SANDBOX_TMP"'
SVN_CHECKOUT_COMMAND = 'svn co --depth empty -- "$REMOTE_URL" "$SANDBOX_TMP"'


class VCSCloneFailsClosedWithoutProxyTest(unittest.TestCase):
    """Run only in the network-isolated test-egress-isolated container (docker-compose.test.yaml),
    which has no route to the internet except through the egress proxy. There the sandboxed clone
    commands of the vcs reporter must fail when run without the proxy settings - run_sandboxed
    strips the parent environment, so an omitted proxy setting means no route at all."""

    def _assert_clone_fails(self, command: str, env: dict[str, str]) -> None:
        with self.assertRaises(subprocess.SubprocessError):
            run_sandboxed(["sh", "-c", command], profile=SandboxProfile.INTERNET, timeout=20, env=env)

    def test_git_clone_without_proxy_env_fails(self) -> None:
        self._assert_clone_fails(GIT_CLONE_COMMAND, {"REMOTE_URL": GIT_REMOTE_URL, "GIT_TERMINAL_PROMPT": "0"})

    def test_svn_checkout_without_proxy_config_options_fails(self) -> None:
        self._assert_clone_fails(SVN_CHECKOUT_COMMAND, {"REMOTE_URL": SVN_REMOTE_URL})
