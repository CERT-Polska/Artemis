# For any kernel version-dependent behaviour, please run this file
# in a VM and enhance the tests here if more cases need to be covered.
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from artemis.sandboxing import (
    SANDBOX_CHECKS_SH,
    SandboxProfile,
    get_landlock_abi,
    run_sandboxed,
)


class TestSandbox(unittest.TestCase):
    def test_env_values_stay_out_of_landrun_flags(self) -> None:
        value = "https://example.org/repo,EXTRA=1"
        with patch("artemis.sandboxing.get_landlock_abi", return_value=4), patch("subprocess.check_output") as run:
            run_sandboxed(["true"], SandboxProfile.NOTCP_VCS, env={"REMOTE_URL": value})
        command = run.call_args.args[0]
        forwarded = [command[i + 1] for i, arg in enumerate(command) if arg == "--env"]
        self.assertCountEqual(forwarded, ["PATH", "SANDBOX_TMP", "REMOTE_URL"])
        self.assertEqual(run.call_args.kwargs["env"]["REMOTE_URL"], value)
        self.assertCountEqual(run.call_args.kwargs["env"], forwarded)

    def test_invalid_env_keys(self) -> None:
        with patch("artemis.sandboxing.get_landlock_abi", return_value=4):
            for key in ("A,B", "A=B", "PATH", "SANDBOX_TMP"):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    run_sandboxed(["true"], SandboxProfile.NOTCP_VCS, env={key: "value"})

    def test_checks_pass_under_every_profile(self) -> None:
        """
        Each profile's subset of the checks must pass inside the sandbox of that profile.

        This already covers that:
        - git ls-remote works under the INTERNET profile
        - and that UDP is *not* blocked under the NOTCP profiles (which deny only TCP).
        """
        for profile in SandboxProfile:
            with self.subTest(profile=profile.name):
                run_sandboxed(["sh", SANDBOX_CHECKS_SH, profile.name], profile=profile)

    def test_git_ls_remote_fails_without_udp_optout(self) -> None:
        """
        Verify the landrun's best-effort style - on ABI>=10, it
        enables UDP blocking by default.

        The below is a good check to run manually in the VM. Note that:
        - we run it outside of Docker for simplicity, but this very Python file is executed INSIDE of Docker.
        - in Docker, /etc/resolv.conf is NOT a symlink, but outside of it, it IS a symlink to some /run/... file
        - that's why we add --ro /etc,/run below, because without it DNS still doesn't resolve even with UDP allowed
        - the command is minimized for simplicity when running manually; the command tested here is more allowing

        # landrun --ro /etc,/run --rox /usr --rw /dev/null --env PATH=/usr/local/bin --connect-tcp 1-65535 --connect-udp 1-65535 -- git ls-remote https://github.com/github-samples/.github
        d1534b8bc7360167b7b3c0349b17e88f23065c34	HEAD
        d1534b8bc7360167b7b3c0349b17e88f23065c34	refs/heads/main

        # landrun --ro /etc,/run --rox /usr --rw /dev/null --env PATH=/usr/local/bin --connect-tcp 1-65535  -- git ls-remote https://github.com/github-samples/.github
        fatal: unable to access 'https://github.com/github-samples/.github/': Could not resolve host: github.com
        """

        if get_landlock_abi() < 10:
            self.skipTest("this kernel can't block UDP")

        with tempfile.TemporaryDirectory() as scratch_dir:
            # The INTERNET profile with abi=4, so that the UDP opt-out (added only for abi >= 10)
            # is not included and DNS resolution fails on kernels able to block UDP.
            command = SandboxProfile.INTERNET.landrun_args(sandbox_rw_folder=Path(scratch_dir), abi=4)
            env = SandboxProfile.INTERNET.landrun_env(scratch_dir)
            for key in env:
                command += ["--env", key]
            with self.assertRaises(subprocess.CalledProcessError):
                subprocess.check_output(
                    command + ["--", "sh", SANDBOX_CHECKS_SH, "INTERNET"],
                    env=env,
                    stderr=subprocess.DEVNULL,
                    timeout=60,
                )


if __name__ == "__main__":
    unittest.main()
