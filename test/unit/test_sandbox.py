# For any kernel version-dependent behaviour, please run this file
# in a VM and enhance the tests here if more cases need to be covered.
import unittest
from unittest.mock import patch

from artemis.sandboxing import (
    SANDBOX_CHECKS_SH,
    SandboxProfile,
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

        The checks also verify that UDP remains available.
        """
        for profile in SandboxProfile:
            with self.subTest(profile=profile.name):
                run_sandboxed(["sh", SANDBOX_CHECKS_SH, profile.name], profile=profile)


if __name__ == "__main__":
    unittest.main()
