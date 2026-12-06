# For any kernel version-dependent behaviour, please run this file
# in VM and enhance the tests here if more cases need to be covered.
import os
import subprocess
import tempfile
import unittest

from artemis.sandboxing import (
    SANDBOX_CHECKS_SH,
    SANDBOX_PATH,
    SandboxProfile,
    get_landlock_abi,
    run_sandboxed,
)


class TestSandbox(unittest.TestCase):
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
        # Verify the landrun's best-effort style - on ABI>=10, it
        # enables UDP blocking by default
        if get_landlock_abi() < 10:
            self.skipTest("this kernel can't block UDP")

        with tempfile.TemporaryDirectory() as scratch_dir:
            # the raw INTERNET-profile command from SandboxProfile.landrun_args, minus the UDP opt-out
            command = [
                "landrun",
                "--ro",
                os.path.dirname(SANDBOX_CHECKS_SH),
                "--env",
                f"PATH={SANDBOX_PATH}",
                "--rox",
                "/usr,/bin,/sbin,/lib",
                "--ro",
                "/opt,/etc",
                "--rw",
                f"/dev/null,{scratch_dir}",
                "--connect-tcp",
                "1-65535",
                "--env",
                f"SANDBOX_TMP={scratch_dir}",
            ]
            with self.assertRaises(subprocess.CalledProcessError):
                subprocess.check_output(
                    command + ["--", "sh", SANDBOX_CHECKS_SH, "INTERNET"],
                    stderr=subprocess.DEVNULL,
                    timeout=60,
                )


if __name__ == "__main__":
    unittest.main()
