"""
Landlock-based sandbox (landrun, https://github.com/zouuup/landrun)

Technical note about ``landrun``: it enables by default every isolation mechanism
a newer Landlock ABI introduces. So a command that succeeds under ``run_sandboxed`` on kernel 6.7
(ABI 4) may fail on kernel 6.10. Example: DNS resolving over UDP is unfiltered
on ABI 4, but blocked by default on kernel 7.2 (ABI 10). We manually re-enable
such newly-blocked accessors per ABI, which keeps behaviour roughly the same
across kernel versions (ABI 4 - 10). To test that, we use ephemeral VMs.

TODO: restrict TCP egress on per-domain basis
TODO: block UDP egress at Docker networks level, as landlock abi <10 doesn't support UDP filtering
TODO: also block all traffic like ICMP etc., as it's not supported by **any** landlock version
TODO: check if io_uring is a bypass for this sandboxing.
"""

import ctypes
import os
import subprocess
import tempfile
from enum import Enum, auto
from pathlib import Path
from typing import Dict, List, Optional

SANDBOX_CHECKS_SH = os.path.join(os.path.dirname(__file__), "sandboxing_payloads", "sandbox_checks.sh")
SANDBOX_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class SandboxProfile(Enum):
    NOTCP_STRICT = auto()
    NOTCP_VCS = auto()
    NOTCP_PYTHON = auto()
    INTERNET = auto()

    def landrun_args(self, sandbox_rw_folder: Path, abi: int) -> List[str]:
        command = ["landrun", "--ro", os.path.dirname(SANDBOX_CHECKS_SH), "--env", f"PATH={SANDBOX_PATH}"]

        # KNOWN LIMITATION: we might need more of these opt-outs if a module we use turns out to
        # rely on some feature that landrun disables by default in a newer kernel.
        if abi >= 10:
            # Landlock on ABI >=10 will block UDP by default, without the below it will
            # block DNS resolution.
            command += ["--connect-udp", "1-65535", "--bind-udp", "1-65535"]

        if self is SandboxProfile.NOTCP_STRICT:
            args = command + ["--rox", "/bin/,/usr/bin/,/usr/lib,/lib"]
        elif self is SandboxProfile.NOTCP_VCS:
            args = command + [
                "--rox",
                "/usr/bin/git,/bin,/usr/bin,/usr/lib,/lib",
                "--ro",
                "/etc",
                "--rw",
                # {scratch_dir} is substituted for sandbox_rw_folder at the end of the function
                "/dev/null,{scratch_dir}",
                "--env",
                "SANDBOX_TMP={scratch_dir}",
            ]
        elif self is SandboxProfile.NOTCP_PYTHON:
            args = command + [
                "--rox",
                "/usr/local/bin/python3,/bin,/usr/bin,/usr/local/lib,/usr/lib,/lib",
                "--ro",
                "/opt",
                "--rw",
                "/dev/null,{scratch_dir}",
                "--env",
                "SANDBOX_TMP={scratch_dir}",
                # redirect the bytecode cache of the read-only /opt module code into the scratch dir
                "--env",
                "PYTHONPYCACHEPREFIX={scratch_dir}",
            ]
        elif self is SandboxProfile.INTERNET:
            args = command + [
                "--rox",
                "/usr,/bin,/sbin,/lib",
                "--ro",
                "/opt,/etc",
                "--rw",
                "/dev/null,{scratch_dir}",
                "--connect-tcp",
                "1-65535",
                "--env",
                "SANDBOX_TMP={scratch_dir}",
            ]
        else:
            assert False

        # For paranoia, use .replace and not .format, so that the argument is not interpreted as a template
        # even though it is trusted.
        return [arg.replace("{scratch_dir}", str(sandbox_rw_folder)) for arg in args]

    def assertEnforced(self) -> None:
        # Deliberately not run_sandboxed - it verifies the confinement of the already-sandboxed current process.
        subprocess.check_output(["sh", SANDBOX_CHECKS_SH, self.name], stderr=subprocess.DEVNULL)


def get_landlock_abi() -> int:
    libc = ctypes.CDLL(None)
    libc.syscall.restype = ctypes.c_long
    # For documentation of syscall 444: man landlock_create_ruleset
    # Specifically, check the section on LANDLOCK_CREATE_RULESET_VERSION.
    return int(libc.syscall(444, None, 0, 1))


def assert_supported_landlock_abi(abi: int) -> None:
    if abi < 4:
        raise RuntimeError(f"unsupported Landlock ABI {abi}, supported is >= 4")


def run_sandboxed(
    args: List[str],
    profile: SandboxProfile,
    timeout: int = 60,
    env: Optional[Dict[str, str]] = None,
    additional_readonly_paths: Optional[List[str]] = None,
) -> bytes:
    """The sandboxed command reaches the writable scratch dir through the SANDBOX_TMP env set by the profile."""
    # TODO: ensure that calling .decode() is safe in Python.
    abi = get_landlock_abi()
    assert_supported_landlock_abi(abi)
    with tempfile.TemporaryDirectory() as scratch_dir:
        command = profile.landrun_args(sandbox_rw_folder=Path(scratch_dir), abi=abi)
        for key, value in (env or {}).items():
            command += ["--env", f"{key}={value}"]
        for path in additional_readonly_paths or []:
            command += ["--ro", path]
        # TODO: the discarded stderr makes every sandbox failure opaque - perhaps we want to pass stderr to caller
        return subprocess.check_output(
            command + ["--"] + args,
            # Not sure where we want to pass env by --env, and where by actual env;
            # but it makes sense to strip the env that gets to landrun at all.
            env={"PATH": SANDBOX_PATH},
            cwd=scratch_dir if profile is SandboxProfile.INTERNET else None,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
