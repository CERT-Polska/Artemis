"""
Code to be run only inside the landrun sandbox (artemis/sandboxing): a sandboxed child process
parsing attacker-controlled VCS data for the VCS scanner.
"""

import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Optional


def read_remote_url(db_path: str) -> Optional[str]:
    con = sqlite3.connect(db_path)
    try:
        row = con.execute("select root from REPOSITORY").fetchone()
        remote_url: Optional[str] = None
        if row and isinstance(row[0], str):
            remote_url = row[0]
    finally:
        con.close()
    return remote_url


def main() -> None:
    # Keep this in sync with SandboxProfile.assertEnforced(). Sharing it would require
    # reorganizing imports or granting the worker read access to all of /opt again.
    checks = Path(__file__).with_name("sandbox_checks.sh")
    subprocess.check_output(["sh", str(checks), "NOTCP_PYTHON"], stderr=subprocess.DEVNULL)
    remote_url = read_remote_url(sys.argv[1])
    if remote_url is not None:
        print(remote_url)


if __name__ == "__main__":
    main()
