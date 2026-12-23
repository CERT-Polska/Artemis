import os
import sqlite3
import sys
import tempfile
import unittest

from artemis.sandboxing import SANDBOX_PAYLOADS_DIR, SandboxProfile, run_sandboxed

REMOTE_URL = "https://example.invalid/svn/repo"


class TestVCSWorker(unittest.TestCase):
    """Verify that the sandboxed worker parses wc.db from a read-only path."""

    def setUp(self) -> None:
        self.db = tempfile.NamedTemporaryFile(suffix=".db")
        con = sqlite3.connect(self.db.name)
        con.execute("create table REPOSITORY (root text)")
        con.execute("insert into REPOSITORY values (?)", (REMOTE_URL,))
        con.commit()
        con.close()

    def test_worker_runs_sandboxed(self) -> None:
        worker = os.path.join(SANDBOX_PAYLOADS_DIR, "read_remote_url_from_repository_sqlite.py")
        sandboxed = run_sandboxed(
            [sys.executable, worker, self.db.name],
            profile=SandboxProfile.NOTCP_PYTHON,
            additional_readonly_paths=[self.db.name],
        ).decode()
        self.assertEqual(sandboxed.strip(), REMOTE_URL)


if __name__ == "__main__":
    unittest.main()
