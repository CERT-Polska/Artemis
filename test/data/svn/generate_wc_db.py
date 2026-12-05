"""Generates .svn/wc.db (run by the docker build of test-service-with-exposed-vcs)."""

import sqlite3
from pathlib import Path

REPOSITORY_URL = "http://test-service-with-exposed-vcs:80/repo"

wc_db = Path(__file__).parent / ".svn" / "wc.db"
wc_db.parent.mkdir(exist_ok=True)
wc_db.unlink(missing_ok=True)

con = sqlite3.connect(wc_db)
con.execute("create table REPOSITORY (root text)")
con.execute("insert into REPOSITORY values (?)", (REPOSITORY_URL,))
con.commit()
