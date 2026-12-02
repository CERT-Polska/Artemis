import unittest
from datetime import date
from unittest.mock import patch

from artemis.file_candidates import get_backup_file_candidates


class FileCandidatesTest(unittest.TestCase):
    def test_names_dated_and_undated_backups_for_all_extensions(self) -> None:
        with patch("artemis.file_candidates.date") as backup_date:
            backup_date.today.return_value = date(2026, 1, 1)
            candidates = get_backup_file_candidates("www.example.com")
            self.assertEqual(
                sorted(candidates),
                sorted(
                    [
                        "example2025.7z",
                        "example2025.bak",
                        "example2025.sql",
                        "example2025.sql.gz",
                        "example2025.tar",
                        "example2025.tar.bz2",
                        "example2025.tar.gz",
                        "example2025.tar.xz",
                        "example2025.tgz",
                        "example2025.zip",
                        "example2026.7z",
                        "example2026.bak",
                        "example2026.sql",
                        "example2026.sql.gz",
                        "example2026.tar",
                        "example2026.tar.bz2",
                        "example2026.tar.gz",
                        "example2026.tar.xz",
                        "example2026.tgz",
                        "example2026.zip",
                        "example.7z",
                        "example.bak",
                        "example.com2025.7z",
                        "example.com2025.bak",
                        "example.com2025.sql",
                        "example.com2025.sql.gz",
                        "example.com2025.tar",
                        "example.com2025.tar.bz2",
                        "example.com2025.tar.gz",
                        "example.com2025.tar.xz",
                        "example.com2025.tgz",
                        "example.com2025.zip",
                        "example.com2026.7z",
                        "example.com2026.bak",
                        "example.com2026.sql",
                        "example.com2026.sql.gz",
                        "example.com2026.tar",
                        "example.com2026.tar.bz2",
                        "example.com2026.tar.gz",
                        "example.com2026.tar.xz",
                        "example.com2026.tgz",
                        "example.com2026.zip",
                        "example.com.7z",
                        "example.com.bak",
                        "example.com.sql",
                        "example.com.sql.gz",
                        "example.com.tar",
                        "example.com.tar.bz2",
                        "example.com.tar.gz",
                        "example.com.tar.xz",
                        "example.com.tgz",
                        "example.com.zip",
                        "example.sql",
                        "example.sql.gz",
                        "example.tar",
                        "example.tar.bz2",
                        "example.tar.gz",
                        "example.tar.xz",
                        "example.tgz",
                        "example.zip",
                    ]
                ),
            )
