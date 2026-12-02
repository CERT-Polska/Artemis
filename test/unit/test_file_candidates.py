import unittest
from datetime import date
from unittest.mock import patch

from artemis.file_candidates import get_backup_file_candidates


class FileCandidatesTest(unittest.TestCase):
    def assert_backup_filenames(self, host: str, names: tuple[str, ...]) -> None:
        extensions = ("7z", "bak", "sql", "sql.gz", "tar", "tar.bz2", "tar.gz", "tar.xz", "tgz", "zip")
        stems = [
            stem
            for year in (2026, 2025, 2024, 2023, 2022)
            for name in names
            for stem in (f"{name}-{year}", f"{name}{year}")
        ]
        stems.extend(names)
        expected = [[f"{stem}.{extension}" for stem in stems] for extension in extensions]

        with patch("artemis.file_candidates.date") as backup_date:
            backup_date.today.return_value = date(2026, 1, 1)
            candidates = get_backup_file_candidates(host)

        # Extension order varies because the extensions are stored in a frozenset.
        group_size = len(stems)
        groups = [candidates[start : start + group_size] for start in range(0, len(candidates), group_size)]
        self.assertEqual(sorted(groups), sorted(expected))

    def test_names_dated_and_undated_backups_for_all_extensions(self) -> None:
        self.assert_backup_filenames("www.example.com", ("example", "example.com", "www.example.com"))

    def test_includes_full_domain_with_and_without_www(self) -> None:
        for host in ("news.example.co.uk", "www.news.example.co.uk", "WWW.news.example.co.uk."):
            with self.subTest(host=host):
                self.assert_backup_filenames(host, ("news", "news.example.co.uk", "www.news.example.co.uk"))

    def test_rejects_an_ip_address(self) -> None:
        with self.assertRaisesRegex(ValueError, "valid website name"):
            get_backup_file_candidates("127.0.0.1")
