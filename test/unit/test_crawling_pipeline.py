import json
import subprocess
import unittest
from typing import Iterable
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

import requests

from artemis import crawling
from artemis.config import Config
from artemis.crawling import _CRAWL_CACHE, _cache_key, _normalize_url, crawl_and_filter
from artemis.resource_lock import FailedToAcquireLockException


def _katana_jsonl(urls: Iterable[str]) -> bytes:
    return b"".join((json.dumps({"request": {"endpoint": u}}) + "\n").encode() for u in urls)


def _katana_proc(stdout: bytes, *, raises_timeout: bool = False) -> MagicMock:
    proc = MagicMock()
    if raises_timeout:
        proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="katana", timeout=120),
            (stdout, b""),
        ]
    else:
        proc.communicate.return_value = (stdout, b"")
    proc.returncode = 0
    return proc


class TestCrawlAndFilter(unittest.TestCase):
    """End-to-end tests for crawl_and_filter with all subprocesses, the Redis
    cache, and the distributed lock mocked."""

    def setUp(self) -> None:
        self.cache_patcher = patch.object(crawling, "_CRAWL_CACHE")
        self.mock_cache = self.cache_patcher.start()
        self.mock_cache.get.return_value = None  # default: cache miss

        self.lock_patcher = patch.object(crawling, "ResourceLock")
        self.mock_lock_cls = self.lock_patcher.start()
        self.mock_lock = MagicMock()
        self.mock_lock_cls.return_value = self.mock_lock

    def tearDown(self) -> None:
        self.cache_patcher.stop()
        self.lock_patcher.stop()

    def test_cache_hit_skips_katana_and_lock(self) -> None:
        cached = json.dumps(["https://example.com/a", "https://example.com/b.js"]).encode()
        self.mock_cache.get.return_value = cached
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch("artemis.crawling.subprocess.run") as mock_run,
        ):
            result = crawling.crawl_and_filter("https://example.com/")
        mock_popen.assert_not_called()
        mock_run.assert_not_called()
        self.mock_lock.acquire.assert_not_called()
        self.assertEqual(result, ["https://example.com/a", "https://example.com/b.js"])

    def test_cache_miss_runs_pipeline_and_writes_cache_with_full_ttl(self) -> None:
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch("artemis.crawling.subprocess.run") as mock_run,
        ):
            mock_popen.return_value = _katana_proc(_katana_jsonl(["https://example.com/a", "https://example.com/b.js"]))
            mock_run.return_value = MagicMock(stdout=b"https://example.com/a\nhttps://example.com/b.js\n")
            result = crawling.crawl_and_filter("https://example.com/")

        mock_popen.assert_called_once()
        self.assertEqual(mock_run.call_args.args[0], ["uro"])
        set_kwargs = self.mock_cache.set.call_args.kwargs
        self.assertEqual(set_kwargs["timeout"], Config.Modules.Crawling.CRAWL_CACHE_TTL_SECONDS)
        self.mock_lock.release.assert_called_once()
        self.assertIn("https://example.com/a", result)
        self.assertIn("https://example.com/b.js", result)

    def test_katana_rate_limit(self) -> None:
        for requests_per_second, expected_rate_limit in [(0.0, None), (0.5, "1"), (1.0, "1"), (2.5, "2")]:
            with (
                self.subTest(requests_per_second=requests_per_second),
                patch.object(Config.Limits, "REQUESTS_PER_SECOND", requests_per_second),
                patch("artemis.crawling.subprocess.Popen") as mock_popen,
                patch("artemis.crawling.subprocess.run") as mock_run,
            ):
                mock_popen.return_value = _katana_proc(b"")
                mock_run.return_value = MagicMock(stdout=b"")
                crawling.crawl_and_filter("https://example.com/")

                command = mock_popen.call_args.args[0]
                rate_limit = command[command.index("-rate-limit") + 1] if "-rate-limit" in command else None
                self.assertEqual(rate_limit, expected_rate_limit)

    def test_katana_timeout_caches_partial_with_short_ttl(self) -> None:
        partial = _katana_jsonl(["https://example.com/partial"])
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch("artemis.crawling.subprocess.run") as mock_run,
        ):
            proc = _katana_proc(partial, raises_timeout=True)
            mock_popen.return_value = proc
            mock_run.return_value = MagicMock(stdout=b"https://example.com/partial\n")
            result = crawling.crawl_and_filter("https://example.com/")

        proc.kill.assert_called_once()
        set_kwargs = self.mock_cache.set.call_args.kwargs
        self.assertEqual(
            set_kwargs["timeout"],
            Config.Modules.Crawling.KATANA_TIMEOUT_CACHE_TTL_SECONDS,
        )
        self.assertIn("https://example.com/partial", result)

    def test_uro_failure_falls_back_to_naive_dedup(self) -> None:
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch(
                "artemis.crawling.subprocess.run",
                side_effect=FileNotFoundError("uro missing"),
            ),
        ):
            mock_popen.return_value = _katana_proc(
                _katana_jsonl(
                    [
                        "https://example.com/a",
                        "https://example.com/a",  # duplicate, must dedup
                        "https://example.com/b",
                    ]
                )
            )
            result = crawling.crawl_and_filter("https://example.com/")

        self.assertEqual(set(result), {"https://example.com/a", "https://example.com/b"})

    def test_scope_post_filter_drops_out_of_scope_urls(self) -> None:
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch("artemis.crawling.subprocess.run") as mock_run,
        ):
            mock_popen.return_value = _katana_proc(
                _katana_jsonl(
                    [
                        "https://example.com/in-scope",
                        "https://attacker.com/leak",
                    ]
                )
            )
            mock_run.return_value = MagicMock(stdout=b"https://example.com/in-scope\nhttps://attacker.com/leak\n")
            result = crawling.crawl_and_filter("https://example.com/")

        self.assertIn("https://example.com/in-scope", result)
        self.assertNotIn("https://attacker.com/leak", result)

    def test_lock_contention_runs_uncached_and_does_not_write_cache(self) -> None:
        self.mock_lock.acquire.side_effect = FailedToAcquireLockException()
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch("artemis.crawling.subprocess.run") as mock_run,
        ):
            mock_popen.return_value = _katana_proc(_katana_jsonl(["https://example.com/a"]))
            mock_run.return_value = MagicMock(stdout=b"https://example.com/a\n")
            result = crawling.crawl_and_filter("https://example.com/")

        self.assertIn("https://example.com/a", result)
        self.mock_lock.acquire.assert_called_once()
        self.mock_lock.release.assert_not_called()
        self.mock_cache.set.assert_not_called()

    def test_re_check_after_lock_acquire_uses_other_workers_cache_entry(self) -> None:
        # Race-loser path: missed the cache, acquired the lock, then found a
        # cached value written by the winning worker. Must not re-run Katana.
        cached = json.dumps(["https://example.com/from-other"]).encode()
        self.mock_cache.get.side_effect = [None, cached]
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch("artemis.crawling.subprocess.run") as mock_run,
        ):
            result = crawling.crawl_and_filter("https://example.com/")

        mock_popen.assert_not_called()
        mock_run.assert_not_called()
        self.assertEqual(result, ["https://example.com/from-other"])
        self.mock_lock.release.assert_called_once()
        self.mock_cache.set.assert_not_called()

    def test_malformed_jsonl_lines_are_skipped_not_raised(self) -> None:
        bad_and_good = (
            b'{"request":{"endpoint":"https://example.com/a"}}\n'
            b"not valid json\n"
            b'{"request":{}}\n'  # missing endpoint
            b'{"request":{"endpoint":"https://example.com/b"}}\n'
        )
        with (
            patch("artemis.crawling.subprocess.Popen") as mock_popen,
            patch("artemis.crawling.subprocess.run") as mock_run,
        ):
            mock_popen.return_value = _katana_proc(bad_and_good)
            mock_run.return_value = MagicMock(stdout=b"https://example.com/a\nhttps://example.com/b\n")
            result = crawling.crawl_and_filter("https://example.com/")
        self.assertCountEqual(result, ["https://example.com/a", "https://example.com/b"])


class CrawlAndFilterIntegrationTest(unittest.TestCase):
    """Real integration test: runs the full pipeline (Katana + uro + Redis cache)
    against a live test container."""

    target = "http://apache-with-sql-injection-postgres.test/"

    def setUp(self) -> None:
        key = _cache_key(_normalize_url(self.target))
        _CRAWL_CACHE.redis.delete(f"{_CRAWL_CACHE.cache_name}:raw:{key}")

    def test_pipeline_discovers_links_and_caches_result(self) -> None:
        first = crawl_and_filter(self.target)

        host = urlparse(self.target).hostname
        for url in first:
            self.assertEqual(urlparse(url).hostname, host)

        paths = {urlparse(u).path for u in first}
        self.assertIn("/sql_injection.php", paths)
        self.assertIn("/headers_vuln.php", paths)

        with patch("artemis.crawling._run_katana_uro") as mock_katana:
            second = crawl_and_filter(self.target)
        mock_katana.assert_not_called()
        self.assertEqual(sorted(second), sorted(first))


class KatanaScopeIntegrationTest(unittest.TestCase):
    """Runs Katana + uro against a live test container serving the target and a second host."""

    def test_page_budget_is_not_spent_on_other_hosts_containing_target_label(self) -> None:
        # crawl-scope-app.test links to fifty pages on crawl-scope-app-mirror.test before its
        # own /own-page. The mirror's URLs are dropped after crawling, so pages fetched from it
        # would only use up the KATANA_MAX_URLS budget of the target.
        target = "http://crawl-scope-app.test/"
        requests_before = self._requests_to_mirror()
        with patch.object(Config.Modules.Crawling, "KATANA_MAX_URLS", 5):
            urls, _ = crawling._run_katana_uro(target)

        self.assertEqual(self._requests_to_mirror() - requests_before, 0)
        self.assertIn("http://crawl-scope-app.test/own-page", urls)
        for url in urls:
            self.assertEqual(urlparse(url).hostname, "crawl-scope-app.test")

    @staticmethod
    def _requests_to_mirror() -> int:
        response = requests.get("http://crawl-scope-app.test/requests-per-host", timeout=10)
        return int(response.json().get("crawl-scope-app-mirror.test", 0))


if __name__ == "__main__":
    unittest.main()
