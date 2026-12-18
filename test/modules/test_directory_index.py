import unittest
import urllib.parse
from test.base import ArtemisModuleTestCase
from typing import NamedTuple
from unittest.mock import MagicMock, patch

import requests_mock
from karton.core import Task

from artemis.binds import Service, TaskStatus, TaskType
from artemis.models import FoundURL
from artemis.modules.directory_index import (
    DirectoryIndex,
    _get_cloud_storage_path_candidates,
)


class TestData(NamedTuple):
    host: str
    task_type: TaskType


class DirectoryIndexTest(ArtemisModuleTestCase):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = DirectoryIndex  # type: ignore

    def test_simple(self) -> None:
        data = [
            TestData("test-service-with-directory-index", TaskType.SERVICE),
        ]

        for entry in data:
            with (
                patch(
                    "artemis.modules.directory_index.crawl_and_filter",
                    return_value=[f"http://{entry.host}:80/buckets.html"],
                ),
                requests_mock.Mocker(real_http=True) as requests_mocker,
            ):
                requests_mocker.get(
                    "https://s3.amazonaws.com/aws-publicdatasets/",
                    text='<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>',
                )
                requests_mocker.get(
                    "https://storage.googleapis.com/gcp-public-data-landsat/",
                    text="<?xml version='1.0' encoding='UTF-8'?><ListBucketResult xmlns='http://doc.s3.amazonaws.com/2006-03-01'><Name>",
                )

                self.mock_db.reset_mock()
                task = Task(
                    {"type": entry.task_type, "service": Service.HTTP},
                    payload={"host": entry.host, "port": 80},
                )
                self.run_task(task)
                (call,) = self.mock_db.save_task_result.call_args_list
                self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
                self.maxDiff = None
                self.assertEqual(
                    call.kwargs["status_reason"],
                    "Found directories with index enabled: "
                    "http://test-service-with-directory-index:80/wp-content/, "
                    "http://test-service-with-directory-index:80/wp-content/uploads/, "
                    "http://test-service-with-directory-index:80/wp-content/uploads/2022/, "
                    "http://test-service-with-directory-index:80/wp-content/uploads/2022/02/, "
                    "http://test-service-with-directory-index:80/wp-content/uploads/2022/03/, "
                    "https://s3.amazonaws.com/aws-publicdatasets/, "
                    "https://storage.googleapis.com/gcp-public-data-landsat/",
                )
                self.assertEqual(
                    sorted([item["url"] for item in call.kwargs["data"]]),
                    [
                        "http://test-service-with-directory-index:80/wp-content/",
                        "http://test-service-with-directory-index:80/wp-content/uploads/",
                        "http://test-service-with-directory-index:80/wp-content/uploads/2022/",
                        "http://test-service-with-directory-index:80/wp-content/uploads/2022/02/",
                        "http://test-service-with-directory-index:80/wp-content/uploads/2022/03/",
                        "https://s3.amazonaws.com/aws-publicdatasets/",
                        "https://storage.googleapis.com/gcp-public-data-landsat/",
                    ],
                )


class DirectoryIndexScanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = DirectoryIndex.__new__(DirectoryIndex)
        self.requested_urls: list[str] = []

    def _scan(
        self,
        base_url: str,
        pages: dict[str, str],
        crawled_urls: list[str] | None = None,
        redirects: dict[str, str] | None = None,
    ) -> list[FoundURL]:
        def http_get(url: str) -> MagicMock:
            self.requested_urls.append(url)
            final_url = (redirects or {}).get(url, url)
            return MagicMock(url=final_url, content=pages.get(final_url, ""))

        with (
            patch.object(self.scanner, "forgiving_http_get", side_effect=http_get),
            patch("artemis.modules.directory_index.crawl_and_filter", return_value=crawled_urls or []),
        ):
            return self.scanner.scan(base_url)

    def test_relative_links_use_final_url_after_redirect(self) -> None:
        base_url = "https://example.com/news"
        found_urls = self._scan(
            base_url,
            {
                "https://example.com/news/": '<img src="uploads/image.gif">',
                "https://example.com/news/uploads/": "<title>Index of /news/uploads/</title>",
            },
            redirects={base_url: base_url + "/"},
        )

        self.assertEqual([item.url for item in found_urls], ["https://example.com/news/uploads/"])
        self.assertNotIn("https://example.com/uploads/", self.requested_urls)

    def test_absolute_links_to_the_same_host_are_checked(self) -> None:
        found_urls = self._scan(
            "https://example.com:443",
            {
                "https://example.com:443": (
                    '<img src="https://example.com/wp-content/uploads/2022/02/image.gif">'
                    '<a href="//EXAMPLE.com/files/doc.pdf"></a>'
                    '<a href="http://example.com/insecure/doc.pdf"></a>'
                    '<a href="https://example.com:8443/other-port/doc.pdf"></a>'
                    '<a href="https://other.example.org/private/doc.pdf"></a>'
                ),
                "https://example.com:443/wp-content/uploads/": "<title>Index of /wp-content/uploads</title>",
                "https://example.com:443/files/": "<title>Index of /files</title>",
            },
        )

        self.assertEqual(
            sorted(item.url for item in found_urls),
            ["https://example.com:443/files/", "https://example.com:443/wp-content/uploads/"],
        )
        self.assertIn("https://example.com:443/insecure/", self.requested_urls)
        self.assertIn("https://example.com:443/other-port/", self.requested_urls)
        for url in self.requested_urls:
            self.assertNotIn("/private/", url)

    def test_link_with_invalid_port_is_skipped(self) -> None:
        found_urls = self._scan(
            "http://example.com:80",
            {
                "http://example.com:80": '<a href="http://example.com:notaport/a/b.txt"></a><a href="/c/d.txt"></a>',
                "http://example.com:80/c/": "<title>Index of /c</title>",
            },
        )

        self.assertNotIn("http://example.com:80/a/", self.requested_urls)
        self.assertEqual([item.url for item in found_urls], ["http://example.com:80/c/"])

    def test_links_that_urllib_rejects_are_skipped(self) -> None:
        found_urls = self._scan(
            "http://example.com:80",
            {
                "http://example.com:80": (
                    '<link href="https://[YOUR-DOMAIN]/a/style.css">'
                    '<script src="http://[::1/b/app.js"></script>'
                    '<img src="http://example.com:80//[broken/e.gif">'
                    '<img src="https://bucket.s3.amazonaws.com//[broken/f.gif">'
                    '<img src="https://[v1.a[.s3.amazonaws.com]/g.gif">'
                    '<a href="/c/d.txt"></a>'
                ),
                "http://example.com:80/c/": "<title>Index of /c</title>",
            },
        )

        self.assertEqual([item.url for item in found_urls], ["http://example.com:80/c/"])
        self.assertCountEqual(
            self.requested_urls, ["http://example.com:80", "http://example.com:80/", "http://example.com:80/c/"]
        )

    def test_crawled_urls_that_urllib_rejects_are_skipped(self) -> None:
        found_urls = self._scan(
            "https://example.com/",
            {
                "https://example.com/": "",
                "https://example.com/assets/": "<title>Index of /assets</title>",
            },
            crawled_urls=[
                "https://[YOUR-DOMAIN]/a/style.css",
                "http://[::1/b/app.js",
                "https://example.com//[broken/b.css",
                "https://bucket.s3.amazonaws.com//[broken/c.png",
                "https://[v1.a[.s3.amazonaws.com]/d.png",
                "https://example.com/assets/report.pdf",
            ],
        )

        self.assertEqual([item.url for item in found_urls], ["https://example.com/assets/"])
        # The base URL is requested twice: as a page, and as the "/" path candidate.
        self.assertCountEqual(
            self.requested_urls, ["https://example.com/", "https://example.com/", "https://example.com/assets/"]
        )

    def test_links_from_crawled_pages_are_checked(self) -> None:
        found_urls = self._scan(
            "https://example.com/",
            {
                "https://example.com/": '<a href="/news/post.html"></a>',
                "https://example.com/news/post.html": '<a href="uploads/report.txt"></a>',
                "https://example.com/news/uploads/": "<title>Index of /news/uploads</title>",
            },
            crawled_urls=["https://example.com/news/post.html"],
        )

        self.assertEqual([item.url for item in found_urls], ["https://example.com/news/uploads/"])

    def test_static_crawled_urls_contribute_path_candidates_without_page_fetch(self) -> None:
        found_urls = self._scan(
            "https://example.com/",
            {
                "https://example.com/": "",
                "https://example.com/assets/": "<title>Index of /assets</title>",
            },
            crawled_urls=["https://example.com/assets/report.pdf"],
        )

        self.assertEqual([item.url for item in found_urls], ["https://example.com/assets/"])
        self.assertNotIn("https://example.com/assets/report.pdf", self.requested_urls)

    def test_aws_and_gcp_bucket_endpoint_styles_are_checked(self) -> None:
        found_urls = self._scan(
            "https://example.com/",
            {
                "https://example.com/": (
                    '<a href="https://s3.amazonaws.com/aws-publicdatasets/object.txt"></a>'
                    '<a href="https://aws-publicdatasets.s3.amazonaws.com/object.txt"></a>'
                    '<a href="https://storage.googleapis.com/gcp-public-data-landsat/object.txt"></a>'
                    '<a href="https://gcp-public-data-landsat.storage.googleapis.com/object.txt"></a>'
                ),
                "https://s3.amazonaws.com/aws-publicdatasets/": "<ListBucketResult>",
                "https://aws-publicdatasets.s3.amazonaws.com/": "<ListBucketResult>",
                "https://storage.googleapis.com/gcp-public-data-landsat/": "<ListBucketResult>",
                "https://gcp-public-data-landsat.storage.googleapis.com/": "<ListBucketResult>",
            },
        )

        self.assertEqual(
            sorted(item.url for item in found_urls),
            [
                "https://aws-publicdatasets.s3.amazonaws.com/",
                "https://gcp-public-data-landsat.storage.googleapis.com/",
                "https://s3.amazonaws.com/aws-publicdatasets/",
                "https://storage.googleapis.com/gcp-public-data-landsat/",
            ],
        )

    def test_deep_cloud_object_paths_always_include_bucket_root(self) -> None:
        self.assertIn(
            "https://s3.amazonaws.com/aws-publicdatasets/",
            _get_cloud_storage_path_candidates(
                urllib.parse.urlparse("https://s3.amazonaws.com/aws-publicdatasets/a/b/c/d/e/object.txt")
            ),
        )
        self.assertIn(
            "https://gcp-public-data-landsat.storage.googleapis.com/",
            _get_cloud_storage_path_candidates(
                urllib.parse.urlparse("https://gcp-public-data-landsat.storage.googleapis.com/a/b/c/d/e/object.txt")
            ),
        )
        self.assertEqual(
            _get_cloud_storage_path_candidates(
                urllib.parse.urlparse("https://gcp-public-data-landsat.storage.googleapis.com")
            ),
            {"https://gcp-public-data-landsat.storage.googleapis.com/"},
        )
