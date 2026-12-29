#!/usr/bin/env python3

import dataclasses
import random
import re
import urllib.parse
from typing import List, Optional, Set

from bs4 import BeautifulSoup
from bs4.exceptions import ParserRejectedMarkup  # type: ignore
from karton.core import Task

from artemis import load_risk_class
from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.crawling import crawl_and_filter
from artemis.models import FoundURL
from artemis.module_base import ArtemisBase
from artemis.modules.data.static_extensions import STATIC_EXTENSIONS
from artemis.task_utils import get_target_url
from artemis.utils import is_directory_index

MAX_DIRS_PER_PATH = 10
MAX_TESTS_PER_URL = 500
S3_BASE_DOMAIN = "s3.amazonaws.com"
GCP_STORAGE_BASE_DOMAIN = "storage.googleapis.com"
AWS_S3_PATH_STYLE_HOST_RE = re.compile(r"^s3(?:[.-][a-z0-9-]+)*(?:\.amazonaws\.com|\.amazonaws\.com\.cn)$")
AWS_S3_VIRTUAL_HOSTED_STYLE_HOST_RE = re.compile(
    r"^.+\.s3(?:[.-][a-z0-9-]+)*(?:\.amazonaws\.com|\.amazonaws\.com\.cn)$"
)
GCP_STORAGE_REGIONAL_PATH_STYLE_HOST_RE = re.compile(r"^storage\.[a-z0-9-]+\.rep\.googleapis\.com$")
GCP_STORAGE_REGIONAL_VIRTUAL_HOSTED_STYLE_HOST_RE = re.compile(r"^.+\.storage\.[a-z0-9-]+\.rep\.googleapis\.com$")


def _get_parent_paths(path: str) -> Set[str]:
    path_candidates = set()
    path = urllib.parse.urljoin(path or "/", ".")
    for _ in range(MAX_DIRS_PER_PATH):
        path_candidates.add(path)
        path = urllib.parse.urljoin(path, "..")
        if path == "" or path == "/":
            break
    return path_candidates


def _is_supported_cloud_storage_port(url_parsed: urllib.parse.ParseResult) -> bool:
    try:
        return url_parsed.port in (None, 443)
    except ValueError:
        return False


def is_path_style_cloud_storage_host(host: str) -> bool:
    """Whether the host serves buckets as its first path segment (e.g. https://s3.amazonaws.com/<bucket>/)."""
    return (
        AWS_S3_PATH_STYLE_HOST_RE.fullmatch(host) is not None
        or host == GCP_STORAGE_BASE_DOMAIN
        or GCP_STORAGE_REGIONAL_PATH_STYLE_HOST_RE.fullmatch(host) is not None
    )


def _get_cloud_storage_path_candidates(url_parsed: urllib.parse.ParseResult) -> Set[str]:
    if not _is_supported_cloud_storage_port(url_parsed):
        return set()

    host = url_parsed.hostname
    if host is None:
        return set()

    is_path_style = is_path_style_cloud_storage_host(host)
    is_virtual_hosted_style = (
        AWS_S3_VIRTUAL_HOSTED_STYLE_HOST_RE.fullmatch(host) is not None
        or host.endswith("." + GCP_STORAGE_BASE_DOMAIN)
        or GCP_STORAGE_REGIONAL_VIRTUAL_HOSTED_STYLE_HOST_RE.fullmatch(host) is not None
    )
    if not is_path_style and not is_virtual_hosted_style:
        return set()

    paths = _get_parent_paths(url_parsed.path)
    if is_path_style:
        paths.discard("/")
        bucket_name = url_parsed.path.lstrip("/").split("/", 1)[0]
        if not bucket_name:
            return set()
        paths.add("/" + bucket_name + "/")
    if is_virtual_hosted_style:
        paths.add("/")
    return {"https://" + host + path for path in paths}


def _is_static_url(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return any(path.endswith(extension) for extension in STATIC_EXTENSIONS)


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class DirectoryIndex(ArtemisBase):
    """
    Detects directory index enabled on the server by checking paths mentioned in crawled page sources
    (e.g. with `<link href="/styles/..." ...>`).
    """

    identity = "directory_index"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
    ]

    @staticmethod
    def _add_path_candidates(
        path_candidates: Set[str],
        base_hostname: Optional[str],
        new_url: str,
    ) -> None:
        # urllib raises ValueError for some malformed URLs, e.g. an invalid host in brackets such as a
        # "https://[YOUR-DOMAIN]/" template placeholder, or a path such as "//[x/a.css" that _get_parent_paths
        # joins with "." and "..". Skip such a URL instead of failing the whole task.
        try:
            new_url_parsed = urllib.parse.urlparse(new_url)
            cloud_storage_path_candidates = _get_cloud_storage_path_candidates(new_url_parsed)
        except ValueError:
            return
        path_candidates.update(cloud_storage_path_candidates)

        if base_hostname and new_url_parsed.hostname == base_hostname:
            try:
                _ = new_url_parsed.port  # Skip malformed ports without requiring a port match.
                parent_paths = _get_parent_paths(new_url_parsed.path)
            except ValueError:
                return
            path_candidates.update(parent_paths)

    @staticmethod
    def _get_discovered_urls(base_url: str) -> List[str]:
        discovered_urls = []
        seen_urls = set()
        for url in [base_url] + crawl_and_filter(base_url):
            try:
                urllib.parse.urlsplit(url)  # urldefrag() doesn't parse a URL without a fragment.
                url = urllib.parse.urldefrag(url).url
            except ValueError:  # A malformed URL, see _add_path_candidates.
                continue
            if url in seen_urls:
                continue
            seen_urls.add(url)
            discovered_urls.append(url)
        return discovered_urls

    def scan(self, base_url: str) -> List[FoundURL]:
        base_hostname = urllib.parse.urlparse(base_url).hostname

        path_candidates: Set[str] = set()
        discovered_urls = self._get_discovered_urls(base_url)
        for discovered_url in discovered_urls:
            self._add_path_candidates(path_candidates, base_hostname, discovered_url)

        page_urls = [url for url in discovered_urls if url == base_url or not _is_static_url(url)]
        for page_url in page_urls[: Config.Miscellaneous.MAX_URLS_TO_SCAN]:
            response = self.forgiving_http_get(page_url)
            if response is None:
                continue
            try:
                soup = BeautifulSoup(response.content, "html.parser")
            except ParserRejectedMarkup:
                continue
            for tag in soup.find_all():
                for attribute in ["src", "href"]:
                    if attribute not in tag.attrs or not isinstance(tag[attribute], str):
                        continue

                    try:
                        new_url = urllib.parse.urljoin(response.url, tag[attribute])
                    except ValueError:  # A malformed link, see _add_path_candidates.
                        continue

                    self._add_path_candidates(path_candidates, base_hostname, new_url)

        path_candidates_list = list(path_candidates)
        random.shuffle(path_candidates_list)
        path_candidates_list = path_candidates_list[:MAX_TESTS_PER_URL]
        results = []
        for path_candidate in path_candidates_list:
            try:
                url = urllib.parse.urljoin(base_url, path_candidate)
            except ValueError:
                # A cloud storage candidate is rebuilt from the hostname, which urllib can accept and then reject:
                # "https://[v1.a[.s3.amazonaws.com]/" has the hostname "v1.a[.s3.amazonaws.com".
                continue
            response = self.forgiving_http_get(url)
            if response is None:
                continue

            content = response.content
            if is_directory_index(content):
                results.append(
                    FoundURL(
                        url=url,
                        content_prefix=content[: Config.Miscellaneous.CONTENT_PREFIX_SIZE],
                        has_directory_index=True,
                    )
                )
        return results

    def run(self, current_task: Task) -> None:
        url = get_target_url(current_task)
        self.log.info(f"directory index scanning {url}")
        found_urls = self.scan(url)

        if len(found_urls) > 0:
            status = TaskStatus.INTERESTING
            status_reason = "Found directories with index enabled: " + ", ".join(
                sorted([item.url for item in found_urls])
            )
        else:
            status = TaskStatus.OK
            status_reason = None

        self.save_task_result(
            task=current_task,
            status=status,
            status_reason=status_reason,
            data=[dataclasses.asdict(item) for item in found_urls],
        )


if __name__ == "__main__":
    DirectoryIndex.parallel_loop()
