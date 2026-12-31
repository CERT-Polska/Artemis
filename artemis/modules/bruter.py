#!/usr/bin/env python3
import dataclasses
import os
import random
import string
from difflib import SequenceMatcher
from typing import IO, List, Set

from karton.core import Task
from requests import Session

from artemis import load_risk_class, scanned_assets_api
from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.file_candidates import get_backup_file_candidates
from artemis.models import FoundURL
from artemis.module_base import ArtemisBase
from artemis.modules.utils.bruter_classifier import classify
from artemis.task_utils import get_target_url
from artemis.utils import is_directory_index


def read_paths_from_file(file: IO[str]) -> List[str]:
    return [line.strip().lstrip("/") for line in file if not line.startswith("#")]


CHOSEN_BRUTER_LISTS_PATH = os.path.join(
    os.path.dirname(__file__), "data", "bruter", "lists", Config.Modules.Bruter.BRUTER_FILE_LIST
)

FILENAMES_TO_SCAN: Set[str] = set()

if Config.Modules.Bruter.BRUTER_FILE_LIST not in ["full", "short"]:
    raise Exception(
        "There are two possible bruter file list: short and full, not %s" % Config.Modules.Bruter.BRUTER_FILE_LIST
    )

for file_name in os.listdir(CHOSEN_BRUTER_LISTS_PATH):
    with open(os.path.join(CHOSEN_BRUTER_LISTS_PATH, file_name), encoding="utf-8") as f:
        for item in read_paths_from_file(f):
            FILENAMES_TO_SCAN.add(item)


IGNORED_CONTENTS = [
    "",
    "<!-- dummy index.html -->",
    "<!DOCTYPE html><title></title>",  # Joomla! placeholder to suppress directory listing
    "*\n!.gitignore",  # Not an interesting .gitignore
]


@dataclasses.dataclass
class BruterResult:
    content_404: str
    too_many_urls_detected: bool
    found_urls: List[FoundURL]
    checked_paths: List[str]
    classifications: dict[str, str] = dataclasses.field(default_factory=dict)


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class Bruter(ArtemisBase):
    """
    Brute-forces common paths such as `/index.php.bak`.
    """

    num_retries = Config.Miscellaneous.SLOW_MODULE_NUM_RETRIES
    identity = "bruter"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
    ]

    def scan(self, task: Task, session: Session) -> BruterResult:
        """
        Brute-forces URLs. Returns two lists: all found URLs and the ones detected to be
        a directory index.
        """
        base_url = get_target_url(task)
        filenames_to_scan = FILENAMES_TO_SCAN | {
            path.lstrip("/") for path in scanned_assets_api.get_assets(task.priority, "get_files", base_url)
        }

        if original_domain := task.payload_persistent.get("original_domain"):
            additional_filenames = set(get_backup_file_candidates(original_domain))
            self.log.info(
                f"Additional {len(additional_filenames)} filenames based on the original domain: {additional_filenames}"
            )
            filenames_to_scan |= additional_filenames
        if domain := task.payload.get("last_domain"):
            additional_filenames = set(get_backup_file_candidates(domain))
            self.log.info(
                f"Additional {len(additional_filenames)} filenames based on the domain: {additional_filenames}"
            )
            filenames_to_scan |= additional_filenames

        # random endpoint to filter out custom 404 pages
        dummy_random_token = "".join(random.choices(string.ascii_letters + string.digits, k=16))
        dummy_url = base_url + "/" + dummy_random_token
        try:
            dummy_content = self.session_clear_cookies_http_get(session, dummy_url).content
        except Exception:
            dummy_content = ""

        self.log.info(f"bruter scanning {base_url}: {len(filenames_to_scan)} paths to scan")

        # For downloading URLs, we don't use an existing tool (such as e.g. dirbuster or gobuster) as we
        # need to have a custom logic to filter custom 404 pages and if we used a separate tool, we would
        # not have access to response contents here.
        #
        # We filter each response inline instead of collecting them all first: keeping every response in
        # memory used gigabytes of RAM on the full list, while only the handful of matching URLs is needed.
        # Iterating a sorted list keeps the output order that sorted(results.items()) produced before.
        found_urls = []
        for i, url in enumerate(sorted(filenames_to_scan)):
            self.log.info(f"bruter url {i}/{len(filenames_to_scan)}: {url}")
            full_url = base_url + "/" + url
            try:
                response = self.session_clear_cookies_http_get(
                    session, full_url, allow_redirects=Config.Modules.Bruter.BRUTER_FOLLOW_REDIRECTS
                )
            except Exception:
                self.log.warning("Failed to scan URL %s", full_url)
                continue

            if response.status_code != 200:
                continue

            content = response.content
            filtered_content = (
                "Error 403" in content
                or content.strip() in IGNORED_CONTENTS
                or SequenceMatcher(None, content, dummy_content).quick_ratio() >= 0.8
            )

            if not filtered_content:
                found_urls.append(
                    FoundURL(
                        url=full_url,
                        content_prefix=content[: Config.Miscellaneous.CONTENT_PREFIX_SIZE],
                        has_directory_index=is_directory_index(content),
                    )
                )

        self.log.info("bruter finished")

        if len(found_urls) > len(filenames_to_scan) * Config.Modules.Bruter.BRUTER_FALSE_POSITIVE_THRESHOLD:
            return BruterResult(
                content_404=dummy_content,
                too_many_urls_detected=True,
                found_urls=[],
                checked_paths=list(filenames_to_scan),
            )

        return BruterResult(
            content_404=dummy_content,
            too_many_urls_detected=False,
            found_urls=found_urls,
            checked_paths=list(filenames_to_scan),
        )

    def run(self, task: Task) -> None:
        if not self.check_connection_to_base_url_and_save_error(task):
            return

        with Session() as session:
            scan_result = self.scan(task, session)

        if len(scan_result.found_urls) > 0:
            status = TaskStatus.INTERESTING

            found_urls = []
            found_urls_with_directory_index = []
            for item in scan_result.found_urls:
                found_urls.append(item.url)

                if classification := classify(item):
                    scan_result.classifications[item.url] = classification

                if item.has_directory_index:
                    found_urls_with_directory_index.append(item.url)

            status_reason = "Found URLs: " + ", ".join(sorted(found_urls))
            if found_urls_with_directory_index:
                status_reason += " (" + ", ".join(sorted(found_urls_with_directory_index)) + " with directory index)"
        else:
            status = TaskStatus.OK
            status_reason = None

        self.save_task_result(
            task=task, status=status, status_reason=status_reason, data=dataclasses.asdict(scan_result)
        )


if __name__ == "__main__":
    Bruter.parallel_loop()
