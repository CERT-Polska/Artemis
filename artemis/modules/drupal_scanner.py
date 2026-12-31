import re
from typing import Optional

import bs4
from karton.core import Task

from artemis import load_risk_class
from artemis.binds import TaskStatus, TaskType, WebApplication
from artemis.modules.base.base_newer_version_comparer import (
    BaseNewerVersionComparerModule,
)

# The Generator meta tag Drupal core emits: "Drupal 7 (http://drupal.org)" in Drupal 7 and
# "Drupal 11 (https://www.drupal.org)" in Drupal 8 and newer. Modules may append to it (e.g. "; Commerce 3").
# We don't trust other values, as they may be set by hand and be out of date. A page may have such a tag
# next to the one from Drupal core.
DRUPAL_CORE_GENERATOR = re.compile(
    r"Drupal (?:(7) \(http://drupal\.org\)|([89]|[1-9][0-9]) \(https://www\.drupal\.org\))"
)


class DrupalScannerException(Exception):
    pass


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.LOW)
class DrupalScanner(BaseNewerVersionComparerModule):
    """
    Drupal scanner - checks whether the version is obsolete.
    """

    identity = "drupal_scanner"
    filters = [
        {"type": TaskType.WEBAPP.value, "webapp": WebApplication.DRUPAL.value},
    ]
    software_name = "drupal"

    # Some homepages are big - let's override the default downloaded content size because
    # we want to identify Drupal version based on a script which is at the bottom.
    DOWNLOADED_CONTENT_PREFIX_SIZE = 5 * 1024 * 1024

    def run(self, current_task: Task) -> None:
        url = current_task.get_payload("url")
        response = self.http_get(url, max_size=DrupalScanner.DOWNLOADED_CONTENT_PREFIX_SIZE)
        soup = bs4.BeautifulSoup(response.content)

        version: Optional[str] = None
        for script in soup.find_all("script"):
            if "/core/misc/drupal.js?v=" in script.get("src", ""):
                version = script["src"].split("=")[1]

        is_version_obsolete: Optional[bool] = None
        if version:
            is_version_obsolete = super().is_version_obsolete(
                version,
            )
        else:
            major_versions = set()
            for generator in soup.find_all("meta", attrs={"name": re.compile("^generator$", re.IGNORECASE)}):
                match = DRUPAL_CORE_GENERATOR.match(str(generator.get("content", "")))
                if match:
                    major_versions.add(match.group(1) or match.group(2))
            # The Generator meta tag contains only the major version. We use it only if all tags agree.
            if len(major_versions) == 1:
                (version,) = major_versions
                is_version_obsolete = self.is_major_version_obsolete(version)

        result = {
            "version": version,
            "is_version_obsolete": is_version_obsolete,
        }

        if not version:
            raise DrupalScannerException(f"Unable to obtain Drupal version for {url}")

        if version and is_version_obsolete:
            found_problems = [f"Drupal version {version} on {url} is obsolete"]
        else:
            found_problems = []

        if found_problems:
            status = TaskStatus.INTERESTING
            status_reason = "Found problems: " + ", ".join(sorted(found_problems))
        else:
            status = TaskStatus.OK
            status_reason = None
        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=result)


if __name__ == "__main__":
    DrupalScanner.parallel_loop()
