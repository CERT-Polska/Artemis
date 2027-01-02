"""Check that the Nuclei template paths configured in Config exist in the template tree.

Nuclei prints an error and carries on when it can't find a template, so a template that gets
renamed or removed upstream silently stops being run. This module is executed at image build
time (see docker/Dockerfile), where the template tree has already been fetched, so such a change
fails the build instead.
"""

import json
import os
import sys
from typing import Dict, List, Sequence

from artemis.config import Config

NUCLEI_TEMPLATES_LOCATION = "/root/nuclei-templates/"

# Config lists that contain Nuclei template paths.
CONFIGURED_TEMPLATE_LISTS = [
    "NUCLEI_ADDITIONAL_TEMPLATES",
    "NUCLEI_TEMPLATES_TO_RUN_ON_HOMEPAGE_LINKS",
    "NUCLEI_TEMPLATES_TO_SKIP",
    "NUCLEI_TEMPLATES_TO_SKIP_WHEN_REPORTING",
    "NUCLEI_SUSPICIOUS_TEMPLATES",
]


def template_groups() -> Dict[str, str]:
    with open(Config.Modules.Nuclei.NUCLEI_TEMPLATE_GROUPS_FILE) as f:
        groups: Dict[str, str] = json.load(f)

    return groups


def configured_template_paths() -> List[str]:
    paths: List[str] = []

    for list_name in CONFIGURED_TEMPLATE_LISTS:
        paths.extend(getattr(Config.Modules.Nuclei, list_name))

    paths.extend(template_groups().keys())

    return paths


def missing_template_paths(paths: Sequence[str], templates_location: str) -> List[str]:
    missing: List[str] = []

    for path in paths:
        if ":" in path:
            # Entries such as custom:CVE-2024-4836 or group:sql-injection refer to a template by id or to a
            # group of templates, not to a file in the template tree.
            continue

        # Absolute paths point at templates that ship with Artemis, os.path.join keeps them as they are.
        if not os.path.exists(os.path.join(templates_location, path)):
            missing.append(path)

    return missing


def main() -> None:
    paths = configured_template_paths()
    missing = missing_template_paths(paths, NUCLEI_TEMPLATES_LOCATION)

    if missing:
        for path in missing:
            print(f"Configured Nuclei template does not exist: {path}", file=sys.stderr)
        print(
            f"{len(missing)} of {len(paths)} configured Nuclei template paths do not exist. Update them in "
            "artemis/config.py and artemis/modules/data/nuclei_template_groups.json to the paths used by the "
            "current nuclei-templates release.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"All {len(paths)} configured Nuclei template paths exist")


if __name__ == "__main__":
    main()
