import datetime
import shutil
import subprocess
import tempfile
from pathlib import Path

import semver
import yaml

from artemis.module_base import ArtemisBase


class BaseNewerVersionComparerModule(ArtemisBase):
    software_name: str

    def __init__(self, *args, **kwargs):  # type: ignore
        super().__init__(*args, **kwargs)

        self.endoflife_data_folder = tempfile.mkdtemp()
        try:
            subprocess.check_call(
                ["git", "clone", "https://github.com/endoflife-date/endoflife.date", self.endoflife_data_folder],
                timeout=60,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            shutil.rmtree(self.endoflife_data_folder, ignore_errors=True)
            raise RuntimeError(
                f"Failed to clone endoflife data repository: {e}. " "Check network connectivity to github.com."
            ) from e

        endoflife_data_path = Path(self.endoflife_data_folder) / "products" / (self.software_name + ".md")
        with open(endoflife_data_path, "r", encoding="utf-8") as f:
            self.endoflife_data = next(yaml.load_all(f, yaml.SafeLoader))

    def _parse_version(self, version: str) -> semver.VersionInfo:
        if version.count(".") == 1:
            return semver.VersionInfo.parse(version + ".0")
        else:
            return semver.VersionInfo.parse(version)

    @staticmethod
    def _is_in_release_cycle(version: str, release_cycle: str) -> bool:
        # We cannot just do "version.startswith(release_cycle)", because version 50 is not in the "5" release cycle.
        return version == release_cycle or version.startswith(release_cycle + ".")

    def is_major_version_obsolete(self, major_version: str) -> bool:
        """Whether all release cycles of a major version (e.g. "9" for 9.4 and 9.5) have reached end of life."""
        eols = [
            release["eol"]
            for release in self.endoflife_data["releases"]
            if self._is_in_release_cycle(release["releaseCycle"], major_version)
        ]
        # endoflife.date uses a date, or true/false when the end-of-life date isn't known
        return bool(eols) and all(
            eol if isinstance(eol, bool) else eol <= datetime.datetime.now().date() for eol in eols
        )

    def is_version_obsolete(
        self,
        version: str,
    ) -> bool:
        version_parsed = self._parse_version(version)

        for release in self.endoflife_data["releases"]:
            if not self._is_in_release_cycle(version, release["releaseCycle"]):
                continue

            # If we know only the minor version (e.g. from Joomla README.txt) and it's the newest one in this cycle, we
            # can't tell whether the latest patch is installed, so let's check only the end of life date.
            if version.count(".") == 1 and release["latest"].startswith(version + "."):
                return release["eol"] <= datetime.datetime.now().date()  # type: ignore

            # Semver compare returns 1 if the latter version is greater, 0 if they are equal, and -1 if
            # the latter version is smaller.
            comparison_result = semver.VersionInfo.parse(release["latest"]).compare(version_parsed)
            if comparison_result > 0:
                return True
            elif comparison_result == 0:
                return release["eol"] <= datetime.datetime.now().date()  # type: ignore
            else:
                self.log.warning(
                    "Detected a newer version (%s) than newest for this cycle in https://github.com/endoflife-date (%s)",
                    version,
                    release["latest"],
                )
                return False

        return True  # if it's not even mentioned, let's consider it obsolete
