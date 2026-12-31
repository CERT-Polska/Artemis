#!/usr/bin/env python3
import os
import re
import tempfile
import urllib.parse
from typing import List, NamedTuple

from karton.core import Task

from artemis import config, load_risk_class
from artemis.binds import Service, TaskStatus, TaskType
from artemis.module_base import ArtemisBase
from artemis.sandboxing import SANDBOX_PAYLOADS_DIR, SandboxProfile, run_sandboxed
from artemis.task_utils import get_target_url

GIT_MAGIC = [
    r"^(ref:.*|[0-9a-f]{40}$)",
]

SVN_MAGIC = [
    "SQLite",
]

HG_MAGIC = [
    "\u0000\u0000\u0000\u0001",
    "\u0000\u0001\u0000\u0001",
    "\u0000\u0002\u0000\u0001",
    "\u0000\u0003\u0000\u0001",
]


class VCSConfig(NamedTuple):
    name: str
    path: str
    magic: List[str]


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.LOW)
class VCSScanner(ArtemisBase):
    """
    Tries to find exposed git/SVN/Mercurial repositories.
    """

    identity = "vcs"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
    ]

    def _detect_vcs(self, url: str, path: str, patterns: List[str]) -> bool:
        target = f"{url}/{path}"
        self.log.info(f"Testing {target}")
        response = self.http_get(target, allow_redirects=False)

        if response.status_code != 200:
            self.log.info(f"{target} does not exist")
            return False

        for pattern in patterns:
            if re.match(pattern, response.text.strip()):
                self.log.info(f"{target} found open repo!")
                return True

        self.log.info(f"{target} is not what we're looking for")
        return False

    def _analyze_svn(self, target_url: str) -> dict[str, str] | None:
        repo_url = urllib.parse.urljoin(target_url, ".svn/")

        db_url = urllib.parse.urljoin(repo_url, "wc.db")

        self.log.info("Analysing SVN folder in %s", repo_url)
        try:
            with tempfile.NamedTemporaryFile() as f:
                data = self.http_get(db_url, max_size=config.Config.Modules.VCS.VCS_MAX_DB_SIZE_BYTES).content_bytes

                f.write(data)
                f.flush()
                os.fsync(f.fileno())

                # wc.db is attacker-controlled - parse it in the sandboxed worker, not here.
                worker = os.path.join(SANDBOX_PAYLOADS_DIR, "read_remote_url_from_repository_sqlite.py")
                remote_url: str = (
                    run_sandboxed(
                        ["python3", worker, f.name],
                        profile=SandboxProfile.NOTCP_PYTHON,
                        additional_readonly_paths=[f.name],
                    )
                    .decode(errors="replace")
                    .strip()
                )
        except Exception:
            self.log.exception("Unable to obtain repository remote url for %s", repo_url)
            return None

        if not remote_url:
            return None

        if remote_url.startswith("http://") or remote_url.startswith("https://"):
            parsed_remote_url = urllib.parse.urlparse(remote_url)
            if parsed_remote_url.password:
                return {"username": parsed_remote_url.username or "", "password_prefix": parsed_remote_url.password[:3]}

        if self._is_public_repository(remote_url, "svn"):
            return None

        return {}

    def _analyze_git(self, target_url: str) -> dict[str, str] | None:
        repo_url = urllib.parse.urljoin(target_url, ".git/")
        config_url = urllib.parse.urljoin(repo_url, "config")

        self.log.info("Analysing Git folder in %s", repo_url)
        with tempfile.NamedTemporaryFile() as f:
            try:
                data = self.http_get(config_url).content_bytes
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            except Exception:
                return None

            if "[core]" not in data.decode("utf-8", errors="ignore"):
                return None

            try:
                remote_url = (
                    run_sandboxed(
                        ["git", "config", "-f", f.name, "--get", "remote.origin.url"],
                        profile=SandboxProfile.NOTCP_VCS,
                        additional_readonly_paths=[f.name],
                    )
                    .decode("ascii")
                    .strip()
                )
            except Exception:
                remote_url = None

        if remote_url and (remote_url.startswith("http://") or remote_url.startswith("https://")):
            parsed_remote_url = urllib.parse.urlparse(remote_url)
            if parsed_remote_url.password:
                return {"username": parsed_remote_url.username or "", "password_prefix": parsed_remote_url.password[:3]}

        if not remote_url:  # local repo - something we want to report
            self.log.info("No remote url, reporting")
            return {}

        return None if self._is_public_repository(remote_url, "git") else {}

    def _is_public_repository(self, remote_url: str, vcs: str) -> bool:
        try:
            remote = urllib.parse.urlsplit(remote_url)
            if remote.scheme not in ("http", "https") or not remote.hostname:
                return False

            if vcs == "git":
                remote = remote._replace(
                    path=remote.path.rstrip("/") + "/info/refs", query="service=git-upload-pack", fragment=""
                )
            return self.http_get(remote.geturl(), max_size=1024, allow_redirects=False).status_code == 200
        except Exception:
            self.log.info("Unable to verify public access to %s remote", vcs)
            return False

    def scan(self, current_task: Task, url: str) -> None:
        configs: List[VCSConfig] = [
            VCSConfig(name="git", path=".git/HEAD", magic=GIT_MAGIC),
            VCSConfig(name="svn", path=".svn/wc.db", magic=SVN_MAGIC),
            VCSConfig(name="hg", path=".hg/store/00manifest.i", magic=HG_MAGIC),
        ]
        result: dict[str, object] = {}
        found_vcs_descriptions = []

        for cfg in configs:
            vcs_found = self._detect_vcs(url, cfg.path, cfg.magic)
            result[cfg.name] = vcs_found
            if vcs_found:
                found_vcs_descriptions.append(cfg.name)

        if len(found_vcs_descriptions) > 0:
            # A host can expose both repositories. An empty dict means exposed without credentials.
            findings = {}
            for vcs, analyze in (("svn", self._analyze_svn), ("git", self._analyze_git)):
                if result[vcs]:
                    finding = analyze(url)
                    if finding is not None:
                        findings[vcs] = finding
            result["findings"] = findings
            status = TaskStatus.INTERESTING
            status_reason = "Found version control system data: " + ", ".join(sorted(found_vcs_descriptions))
        else:
            status = TaskStatus.OK
            status_reason = None
        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=result)

    def run(self, current_task: Task) -> None:
        url = get_target_url(current_task)
        self.log.info(f"VCSScanner scanning {url}")

        self.scan(current_task, url)


if __name__ == "__main__":
    VCSScanner.parallel_loop()
