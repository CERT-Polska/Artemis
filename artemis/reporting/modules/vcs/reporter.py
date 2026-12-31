import os
import tempfile
import urllib.parse
from typing import Any, Dict, List

from artemis import config, utils
from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import cached_get, get_target_url, get_top_level_target
from artemis.sandboxing import SANDBOX_PAYLOADS_DIR, SandboxProfile, run_sandboxed

logger = utils.build_logger(__name__)


class VCSReporter(Reporter):
    EXPOSED_VERSION_CONTROL_FOLDER = ReportType("exposed_version_control_folder")
    EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS = ReportType("exposed_version_control_folder_with_credentials")

    @staticmethod
    def create_reports(task_result: Dict[str, Any], language: Language) -> List[Report]:
        if task_result["headers"]["receiver"] != "vcs":
            return []

        if not task_result["status"] == "INTERESTING":
            return []

        # Both repositories can be exposed. Only None means there is no finding.
        result = task_result["result"]
        if not (result.get("svn") or result.get("git")):
            return []
        target_url = get_target_url(task_result)
        svn = VCSReporter._analyze_svn(target_url) if result.get("svn") else None
        git = VCSReporter._analyze_git(target_url) if result.get("git") else None

        if svn is not None and git is not None:
            logger.warning(
                "Both SVN and Git repositories detected for the same target (%s); reporting both.",
                target_url,
            )

        return [
            Report(
                top_level_target=get_top_level_target(task_result),
                target=urllib.parse.urljoin(target_url, path),
                report_type=(
                    VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS
                    if credentials
                    else VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER
                ),
                additional_data=credentials,
                timestamp=task_result["created_at"],
            )
            for path, credentials in ((".svn/wc.db", svn), (".git/config", git))
            if credentials is not None
        ]

    @staticmethod
    def _analyze_svn(target_url: str) -> dict[str, str] | None:
        repo_url = urllib.parse.urljoin(target_url, ".svn/")

        db_url = urllib.parse.urljoin(repo_url, "wc.db")

        logger.info("Analysing SVN folder in %s", repo_url)
        try:
            with tempfile.NamedTemporaryFile() as f:
                data = cached_get(db_url, max_size=config.Config.Modules.VCS.VCS_MAX_DB_SIZE_BYTES).content_bytes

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
            logger.exception("Unable to obtain repository remote url for %s", repo_url)
            return None

        if not remote_url:
            return None

        if remote_url.startswith("http://") or remote_url.startswith("https://"):
            parsed_remote_url = urllib.parse.urlparse(remote_url)
            if parsed_remote_url.password:
                return {"username": parsed_remote_url.username or "", "password_prefix": parsed_remote_url.password[:3]}

        if VCSReporter._is_public_repository(remote_url, "svn"):
            return None

        return {}

    @staticmethod
    def _analyze_git(target_url: str) -> dict[str, str] | None:
        repo_url = urllib.parse.urljoin(target_url, ".git/")
        config_url = urllib.parse.urljoin(repo_url, "config")

        logger.info("Analysing Git folder in %s", repo_url)
        with tempfile.NamedTemporaryFile() as f:
            try:
                data = cached_get(config_url).content_bytes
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
            logger.info("No remote url, reporting")
            return {}

        return None if VCSReporter._is_public_repository(remote_url, "git") else {}

    @staticmethod
    def _is_public_repository(remote_url: str, vcs: str) -> bool:
        try:
            remote = urllib.parse.urlsplit(remote_url)
            if remote.scheme not in ("http", "https") or not remote.hostname:
                return False

            if vcs == "git":
                remote = remote._replace(
                    path=remote.path.rstrip("/") + "/info/refs", query="service=git-upload-pack", fragment=""
                )
            return cached_get(remote.geturl(), max_size=1024, allow_redirects=False).status_code == 200
        except Exception:
            logger.info("Unable to verify public access to %s remote", vcs)
            return False

    @staticmethod
    def get_email_template_fragments() -> List[ReportEmailTemplateFragment]:
        return [
            ReportEmailTemplateFragment.from_file(
                os.path.join(os.path.dirname(__file__), "template_exposed_version_control_folder.jinja2"), priority=7
            ),
            ReportEmailTemplateFragment.from_file(
                os.path.join(
                    os.path.dirname(__file__), "template_exposed_version_control_folder_with_credentials.jinja2"
                ),
                priority=8,
            ),
        ]
