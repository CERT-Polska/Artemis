import os
import re
import tempfile
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

from artemis import config, http_requests, utils
from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import cached_get, get_target_url, get_top_level_target
from artemis.sandboxing import SandboxProfile, run_sandboxed
from artemis.ssrf import ssrf_fence

logger = utils.build_logger(__name__)

PROBE_MAX_SIZE_BYTES = 4096
GIT_SMART_HTTP_CONTENT_TYPE = "application/x-git-upload-pack-advertisement"
# A dumb-HTTP info/refs line: SHA-1 or SHA-256 object id, tab, ref name.
GIT_DUMB_HTTP_REFS_RE = re.compile(rb"[0-9a-f]{40}(?:[0-9a-f]{24})?\t\S")
SVN_DAV_MARKER = "subversion.tigris.org"


def _http_url_without_credentials(remote_url: str) -> Optional[urllib.parse.SplitResult]:
    try:
        url = urllib.parse.urlsplit(remote_url)
    except ValueError:
        return None
    if url.scheme.lower() not in ("http", "https") or not url.hostname:
        return None
    return url._replace(netloc=url.netloc.rpartition("@")[2], fragment="")


def _is_public_git_repository(url: urllib.parse.SplitResult) -> bool:
    refs_path = url.path.rstrip("/") + "/info/refs"
    response = http_requests.get(
        url._replace(path=refs_path, query="service=git-upload-pack").geturl(), max_size=PROBE_MAX_SIZE_BYTES
    )
    if response.status_code == 200 and response.headers.get("Content-Type", "").startswith(GIT_SMART_HTTP_CONTENT_TYPE):
        return True
    response = http_requests.get(url._replace(path=refs_path, query="").geturl(), max_size=PROBE_MAX_SIZE_BYTES)
    return response.status_code == 200 and GIT_DUMB_HTTP_REFS_RE.match(response.content_bytes) is not None


def _is_public_svn_repository(url: urllib.parse.SplitResult) -> bool:
    response = http_requests.request("options", url.geturl(), max_size=PROBE_MAX_SIZE_BYTES)
    return response.status_code == 200 and SVN_DAV_MARKER in response.headers.get("DAV", "")


def _is_publicly_readable(remote_url: str, probe: Callable[[urllib.parse.SplitResult], bool]) -> bool:
    url = _http_url_without_credentials(remote_url)
    if url is None:
        logger.info("Unable to check whether %s is public, as it's not an http(s) url - reporting", remote_url)
        return False
    try:
        # remote_url is attacker-controlled, so it's fenced even if SSRF protection is disabled.
        with ssrf_fence(force=True):
            is_public = probe(url)
    except Exception as e:
        logger.info("Unable to check whether %s is public - reporting (error=%r)", remote_url, e)
        return False
    logger.info("%s is %s", remote_url, "public - not reporting" if is_public else "not public - reporting")
    return is_public


class VCSReporter(Reporter):
    EXPOSED_VERSION_CONTROL_FOLDER = ReportType("exposed_version_control_folder")
    EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS = ReportType("exposed_version_control_folder_with_credentials")

    @staticmethod
    def create_reports(task_result: Dict[str, Any], language: Language) -> List[Report]:
        if task_result["headers"]["receiver"] != "vcs":
            return []

        if not task_result["status"] == "INTERESTING":
            return []

        # A host can legitimately expose both .svn/wc.db and .git/HEAD (mid-migration mirrors, dual
        # repos, honeypots). The DataLoader processes every task_result on every export, so an
        # AssertionError here would crash every future export until the row is hand-deleted from
        # the DB. Log and report both sides instead.
        reports_svn = VCSReporter._create_reports_svn(task_result, language) if task_result["result"].get("svn") else []
        reports_git = VCSReporter._create_reports_git(task_result, language) if task_result["result"].get("git") else []

        if reports_svn and reports_git:
            logger.warning(
                "Both SVN and Git repositories detected for the same target (%s); reporting both.",
                get_target_url(task_result),
            )

        return reports_svn + reports_git

    @staticmethod
    def _create_reports_svn(task_result: Dict[str, Any], language: Language) -> List[Report]:
        repo_url = urllib.parse.urljoin(get_target_url(task_result), ".svn/")

        db_url = urllib.parse.urljoin(repo_url, "wc.db")

        logger.info("Analysing SVN folder in %s", repo_url)
        try:
            with tempfile.NamedTemporaryFile() as f:
                data = cached_get(db_url, max_size=config.Config.Modules.VCS.VCS_MAX_DB_SIZE_BYTES).content_bytes

                f.write(data)
                f.flush()
                os.fsync(f.fileno())

                # wc.db is attacker-controlled - parse it in the sandboxed worker, not here.
                remote_url: str = (
                    run_sandboxed(
                        ["python3", "-m", "artemis.sandboxing_payloads.read_remote_url_from_repository_sqlite", f.name],
                        profile=SandboxProfile.NOTCP_PYTHON,
                        additional_readonly_paths=[f.name],
                    )
                    .decode(errors="replace")
                    .strip()
                )
        except Exception:
            logger.exception("Unable to obtain repository remote url for %s", repo_url)
            return []

        if not remote_url:
            return []

        if remote_url.startswith("http://") or remote_url.startswith("https://"):
            parsed_remote_url = urllib.parse.urlparse(remote_url)
            if parsed_remote_url.password:
                return [
                    Report(
                        top_level_target=get_top_level_target(task_result),
                        target=db_url,
                        report_type=VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS,
                        additional_data={
                            "username": parsed_remote_url.username,
                            "password_prefix": parsed_remote_url.password[:3],
                        },
                        timestamp=task_result["created_at"],
                    )
                ]

        logger.info("Successfully obtained remote url: %s", remote_url)

        if _is_publicly_readable(remote_url, _is_public_svn_repository):
            return []
        return [
            Report(
                top_level_target=get_top_level_target(task_result),
                target=db_url,
                report_type=VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER,
                timestamp=task_result["created_at"],
            )
        ]

    @staticmethod
    def _create_reports_git(task_result: Dict[str, Any], language: Language) -> List[Report]:
        repo_url = urllib.parse.urljoin(get_target_url(task_result), ".git/")
        config_url = urllib.parse.urljoin(repo_url, "config")

        logger.info("Analysing Git folder in %s", repo_url)
        with tempfile.NamedTemporaryFile() as f:
            try:
                data = cached_get(config_url).content_bytes
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            except Exception:
                return []

            if "[core]" not in data.decode("utf-8", errors="ignore"):
                return []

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
                return [
                    Report(
                        top_level_target=get_top_level_target(task_result),
                        target=config_url,
                        report_type=VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS,
                        additional_data={
                            "username": parsed_remote_url.username,
                            "password_prefix": parsed_remote_url.password[:3],
                        },
                        timestamp=task_result["created_at"],
                    )
                ]

        report = Report(
            top_level_target=get_top_level_target(task_result),
            target=config_url,
            report_type=VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER,
            timestamp=task_result["created_at"],
        )

        if not remote_url:  # local repo - something we want to report
            logger.info("No remote url, reporting")
            return [report]

        logger.info("Successfully obtained remote url: %s", remote_url)

        if _is_publicly_readable(remote_url, _is_public_git_repository):
            return []
        return [report]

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
