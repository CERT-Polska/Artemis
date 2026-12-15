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
from artemis.sandboxing import SandboxProfile, run_sandboxed
from artemis.vcs_checkout import checkout_is_public, has_credentials, parse_remote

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
    def _remote_report_type(system: str, remote_url: str, target: str) -> ReportType | None:
        try:
            remote = parse_remote(system, remote_url)
        except ValueError:
            logger.warning("Invalid or unsupported repository remote in %s", target)
            return None
        if has_credentials(remote):
            return VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER_WITH_CREDENTIALS
        if checkout_is_public(system, remote_url):
            return None
        return VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER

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

        report_type = VCSReporter._remote_report_type("svn", remote_url, db_url)
        if report_type is None:
            return []
        return [
            Report(
                top_level_target=get_top_level_target(task_result),
                target=db_url,
                report_type=report_type,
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

        if remote_url:
            report_type = VCSReporter._remote_report_type("git", remote_url, config_url)
            if report_type is None:
                return []
        else:  # local repo - something we want to report
            logger.info("No remote url, reporting")
            report_type = VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER

        return [
            Report(
                top_level_target=get_top_level_target(task_result),
                target=config_url,
                report_type=report_type,
                timestamp=task_result["created_at"],
            )
        ]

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
