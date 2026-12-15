import json
import os
import re
import socket
import socketserver
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List

from artemis import config, utils
from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.report_type import ReportType
from artemis.reporting.base.reporter import Reporter
from artemis.reporting.base.templating import ReportEmailTemplateFragment
from artemis.reporting.utils import cached_get, get_target_url, get_top_level_target
from artemis.sandboxing import SandboxProfile, run_sandboxed

logger = utils.build_logger(__name__)

SOCKET_PATH = Path("/run/artemis-vcs/worker.sock")
CHECKOUT_TIMEOUT_SECONDS = 30
WORKER_TIMEOUT_SECONDS = CHECKOUT_TIMEOUT_SECONDS + 5
URL_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}" r"|[-A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=])+")
SSH_COMMAND = "ssh -F /dev/null -o BatchMode=yes -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no"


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

        try:
            if URL_RE.fullmatch(remote_url) is not None:
                _check_remote("svn", remote_url)
                logger.info("Successfully cloned %s, that means it's a public repo - not reporting", remote_url)
                return []
            else:
                logger.error("Invalid repo path: %s", remote_url)
        except Exception as e:
            logger.info("Failed to clone, that means it may be a private repo - reporting (error=%s)", repr(e))
            return [
                Report(
                    top_level_target=get_top_level_target(task_result),
                    target=db_url,
                    report_type=VCSReporter.EXPOSED_VERSION_CONTROL_FOLDER,
                    timestamp=task_result["created_at"],
                )
            ]
        return []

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

        try:
            if URL_RE.fullmatch(remote_url) is not None:
                _check_remote("git", remote_url)
                logger.info("Successfully cloned %s, that means it's a public repo - not reporting", remote_url)
                return []
            else:
                logger.error("Invalid repo path: %s", remote_url)
        except Exception as e:
            logger.info("Failed to clone, that means it may be a private repo - reporting (error=%s)", repr(e))
            return [report]

        return []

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


def _checkout(system: str, url: str) -> None:
    remote = urllib.parse.urlsplit(url if "://" in url else "")
    if not URL_RE.fullmatch(url) or remote.password is not None:
        raise ValueError("Invalid VCS checkout URL")
    if system == "svn" and remote.scheme not in {"http", "https", "svn", "svn+ssh"}:
        raise ValueError("Unsupported SVN transport")

    env: dict[str, str] = {}
    if system == "git":
        args = ["git", "clone", "--depth", "1", "--filter=blob:none", "--no-checkout"]
        env.update(
            GIT_SSH_COMMAND=SSH_COMMAND,
            GIT_TERMINAL_PROMPT="0",
            GIT_ALLOW_PROTOCOL="git:http:https:ssh",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL="/dev/null",
        )
    else:
        args = [
            "svn",
            "checkout",
            "--config-dir",
            ".svn-config",
            "--non-interactive",
            "--no-auth-cache",
            "--depth",
            "empty",
        ]
        env["SVN_SSH"] = SSH_COMMAND
    run_sandboxed(
        [*args, "--", url],
        profile=SandboxProfile.INTERNET,
        timeout=CHECKOUT_TIMEOUT_SECONDS,
        env=env,
    )


def _check_remote(system: str, url: str) -> None:
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(WORKER_TIMEOUT_SECONDS)
        connection.connect(str(SOCKET_PATH))
        connection.sendall(json.dumps([system, url]).encode() + b"\n")
        if connection.recv(1) != b"1":
            raise RuntimeError(f"{system} checkout failed")


class CheckoutRequest(socketserver.StreamRequestHandler):
    timeout = CHECKOUT_TIMEOUT_SECONDS

    def handle(self) -> None:
        system, url = json.loads(self.rfile.readline())
        try:
            _checkout(system, url)
        except (subprocess.SubprocessError, OSError, ValueError) as error:
            logger.info("VCS checkout failed (%s)", type(error).__name__)
            return
        self.wfile.write(b"1")


if __name__ == "__main__":
    SOCKET_PATH.unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(SOCKET_PATH), CheckoutRequest) as server:
        SOCKET_PATH.chmod(0o600)
        server.serve_forever()
