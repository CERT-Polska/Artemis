import hashlib
import logging
import os
import re
import shutil
import subprocess
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Generator, List, Optional, Tuple

from whoisdomain import Domain, WhoisQuotaExceededError  # type: ignore
from whoisdomain import query as whois_query

from artemis.config import Config
from artemis.log_context import RunContextFilter

CONSOLE_LOG_HANDLER = logging.StreamHandler()
CONSOLE_LOG_HANDLER.setLevel(getattr(logging, Config.Miscellaneous.LOG_LEVEL))
CONSOLE_LOG_HANDLER.setFormatter(logging.Formatter(Config.Miscellaneous.LOGGING_FORMAT_STRING))
CONSOLE_LOG_HANDLER.addFilter(RunContextFilter())

TAG_WITHOUT_PATH_SEPARATORS = r"^[^/\\]*$"


def tag_to_filename(tag: str, *, max_length: int = 255) -> str:
    """Convert a tag to a bounded filename component without changing the tag itself."""
    if len(tag) <= max_length and re.fullmatch(r"[A-Za-z0-9._-]+", tag) and tag != "." and ".." not in tag:
        return tag
    # The prefix keeps hashed names separate from tags used verbatim.
    return "~" + hashlib.sha256(tag.encode("utf-8")).hexdigest()


class CalledProcessErrorWithMessage(subprocess.CalledProcessError):
    def __init__(self, message: str, returncode: int, cmd: List[str], output: bytes, stderr: bytes):
        super().__init__(returncode, cmd, output, stderr)
        self.message = message

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return self.message


@contextmanager
def directory_backup(*directories: str, logger: logging.Logger) -> Generator[None, None, None]:
    """Back up directories before a risky operation and restore them on failure.

    Usage:
        with directory_backup("/root/nuclei-templates/", logger=self.log):
            subprocess.check_call(["nuclei", "-update-templates"])
    """
    backups: list[tuple[str, str]] = []
    for directory in directories:
        backup = directory.rstrip("/") + ".bak/"
        if os.path.exists(backup):
            shutil.rmtree(backup, ignore_errors=True)
        if os.path.exists(directory):
            shutil.copytree(directory, backup)
            backups.append((directory, backup))

    try:
        yield
    except Exception:
        logger.error("Operation failed, restoring backups for: %s", ", ".join(directories))
        for directory, backup in backups:
            if os.path.exists(backup):
                if os.path.exists(directory):
                    shutil.rmtree(directory, ignore_errors=True)
                shutil.copytree(backup, directory)
        raise
    finally:
        for _, backup in backups:
            if os.path.exists(backup):
                shutil.rmtree(backup, ignore_errors=True)


def check_output_log_on_error_with_stderr(
    command: List[str], logger: logging.Logger, **kwargs: Any
) -> Tuple[bytes, bytes]:
    result = subprocess.run(command, capture_output=True, **kwargs)
    if result.returncode == 0:
        return (result.stdout, result.stderr)
    else:
        command_str_shortened = repr(command)
        if len(command_str_shortened) > 100:
            command_str_shortened = command_str_shortened[:100] + "..."

        message = 'Error when running "%s": output="%s" error="%s" returncode="%d"' % (
            command_str_shortened,
            result.stdout.decode("ascii", errors="ignore") if result.stdout else "",
            result.stderr.decode("ascii", errors="ignore") if result.stderr else "",
            result.returncode,
        )
        logger.error(message)
        raise CalledProcessErrorWithMessage(
            message=message, returncode=result.returncode, cmd=command, output=result.stdout, stderr=result.stderr
        )


def check_output_log_on_error(command: List[str], logger: logging.Logger, **kwargs: Any) -> bytes:
    stdout, stderr = check_output_log_on_error_with_stderr(command, logger, **kwargs)
    return stdout


def perform_whois(domain: str, logger: logging.Logger) -> Optional[Domain]:
    try:
        domain_data = whois_query(domain=domain)
    except WhoisQuotaExceededError:
        logger.exception("WhoisQuotaExceededError for query for %s", domain)
        raise
    logger.info("Successful whois query for %s expiry=%s", domain, domain_data.expiration_date if domain_data else None)
    return domain_data


def build_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, Config.Miscellaneous.LOG_LEVEL))
    for handler in logger.handlers:
        logger.removeHandler(handler)
    logger.addHandler(CONSOLE_LOG_HANDLER)
    # The logger prints through its own handler, so the record must not also
    # reach the root logger: whoisdomain (imported above) calls
    # logging.basicConfig() at import time, so in every Artemis process the
    # root logger has a handler of its own and each line would be printed
    # twice - once in our format, once as "INFO:<name>:<message>".
    logger.propagate = False
    return logger


def is_directory_index(content: str) -> bool:
    if "directory listing denied" in content.lower():
        return False

    return (
        "Index of /" in content
        or "ListBucketResult" in content
        or "<title>directory listing" in content.lower()
        or "<title>listing directory" in content.lower()
        or "<title>index of" in content.lower()
    )


def throttle_request(f: Callable[[], Any], requests_per_second: float = Config.Limits.REQUESTS_PER_SECOND) -> Any:
    if requests_per_second == 0:
        return f()
    elif requests_per_second > 0:
        average_time_per_request = 1 / requests_per_second
        f_start = time.time()
        try:
            return f()
        finally:
            func_time = time.time() - f_start
            if func_time < average_time_per_request:
                time.sleep(average_time_per_request - func_time)


def get_host_from_url(url: str) -> str:
    host = urllib.parse.urlparse(url).hostname
    assert host is not None
    return host


def read_template(path: str) -> str:
    with open(Path(__file__).parent.parent / "templates" / path) as f:
        return f.read()
