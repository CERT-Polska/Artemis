import re
import urllib.parse
from datetime import datetime

import bs4

from artemis.models import FoundURL


def is_password_file(found_url: FoundURL) -> bool:
    if ".pass" not in found_url.url and ".htpass" not in found_url.url:
        return False

    if _is_html(found_url.content_prefix):
        return False

    for line in found_url.content_prefix.split("\n"):
        # This checks whether the line begins with username: where username may contain letters, digits, - or _.
        if re.match("^[a-zA-Z0-9-_]*:", line):
            return True

    return False


def is_php_var_dump(found_url: FoundURL) -> bool:
    if "/INSTALL" in found_url.url:
        # Some installation documentation files have fragments that have been mistaken
        # for var_dumps - let's skip them.
        return False

    if " => " in found_url.content_prefix and (
        re.search(r"array \([0-9]*\) {", found_url.content_prefix) or "Array\n" in found_url.content_prefix
    ):
        return True
    return False


def is_log_file(found_url: FoundURL) -> bool:
    path = urllib.parse.urlparse(found_url.url).path

    if "changelog" in path.lower():
        return False

    if "log" not in path and "/errors" not in path and "/debug" not in path:
        return False

    if found_url.has_directory_index:
        soup = bs4.BeautifulSoup(found_url.content_prefix)
        for link in soup.find_all("a"):
            href = link.get("href") or ""
            if (
                "access.log" in href
                or "error.log" in href
                or "debug.log" in href
                or "accesslog" in href
                or "errorlog" in href
                or "debuglog" in href
                or "access_log" in href
                or "error_log" in href
                or "debug_log" in href
                or "errors" in href
            ):
                return True

    if _is_html(found_url.content_prefix):
        return False

    if path.endswith("/laravel.log"):
        for line in found_url.content_prefix.splitlines():
            if not line.startswith("[") or line[20:22] != "] ":
                continue
            try:
                datetime.fromisoformat(line[1:20])
            except ValueError:
                continue
            level = line[22:].partition(":")[0].split(".")[-1]
            if level in {"DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"}:
                return True

    match_strings = [
        "GET /",
        "HTTP/1.1",
        "Mozilla/5.0 (",
        "PHP Deprecated:",
        "PHP Warning:",
        "PHP Notice:",
        "PHP Fatal error:",
        "errno:",
        "StackTrace:",
        "Error code:",
        "[:error]",
        "[pid ",
        "Errcode",
    ]
    if any([match_string in found_url.content_prefix for match_string in match_strings]):
        return True

    return False


def is_sql_dump(found_url: FoundURL) -> bool:
    sql_dump_markers = ["create table", "alter table", "insert into"]

    def _starts_with_sql_dump_marker(line: str) -> bool:
        line = line.strip().lower()
        return any(line.startswith(marker) for marker in sql_dump_markers)

    path = urllib.parse.urlparse(found_url.url).path
    if ".sql" not in path.lower() and "/sql" not in path.lower() and "/db" not in path.lower():
        return False

    if _is_html(found_url.content_prefix):
        return False

    if "sql dump" in found_url.content_prefix.lower():
        return True

    if any([_starts_with_sql_dump_marker(line) for line in found_url.content_prefix.split("\n")]):
        return True

    return False


def is_ini_file(found_url: FoundURL) -> bool:
    path = urllib.parse.urlparse(found_url.url).path
    if ".ini" not in path.lower():
        return False

    if _is_html(found_url.content_prefix):
        return False

    for line in found_url.content_prefix.split("\n"):
        if line.strip().startswith("[") and line.strip().endswith("]"):
            return True

    return False


def is_configuration_file(found_url: FoundURL) -> bool:
    path = urllib.parse.urlparse(found_url.url).path
    content = found_url.content_prefix.lstrip("\ufeff \r\n\t")
    if _is_html(content):
        return False

    filename = path.rsplit("/", 1)[-1]
    if filename == ".env" or filename.startswith(".env."):
        for line in content.splitlines():
            key, separator, value = line.strip().partition("=")
            key = key.removeprefix("export ").strip()
            if separator and key.isidentifier() and not value.startswith(("=", ">")):
                return True
        return False

    if path.endswith(
        ("/.aws/credentials", "/.aws/credential", "/.aws/config", "/.env/aws/credential", "/.env/aws/config")
    ):
        aws_keys = {
            "aws_access_key_id",
            "aws_secret_access_key",
            "aws_session_token",
            "region",
            "role_arn",
            "sso_start_url",
        }
        for line in content.splitlines():
            key, _, value = line.partition("=")
            if key.strip().lower() in aws_keys and value.strip():
                return True
        return False

    if path.endswith("/actuator/env"):
        return (
            content.startswith("{")
            and '"propertySources"' in content
            and ('"activeProfiles"' in content or '"properties"' in content)
        )

    # Large API responses can be truncated at CONTENT_PREFIX_SIZE, so match their prefixes.
    if path.endswith(("/api/v1/status/config", "/api/v1/status/flags")):
        marker = '"yaml"' if path.endswith("/config") else '"web.'
        return bool(
            content.startswith("{")
            and re.search(r'"status"\s*:\s*"success"', content)
            and '"data"' in content
            and marker in content
        )

    if (
        "config" not in path.lower()
    ):  # let's assume everything that has config in the path is a config file: /config/prod.inc, /wp-config.php~ etc.
        return False

    if (
        ".php" not in path
        and ".inc" not in path
        and ".txt" not in path
        and ".old" not in path
        and ".bak" not in path
        and ".phtml" not in path
    ):  # .php covers .php, but also e.g. .php5
        return False

    if "<?php" in found_url.content_prefix:
        return True

    return False


def is_exposed_cache(found_url: FoundURL) -> bool:
    path = urllib.parse.urlparse(found_url.url).path
    if "/wp-content/uploads/wp-staging/cache/" not in path or not path.endswith(".cache"):
        return False

    # Check the prefix only. Cache files can be truncated and PHP objects are unsafe to deserialize.
    content = found_url.content_prefix.lstrip()
    if content.startswith("{"):
        key, separator, _ = content[1:].lstrip().partition(":")
        key = key.rstrip()
        return bool(
            separator
            and key.startswith('"')
            and key.endswith('"')
            and key.strip('"') not in {"error", "errors", "status", "message", "detail", "code"}
        )
    if content.startswith("["):
        return content[1:].lstrip().startswith(('"', "{"))
    parts = content.split(":", 2)
    if len(parts) != 3 or not parts[1].isdigit():
        return False
    kind, _, payload = parts
    return (kind == "a" and payload.startswith("{")) or (kind in {"s", "O"} and payload.startswith('"'))


def is_exposed_diagnostics(found_url: FoundURL) -> bool:
    path = urllib.parse.urlparse(found_url.url).path
    content = found_url.content_prefix.strip()
    if path.endswith("/debug/pprof/"):
        return "goroutine" in content and "heap" in content and "/debug/pprof/" in content

    if path.endswith("/api/v1/targets"):
        return bool(
            content.startswith("{")
            and re.search(r'"status"\s*:\s*"success"', content)
            and re.search(r'"activeTargets"\s*:\s*\[', content)
        )

    if path.endswith("/actuator/gateway/routes"):
        return content.startswith("[") and '"uri"' in content and ('"route_id"' in content or '"routeId"' in content)

    return False


def is_php_source(found_url: FoundURL) -> bool:
    path = urllib.parse.urlparse(found_url.url).path
    if ".php" not in path and ".inc" not in path and not path.endswith("/"):
        return False

    if "<?php" in found_url.content_prefix or re.match(r"<\?(\s|$)", found_url.content_prefix):
        return True

    return False


def is_dead_letter(found_url: FoundURL) -> bool:
    path = urllib.parse.urlparse(found_url.url).path
    if "dead.letter" not in path:
        return False

    if "Subject:" in found_url.content_prefix:
        return True

    if "Temat:" in found_url.content_prefix:  # TODO: add more translations
        return True

    return False


def contains_crypto_keys(found_url: FoundURL) -> bool:
    if _is_html(found_url.content_prefix):
        return False

    if "--BEGIN" in found_url.content_prefix and "PRIVATE KEY--" in found_url.content_prefix:
        return True

    return False


def is_exposed_file_with_listing(found_url: FoundURL) -> bool:
    def has_permission_string(s: str) -> bool:
        for token in s.split():
            token = token[-9:]
            # This on purpose doesn't cover all possible permission strings, but only the most common ones
            if token != "-" * 9 and re.match("^([-r][-w][-x]){3}$", token):
                return True
        return False

    if (
        "total " in found_url.content_prefix
        and has_permission_string(found_url.content_prefix)
        and not _is_html(found_url.content_prefix)
    ):  # ls results
        return True

    path = urllib.parse.urlparse(found_url.url).path
    if (
        ".listing" in path
        and has_permission_string(found_url.content_prefix)
        and "<html" not in found_url.content_prefix
    ):  # other type of listing
        return True

    path = urllib.parse.urlparse(found_url.url).path
    if (
        "dwsync.xml" in path
        and "<dwsync>" in found_url.content_prefix
        and "<file name=" in found_url.content_prefix
        and "<html" not in found_url.content_prefix
    ):
        return True

    if (
        path.strip("/") in found_url.content_prefix
        and "<PRE>" in found_url.content_prefix
        and "<html" not in found_url.content_prefix
    ):  # yet another results - let's make sure the file from path is in content
        return True

    return False


def is_exposed_archive(found_url: FoundURL) -> bool:
    if _is_html(found_url.content_prefix):
        return False

    path = urllib.parse.urlparse(found_url.url).path
    if ".zip" in path and found_url.content_prefix.startswith("PK"):
        return True

    # Let's allow gzip signature as well as we observe gzip files with tar extension
    if ".tar" in path and ("ustar" in found_url.content_prefix or found_url.content_prefix.startswith("\x1f")):
        return True

    if (".gz" in path or ".tgz" in path) and found_url.content_prefix.startswith("\x1f"):
        return True

    return False


def _is_html(content: str) -> bool:
    # If we have some HTML inside e.g. database dump, it's not a problem.
    # We don't want the file to *start* with HTML.
    content_prefix = content[:300]
    return "<html" in content_prefix.lower() or "<head" in content_prefix.lower() or "<body" in content_prefix.lower()
