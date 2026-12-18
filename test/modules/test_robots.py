import unittest
from test.base import ArtemisModuleTestCase
from typing import NamedTuple
from unittest.mock import MagicMock, patch

from karton.core import Task
from requests.exceptions import Timeout

from artemis.binds import Service, TaskStatus, TaskType
from artemis.modules.robots import RobotsScanner  # noqa: E402


class TestData(NamedTuple):
    host: str
    port: int
    ssl: bool
    task_type: TaskType


class RobotsTest(ArtemisModuleTestCase):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = RobotsScanner  # type: ignore

    def test_robots(self) -> None:
        data = [
            TestData("test-robots-service", 80, False, TaskType.SERVICE),
        ]

        for entry in data:
            self.mock_db.reset_mock()
            task = Task(
                {"type": TaskType.SERVICE, "service": Service.HTTP},
                payload={
                    "host": entry.host,
                    "port": entry.port,
                    "ssl": entry.ssl,
                },
            )
            self.run_task(task)
            (call,) = self.mock_db.save_task_result.call_args_list
            self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
            self.assertEqual(
                call.kwargs["status_reason"],
                "Found potentially interesting paths (having directory index) in robots.txt: "
                "http://test-robots-service:80/secret-url/",
            )
            self.assertEqual(call.kwargs["data"]["result"]["status"], 200)
            self.assertEqual(
                call.kwargs["data"]["result"]["groups"],
                [
                    {
                        "user_agents": ["*"],
                        "disallow": ["/secret-url/", "/secret-url-noindex/", "/wp-includes/", "/icons/", "/"],
                        "allow": [],
                    }
                ],
            )
            self.assertEqual(
                [path["url"] for path in call.kwargs["data"]["result"]["found_urls"]],
                ["http://test-robots-service:80/secret-url/"],
            )


class RobotsParserTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = RobotsScanner.__new__(RobotsScanner)

    def test_normal_robots_txt(self) -> None:
        content = "User-agent: *\nDisallow: /admin/\nAllow: /pub/\n"
        groups = self.scanner._parse_robots(content)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].user_agents, ["*"])
        self.assertEqual(groups[0].disallow, ["/admin/"])
        self.assertEqual(groups[0].allow, ["/pub/"])

    def test_multiple_user_agents_in_group(self) -> None:
        content = "User-agent: Googlebot\nUser-agent: Bingbot\nDisallow: /private/\n"
        groups = self.scanner._parse_robots(content)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].user_agents, ["Googlebot", "Bingbot"])
        self.assertEqual(groups[0].disallow, ["/private/"])

    def test_disallow_rule_before_user_agent_does_not_crash(self) -> None:
        content = "Disallow: /early/\nUser-agent: *\nDisallow: /admin/\n"
        groups = self.scanner._parse_robots(content)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].disallow, ["/admin/"])

    def test_allow_rule_before_user_agent_does_not_crash(self) -> None:
        content = "Allow: /early/\nUser-agent: *\nDisallow: /private/\n"
        groups = self.scanner._parse_robots(content)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].disallow, ["/private/"])

    def test_inline_comments_are_ignored(self) -> None:
        content = (
            "# full-line comment\nUser-agent: * # everyone\nDisallow: /admin/ # private area\nAllow: /pub/#public\n"
        )
        groups = self.scanner._parse_robots(content)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].user_agents, ["*"])
        self.assertEqual(groups[0].disallow, ["/admin/"])
        self.assertEqual(groups[0].allow, ["/pub/"])

    def test_empty_content(self) -> None:
        groups = self.scanner._parse_robots("")
        self.assertEqual(groups, [])


class RobotsDownloadTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = RobotsScanner.__new__(RobotsScanner)

    def test_timeout_does_not_skip_later_paths(self) -> None:
        groups = self.scanner._parse_robots("User-agent: *\nDisallow: /first/\nDisallow: /backup/\n")
        response = MagicMock(content="<title>Index of /backup</title>")
        with patch.object(self.scanner, "_http_request", side_effect=[Timeout(), response]):
            found = self.scanner._download(MagicMock(), "https://example.com", groups)

        self.assertEqual([item.url for item in found], ["https://example.com/backup/"])

    def test_repeated_timeouts_exhaust_failure_budget(self) -> None:
        groups = self.scanner._parse_robots("User-agent: *\nDisallow: /first/\nDisallow: /second/\n")
        self.scanner._forgiven_http_requests_max = 1
        with patch.object(self.scanner, "_http_request", side_effect=Timeout()), self.assertRaises(Timeout):
            self.scanner._download(MagicMock(), "https://example.com", groups)

    def test_path_listed_in_several_groups_is_requested_once(self) -> None:
        groups = self.scanner._parse_robots(
            "User-agent: Googlebot\nDisallow: /backup/\n\n"
            "User-agent: Bingbot\nDisallow: /backup/\n\n"
            "User-agent: *\nDisallow: /backup/\nAllow: /backup/$\nDisallow: /private/\n"
        )
        requested_urls: list[str] = []

        def http_get(url: str) -> MagicMock:
            requested_urls.append(url)
            return MagicMock(content="<title>Index of /backup</title>" if url.endswith("/backup/") else "")

        with patch.object(self.scanner, "forgiving_http_get", side_effect=http_get):
            found_urls = self.scanner._download(MagicMock(), "http://example.com:80", groups)

        self.assertEqual(sorted(requested_urls), ["http://example.com:80/backup/", "http://example.com:80/private/"])
        self.assertEqual([item.url for item in found_urls], ["http://example.com:80/backup/"])

    def test_anchored_root_path_is_not_requested(self) -> None:
        groups = self.scanner._parse_robots("User-agent: *\nAllow: /$\nDisallow: /\nDisallow: /admin/$\n")
        requested_urls: list[str] = []

        def http_get(url: str) -> MagicMock:
            requested_urls.append(url)
            return MagicMock(content="<title>Index of /</title>")

        with patch.object(self.scanner, "forgiving_http_get", side_effect=http_get):
            found_urls = self.scanner._download(MagicMock(), "http://example.com:80", groups)

        self.assertEqual(requested_urls, ["http://example.com:80/admin/"])
        self.assertEqual([item.url for item in found_urls], ["http://example.com:80/admin/"])
